//! Canonical Stablecoin & Cross-Chain Bridge Contract (Wave D #10).
//!
//! M-of-N threshold relayer bridge for bringing external assets (e.g. USDC/EURC
//! from Ethereum, Base, or Solana) onto Kovanica as wrapped KVP-102 tokens via
//! Wave A CPI (`token_mint`) and burning on outbound withdrawal.

#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use kovanica_common::events::{
    BRIDGE_DEPOSIT_ATTESTED, BRIDGE_INITIALIZED, BRIDGE_MINTED, BRIDGE_PAUSED,
    BRIDGE_WITHDRAW_REQUESTED,
};
use kovanica_common::{Address, Amount, ContractError, ContractResult, Host};

pub const STATE_KEY: &[u8] = b"kvnc/v1/bridge_state";

/// Canonical external chain family supported by `kovanica-bridge` (Wave D).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum BridgeFamily {
    /// Bitcoin mainnet / UTXO chains (`chain_id = 0`).
    Bitcoin = 0,
    /// Ethereum & any EVM-compatible L1/L2 chain (`chain_id = 1, 10, 56, 137, 8453, 42161, ...`).
    Evm = 1,
    /// Solana mainnet (`chain_id = 501`).
    Solana = 2,
}

/// Static metadata for a canonical external bridge network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalChain {
    pub chain_id: u64,
    pub family: BridgeFamily,
    pub name: &'static str,
    pub native_wrapped_symbol: &'static str,
    pub min_confirmations: u32,
}

/// Canonical external chain IDs (EIP-155 for EVM, `0` for Bitcoin, `501` for Solana).
pub const CHAIN_ID_BITCOIN: u64 = 0;
pub const CHAIN_ID_ETHEREUM: u64 = 1;
pub const CHAIN_ID_OPTIMISM: u64 = 10;
pub const CHAIN_ID_BNB: u64 = 56;
pub const CHAIN_ID_POLYGON: u64 = 137;
pub const CHAIN_ID_SOLANA: u64 = 501;
pub const CHAIN_ID_BASE: u64 = 8_453;
pub const CHAIN_ID_ARBITRUM: u64 = 42_161;
pub const CHAIN_ID_AVALANCHE: u64 = 43_114;
pub const CHAIN_ID_LINEA: u64 = 59_144;
pub const CHAIN_ID_BLAST: u64 = 81_457;
pub const CHAIN_ID_SCROLL: u64 = 534_352;

/// Canonical multi-chain registry covering Bitcoin, Solana, and major EVM chains.
/// Any other EIP-155 EVM chain ID is also supported via [`chain_family`].
pub const SUPPORTED_CHAINS: &[ExternalChain] = &[
    ExternalChain {
        chain_id: CHAIN_ID_BITCOIN,
        family: BridgeFamily::Bitcoin,
        name: "Bitcoin",
        native_wrapped_symbol: "wBTC",
        min_confirmations: 6,
    },
    ExternalChain {
        chain_id: CHAIN_ID_ETHEREUM,
        family: BridgeFamily::Evm,
        name: "Ethereum",
        native_wrapped_symbol: "wETH",
        min_confirmations: 12,
    },
    ExternalChain {
        chain_id: CHAIN_ID_OPTIMISM,
        family: BridgeFamily::Evm,
        name: "Optimism",
        native_wrapped_symbol: "wETH",
        min_confirmations: 20,
    },
    ExternalChain {
        chain_id: CHAIN_ID_BNB,
        family: BridgeFamily::Evm,
        name: "BNB Smart Chain",
        native_wrapped_symbol: "wBNB",
        min_confirmations: 15,
    },
    ExternalChain {
        chain_id: CHAIN_ID_POLYGON,
        family: BridgeFamily::Evm,
        name: "Polygon PoS",
        native_wrapped_symbol: "wPOL",
        min_confirmations: 64,
    },
    ExternalChain {
        chain_id: CHAIN_ID_SOLANA,
        family: BridgeFamily::Solana,
        name: "Solana",
        native_wrapped_symbol: "wSOL",
        min_confirmations: 32,
    },
    ExternalChain {
        chain_id: CHAIN_ID_BASE,
        family: BridgeFamily::Evm,
        name: "Base",
        native_wrapped_symbol: "wETH",
        min_confirmations: 20,
    },
    ExternalChain {
        chain_id: CHAIN_ID_ARBITRUM,
        family: BridgeFamily::Evm,
        name: "Arbitrum One",
        native_wrapped_symbol: "wETH",
        min_confirmations: 20,
    },
    ExternalChain {
        chain_id: CHAIN_ID_AVALANCHE,
        family: BridgeFamily::Evm,
        name: "Avalanche C-Chain",
        native_wrapped_symbol: "wAVAX",
        min_confirmations: 12,
    },
    ExternalChain {
        chain_id: CHAIN_ID_LINEA,
        family: BridgeFamily::Evm,
        name: "Linea",
        native_wrapped_symbol: "wETH",
        min_confirmations: 20,
    },
    ExternalChain {
        chain_id: CHAIN_ID_BLAST,
        family: BridgeFamily::Evm,
        name: "Blast",
        native_wrapped_symbol: "wETH",
        min_confirmations: 20,
    },
    ExternalChain {
        chain_id: CHAIN_ID_SCROLL,
        family: BridgeFamily::Evm,
        name: "Scroll",
        native_wrapped_symbol: "wETH",
        min_confirmations: 20,
    },
];

/// Classify any external chain ID into Bitcoin, Solana, or EVM (any other EIP-155 chain).
pub fn chain_family(chain_id: u64) -> BridgeFamily {
    match chain_id {
        CHAIN_ID_BITCOIN => BridgeFamily::Bitcoin,
        CHAIN_ID_SOLANA => BridgeFamily::Solana,
        _ => BridgeFamily::Evm,
    }
}

/// Return recommended relayer confirmation depth for an external chain.
pub fn min_confirmations(chain_id: u64) -> u32 {
    SUPPORTED_CHAINS
        .iter()
        .find(|c| c.chain_id == chain_id)
        .map(|c| c.min_confirmations)
        .unwrap_or(20)
}

/// Validate an outbound destination payload for the given external chain family.
/// - **Bitcoin (`0`)**: 20..=90 bytes (raw witness/scriptPubKey or Bech32/Base58 ASCII)
/// - **Solana (`501`)**: 32-byte raw Ed25519 pubkey or 32..=44-byte Base58 ASCII
/// - **EVM (all other IDs)**: 20-byte raw address or 42-byte `0x`-prefixed hex ASCII
pub fn validate_external_destination(chain_id: u64, dest: &[u8]) -> bool {
    match chain_family(chain_id) {
        BridgeFamily::Bitcoin => (20..=90).contains(&dest.len()),
        BridgeFamily::Solana => dest.len() == 32 || (32..=44).contains(&dest.len()),
        BridgeFamily::Evm => {
            dest.len() == 20
                || (dest.len() == 42
                    && dest.starts_with(b"0x")
                    && dest[2..].iter().all(|b| b.is_ascii_hexdigit()))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingDeposit {
    pub source_chain_id: u64,
    pub source_tx_hash: [u8; 32],
    pub recipient: Address,
    pub amount: Amount,
    pub approvals: BTreeSet<Address>,
    pub executed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BridgeState {
    pub admin: Address,
    pub wrapped_token: Address,
    pub asset_symbol: String,
    pub relayers: BTreeSet<Address>,
    pub threshold: u8,
    pub paused: bool,
    pub total_minted: Amount,
    pub total_burned: Amount,
    pub deposits: BTreeMap<[u8; 32], PendingDeposit>,
    pub next_withdraw_nonce: u64,
}

impl BridgeState {
    pub fn load(host: &impl Host) -> ContractResult<Self> {
        let bytes = host.storage_get(STATE_KEY).ok_or(ContractError::NotFound)?;
        bincode::deserialize(&bytes).map_err(|_| ContractError::Custom(2))
    }

    fn store(&self, host: &mut impl Host) -> ContractResult<()> {
        let bytes = bincode::serialize(self).map_err(|_| ContractError::Custom(1))?;
        host.storage_set(STATE_KEY, &bytes);
        Ok(())
    }
}

/// Per-deposit sharded storage key prefix (`b"kvnc/v1/bridge/dep/" || deposit_id`).
const DEPOSIT_KEY_PREFIX: &[u8] = b"kvnc/v1/bridge/dep/";

fn deposit_storage_key(deposit_id: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(DEPOSIT_KEY_PREFIX.len() + 32);
    k.extend_from_slice(DEPOSIT_KEY_PREFIX);
    k.extend_from_slice(deposit_id);
    k
}

fn load_deposit(host: &impl Host, deposit_id: &[u8; 32]) -> ContractResult<Option<PendingDeposit>> {
    let key = deposit_storage_key(deposit_id);
    match host.storage_get(&key) {
        Some(bytes) => bincode::deserialize(&bytes)
            .map(Some)
            .map_err(|_| ContractError::Custom(2)),
        None => Ok(None),
    }
}

fn store_deposit(
    host: &mut impl Host,
    deposit_id: &[u8; 32],
    dep: &PendingDeposit,
) -> ContractResult<()> {
    let key = deposit_storage_key(deposit_id);
    let bytes = bincode::serialize(dep).map_err(|_| ContractError::Custom(1))?;
    host.storage_set(&key, &bytes);
    Ok(())
}

/// Deterministic deposit ID preventing cross-chain replay attacks.
pub fn derive_deposit_id(
    source_chain_id: u64,
    source_tx_hash: &[u8; 32],
    recipient: &Address,
    amount: Amount,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(14 + 8 + 32 + 32 + 16);
    buf.extend_from_slice(b"kvnc:bridge:v1");
    buf.extend_from_slice(&source_chain_id.to_le_bytes());
    buf.extend_from_slice(source_tx_hash);
    buf.extend_from_slice(recipient);
    buf.extend_from_slice(&amount.to_le_bytes());
    kovanica_common::hash(&buf)
}

pub struct Bridge;

impl Bridge {
    /// Initialize a new threshold bridge bound to a KVP-102 wrapped token contract.
    pub fn init(
        host: &mut impl Host,
        wrapped_token: Address,
        asset_symbol: String,
        relayers: Vec<Address>,
        threshold: u8,
    ) -> ContractResult<()> {
        if host.storage_get(STATE_KEY).is_some() {
            return Err(ContractError::AlreadyExists);
        }
        if asset_symbol.is_empty() || relayers.is_empty() {
            return Err(ContractError::InvalidInput);
        }
        let relayer_set: BTreeSet<Address> = relayers.into_iter().collect();
        if threshold == 0 || usize::from(threshold) > relayer_set.len() {
            return Err(ContractError::InvalidInput);
        }
        let state = BridgeState {
            admin: host.caller(),
            wrapped_token,
            asset_symbol,
            relayers: relayer_set,
            threshold,
            paused: false,
            total_minted: 0,
            total_burned: 0,
            deposits: BTreeMap::new(),
            next_withdraw_nonce: 0,
        };
        state.store(host)?;
        host.emit_event(BRIDGE_INITIALIZED, &wrapped_token);
        Ok(())
    }

    /// Relayer attests an inbound deposit from `source_chain_id`. Once `threshold`
    /// unique relayers attest the same deposit, mints wrapped KVP-102 tokens via CPI.
    pub fn attest_mint(
        host: &mut impl Host,
        source_chain_id: u64,
        source_tx_hash: [u8; 32],
        recipient: Address,
        amount: Amount,
    ) -> ContractResult<bool> {
        if amount == 0 {
            return Err(ContractError::InvalidInput);
        }
        let mut state = BridgeState::load(host)?;
        if state.paused {
            return Err(ContractError::Paused);
        }
        let caller = host.caller();
        if !state.relayers.contains(&caller) {
            return Err(ContractError::Unauthorized);
        }

        let deposit_id = derive_deposit_id(source_chain_id, &source_tx_hash, &recipient, amount);
        let wrapped_token = state.wrapped_token;
        let threshold = usize::from(state.threshold);

        // Load sharded per-deposit record (falling back to any legacy inline entry)
        // so `STATE_KEY` stays O(1) and cannot be bricked by deposit spam.
        let mut dep = match load_deposit(host, &deposit_id)? {
            Some(d) => d,
            None => state
                .deposits
                .remove(&deposit_id)
                .unwrap_or_else(|| PendingDeposit {
                    source_chain_id,
                    source_tx_hash,
                    recipient,
                    amount,
                    approvals: BTreeSet::new(),
                    executed: false,
                }),
        };
        if dep.executed {
            return Err(ContractError::AlreadyExists);
        }
        if !dep.approvals.insert(caller) {
            return Err(ContractError::AlreadyExists);
        }
        let reached_quorum = dep.approvals.len() >= threshold;
        if reached_quorum {
            dep.executed = true;
            state.total_minted = state
                .total_minted
                .checked_add(amount)
                .ok_or(ContractError::Overflow)?;
        }
        store_deposit(host, &deposit_id, &dep)?;
        state.store(host)?;
        host.emit_event(BRIDGE_DEPOSIT_ATTESTED, &deposit_id);

        if reached_quorum {
            let mint_args =
                bincode::serialize(&(recipient, amount)).map_err(|_| ContractError::Custom(1))?;
            host.call_contract(&wrapped_token, "token_mint", &mint_args, 0)?;
            host.emit_event(BRIDGE_MINTED, &deposit_id);
        }
        Ok(reached_quorum)
    }

    /// Request an outbound withdrawal to `dest_chain_id` / `dest_address`.
    /// Pulls `amount` of the wrapped KVP-102 token from `host.caller()` via
    /// `token_transfer_from` (requires prior `token_approve`), burns it via
    /// `token_burn`, updates `total_burned`, and emits `BRIDGE_WITHDRAW_REQUESTED`.
    pub fn request_withdraw(
        host: &mut impl Host,
        dest_chain_id: u64,
        dest_address: Vec<u8>,
        amount: Amount,
    ) -> ContractResult<u64> {
        let supported = SUPPORTED_CHAINS.iter().any(|c| c.chain_id == dest_chain_id);
        if amount == 0 || !supported || !validate_external_destination(dest_chain_id, &dest_address)
        {
            return Err(ContractError::InvalidInput);
        }
        let mut state = BridgeState::load(host)?;
        if state.paused {
            return Err(ContractError::Paused);
        }
        let nonce = state.next_withdraw_nonce;
        let next_nonce = state
            .next_withdraw_nonce
            .checked_add(1)
            .ok_or(ContractError::Overflow)?;
        let next_total_burned = state
            .total_burned
            .checked_add(amount)
            .ok_or(ContractError::Overflow)?;
        if next_total_burned > state.total_minted {
            return Err(ContractError::InsufficientBalance);
        }

        let caller = host.caller();
        let bridge_addr = host.contract_address();
        let wrapped_token = state.wrapped_token;

        let transfer_args = bincode::serialize(&(caller, bridge_addr, amount))
            .map_err(|_| ContractError::Custom(1))?;
        host.call_contract(&wrapped_token, "token_transfer_from", &transfer_args, 0)?;

        let burn_args = bincode::serialize(&amount).map_err(|_| ContractError::Custom(1))?;
        host.call_contract(&wrapped_token, "token_burn", &burn_args, 0)?;

        state.next_withdraw_nonce = next_nonce;
        state.total_burned = next_total_burned;
        state.store(host)?;

        let mut payload = Vec::with_capacity(8 + 8 + 16 + dest_address.len());
        payload.extend_from_slice(&nonce.to_le_bytes());
        payload.extend_from_slice(&dest_chain_id.to_le_bytes());
        payload.extend_from_slice(&amount.to_le_bytes());
        payload.extend_from_slice(&dest_address);
        host.emit_event(BRIDGE_WITHDRAW_REQUESTED, &payload);
        Ok(nonce)
    }

    /// Emergency pause/unpause by bridge admin.
    pub fn set_paused(host: &mut impl Host, paused: bool) -> ContractResult<()> {
        let mut state = BridgeState::load(host)?;
        if host.caller() != state.admin {
            return Err(ContractError::Unauthorized);
        }
        state.paused = paused;
        state.store(host)?;
        host.emit_event(BRIDGE_PAUSED, &[u8::from(paused)]);
        Ok(())
    }

    pub fn decode_state(bytes: &[u8]) -> Option<BridgeState> {
        bincode::deserialize(bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use kovanica_common::MemHost;

    struct BridgeTestHost {
        inner: MemHost,
        minted: Vec<(Address, Vec<u8>)>,
        transfers_from: Vec<(Address, Vec<u8>)>,
        burned: Vec<(Address, Vec<u8>)>,
        fail_transfer_from: bool,
    }

    impl Host for BridgeTestHost {
        fn caller(&self) -> Address {
            self.inner.caller()
        }
        fn contract_address(&self) -> Address {
            self.inner.contract_address()
        }
        fn block_height(&self) -> u64 {
            self.inner.block_height()
        }
        fn timestamp(&self) -> u64 {
            self.inner.timestamp()
        }
        fn balance_of(&self, addr: &Address) -> Amount {
            self.inner.balance_of(addr)
        }
        fn transfer(&mut self, from: &Address, to: &Address, amount: Amount) -> ContractResult<()> {
            self.inner.transfer(from, to, amount)
        }
        fn emit_event(&mut self, topic: &[u8], data: &[u8]) {
            self.inner.emit_event(topic, data)
        }
        fn storage_get(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.inner.storage_get(key)
        }
        fn storage_set(&mut self, key: &[u8], value: &[u8]) {
            self.inner.storage_set(key, value)
        }
        fn call_contract(
            &mut self,
            target: &Address,
            method: &str,
            args: &[u8],
            _value: Amount,
        ) -> ContractResult<Vec<u8>> {
            match method {
                "token_mint" => {
                    self.minted.push((*target, args.to_vec()));
                    Ok(Vec::new())
                }
                "token_transfer_from" => {
                    if self.fail_transfer_from {
                        return Err(ContractError::InsufficientBalance);
                    }
                    self.transfers_from.push((*target, args.to_vec()));
                    Ok(Vec::new())
                }
                "token_burn" => {
                    self.burned.push((*target, args.to_vec()));
                    Ok(Vec::new())
                }
                other => panic!("unexpected CPI method: {other}"),
            }
        }
    }

    fn addr(n: u8) -> Address {
        let mut a = [0u8; 32];
        a[0] = n;
        a
    }

    #[test]
    fn threshold_relayer_attestation_mints_once_and_prevents_replay() {
        let mut host = BridgeTestHost {
            inner: MemHost::new(addr(1), addr(95)),
            minted: Vec::new(),
            transfers_from: Vec::new(),
            burned: Vec::new(),
            fail_transfer_from: false,
        };
        Bridge::init(
            &mut host,
            addr(80),
            "wUSDC".into(),
            vec![addr(10), addr(11), addr(12)],
            2,
        )
        .unwrap();

        // First attestation: quorum not yet met
        host.inner.set_caller(addr(10));
        assert!(!Bridge::attest_mint(&mut host, 1, [0xAA; 32], addr(2), 1_000_000).unwrap());
        assert!(host.minted.is_empty());

        // Duplicate attestation by same relayer rejected
        assert_eq!(
            Bridge::attest_mint(&mut host, 1, [0xAA; 32], addr(2), 1_000_000),
            Err(ContractError::AlreadyExists)
        );

        // Second unique relayer reaches 2-of-3 quorum -> mints via CPI
        host.inner.set_caller(addr(11));
        assert!(Bridge::attest_mint(&mut host, 1, [0xAA; 32], addr(2), 1_000_000).unwrap());
        assert_eq!(host.minted.len(), 1);
        assert_eq!(host.minted[0].0, addr(80));

        // Third relayer replay rejected
        host.inner.set_caller(addr(12));
        assert_eq!(
            Bridge::attest_mint(&mut host, 1, [0xAA; 32], addr(2), 1_000_000),
            Err(ContractError::AlreadyExists)
        );

        // Invalid EVM destination is rejected before CPI
        host.inner.set_caller(addr(2));
        assert_eq!(
            Bridge::request_withdraw(&mut host, 1, vec![0xDE, 0xAD], 500_000),
            Err(ContractError::InvalidInput)
        );

        // Failed token_transfer_from (e.g. missing allowance/balance) aborts withdrawal cleanly
        host.fail_transfer_from = true;
        assert_eq!(
            Bridge::request_withdraw(&mut host, 1, vec![0xAB; 20], 500_000),
            Err(ContractError::InsufficientBalance)
        );
        let state_after_fail = BridgeState::load(&host).unwrap();
        assert_eq!(state_after_fail.total_burned, 0);
        assert_eq!(state_after_fail.next_withdraw_nonce, 0);
        assert!(host.burned.is_empty());

        // Authorized outbound withdrawal pulls via token_transfer_from and burns via token_burn
        host.fail_transfer_from = false;
        let nonce = Bridge::request_withdraw(&mut host, 1, vec![0xAB; 20], 500_000).unwrap();
        assert_eq!(nonce, 0);
        assert_eq!(host.transfers_from.len(), 1);
        assert_eq!(host.transfers_from[0].0, addr(80));
        let (from, to, amt): (Address, Address, Amount) =
            bincode::deserialize(&host.transfers_from[0].1).unwrap();
        assert_eq!((from, to, amt), (addr(2), addr(95), 500_000));
        assert_eq!(host.burned.len(), 1);
        let burned_amt: Amount = bincode::deserialize(&host.burned[0].1).unwrap();
        assert_eq!(burned_amt, 500_000);

        // Valid 70-byte Bitcoin destination (previously rejected by >64 check) succeeds
        let btc_nonce =
            Bridge::request_withdraw(&mut host, CHAIN_ID_BITCOIN, vec![0x62; 70], 100_000).unwrap();
        assert_eq!(btc_nonce, 1);
    }

    #[test]
    fn multichain_registry_covers_btc_solana_and_evm_chains() {
        assert_eq!(chain_family(CHAIN_ID_BITCOIN), BridgeFamily::Bitcoin);
        assert_eq!(chain_family(CHAIN_ID_SOLANA), BridgeFamily::Solana);
        assert_eq!(chain_family(CHAIN_ID_ETHEREUM), BridgeFamily::Evm);
        assert_eq!(chain_family(CHAIN_ID_BASE), BridgeFamily::Evm);
        assert_eq!(chain_family(CHAIN_ID_ARBITRUM), BridgeFamily::Evm);
        assert_eq!(chain_family(CHAIN_ID_POLYGON), BridgeFamily::Evm);
        assert_eq!(chain_family(CHAIN_ID_BNB), BridgeFamily::Evm);
        assert_eq!(chain_family(999_999), BridgeFamily::Evm);

        assert_eq!(min_confirmations(CHAIN_ID_BITCOIN), 6);
        assert_eq!(min_confirmations(CHAIN_ID_SOLANA), 32);
        assert!(validate_external_destination(
            CHAIN_ID_BITCOIN,
            b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        ));
        assert!(validate_external_destination(CHAIN_ID_SOLANA, &[0x11; 32]));
        assert!(validate_external_destination(
            CHAIN_ID_BASE,
            b"0x1111111111111111111111111111111111111111"
        ));
        assert!(!validate_external_destination(CHAIN_ID_BASE, b"bad"));
    }
}
