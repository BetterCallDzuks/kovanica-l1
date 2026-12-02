//! Bincode argument bytes for a native `TransactionKind::Call`.
//!
//! `method` must be one of [`crate::ENTRY_POINTS`]. `args` must be the bytes
//! from the matching `encode_*` function. That is the layout
//! [`crate::contracts`] decodes. It is not JSON, and it is not the body of
//! the off-chain `htlc_create` / `vault_create` / `token_create` RPC methods.
//!
//! These helpers do not submit anything. A caller builds a signed `Call`
//! and sends it to a node of their own choosing.

use kovanica_common::{Amount, Timestamp};
use kovanica_vault::VestingSchedule;
use serde::Serialize;

/// Failure while encoding call arguments. The inputs are plain data, so this
/// only fires if bincode itself rejects the value.
#[derive(Debug)]
pub struct EncodeError(bincode::Error);

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "contract call argument encode failed: {}", self.0)
    }
}

impl std::error::Error for EncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl From<bincode::Error> for EncodeError {
    fn from(err: bincode::Error) -> Self {
        Self(err)
    }
}

fn enc<T: Serialize>(value: &T) -> Result<Vec<u8>, EncodeError> {
    bincode::serialize(value).map_err(EncodeError)
}

/// `htlc_create(claimer, amount, hash_lock, expiry)`.
pub fn encode_htlc_create(
    claimer: [u8; 32],
    amount: Amount,
    hash_lock: [u8; 32],
    expiry: Timestamp,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(claimer, amount, hash_lock, expiry))
}

/// `htlc_claim(id, preimage)`.
pub fn encode_htlc_claim(id: [u8; 32], preimage: &[u8]) -> Result<Vec<u8>, EncodeError> {
    enc(&(id, preimage.to_vec()))
}

/// `htlc_refund(id)`.
pub fn encode_htlc_refund(id: [u8; 32]) -> Result<Vec<u8>, EncodeError> {
    enc(&id)
}

/// `vault_create(beneficiary, amount, schedule)`.
pub fn encode_vault_create(
    beneficiary: [u8; 32],
    amount: Amount,
    schedule: &VestingSchedule,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(beneficiary, amount, schedule))
}

/// `vault_claim(id)`.
pub fn encode_vault_claim(id: [u8; 32]) -> Result<Vec<u8>, EncodeError> {
    enc(&id)
}

/// `vault_cancel(id)`.
pub fn encode_vault_cancel(id: [u8; 32]) -> Result<Vec<u8>, EncodeError> {
    enc(&id)
}

/// `multisig_create(owners, threshold)`.
pub fn encode_multisig_create(owners: &[[u8; 32]], threshold: u32) -> Result<Vec<u8>, EncodeError> {
    enc(&(owners.to_vec(), threshold))
}

/// `multisig_propose(id, to, amount, data)`.
pub fn encode_multisig_propose(
    id: [u8; 32],
    to: [u8; 32],
    amount: Amount,
    data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    enc(&(id, to, amount, data.to_vec()))
}

/// `multisig_confirm(id, tx_id)`.
pub fn encode_multisig_confirm(id: [u8; 32], tx_id: u64) -> Result<Vec<u8>, EncodeError> {
    enc(&(id, tx_id))
}

/// `multisig_execute(id, tx_id)`.
pub fn encode_multisig_execute(id: [u8; 32], tx_id: u64) -> Result<Vec<u8>, EncodeError> {
    enc(&(id, tx_id))
}

/// `token_create(name, symbol, decimals, initial_supply, icon)`.
///
/// `icon` is optional artwork (`https://…` or `data:image/…`); pass `""` for a
/// token without one. The contract rejects anything else.
pub fn encode_token_create(
    name: &str,
    symbol: &str,
    decimals: u8,
    initial_supply: Amount,
    icon: &str,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(
        name.to_string(),
        symbol.to_string(),
        decimals,
        initial_supply,
        icon.to_string(),
    ))
}

/// `token_transfer(to, amount)`.
pub fn encode_token_transfer(to: [u8; 32], amount: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&(to, amount))
}

/// `token_approve(spender, amount)`.
pub fn encode_token_approve(spender: [u8; 32], amount: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&(spender, amount))
}

/// `token_transfer_from(from, to, amount)`.
pub fn encode_token_transfer_from(
    from: [u8; 32],
    to: [u8; 32],
    amount: Amount,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(from, to, amount))
}

/// `token_mint(to, amount)`.
pub fn encode_token_mint(to: [u8; 32], amount: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&(to, amount))
}

/// `token_burn(amount)`.
pub fn encode_token_burn(amount: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&amount)
}

/// `token_init_pool(kuna_in, tokens_in, fee_bps)`.
pub fn encode_token_init_pool(
    kuna_in: Amount,
    tokens_in: Amount,
    fee_bps: u16,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(kuna_in, tokens_in, fee_bps))
}

/// `token_buy(amount_in, min_out)`.
pub fn encode_token_buy(amount_in: Amount, min_out: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&(amount_in, min_out))
}

/// `token_sell(amount_in, min_out)`.
pub fn encode_token_sell(amount_in: Amount, min_out: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&(amount_in, min_out))
}

/// `nft_create_collection(name, symbol, base_uri)`.
pub fn encode_nft_create_collection(
    name: &str,
    symbol: &str,
    base_uri: &str,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(name.to_string(), symbol.to_string(), base_uri.to_string()))
}

/// `nft_mint(collection, to, token_id, token_uri)`.
pub fn encode_nft_mint(
    collection: [u8; 32],
    to: [u8; 32],
    token_id: u128,
    token_uri: &str,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(collection, to, token_id, token_uri.to_string()))
}

/// `nft_transfer(collection, to, token_id)`.
pub fn encode_nft_transfer(
    collection: [u8; 32],
    to: [u8; 32],
    token_id: u128,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(collection, to, token_id))
}

/// `nft_approve(collection, spender, token_id)`.
pub fn encode_nft_approve(
    collection: [u8; 32],
    spender: [u8; 32],
    token_id: u128,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(collection, spender, token_id))
}

/// `nft_transfer_from(collection, from, to, token_id)`.
pub fn encode_nft_transfer_from(
    collection: [u8; 32],
    from: [u8; 32],
    to: [u8; 32],
    token_id: u128,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(collection, from, to, token_id))
}

/// `nft_set_base_uri(collection, base_uri)`.
pub fn encode_nft_set_base_uri(
    collection: [u8; 32],
    base_uri: &str,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(collection, base_uri.to_string()))
}

/// `nft_burn(collection, token_id)`.
pub fn encode_nft_burn(collection: [u8; 32], token_id: u128) -> Result<Vec<u8>, EncodeError> {
    enc(&(collection, token_id))
}

/// `escrow_create(parties, threshold, amount, deadline)`.
pub fn encode_escrow_create(
    parties: &[[u8; 32]],
    threshold: u8,
    amount: Amount,
    deadline: Timestamp,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(parties.to_vec(), threshold, amount, deadline))
}

/// `escrow_approve(id, to)` — binds caller's approval to payout recipient `to`.
pub fn encode_escrow_approve(id: [u8; 32], to: [u8; 32]) -> Result<Vec<u8>, EncodeError> {
    enc(&(id, to))
}

/// `escrow_release(id, to)`.
pub fn encode_escrow_release(id: [u8; 32], to: [u8; 32]) -> Result<Vec<u8>, EncodeError> {
    enc(&(id, to))
}

/// `escrow_refund(id)`.
pub fn encode_escrow_refund(id: [u8; 32]) -> Result<Vec<u8>, EncodeError> {
    enc(&id)
}

/// `name_register(name, pubkey, relay_endpoints)`.
pub fn encode_name_register(
    name: &str,
    pubkey: [u8; 32],
    relay_endpoints: &[String],
) -> Result<Vec<u8>, EncodeError> {
    enc(&(name.to_string(), pubkey, relay_endpoints.to_vec()))
}

/// `name_resolve(name)`.
pub fn encode_name_resolve(name: &str) -> Result<Vec<u8>, EncodeError> {
    enc(&(name.to_string(),))
}

/// `name_update_endpoints(name, relay_endpoints)`.
pub fn encode_name_update_endpoints(
    name: &str,
    relay_endpoints: &[String],
) -> Result<Vec<u8>, EncodeError> {
    enc(&(name.to_string(), relay_endpoints.to_vec()))
}

/// `rwa_create(...)` — KVP-106 Real-World Asset registration.
#[allow(clippy::too_many_arguments)]
pub fn encode_rwa_create(
    name: &str,
    symbol: &str,
    asset_class: &str,
    unique_id: &str,
    version: u32,
    jurisdiction: &str,
    metadata_hash: [u8; 32],
    metadata_uri: &str,
    legal_uri: &str,
    custody_uri: &str,
    decimals: u8,
    max_supply: Amount,
    initial_supply: Amount,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(
        name.to_string(),
        symbol.to_string(),
        asset_class.to_string(),
        unique_id.to_string(),
        version,
        jurisdiction.to_string(),
        metadata_hash,
        metadata_uri.to_string(),
        legal_uri.to_string(),
        custody_uri.to_string(),
        decimals,
        max_supply,
        initial_supply,
    ))
}

/// `rwa_mint(to, amount)`.
pub fn encode_rwa_mint(to: [u8; 32], amount: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&(to, amount))
}

/// `rwa_transfer(to, amount)`.
pub fn encode_rwa_transfer(to: [u8; 32], amount: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&(to, amount))
}

/// `rwa_burn(amount)`.
pub fn encode_rwa_burn(amount: Amount) -> Result<Vec<u8>, EncodeError> {
    enc(&amount)
}

/// `rwa_freeze(account, frozen)`.
pub fn encode_rwa_freeze(account: [u8; 32], frozen: bool) -> Result<Vec<u8>, EncodeError> {
    enc(&(account, frozen))
}

/// `rwa_update_metadata(metadata_hash, metadata_uri, legal_uri, custody_uri)`.
pub fn encode_rwa_update_metadata(
    metadata_hash: [u8; 32],
    metadata_uri: &str,
    legal_uri: &str,
    custody_uri: &str,
) -> Result<Vec<u8>, EncodeError> {
    enc(&(
        metadata_hash,
        metadata_uri.to_string(),
        legal_uri.to_string(),
        custody_uri.to_string(),
    ))
}

/// `name_transfer(name, new_owner)`.
pub fn encode_name_transfer(name: &str, new_owner: [u8; 32]) -> Result<Vec<u8>, EncodeError> {
    enc(&(name.to_string(), new_owner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{execute_contract_call, execute_contract_call_with_value};
    use crate::ExecutionError;
    use kovanica_common::ContractError;
    use kovanica_storage::Storage;
    use kovanica_types::Address;
    use kovanica_vault::VestingSchedule;

    fn addr(tag: u8) -> Address {
        Address([tag; 32])
    }

    fn fund(storage: &Storage, address: &Address, balance: u64) {
        let txn = storage.begin_write().expect("write");
        let mut account = storage
            .state()
            .get_account_or_default_write(&txn, address)
            .expect("account");
        account.balance = balance;
        storage
            .state()
            .set_account(&txn, address, &account)
            .expect("set");
        txn.commit().expect("commit");
    }

    fn deploy(storage: &Storage, address: &Address) {
        let txn = storage.begin_write().expect("write");
        let mut account = storage
            .state()
            .get_account_or_default_write(&txn, address)
            .expect("account");
        account.code = b"\0asm-test-contract".to_vec();
        account.code_hash = kovanica_common::hash(&account.code);
        storage
            .state()
            .set_account(&txn, address, &account)
            .expect("set");
        txn.commit().expect("commit");
    }

    #[test]
    fn encoders_round_trip_the_dispatcher_layout() {
        let id = [7u8; 32];
        let other = [9u8; 32];
        let schedule = VestingSchedule::Absolute { unlock_at: 50 };

        let htlc_create = encode_htlc_create(other, 10, id, 99).unwrap();
        let decoded: ([u8; 32], Amount, [u8; 32], Timestamp) =
            bincode::deserialize(&htlc_create).unwrap();
        assert_eq!(decoded, (other, 10, id, 99));

        let claim = encode_htlc_claim(id, b"preimage").unwrap();
        let decoded: ([u8; 32], Vec<u8>) = bincode::deserialize(&claim).unwrap();
        assert_eq!(decoded, (id, b"preimage".to_vec()));

        assert_eq!(
            bincode::deserialize::<[u8; 32]>(&encode_htlc_refund(id).unwrap()).unwrap(),
            id
        );

        let vault = encode_vault_create(other, 5, &schedule).unwrap();
        let decoded: ([u8; 32], Amount, VestingSchedule) = bincode::deserialize(&vault).unwrap();
        assert_eq!(decoded.0, other);
        assert_eq!(decoded.1, 5);
        assert_eq!(decoded.2, schedule);

        let owners = vec![[1u8; 32], [2u8; 32]];
        let created = encode_multisig_create(&owners, 2).unwrap();
        let decoded: (Vec<[u8; 32]>, u32) = bincode::deserialize(&created).unwrap();
        assert_eq!(decoded, (owners, 2));

        let proposed = encode_multisig_propose(id, other, 3, b"data").unwrap();
        let decoded: ([u8; 32], [u8; 32], Amount, Vec<u8>) =
            bincode::deserialize(&proposed).unwrap();
        assert_eq!(decoded, (id, other, 3, b"data".to_vec()));

        assert_eq!(
            bincode::deserialize::<([u8; 32], u64)>(&encode_multisig_confirm(id, 4).unwrap())
                .unwrap(),
            (id, 4)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], u64)>(&encode_multisig_execute(id, 4).unwrap())
                .unwrap(),
            (id, 4)
        );

        let token = encode_token_create("N", "S", 9, 1_000, "").unwrap();
        let decoded: (String, String, u8, Amount, String) = bincode::deserialize(&token).unwrap();
        assert_eq!(decoded, ("N".into(), "S".into(), 9, 1_000, String::new()));

        assert_eq!(
            bincode::deserialize::<([u8; 32], Amount)>(&encode_token_transfer(other, 4).unwrap())
                .unwrap(),
            (other, 4)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], Amount)>(&encode_token_approve(other, 4).unwrap())
                .unwrap(),
            (other, 4)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], [u8; 32], Amount)>(
                &encode_token_transfer_from(id, other, 4).unwrap()
            )
            .unwrap(),
            (id, other, 4)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], Amount)>(&encode_token_mint(other, 4).unwrap())
                .unwrap(),
            (other, 4)
        );
        assert_eq!(
            bincode::deserialize::<Amount>(&encode_token_burn(4).unwrap()).unwrap(),
            4
        );
        assert_eq!(
            bincode::deserialize::<(Amount, Amount, u16)>(
                &encode_token_init_pool(10, 20, 30).unwrap()
            )
            .unwrap(),
            (10, 20, 30)
        );
        assert_eq!(
            bincode::deserialize::<(Amount, Amount)>(&encode_token_buy(10, 9).unwrap()).unwrap(),
            (10, 9)
        );
        assert_eq!(
            bincode::deserialize::<(Amount, Amount)>(&encode_token_sell(10, 9).unwrap()).unwrap(),
            (10, 9)
        );
        assert_eq!(
            bincode::deserialize::<[u8; 32]>(&encode_vault_claim(id).unwrap()).unwrap(),
            id
        );
        assert_eq!(
            bincode::deserialize::<[u8; 32]>(&encode_vault_cancel(id).unwrap()).unwrap(),
            id
        );

        let nft_create = encode_nft_create_collection("Art", "ART", "https://art/").unwrap();
        let decoded: (String, String, String) = bincode::deserialize(&nft_create).unwrap();
        assert_eq!(decoded, ("Art".into(), "ART".into(), "https://art/".into()));

        let nft_mint = encode_nft_mint(id, other, 1, "1.json").unwrap();
        let decoded: ([u8; 32], [u8; 32], u128, String) = bincode::deserialize(&nft_mint).unwrap();
        assert_eq!(decoded, (id, other, 1, "1.json".into()));

        assert_eq!(
            bincode::deserialize::<([u8; 32], [u8; 32], u128)>(
                &encode_nft_transfer(id, other, 1).unwrap()
            )
            .unwrap(),
            (id, other, 1)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], [u8; 32], u128)>(
                &encode_nft_approve(id, other, 1).unwrap()
            )
            .unwrap(),
            (id, other, 1)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], [u8; 32], [u8; 32], u128)>(
                &encode_nft_transfer_from(id, other, id, 1).unwrap()
            )
            .unwrap(),
            (id, other, id, 1)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], String)>(
                &encode_nft_set_base_uri(id, "ipfs://").unwrap()
            )
            .unwrap(),
            (id, "ipfs://".to_string())
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], u128)>(&encode_nft_burn(id, 1).unwrap()).unwrap(),
            (id, 1)
        );

        let escrow_create = encode_escrow_create(&[other, id], 2, 500, 1_000).unwrap();
        let decoded: (Vec<[u8; 32]>, u8, Amount, Timestamp) =
            bincode::deserialize(&escrow_create).unwrap();
        assert_eq!(decoded, (vec![other, id], 2, 500, 1_000));
        assert_eq!(
            bincode::deserialize::<([u8; 32], [u8; 32])>(
                &encode_escrow_approve(id, other).unwrap()
            )
            .unwrap(),
            (id, other)
        );
        assert_eq!(
            bincode::deserialize::<([u8; 32], [u8; 32])>(
                &encode_escrow_release(id, other).unwrap()
            )
            .unwrap(),
            (id, other)
        );
        assert_eq!(
            bincode::deserialize::<[u8; 32]>(&encode_escrow_refund(id).unwrap()).unwrap(),
            id
        );

        let endpoints = vec![
            "https://relay1.example.com".to_string(),
            "http://relay2.example.com".to_string(),
        ];
        let name_register = encode_name_register("alice", id, &endpoints).unwrap();
        let decoded: (String, [u8; 32], Vec<String>) =
            bincode::deserialize(&name_register).unwrap();
        assert_eq!(decoded, ("alice".to_string(), id, endpoints.clone()));

        let name_resolve = encode_name_resolve("alice").unwrap();
        let decoded: (String,) = bincode::deserialize(&name_resolve).unwrap();
        assert_eq!(decoded, ("alice".to_string(),));

        let name_update = encode_name_update_endpoints("alice", &endpoints).unwrap();
        let decoded: (String, Vec<String>) = bincode::deserialize(&name_update).unwrap();
        assert_eq!(decoded, ("alice".to_string(), endpoints.clone()));

        let name_transfer = encode_name_transfer("alice", other).unwrap();
        let decoded: (String, [u8; 32]) = bincode::deserialize(&name_transfer).unwrap();
        assert_eq!(decoded, ("alice".to_string(), other));
    }

    #[test]
    fn encoded_token_calls_execute_on_a_local_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().join("state.redb")).expect("storage");
        let contract = addr(30);
        let caller = addr(1);
        let recipient = [4u8; 32];
        deploy(&storage, &contract);

        let create = encode_token_create("Test", "TST", 9, 1_000, "").unwrap();
        execute_contract_call("token_create", contract, caller, 1, 1, &create, &storage)
            .expect("token_create");

        let transfer = encode_token_transfer(recipient, 400).unwrap();
        execute_contract_call(
            "token_transfer",
            contract,
            caller,
            2,
            2,
            &transfer,
            &storage,
        )
        .expect("token_transfer");

        let over = encode_token_transfer(recipient, 700).unwrap();
        let err = execute_contract_call("token_transfer", contract, caller, 3, 3, &over, &storage)
            .expect_err("balance is 600");
        assert!(
            matches!(
                err,
                ExecutionError::Contract(ContractError::InsufficientBalance)
            ),
            "{err:?}"
        );

        let spender = addr(2);
        let third = [5u8; 32];
        // token_approve
        let approve = encode_token_approve(spender.0, 200).unwrap();
        execute_contract_call("token_approve", contract, caller, 4, 4, &approve, &storage)
            .expect("token_approve");

        // token_transfer_from
        let transfer_from = encode_token_transfer_from(caller.0, third, 150).unwrap();
        execute_contract_call(
            "token_transfer_from",
            contract,
            spender,
            5,
            5,
            &transfer_from,
            &storage,
        )
        .expect("token_transfer_from");

        // token_mint
        let mint = encode_token_mint(recipient, 300).unwrap();
        execute_contract_call("token_mint", contract, caller, 6, 6, &mint, &storage)
            .expect("token_mint");

        // token_burn
        let burn = encode_token_burn(100).unwrap();
        execute_contract_call("token_burn", contract, caller, 7, 7, &burn, &storage)
            .expect("token_burn");
    }

    #[test]
    fn encoded_htlc_calls_execute_on_a_local_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().join("state.redb")).expect("storage");
        let contract = addr(31);
        let sender = addr(1);
        let claimer = addr(2);
        deploy(&storage, &contract);
        fund(&storage, &sender, 2_000);

        let preimage = b"htlc_call_args_secret";
        let hash_lock = kovanica_common::hash(preimage);

        // 1. Create with encode_htlc_create
        let create = encode_htlc_create(claimer.0, 500, hash_lock, 1_000).unwrap();
        let out = execute_contract_call_with_value(
            "htlc_create",
            contract,
            sender,
            1,
            100,
            &create,
            500,
            &storage,
        )
        .expect("htlc_create");
        let id: [u8; 32] = bincode::deserialize(&out).expect("id");

        // 2. Claim with encode_htlc_claim
        let claim = encode_htlc_claim(id, preimage).unwrap();
        execute_contract_call("htlc_claim", contract, claimer, 2, 200, &claim, &storage)
            .expect("htlc_claim");

        // 3. Create expiring swap and refund with encode_htlc_refund
        let create2 = encode_htlc_create(claimer.0, 300, hash_lock, 500).unwrap();
        let out2 = execute_contract_call_with_value(
            "htlc_create",
            contract,
            sender,
            3,
            300,
            &create2,
            300,
            &storage,
        )
        .expect("htlc_create2");
        let id2: [u8; 32] = bincode::deserialize(&out2).expect("id2");

        let refund = encode_htlc_refund(id2).unwrap();
        execute_contract_call(
            "htlc_refund",
            contract,
            sender,
            4,
            600, // > expiry (500)
            &refund,
            &storage,
        )
        .expect("htlc_refund");
    }

    #[test]
    fn encoded_vault_calls_execute_on_a_local_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().join("state.redb")).expect("storage");
        let contract = addr(32);
        let creator = addr(1);
        let beneficiary = addr(2);
        deploy(&storage, &contract);
        fund(&storage, &creator, 3_000);

        let schedule = VestingSchedule::Absolute { unlock_at: 500 };

        // 1. Create with encode_vault_create
        let create = encode_vault_create(beneficiary.0, 1_000, &schedule).unwrap();
        let out = execute_contract_call_with_value(
            "vault_create",
            contract,
            creator,
            1,
            100,
            &create,
            1_000,
            &storage,
        )
        .expect("vault_create");
        let id: kovanica_vault::VaultId = bincode::deserialize(&out).expect("id");

        // 2. Claim after unlock with encode_vault_claim
        let claim = encode_vault_claim(id).unwrap();
        let claim_out = execute_contract_call(
            "vault_claim",
            contract,
            beneficiary,
            2,
            600, // > unlock_at (500)
            &claim,
            &storage,
        )
        .expect("vault_claim");
        let claimed_amount: Amount = bincode::deserialize(&claim_out).expect("amount");
        assert_eq!(claimed_amount, 1_000);

        // 3. Create vault 2 and cancel with encode_vault_cancel
        let create2 = encode_vault_create(beneficiary.0, 500, &schedule).unwrap();
        let out2 = execute_contract_call_with_value(
            "vault_create",
            contract,
            creator,
            3,
            200,
            &create2,
            500,
            &storage,
        )
        .expect("vault_create2");
        let id2: kovanica_vault::VaultId = bincode::deserialize(&out2).expect("id2");

        let cancel = encode_vault_cancel(id2).unwrap();
        execute_contract_call("vault_cancel", contract, creator, 4, 300, &cancel, &storage)
            .expect("vault_cancel");
    }

    #[test]
    fn encoded_multisig_calls_execute_on_a_local_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().join("state.redb")).expect("storage");
        let contract = addr(33);
        let owner1 = addr(1);
        let owner2 = addr(2);
        let recipient = addr(3);
        deploy(&storage, &contract);
        fund(&storage, &contract, 20_000);

        // 1. Create with encode_multisig_create
        let create = encode_multisig_create(&[owner1.0, owner2.0], 2).unwrap();
        let out = execute_contract_call(
            "multisig_create",
            contract,
            owner1,
            1,
            100,
            &create,
            &storage,
        )
        .expect("multisig_create");
        let id: kovanica_multisig::MultisigId = bincode::deserialize(&out).expect("id");

        // 2. Propose with encode_multisig_propose
        let propose = encode_multisig_propose(id, recipient.0, 5_000, &[]).unwrap();
        let p_out = execute_contract_call(
            "multisig_propose",
            contract,
            owner1,
            2,
            110,
            &propose,
            &storage,
        )
        .expect("multisig_propose");
        let tx_id: kovanica_multisig::TxId = bincode::deserialize(&p_out).expect("tx_id");

        // 3. Confirm with encode_multisig_confirm
        let confirm = encode_multisig_confirm(id, tx_id).unwrap();
        execute_contract_call(
            "multisig_confirm",
            contract,
            owner2,
            3,
            120,
            &confirm,
            &storage,
        )
        .expect("multisig_confirm");

        // 4. Execute with encode_multisig_execute
        let execute = encode_multisig_execute(id, tx_id).unwrap();
        execute_contract_call(
            "multisig_execute",
            contract,
            owner1,
            4,
            130,
            &execute,
            &storage,
        )
        .expect("multisig_execute");
    }

    #[test]
    fn encoded_nft_calls_execute_on_a_local_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().join("state.redb")).expect("storage");
        let contract = addr(34);
        let creator = addr(1);
        let recipient = addr(2);
        let spender = addr(3);
        deploy(&storage, &contract);

        // 1. Create collection
        let create = encode_nft_create_collection("Art", "ART", "ipfs://base/").unwrap();
        let out = execute_contract_call(
            "nft_create_collection",
            contract,
            creator,
            1,
            100,
            &create,
            &storage,
        )
        .expect("nft_create_collection");
        let collection: [u8; 32] = bincode::deserialize(&out).expect("collection id");

        // 2. Mint token
        let mint = encode_nft_mint(collection, creator.0, 42, "token42.json").unwrap();
        execute_contract_call("nft_mint", contract, creator, 2, 101, &mint, &storage)
            .expect("nft_mint");

        // 3. Approve spender
        let approve = encode_nft_approve(collection, spender.0, 42).unwrap();
        execute_contract_call("nft_approve", contract, creator, 3, 102, &approve, &storage)
            .expect("nft_approve");

        // 4. Spender transfers from creator to recipient
        let transfer_from =
            encode_nft_transfer_from(collection, creator.0, recipient.0, 42).unwrap();
        execute_contract_call(
            "nft_transfer_from",
            contract,
            spender,
            4,
            103,
            &transfer_from,
            &storage,
        )
        .expect("nft_transfer_from");

        // 5. Recipient transfers to creator
        let transfer = encode_nft_transfer(collection, creator.0, 42).unwrap();
        execute_contract_call(
            "nft_transfer",
            contract,
            recipient,
            5,
            104,
            &transfer,
            &storage,
        )
        .expect("nft_transfer");

        // 6. Set base URI
        let base_uri = encode_nft_set_base_uri(collection, "ipfs://new-base/").unwrap();
        execute_contract_call(
            "nft_set_base_uri",
            contract,
            creator,
            6,
            105,
            &base_uri,
            &storage,
        )
        .expect("nft_set_base_uri");

        // 7. Burn token
        let burn = encode_nft_burn(collection, 42).unwrap();
        execute_contract_call("nft_burn", contract, creator, 7, 106, &burn, &storage)
            .expect("nft_burn");
    }

    #[test]
    fn encoded_escrow_calls_execute_on_a_local_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().join("state.redb")).expect("storage");
        let contract = addr(35);
        let party1 = addr(1);
        let party2 = addr(2);
        let recipient = addr(3);
        deploy(&storage, &contract);
        fund(&storage, &party1, 5_000);

        // 1. Create escrow
        let create = encode_escrow_create(&[party1.0, party2.0], 2, 1_000, 500).unwrap();
        let out = execute_contract_call_with_value(
            "escrow_create",
            contract,
            party1,
            1,
            100,
            &create,
            1_000,
            &storage,
        )
        .expect("escrow_create");
        let id: [u8; 32] = bincode::deserialize(&out).expect("escrow id");

        // 2. Approve by party 1 and party 2 (bound to recipient)
        let approve = encode_escrow_approve(id, recipient.0).unwrap();
        execute_contract_call(
            "escrow_approve",
            contract,
            party1,
            2,
            110,
            &approve,
            &storage,
        )
        .expect("escrow_approve party1");
        execute_contract_call(
            "escrow_approve",
            contract,
            party2,
            3,
            120,
            &approve,
            &storage,
        )
        .expect("escrow_approve party2");

        // 3. Release escrow to recipient
        let release = encode_escrow_release(id, recipient.0).unwrap();
        execute_contract_call(
            "escrow_release",
            contract,
            party1,
            4,
            130,
            &release,
            &storage,
        )
        .expect("escrow_release");
    }

    #[test]
    fn encoded_name_registry_calls_execute_on_a_local_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Storage::new(dir.path().join("state.redb")).expect("storage");
        let contract = addr(36);
        let owner = addr(1);
        let new_owner = addr(2);
        let third_party = addr(3);
        deploy(&storage, &contract);

        let pubkey = [0x55; 32];
        let endpoints = vec!["https://relay1.kovanica.org".to_string()];

        // 1. Register name
        let reg_args = encode_name_register("alice", pubkey, &endpoints).expect("encode");
        execute_contract_call(
            "name_register",
            contract,
            owner,
            1,
            100,
            &reg_args,
            &storage,
        )
        .expect("name_register");

        // 2. Resolve name
        let resolve_args = encode_name_resolve("alice").expect("encode");
        let out = execute_contract_call(
            "name_resolve",
            contract,
            third_party,
            2,
            110,
            &resolve_args,
            &storage,
        )
        .expect("name_resolve");
        let entry: kovanica_name_registry::NameEntry =
            bincode::deserialize(&out).expect("deserialize NameEntry");
        assert_eq!(entry.owner, owner.0);
        assert_eq!(entry.pubkey, pubkey);
        assert_eq!(entry.relay_endpoints, endpoints);

        // 3. Update endpoints by owner
        let new_endpoints = vec![
            "https://relay1.kovanica.org".to_string(),
            "https://relay2.kovanica.org".to_string(),
        ];
        let update_args = encode_name_update_endpoints("alice", &new_endpoints).expect("encode");
        execute_contract_call(
            "name_update_endpoints",
            contract,
            owner,
            3,
            120,
            &update_args,
            &storage,
        )
        .expect("name_update_endpoints");

        // Verify updated endpoints
        let out_updated = execute_contract_call(
            "name_resolve",
            contract,
            third_party,
            4,
            130,
            &resolve_args,
            &storage,
        )
        .expect("name_resolve updated");
        let entry_updated: kovanica_name_registry::NameEntry =
            bincode::deserialize(&out_updated).expect("deserialize updated");
        assert_eq!(entry_updated.relay_endpoints, new_endpoints);

        // 4. Update endpoints by unauthorized caller must fail
        let unauthorized_update = execute_contract_call(
            "name_update_endpoints",
            contract,
            third_party,
            5,
            140,
            &update_args,
            &storage,
        )
        .expect_err("unauthorized update must fail");
        assert!(matches!(
            unauthorized_update,
            ExecutionError::Contract(ContractError::Unauthorized)
        ));

        // 5. Transfer name to new owner
        let transfer_args = encode_name_transfer("alice", new_owner.0).expect("encode");
        execute_contract_call(
            "name_transfer",
            contract,
            owner,
            6,
            150,
            &transfer_args,
            &storage,
        )
        .expect("name_transfer");

        // Verify new owner via resolve
        let out_transferred = execute_contract_call(
            "name_resolve",
            contract,
            third_party,
            7,
            160,
            &resolve_args,
            &storage,
        )
        .expect("name_resolve after transfer");
        let entry_transferred: kovanica_name_registry::NameEntry =
            bincode::deserialize(&out_transferred).expect("deserialize transferred");
        assert_eq!(entry_transferred.owner, new_owner.0);

        // 6. Former owner can no longer update endpoints
        let old_owner_update = execute_contract_call(
            "name_update_endpoints",
            contract,
            owner,
            8,
            170,
            &update_args,
            &storage,
        )
        .expect_err("former owner update must fail");
        assert!(matches!(
            old_owner_update,
            ExecutionError::Contract(ContractError::Unauthorized)
        ));

        // 7. Duplicate register must fail with AlreadyExists
        let dup_err = execute_contract_call(
            "name_register",
            contract,
            new_owner,
            9,
            180,
            &reg_args,
            &storage,
        )
        .expect_err("duplicate register must fail");
        assert!(matches!(
            dup_err,
            ExecutionError::Contract(ContractError::AlreadyExists)
        ));
    }
}
