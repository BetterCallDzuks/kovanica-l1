//! Standard chain / transaction / account / staking / mempool / consensus
//! JSON-RPC methods.
//!
//! These handlers are backed by the real node state carried in [`RpcState`]:
//! the redb [`Storage`](kovanica_storage::Storage) for blocks/accounts/consensus,
//! the [`Mempool`](kovanica_mempool::Mempool) for pending transactions, the shared
//! [`StakingState`](kovanica_staking::StakingState) for legacy staking rows and the
//! [`CommitteeInfo`](kovanica_consensus::CommitteeInfo) for the legacy leader
//! schedule. Chains 1 and 2 produce blocks with PoW + GHOSTDAG and have no
//! consensus committee.
//!
//! Response shapes follow the Ethereum JSON-RPC conventions where a Kovanica
//! equivalent exists: 32-byte values and byte blobs are `0x`-prefixed hex
//! strings, while integer quantities (height, balance, nonce, fee, stake) are
//! `0x`-prefixed minimal hex ("quantity") strings.

use crate::{RpcError, RpcState};
use kovanica_storage::{
    query_tx_history, AddressTxIndexError, BlockStoreError, TxDirection, TxHistoryQuery,
};
use kovanica_types::{
    block::StatementBlock,
    colouring::ColourBlock,
    hash::Hash,
    light_client::{
        verify_colouring, ColouringCertificate, LightClientCheckpoint, WaveCommitCertificate,
    },
    merkle::{self, MerkleProof, MerkleStep},
    transaction::{Transaction, TransactionKind},
    Address, CommitSeal, LeaderHeader, WAVE_LENGTH,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// Default number of rounds returned by `kovanica_getLeaderSchedule` when the
/// caller does not specify a count.
const DEFAULT_LEADER_SCHEDULE_LEN: u64 = 16;
/// Largest `count` accepted by `kovanica_getLeaderSchedule`; larger requests
/// would let one call allocate and serialize an arbitrarily long schedule.
pub const MAX_LEADER_SCHEDULE_LEN: u64 = 1024;

/// Default suggested fee rate (atoms per byte) when the mempool is empty.
const DEFAULT_FEE_RATE: u64 = 1;

/// Largest number of committed-leader heights a single `kovanica_getLogs`
/// call may scan. Keeps the query bounded (and cheap) on a long chain.
pub const MAX_GET_LOGS_BLOCK_RANGE: u64 = 500;

/// Largest number of log entries a single `kovanica_getLogs` call may return.
pub const MAX_GET_LOGS_RESULTS: usize = 2_000;

/// Maximum time (in milliseconds) to spend scanning logs before returning
/// a partial result. Prevents long-running queries from blocking the server.
pub const MAX_GET_LOGS_SCAN_MS: u64 = 200;

/// Process-wide `kovanica_getLogs` telemetry counters (exported on `/metrics`).
static RPC_GET_LOGS_BLOCKS_SCANNED_TOTAL: AtomicU64 = AtomicU64::new(0);
static RPC_GET_LOGS_RESULTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static RPC_GET_LOGS_TRUNCATED_TOTAL: AtomicU64 = AtomicU64::new(0);
static RPC_GET_LOGS_MAX_SPAN_REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);
static RPC_GET_LOGS_CURSOR_REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static RPC_GET_LOGS_CURSOR_INVALID_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Process-wide `kovanica_sendRawTransaction` telemetry counters (exported on `/metrics`).
static RPC_TX_SUBMITTED_TOTAL: AtomicU64 = AtomicU64::new(0);
static RPC_TX_REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total blocks scanned across `kovanica_getLogs` calls.
pub fn rpc_get_logs_blocks_scanned_total() -> u64 {
    RPC_GET_LOGS_BLOCKS_SCANNED_TOTAL.load(Ordering::Relaxed)
}

/// Total log entries returned across `kovanica_getLogs` calls.
pub fn rpc_get_logs_results_total() -> u64 {
    RPC_GET_LOGS_RESULTS_TOTAL.load(Ordering::Relaxed)
}

/// Total `kovanica_getLogs` calls rejected or truncated due to range, result,
/// or scan-time limits.
pub fn rpc_get_logs_truncated_total() -> u64 {
    RPC_GET_LOGS_TRUNCATED_TOTAL.load(Ordering::Relaxed)
}

/// Total `kovanica_getLogs` calls rejected by the max block-span guard
/// (`block_span > MAX_GET_LOGS_BLOCK_RANGE`).
pub fn rpc_get_logs_max_span_rejected_total() -> u64 {
    RPC_GET_LOGS_MAX_SPAN_REJECTED_TOTAL.load(Ordering::Relaxed)
}

/// Total `kovanica_getLogs` calls that supplied a valid pagination cursor.
pub fn rpc_get_logs_cursor_requests_total() -> u64 {
    RPC_GET_LOGS_CURSOR_REQUESTS_TOTAL.load(Ordering::Relaxed)
}

/// Total `kovanica_getLogs` calls rejected due to a malformed pagination cursor.
pub fn rpc_get_logs_cursor_invalid_total() -> u64 {
    RPC_GET_LOGS_CURSOR_INVALID_TOTAL.load(Ordering::Relaxed)
}

/// Total raw transactions accepted by `kovanica_sendRawTransaction`.
pub fn rpc_tx_submitted_total() -> u64 {
    RPC_TX_SUBMITTED_TOTAL.load(Ordering::Relaxed)
}

/// Total raw transactions rejected during decode, validation, or submission in
/// `kovanica_sendRawTransaction`.
pub fn rpc_tx_rejected_total() -> u64 {
    RPC_TX_REJECTED_TOTAL.load(Ordering::Relaxed)
}

// ============================================================================
// Helpers
// ============================================================================

/// Format a byte slice as a `0x`-prefixed hex string.
fn to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Format an integer as an Ethereum-style minimal hex "quantity".
fn quantity<T: std::fmt::LowerHex>(value: T) -> Value {
    Value::String(format!("0x{value:x}"))
}

/// Normalise JSON-RPC `params` into a positional argument list.
///
/// Supports the Ethereum-style array form (`[a, b]`), a bare scalar
/// (`"0x..."`) and the empty/absent form (`null`).
fn params_vec(params: &Value) -> Vec<Value> {
    match params {
        Value::Array(items) => items.clone(),
        Value::Null => Vec::new(),
        other => vec![other.clone()],
    }
}

/// Borrow the `index`-th positional argument, or fail with a clear error.
fn required<'a>(args: &'a [Value], index: usize, what: &str) -> Result<&'a Value, RpcError> {
    args.get(index)
        .ok_or_else(|| RpcError::InvalidParams(format!("missing parameter: {what}")))
}

/// Decode a `0x`-prefixed (or bare) hex string into exactly 32 bytes.
fn parse_bytes32(value: &Value, what: &str) -> Result<[u8; 32], RpcError> {
    let raw = value
        .as_str()
        .ok_or_else(|| RpcError::InvalidParams(format!("{what}: expected a hex string")))?;
    let raw = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(raw)
        .map_err(|e| RpcError::InvalidParams(format!("{what}: invalid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(RpcError::InvalidParams(format!(
            "{what}: expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parse a block/transaction hash parameter.
fn parse_hash(value: &Value, what: &str) -> Result<Hash, RpcError> {
    Ok(Hash(parse_bytes32(value, what)?))
}

/// Parse an account address parameter for `chain_id`.
///
/// The canonical 64-character `kvnc…dag` base32 form is accepted on every
/// chain. The legacy hex forms (`kvnc<hex>dag`, bare or `0x` hex) only where
/// `kovanica_types::address::legacy_address_allowed` is true (devnet 3).
fn parse_address(value: &Value, what: &str, chain_id: u64) -> Result<Address, RpcError> {
    let raw = value
        .as_str()
        .ok_or_else(|| RpcError::InvalidParams(format!("{what}: expected an address string")))?;
    Address::parse_for_chain(raw, chain_id)
        .map_err(|e| RpcError::InvalidParams(format!("{what}: {e}")))
}

/// Chain id this node serves (the mempool's signing context).
fn served_chain_id(state: &RpcState) -> u64 {
    state.mempool.signing_context().chain_id
}

/// Reject legacy validator / stake / committee-schedule RPCs on hybrid PoW + GHOSTDAG chains.
fn reject_on_hybrid(state: &RpcState, method: &str, reason: &str) -> Result<(), RpcError> {
    let chain_id = served_chain_id(state);
    if kovanica_types::signing::chain_id::is_hybrid(chain_id) {
        return Err(RpcError::InvalidRequest(format!(
            "{method} is not available on hybrid PoW + GHOSTDAG networks (chain_id {chain_id}); {reason}"
        )));
    }
    Ok(())
}

/// Parse an integer parameter accepted as either a JSON number or a
/// `0x`-prefixed quantity string.
fn parse_u64(value: &Value, what: &str) -> Result<u64, RpcError> {
    if let Some(n) = value.as_u64() {
        return Ok(n);
    }
    if let Some(raw) = value.as_str() {
        let raw = raw.strip_prefix("0x").unwrap_or(raw);
        return u64::from_str_radix(raw, 16)
            .map_err(|e| RpcError::InvalidParams(format!("{what}: invalid number: {e}")));
    }
    Err(RpcError::InvalidParams(format!(
        "{what}: expected an integer"
    )))
}

/// Parse a contract storage slot.
///
/// Accepts either a full 32-byte hex key or a small integer (Ethereum-style
/// slot number) which is left-padded big-endian into 32 bytes.
fn parse_storage_key(value: &Value, what: &str) -> Result<[u8; 32], RpcError> {
    if value.is_number() || value.as_str().map(|s| s.len() <= 18).unwrap_or(false) {
        if let Ok(slot) = parse_u64(value, what) {
            let mut key = [0u8; 32];
            key[24..].copy_from_slice(&slot.to_be_bytes());
            return Ok(key);
        }
    }
    parse_bytes32(value, what)
}

/// Deserialize an untrusted bincode payload with a byte allocation budget
/// bounded to `bytes.len()`, preventing forged length-prefix OOM attacks.
fn bincode_deserialize_bounded<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, bincode::Error> {
    use bincode::Options as _;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(bytes.len() as u64)
        .deserialize(bytes)
}

/// Map an internal storage/state error onto the JSON-RPC internal-error code.
/// Logs the full error server-side and returns a generic message to avoid
/// leaking internal storage paths or table details to RPC callers.
fn internal<E: std::fmt::Display>(e: E) -> RpcError {
    tracing::error!(error = %e, "internal RPC storage error");
    RpcError::InternalError("internal storage error".into())
}

/// Serialise a transaction kind into a tagged JSON object.
fn kind_to_json(kind: &TransactionKind) -> Value {
    match kind {
        TransactionKind::Transfer { to, amount } => json!({
            "type": "transfer",
            "to": to.to_string(),
            "amount": quantity(*amount),
        }),
        TransactionKind::Stake { amount } => json!({
            "type": "stake",
            "amount": quantity(*amount),
        }),
        TransactionKind::Unstake { amount } => json!({
            "type": "unstake",
            "amount": quantity(*amount),
        }),
        TransactionKind::Delegate { validator, amount } => json!({
            "type": "delegate",
            "validator": validator.to_string(),
            "amount": quantity(*amount),
        }),
        TransactionKind::ClaimRewards { validator } => json!({
            "type": "claim_rewards",
            "validator": validator.map(|v| v.to_string()),
        }),
        TransactionKind::Deploy { code } => json!({
            "type": "deploy",
            "code": to_hex(code),
        }),
        TransactionKind::Call {
            contract,
            method,
            args,
            gas_limit,
            value,
        } => json!({
            "type": "call",
            "contract": contract.to_string(),
            "value": value,
            "method": method,
            "args": to_hex(args),
            "gas_limit": quantity(*gas_limit),
        }),
        TransactionKind::RegisterLightNode {
            vrf_public_key,
            stake,
        } => json!({
            "type": "register_light_node",
            "vrfPublicKey": to_hex(vrf_public_key.as_bytes()),
            "stake": quantity(*stake),
        }),
        TransactionKind::ExitLightNode => json!({
            "type": "exit_light_node",
        }),
        TransactionKind::SubmitLightWitness {
            epoch,
            vrf_hash,
            vrf_proof,
        } => json!({
            "type": "submit_light_witness",
            "epoch": quantity(*epoch),
            "vrfHash": to_hex(vrf_hash),
            "vrfProof": to_hex(vrf_proof),
        }),
        TransactionKind::SetCommission {
            validator,
            commission_bps,
        } => json!({
            "type": "set_commission",
            "validator": validator.to_string(),
            "commission_bps": quantity(*commission_bps as u64),
        }),
        TransactionKind::ClaimTreasury { amount } => json!({
            "type": "claim_treasury",
            "amount": quantity(*amount),
        }),
        TransactionKind::Evidence { evidence } => json!({
            "type": "evidence",
            "author": evidence.header_a.author.to_string(),
            "round": quantity(evidence.round()),
            "digest_a": to_hex(&evidence.header_a.digest.0),
            "digest_b": to_hex(&evidence.header_b.digest.0),
        }),
        TransactionKind::Batch { actions } => json!({
            "type": "batch",
            "action_count": actions.len(),
        }),
        TransactionKind::Sponsored {
            fee_payer, inner, ..
        } => json!({
            "type": "sponsored",
            "fee_payer": fee_payer.to_string(),
            "inner": kind_to_json(inner),
        }),
        TransactionKind::RegisterSessionKey { policy } => json!({
            "type": "register_session_key",
            "owner": policy.owner.to_string(),
            "session_pubkey": to_hex(&policy.session_pubkey.0),
            "expires_round": quantity(policy.expires_round),
        }),
        TransactionKind::RevokeSessionKey { session_pubkey } => json!({
            "type": "revoke_session_key",
            "session_pubkey": to_hex(session_pubkey),
        }),
    }
}

/// Serialise a transaction into JSON (without block context).
pub(crate) fn transaction_to_json(tx: &Transaction) -> Value {
    json!({
        "hash": to_hex(&tx.hash.0),
        "sender": tx.sender.to_string(),
        "nonce": quantity(tx.nonce),
        "fee": quantity(tx.fee),
        "kind": kind_to_json(&tx.kind),
        "signature": to_hex(&tx.signature.0),
    })
}

/// Derive PoW timestamp for a leader header by inspecting canonical block statements.
///
/// Leader headers in storage carry timestamp 0 to preserve deterministic canonical
/// bytes, hash, and seal verification for light clients; the actual PoW mining timestamp
/// is recorded in the leader block.
fn derive_pow_timestamp(state: &RpcState, header: &LeaderHeader) -> Option<u64> {
    if header.timestamp != 0 {
        return Some(header.timestamp);
    }
    if let Ok(block) = state.consensus_store.get_block(&header.leader_digest) {
        if let Some((ts, ..)) = kovanica_types::decode_pow_statement(&block.statements) {
            return Some(ts);
        }
    }
    if let Ok(txn) = state.storage.begin_read() {
        if let Ok(block) = state
            .storage
            .blocks()
            .get_block(&txn, &header.leader_digest)
        {
            if let Some((ts, ..)) = kovanica_types::decode_pow_statement(&block.statements) {
                return Some(ts);
            }
        }
    }
    None
}

/// Helper to get the latest committed height across DAG and state stores.
fn latest_committed_height(state: &RpcState) -> u64 {
    let h_dag = state
        .consensus_store
        .get_committed_leader_height()
        .unwrap_or(0);
    let h_state = state
        .storage
        .begin_read()
        .ok()
        .and_then(|txn| {
            state
                .storage
                .consensus()
                .get_committed_leader_height(&txn)
                .ok()
        })
        .unwrap_or(0);
    h_dag.max(h_state)
}

/// Serialise a block into JSON with options for transaction verbosity and committed metadata.
pub(crate) fn block_to_json_ext(
    block: &StatementBlock,
    full_transactions: bool,
    committed_height: Option<u64>,
    leader_header: Option<&LeaderHeader>,
) -> Value {
    let parents_hex: Vec<String> = block.parents.iter().map(|p| to_hex(&p.digest.0)).collect();

    let txs_val = if full_transactions {
        Value::Array(block.transactions.iter().map(transaction_to_json).collect())
    } else {
        Value::Array(
            block
                .transactions
                .iter()
                .map(|tx| Value::String(to_hex(&tx.hash.0)))
                .collect(),
        )
    };

    let display_number = committed_height.unwrap_or(block.round);

    let mut timestamp_opt = None;
    let mut target_bits_opt = None;
    let mut nonce_opt = None;
    let mut pow_hash_opt = None;
    let mut payout_opt = None;

    if let Some((ts, target_bits, nonce, pow_hash, payout)) =
        kovanica_types::decode_pow_statement(&block.statements)
    {
        timestamp_opt = Some(ts);
        target_bits_opt = Some(target_bits);
        nonce_opt = Some(nonce);
        pow_hash_opt = pow_hash;
        payout_opt = payout;
    } else if let Some(lh) = leader_header {
        if lh.timestamp != 0 {
            timestamp_opt = Some(lh.timestamp);
        }
    }

    json!({
        "hash": to_hex(&block.digest.0),
        "digest": to_hex(&block.digest.0),
        "author": block.author,
        "number": quantity(display_number),
        "height": committed_height.map(quantity).unwrap_or(Value::Null),
        "round": quantity(block.round),
        "parents": parents_hex.clone(),
        "parent_hashes": parents_hex,
        "transactions": txs_val,
        "statements": to_hex(&block.statements),
        "signature": to_hex(&block.signature.0),
        "timestamp": timestamp_opt.map(|ts| json!(ts)).unwrap_or(Value::Null),
        "pow_timestamp": timestamp_opt.map(|ts| json!(ts)).unwrap_or(Value::Null),
        "powTimestamp": timestamp_opt.map(|ts| json!(quantity(ts))).unwrap_or(Value::Null),
        "target_bits": target_bits_opt.map(|tb| json!(quantity(tb as u64))).unwrap_or(Value::Null),
        "nonce": nonce_opt.map(|n| json!(n)).unwrap_or(Value::Null),
        "pow_hash": pow_hash_opt.map(|h| json!(to_hex(&h.0))).unwrap_or(Value::Null),
        "payout": payout_opt.map(|p| json!(p.to_string())).unwrap_or(Value::Null),
        "state_root": leader_header.map(|lh| json!(to_hex(&lh.state_root.0))).unwrap_or(Value::Null),
        "tx_merkle_root": leader_header.map(|lh| json!(to_hex(&lh.tx_merkle_root.0))).unwrap_or(Value::Null),
    })
}

/// Serialise a block into JSON.
pub(crate) fn block_to_json(block: &StatementBlock) -> Value {
    block_to_json_ext(block, true, None, None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockTarget {
    Latest,
    Earliest,
    Height(u64),
}

fn parse_block_target(value: &Value, what: &str) -> Result<BlockTarget, RpcError> {
    if let Some(tag) = value.as_str() {
        match tag {
            "latest" => return Ok(BlockTarget::Latest),
            "earliest" => return Ok(BlockTarget::Earliest),
            s if s.starts_with("0x") || s.starts_with("0X") => {
                let n = parse_u64(value, what)?;
                return Ok(BlockTarget::Height(n));
            }
            _ => {
                return Err(RpcError::InvalidParams(format!(
                    "{what}: unsupported block tag '{tag}' (supported: 'latest', 'earliest', or a hex quantity/integer)"
                )));
            }
        }
    }
    let n = parse_u64(value, what)?;
    Ok(BlockTarget::Height(n))
}

// ============================================================================
// Chain methods
// ============================================================================

/// `kovanica_blockNumber` — latest committed leader height.
pub async fn handle_block_number(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    Ok(quantity(latest_committed_height(&state)))
}

/// `kovanica_getBlockByHash(hash, full_transactions)` — block by digest or header hash.
pub async fn handle_get_block_by_hash(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let hash = parse_hash(required(&args, 0, "block hash")?, "block hash")?;
    let full_transactions = args.get(1).and_then(|v| v.as_bool()).unwrap_or(true);

    if hash == Hash::zero() {
        return Ok(Value::Null);
    }

    // 1. Try consensus DAG store by block digest
    if let Ok(block) = state.consensus_store.get_block(&hash) {
        let (committed_height, leader_hdr) = match find_leader_header_by_hash(&state.storage, &hash)
        {
            Ok(Some(hdr)) => {
                let h = hdr.committed_height;
                (Some(h), Some(hdr))
            }
            _ => (None, None),
        };
        return Ok(block_to_json_ext(
            &block,
            full_transactions,
            committed_height,
            leader_hdr.as_ref(),
        ));
    }

    // 2. Target might be a leader header hash rather than block digest
    if let Ok(Some(hdr)) = find_leader_header_by_hash(&state.storage, &hash) {
        if let Ok(block) = state.consensus_store.get_block(&hdr.leader_digest) {
            let h = hdr.committed_height;
            return Ok(block_to_json_ext(
                &block,
                full_transactions,
                Some(h),
                Some(&hdr),
            ));
        }
        if let Ok(txn) = state.storage.begin_read() {
            if let Ok(block) = state.storage.blocks().get_block(&txn, &hdr.leader_digest) {
                let h = hdr.committed_height;
                return Ok(block_to_json_ext(
                    &block,
                    full_transactions,
                    Some(h),
                    Some(&hdr),
                ));
            }
        }
    }

    // 3. Fallback to state.storage.blocks()
    let txn = state.storage.begin_read().map_err(internal)?;
    match state.storage.blocks().get_block(&txn, &hash) {
        Ok(block) => {
            let (committed_height, leader_hdr) =
                match find_leader_header_by_hash(&state.storage, &hash) {
                    Ok(Some(hdr)) => {
                        let h = hdr.committed_height;
                        (Some(h), Some(hdr))
                    }
                    _ => (None, None),
                };
            Ok(block_to_json_ext(
                &block,
                full_transactions,
                committed_height,
                leader_hdr.as_ref(),
            ))
        }
        Err(BlockStoreError::NotFound(_)) => Ok(Value::Null),
        Err(e) => Err(internal(e)),
    }
}

/// `kovanica_getBlockByNumber(number, full_transactions)` — block by committed height.
pub async fn handle_get_block_by_number(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let raw_target = required(&args, 0, "block number")?;
    let full_transactions = args.get(1).and_then(|v| v.as_bool()).unwrap_or(true);

    let target = parse_block_target(raw_target, "block number")?;
    let latest = latest_committed_height(&state);

    let txn = state.storage.begin_read().map_err(internal)?;

    match target {
        BlockTarget::Latest => {
            if let Ok(Some(header)) = state.storage.state().get_leader_header(&txn, latest) {
                if let Ok(block) = state.consensus_store.get_block(&header.leader_digest) {
                    return Ok(block_to_json_ext(
                        &block,
                        full_transactions,
                        Some(latest),
                        Some(&header),
                    ));
                }
                if let Ok(block) = state
                    .storage
                    .blocks()
                    .get_block(&txn, &header.leader_digest)
                {
                    return Ok(block_to_json_ext(
                        &block,
                        full_transactions,
                        Some(latest),
                        Some(&header),
                    ));
                }
            }
            if latest == 0 {
                if let Ok(mut blocks) = state.consensus_store.get_blocks_by_round(0) {
                    blocks.sort_by(|a, b| a.digest.0.cmp(&b.digest.0));
                    if let Some(block) = blocks.into_iter().next() {
                        return Ok(block_to_json_ext(&block, full_transactions, Some(0), None));
                    }
                }
                if let Some(block) = state
                    .storage
                    .blocks()
                    .get_block_by_height(&txn, 0)
                    .map_err(internal)?
                {
                    return Ok(block_to_json_ext(&block, full_transactions, Some(0), None));
                }
            }
            Ok(Value::Null)
        }
        BlockTarget::Earliest => {
            if let Ok(mut blocks) = state.consensus_store.get_blocks_by_round(0) {
                blocks.sort_by(|a, b| a.digest.0.cmp(&b.digest.0));
                if let Some(block) = blocks.into_iter().next() {
                    let leader_hdr =
                        find_leader_header_by_hash(&state.storage, &block.digest).unwrap_or(None);
                    let committed_height =
                        leader_hdr.as_ref().map(|h| h.committed_height).or(Some(0));
                    return Ok(block_to_json_ext(
                        &block,
                        full_transactions,
                        committed_height,
                        leader_hdr.as_ref(),
                    ));
                }
            }
            if let Some(block) = state
                .storage
                .blocks()
                .get_block_by_height(&txn, 0)
                .map_err(internal)?
            {
                let leader_hdr =
                    find_leader_header_by_hash(&state.storage, &block.digest).unwrap_or(None);
                let committed_height = leader_hdr.as_ref().map(|h| h.committed_height).or(Some(0));
                return Ok(block_to_json_ext(
                    &block,
                    full_transactions,
                    committed_height,
                    leader_hdr.as_ref(),
                ));
            }
            Ok(Value::Null)
        }
        BlockTarget::Height(number) => {
            if number > latest {
                return Ok(Value::Null);
            }

            // 1. Check committed leader header at this height
            if let Ok(Some(header)) = state.storage.state().get_leader_header(&txn, number) {
                if let Ok(block) = state.consensus_store.get_block(&header.leader_digest) {
                    return Ok(block_to_json_ext(
                        &block,
                        full_transactions,
                        Some(number),
                        Some(&header),
                    ));
                }
                if let Ok(block) = state
                    .storage
                    .blocks()
                    .get_block(&txn, &header.leader_digest)
                {
                    return Ok(block_to_json_ext(
                        &block,
                        full_transactions,
                        Some(number),
                        Some(&header),
                    ));
                }
            }

            // 2. Round-based fallback allowed ONLY for number == 0 (genesis), deterministically
            if number == 0 {
                if let Ok(mut blocks) = state.consensus_store.get_blocks_by_round(0) {
                    blocks.sort_by(|a, b| a.digest.0.cmp(&b.digest.0));
                    if let Some(block) = blocks.into_iter().next() {
                        return Ok(block_to_json_ext(&block, full_transactions, Some(0), None));
                    }
                }
            }

            // 3. Legacy block store. The key is a DAG round, not a committed
            // height, so `height` stays null.
            match state
                .storage
                .blocks()
                .get_block_by_height(&txn, number)
                .map_err(internal)?
            {
                Some(block) => Ok(block_to_json_ext(&block, full_transactions, None, None)),
                None => Ok(Value::Null),
            }
        }
    }
}

/// `kovanica_getBlockHeaderByNumber(number)` — typed BlockHeader JSON for mobile/light nodes.
pub async fn handle_get_block_header_by_number(
    params: Value,
    state: RpcState,
) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let raw_target = required(&args, 0, "block number")?;
    let chain_id = state.mempool.signing_context().chain_id;

    let target = parse_block_target(raw_target, "block number")?;
    let latest = latest_committed_height(&state);

    let txn = state.storage.begin_read().map_err(internal)?;

    match target {
        BlockTarget::Latest => {
            if let Ok(Some(header)) = state.storage.state().get_leader_header(&txn, latest) {
                if let Ok(block) = state.consensus_store.get_block(&header.leader_digest) {
                    let header = match block.extract_pow_header(chain_id) {
                        Ok(h) => h,
                        Err(_) => block.pow_header(chain_id),
                    };
                    return serde_json::to_value(&header).map_err(internal);
                }
                if let Ok(block) = state
                    .storage
                    .blocks()
                    .get_block(&txn, &header.leader_digest)
                {
                    let header = match block.extract_pow_header(chain_id) {
                        Ok(h) => h,
                        Err(_) => block.pow_header(chain_id),
                    };
                    return serde_json::to_value(&header).map_err(internal);
                }
            }
            if latest == 0 {
                if let Ok(mut blocks) = state.consensus_store.get_blocks_by_round(0) {
                    blocks.sort_by(|a, b| a.digest.0.cmp(&b.digest.0));
                    if let Some(block) = blocks.into_iter().next() {
                        let header = match block.extract_pow_header(chain_id) {
                            Ok(h) => h,
                            Err(_) => block.pow_header(chain_id),
                        };
                        return serde_json::to_value(&header).map_err(internal);
                    }
                }
                if let Some(block) = state
                    .storage
                    .blocks()
                    .get_block_by_height(&txn, 0)
                    .map_err(internal)?
                {
                    let header = match block.extract_pow_header(chain_id) {
                        Ok(h) => h,
                        Err(_) => block.pow_header(chain_id),
                    };
                    return serde_json::to_value(&header).map_err(internal);
                }
            }
            Ok(Value::Null)
        }
        BlockTarget::Earliest => {
            if let Ok(mut blocks) = state.consensus_store.get_blocks_by_round(0) {
                blocks.sort_by(|a, b| a.digest.0.cmp(&b.digest.0));
                if let Some(block) = blocks.into_iter().next() {
                    let header = match block.extract_pow_header(chain_id) {
                        Ok(h) => h,
                        Err(_) => block.pow_header(chain_id),
                    };
                    return serde_json::to_value(&header).map_err(internal);
                }
            }
            if let Some(block) = state
                .storage
                .blocks()
                .get_block_by_height(&txn, 0)
                .map_err(internal)?
            {
                let header = match block.extract_pow_header(chain_id) {
                    Ok(h) => h,
                    Err(_) => block.pow_header(chain_id),
                };
                return serde_json::to_value(&header).map_err(internal);
            }
            Ok(Value::Null)
        }
        BlockTarget::Height(number) => {
            if number > latest {
                return Ok(Value::Null);
            }

            // 1. Check committed leader header at this height
            if let Ok(Some(header)) = state.storage.state().get_leader_header(&txn, number) {
                if let Ok(block) = state.consensus_store.get_block(&header.leader_digest) {
                    let header = match block.extract_pow_header(chain_id) {
                        Ok(h) => h,
                        Err(_) => block.pow_header(chain_id),
                    };
                    return serde_json::to_value(&header).map_err(internal);
                }
                if let Ok(block) = state
                    .storage
                    .blocks()
                    .get_block(&txn, &header.leader_digest)
                {
                    let header = match block.extract_pow_header(chain_id) {
                        Ok(h) => h,
                        Err(_) => block.pow_header(chain_id),
                    };
                    return serde_json::to_value(&header).map_err(internal);
                }
            }

            // 2. Round-based fallback allowed ONLY for number == 0 (genesis), deterministically
            if number == 0 {
                if let Ok(mut blocks) = state.consensus_store.get_blocks_by_round(0) {
                    blocks.sort_by(|a, b| a.digest.0.cmp(&b.digest.0));
                    if let Some(block) = blocks.into_iter().next() {
                        let header = match block.extract_pow_header(chain_id) {
                            Ok(h) => h,
                            Err(_) => block.pow_header(chain_id),
                        };
                        return serde_json::to_value(&header).map_err(internal);
                    }
                }
            }

            // 3. Fallback to legacy block store
            match state
                .storage
                .blocks()
                .get_block_by_height(&txn, number)
                .map_err(internal)?
            {
                Some(block) => {
                    let header = match block.extract_pow_header(chain_id) {
                        Ok(h) => h,
                        Err(_) => block.pow_header(chain_id),
                    };
                    serde_json::to_value(&header).map_err(internal)
                }
                None => Ok(Value::Null),
            }
        }
    }
}

// ============================================================================
// Transaction methods
// ============================================================================

/// `kovanica_sendRawTransaction(raw_hex)` — decode and submit a signed tx.
pub async fn handle_send_raw_transaction(
    params: Value,
    state: RpcState,
) -> Result<Value, RpcError> {
    match submit_raw_transaction(params, state) {
        Ok(hash) => {
            RPC_TX_SUBMITTED_TOTAL.fetch_add(1, Ordering::Relaxed);
            Ok(hash)
        }
        Err(err) => {
            RPC_TX_REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
            Err(err)
        }
    }
}

fn submit_raw_transaction(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let raw = required(&args, 0, "raw transaction")?
        .as_str()
        .ok_or_else(|| RpcError::InvalidParams("raw transaction: expected a hex string".into()))?;
    let raw = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(raw)
        .map_err(|e| RpcError::InvalidParams(format!("raw transaction: invalid hex: {e}")))?;
    let tx: Transaction = bincode_deserialize_bounded(&bytes)
        .map_err(|e| RpcError::InvalidParams(format!("raw transaction: invalid encoding: {e}")))?;

    let hash = tx.hash;
    let event_tx = tx.clone();
    state
        .mempool
        .add_transaction(tx)
        .map_err(|e| RpcError::ExecutionError(e.to_string()))?;
    // Only transactions the mempool accepted reach this point; publish them
    // on gossip so other validators can include them. A closed channel
    // (node shutting down) is not an RPC error: the tx is already pooled.
    if let Some(gossip) = &state.tx_gossip {
        let _ = gossip.send(event_tx.clone());
    }
    state.events.publish_pending_transaction(&event_tx);

    Ok(json!(to_hex(&hash.0)))
}

/// `kovanica_getTransactionReceipt(hash)` — receipt for a mined transaction.
///
/// Once the block carrying the transaction has been executed, the receipt
/// reports the **real** outcome: `status`/`success` say whether the
/// transaction body succeeded (a contract call can fail — e.g. out of gas —
/// while fee and nonce are still charged) and `gasUsed` is the interpreter
/// fuel the transaction actually burned (`0` for native kinds).
///
/// When the block is known but no receipt row exists yet — the transaction is
/// in a block whose committed sub-DAG has not been executed, or the storage
/// predates the per-hash receipt index — the pre-existing optimistic shape is
/// preserved so clients that only need inclusion keep working.
pub async fn handle_get_transaction_receipt(
    params: Value,
    state: RpcState,
) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let hash = parse_hash(required(&args, 0, "transaction hash")?, "transaction hash")?;

    // Scoped so no read transaction is held while the receipt index is
    // queried (and never across an await point).
    let (block_hash, block_round, index) = {
        let txn = state.storage.begin_read().map_err(internal)?;
        let Some(block_hash) = state
            .storage
            .blocks()
            .get_block_for_transaction(&txn, &hash)
            .map_err(internal)?
        else {
            return Ok(Value::Null);
        };

        let block = state
            .storage
            .blocks()
            .get_block(&txn, &block_hash)
            .map_err(internal)?;
        let index = block.transactions.iter().position(|t| t.hash == hash);
        (block_hash, block.round, index)
    };

    let receipt =
        kovanica_execution::receipt_by_tx_hash(&state.storage, &hash).map_err(internal)?;
    let (status, success, gas_used) = match receipt {
        Some(receipt) => (
            if receipt.success { "0x1" } else { "0x0" },
            receipt.success,
            quantity(receipt.gas_used),
        ),
        None => ("0x1", true, quantity(0u64)),
    };

    Ok(json!({
        "transactionHash": to_hex(&hash.0),
        "blockHash": to_hex(&block_hash.0),
        "blockNumber": quantity(block_round),
        "transactionIndex": index.map(|i| quantity(i as u64)).unwrap_or(Value::Null),
        "status": status,
        "success": success,
        "gasUsed": gas_used,
    }))
}

/// `kovanica_getTransactionByHash(hash)` — transaction with block context.
pub async fn handle_get_transaction_by_hash(
    params: Value,
    state: RpcState,
) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let hash = parse_hash(required(&args, 0, "transaction hash")?, "transaction hash")?;

    let txn = state.storage.begin_read().map_err(internal)?;
    let Some(block_hash) = state
        .storage
        .blocks()
        .get_block_for_transaction(&txn, &hash)
        .map_err(internal)?
    else {
        // Not in a blue block yet: a pooled tx (fresh, or returned from a
        // non-blue block, #13) is reported as pending, without block context.
        return Ok(match state.mempool.get(&hash) {
            Some(tx) => {
                let mut value = transaction_to_json(&tx);
                if let Value::Object(ref mut map) = value {
                    map.insert("blockHash".into(), Value::Null);
                    map.insert("blockNumber".into(), Value::Null);
                    map.insert("transactionIndex".into(), Value::Null);
                    map.insert("status".into(), json!("pending"));
                }
                value
            }
            None => Value::Null,
        });
    };

    let block = state
        .storage
        .blocks()
        .get_block(&txn, &block_hash)
        .map_err(internal)?;
    let Some(index) = block.transactions.iter().position(|t| t.hash == hash) else {
        return Ok(Value::Null);
    };
    let tx = &block.transactions[index];

    let mut value = transaction_to_json(tx);
    if let Value::Object(ref mut map) = value {
        map.insert("blockHash".into(), json!(to_hex(&block_hash.0)));
        map.insert("blockNumber".into(), quantity(block.round));
        map.insert("transactionIndex".into(), quantity(index as u64));
    }
    Ok(value)
}

/// `kovanica_getTransactionHistory` — newest-first committed transactions
/// that touch an address.
///
/// Params is one object (or a one-element array containing that object):
///
/// - `address` (required): canonical `kvnc…dag` or a 32-byte hex address,
///   parsed by the same chain-aware helper as the other account methods.
/// - `limit` (optional): page size. Default 20. Values above 100 are clamped
///   to 100. `0` returns an empty page. A string is a hex quantity, matching
///   other integer parameters.
/// - `cursor` (optional): opaque cursor from a previous `next_cursor`.
///   A malformed cursor is `-32602`.
/// - `direction` (optional): `sent`, `received`, or `all` (the default).
///
/// The read walks only that address's index and stops after one page.
/// Block rewards are not transactions and are not in the history.
/// `timestamp` is the leader-header producer time when it is non-zero, and
/// `null` when the header is missing or still carries the consensus
/// placeholder `0`. `amount` is atoms (`0` when the kind has no KVNC amount).
/// `status` is `success` or `failed`.
pub async fn handle_get_transaction_history(
    params: Value,
    state: RpcState,
) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let obj = match args.first() {
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(RpcError::InvalidParams(
                "getTransactionHistory: expected an object".into(),
            ))
        }
        None => {
            return Err(RpcError::InvalidParams(
                "getTransactionHistory: missing parameters".into(),
            ))
        }
    };

    let address = parse_address(
        obj.get("address")
            .ok_or_else(|| RpcError::InvalidParams("missing parameter: address".into()))?,
        "address",
        served_chain_id(&state),
    )?;
    let limit = match obj.get("limit") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_u64(value, "limit")?),
    };
    let cursor = match obj.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => Some(raw.clone()),
        Some(_) => return Err(RpcError::InvalidParams("cursor: expected a string".into())),
    };
    let direction = match obj.get("direction") {
        None | Some(Value::Null) => TxDirection::All,
        Some(Value::String(raw)) => match raw.as_str() {
            "sent" => TxDirection::Sent,
            "received" => TxDirection::Received,
            "all" => TxDirection::All,
            _ => {
                return Err(RpcError::InvalidParams(
                    "direction: expected sent, received, or all".into(),
                ))
            }
        },
        Some(_) => {
            return Err(RpcError::InvalidParams(
                "direction: expected sent, received, or all".into(),
            ))
        }
    };

    let txn = state.storage.begin_read().map_err(internal)?;
    let page = query_tx_history(
        &txn,
        &TxHistoryQuery {
            address,
            limit,
            cursor,
            direction,
        },
    )
    .map_err(|err| match err {
        AddressTxIndexError::InvalidCursor => {
            RpcError::InvalidParams("cursor: invalid transaction history cursor".into())
        }
        other => internal(other),
    })?;

    let mut timestamps: Vec<(u64, Value)> = Vec::new();
    let mut entries = Vec::with_capacity(page.entries.len());
    for entry in page.entries {
        let timestamp = if let Some((_, ts)) = timestamps.iter().find(|(h, _)| *h == entry.height) {
            ts.clone()
        } else {
            let ts = match state
                .storage
                .state()
                .get_leader_header(&txn, entry.height)
                .map_err(internal)?
            {
                Some(header) => {
                    let ts = derive_pow_timestamp(&state, &header).unwrap_or(header.timestamp);
                    if ts != 0 {
                        quantity(ts)
                    } else {
                        Value::Null
                    }
                }
                _ => Value::Null,
            };
            timestamps.push((entry.height, ts.clone()));
            ts
        };
        let to = match entry.to {
            Some(addr) => Value::String(addr.to_string()),
            None => Value::Null,
        };
        entries.push(json!({
            "hash": to_hex(&entry.tx_hash.0),
            "height": quantity(entry.height),
            "timestamp": timestamp,
            "from": entry.from.to_string(),
            "to": to,
            "amount": quantity(entry.amount),
            "fee": quantity(entry.fee),
            "kind": entry.kind,
            "status": if entry.success { "success" } else { "failed" },
        }));
    }

    Ok(json!({
        "entries": entries,
        "next_cursor": page.next_cursor,
    }))
}

// ============================================================================
// Log query methods
// ============================================================================

/// `kovanica_getLogs(filter)` — query transaction logs (contract events).
///
/// The single `filter` argument mirrors the Ethereum JSON-RPC `eth_getLogs`
/// shape:
///
/// - `fromBlock` / `toBlock`: `"latest"` (the default), `"earliest"`,
///   `"pending"`, `"safe"`, `"finalized"`, a JSON integer, or a hex quantity.
///   These are **committed-leader heights** — the same counter
///   `kovanica_blockNumber` returns and the value the per-height receipt list
///   is keyed by. `"pending"`, `"safe"`, and `"finalized"` alias the committed
///   tip (`"latest"`). There is no separate uncommitted log range.
/// - `address`: an address or an array of addresses. A log matches when the
///   event's emitting address is one of them.
/// - `topics`: an array of positions, each `null` (wildcard), a topic string,
///   or an array of alternatives (OR). Events carry a single topic, so only
///   the first position can match.
///
/// The query is bounded: the requested range is limited to
/// [`MAX_GET_LOGS_BLOCK_RANGE`] heights and the response to
/// [`MAX_GET_LOGS_RESULTS`] logs; larger requests are rejected with an
/// invalid-params error rather than scanning an unbounded amount of storage.
/// Heights with no stored receipts are skipped, so a range spanning pruned or
/// never-executed blocks returns what exists.
pub async fn handle_get_logs(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let filter = args.into_iter().next().unwrap_or(Value::Null);
    if !filter.is_object() && !filter.is_null() {
        return Err(RpcError::InvalidParams(
            "getLogs: filter must be an object".into(),
        ));
    }

    // Same source as `kovanica_blockNumber`, so the range default and the
    // `"latest"` tag agree with the height clients already track.
    let h_dag = state
        .consensus_store
        .get_committed_leader_height()
        .unwrap_or(0);
    let h_state = state
        .storage
        .begin_read()
        .ok()
        .and_then(|txn| {
            state
                .storage
                .consensus()
                .get_committed_leader_height(&txn)
                .ok()
        })
        .unwrap_or(0);
    let latest = h_dag.max(h_state);

    let from = match filter.get("fromBlock") {
        Some(value) if !value.is_null() => parse_block_ref(value, latest, "fromBlock")?,
        _ => latest,
    };
    let to = match filter.get("toBlock") {
        Some(value) if !value.is_null() => parse_block_ref(value, latest, "toBlock")?,
        _ => latest,
    };

    let cursor = parse_get_logs_cursor(filter.get("cursor"))?;
    if cursor.is_some() {
        RPC_GET_LOGS_CURSOR_REQUESTS_TOTAL.fetch_add(1, Ordering::Relaxed);
    }

    let effective_from = match cursor {
        Some((cursor_height, _)) => from.max(cursor_height),
        None => from,
    };

    if effective_from > to {
        return Ok(json!([]));
    }
    let Some(block_span) = to
        .checked_sub(effective_from)
        .and_then(|diff| diff.checked_add(1))
    else {
        RPC_GET_LOGS_TRUNCATED_TOTAL.fetch_add(1, Ordering::Relaxed);
        RPC_GET_LOGS_MAX_SPAN_REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
        return Err(RpcError::InvalidParams(format!(
            "getLogs: block range exceeds the maximum of {MAX_GET_LOGS_BLOCK_RANGE} blocks",
        )));
    };
    if block_span > MAX_GET_LOGS_BLOCK_RANGE {
        RPC_GET_LOGS_TRUNCATED_TOTAL.fetch_add(1, Ordering::Relaxed);
        RPC_GET_LOGS_MAX_SPAN_REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            from_block = effective_from,
            to_block = to,
            block_span,
            max_span = MAX_GET_LOGS_BLOCK_RANGE,
            has_cursor = cursor.is_some(),
            "kovanica_getLogs rejected: block span exceeds maximum"
        );
        return Err(RpcError::InvalidParams(format!(
            "getLogs: block range {block_span} exceeds the maximum of {MAX_GET_LOGS_BLOCK_RANGE} blocks",
        )));
    }

    let scan_to = to.min(latest);
    let addresses = parse_address_filter(filter.get("address"), served_chain_id(&state))?;
    let topics = parse_topics_filter(filter.get("topics"))?;

    let scanned = if effective_from > scan_to {
        Vec::new()
    } else {
        kovanica_execution::receipts_in_height_range(&state.storage, effective_from, scan_to)
            .map_err(internal)?
    };
    RPC_GET_LOGS_BLOCKS_SCANNED_TOTAL.fetch_add(block_span, Ordering::Relaxed);

    let mut logs: Vec<Value> = Vec::new();
    let scan_start = std::time::Instant::now();
    for (height, receipts) in scanned {
        // Timeout check to prevent long-running queries from blocking the server
        if scan_start.elapsed().as_millis() > MAX_GET_LOGS_SCAN_MS as u128 {
            RPC_GET_LOGS_TRUNCATED_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(RpcError::InvalidParams(format!(
                "getLogs: scan timeout after {} ms; narrow the block range or filters",
                MAX_GET_LOGS_SCAN_MS
            )));
        }
        // `logIndex` is per block, matching the Ethereum convention.
        let mut log_index: u64 = 0;
        for (tx_index, receipt) in receipts.iter().enumerate() {
            for event in &receipt.events {
                if let Some(addresses) = &addresses {
                    if !addresses.contains(&event.address) {
                        continue;
                    }
                }
                if !topics_match(&topics, &event.topic) {
                    continue;
                }
                let current_log_index = log_index;
                log_index += 1;
                if let Some((cursor_height, cursor_log_index)) = cursor {
                    if height < cursor_height
                        || (height == cursor_height && current_log_index <= cursor_log_index)
                    {
                        continue;
                    }
                }
                logs.push(json!({
                    "address": event.address.to_string(),
                    "topics": [to_hex(&event.topic)],
                    "data": to_hex(&event.data),
                    "blockNumber": quantity(height),
                    "blockHash": Value::Null,
                    "transactionHash": to_hex(&receipt.tx_hash.0),
                    "transactionIndex": quantity(tx_index as u64),
                    "logIndex": quantity(current_log_index),
                    "removed": false,
                }));
                if logs.len() > MAX_GET_LOGS_RESULTS {
                    RPC_GET_LOGS_TRUNCATED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    return Err(RpcError::InvalidParams(format!(
                        "getLogs: more than {MAX_GET_LOGS_RESULTS} logs match; narrow the block range or filters"
                    )));
                }
            }
        }
    }

    RPC_GET_LOGS_RESULTS_TOTAL.fetch_add(logs.len() as u64, Ordering::Relaxed);
    Ok(Value::Array(logs))
}

/// Parse an optional `kovanica_getLogs` pagination cursor (`"<height>:<logIndex>"`).
///
/// Each component may be a decimal integer or a `0x`-prefixed hex quantity.
fn parse_get_logs_cursor(value: Option<&Value>) -> Result<Option<(u64, u64)>, RpcError> {
    let raw = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s.trim(),
        Some(_) => {
            RPC_GET_LOGS_CURSOR_INVALID_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(RpcError::InvalidParams(
                "getLogs: cursor must be a '<height>:<logIndex>' string".into(),
            ));
        }
    };

    let parse_component = |part: &str| -> Option<u64> {
        if let Some(hex_str) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex_str.is_empty() {
                return None;
            }
            u64::from_str_radix(hex_str, 16).ok()
        } else if part.is_empty() {
            None
        } else {
            part.parse::<u64>().ok()
        }
    };

    let Some((h_raw, idx_raw)) = raw.split_once(':') else {
        RPC_GET_LOGS_CURSOR_INVALID_TOTAL.fetch_add(1, Ordering::Relaxed);
        return Err(RpcError::InvalidParams(
            "getLogs: invalid cursor (expected '<height>:<logIndex>')".into(),
        ));
    };

    match (parse_component(h_raw), parse_component(idx_raw)) {
        (Some(height), Some(log_index)) => Ok(Some((height, log_index))),
        _ => {
            RPC_GET_LOGS_CURSOR_INVALID_TOTAL.fetch_add(1, Ordering::Relaxed);
            Err(RpcError::InvalidParams(
                "getLogs: invalid cursor (expected '<height>:<logIndex>')".into(),
            ))
        }
    }
}

/// Resolve a block reference to a committed-leader height.
///
/// `"latest"`, `"pending"`, `"safe"`, and `"finalized"` are the committed tip.
/// `"earliest"` is height 0. Anything else is a JSON integer or a `0x` quantity.
fn parse_block_ref(value: &Value, latest: u64, what: &str) -> Result<u64, RpcError> {
    if let Some(tag) = value.as_str() {
        match tag {
            "latest" | "pending" | "safe" | "finalized" => return Ok(latest),
            "earliest" => return Ok(0),
            _ => {}
        }
    }
    parse_u64(value, what)
}

/// Decode one log-topic element. `null` is a wildcard and yields `None`.
///
/// Accepts a `0x`-prefixed hex string (raw topic bytes) or a plain UTF-8
/// string, so a caller can match either the raw bytes or the human-readable
/// topic name (e.g. `"transfer"`).
fn parse_topic(value: &Value, what: &str) -> Result<Option<Vec<u8>>, RpcError> {
    match value {
        Value::Null => Ok(None),
        Value::String(raw) => match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            Some(hex_str) => hex::decode(hex_str)
                .map(Some)
                .map_err(|e| RpcError::InvalidParams(format!("{what}: invalid hex: {e}"))),
            None => Ok(Some(raw.as_bytes().to_vec())),
        },
        _ => Err(RpcError::InvalidParams(format!(
            "{what}: expected a topic string or null"
        ))),
    }
}

/// Parse the `address` filter: a single address, an array of addresses, or
/// absent/null for "no address constraint".
pub(crate) fn parse_address_filter(
    value: Option<&Value>,
    chain_id: u64,
) -> Result<Option<Vec<Address>>, RpcError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value @ Value::String(_)) => {
            Ok(Some(vec![parse_address(value, "address", chain_id)?]))
        }
        Some(Value::Array(items)) => Ok(Some(
            items
                .iter()
                .map(|item| parse_address(item, "address", chain_id))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        Some(_) => Err(RpcError::InvalidParams(
            "address: expected an address or an array of addresses".into(),
        )),
    }
}

/// Parse the `topics` filter into per-position alternatives.
pub(crate) fn parse_topics_filter(
    value: Option<&Value>,
) -> Result<Vec<Option<Vec<Vec<u8>>>>, RpcError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(parse_topic_position).collect(),
        Some(_) => Err(RpcError::InvalidParams("topics: expected an array".into())),
    }
}

/// Decode one position of the `topics` filter: `null` (wildcard), a single
/// topic, or an array of alternatives (OR).
fn parse_topic_position(value: &Value) -> Result<Option<Vec<Vec<u8>>>, RpcError> {
    match value {
        Value::Null => Ok(None),
        Value::Array(options) => {
            let mut alternatives = Vec::with_capacity(options.len());
            for option in options {
                let Some(bytes) = parse_topic(option, "topics")? else {
                    return Err(RpcError::InvalidParams(
                        "topics: nested null is not allowed".into(),
                    ));
                };
                alternatives.push(bytes);
            }
            Ok(Some(alternatives))
        }
        other => {
            let bytes = parse_topic(other, "topics")?
                .ok_or_else(|| RpcError::InvalidParams("topics: expected a topic".into()))?;
            Ok(Some(vec![bytes]))
        }
    }
}

/// Whether an event's single topic satisfies the parsed `topics` filter.
///
/// An event carries exactly one topic, so a non-wildcard filter at any
/// position beyond the first can never match.
pub(crate) fn topics_match(filter: &[Option<Vec<Vec<u8>>>], topic: &[u8]) -> bool {
    if filter.is_empty() {
        return true;
    }
    if filter.len() > 1 && filter[1..].iter().any(|position| position.is_some()) {
        return false;
    }
    match &filter[0] {
        None => true,
        Some(options) => options.iter().any(|option| option.as_slice() == topic),
    }
}

// ============================================================================
// Account methods
// ============================================================================

/// `kovanica_getBalance(address)` — native KVNC balance in atoms.
pub async fn handle_get_balance(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let address = parse_address(
        required(&args, 0, "address")?,
        "address",
        served_chain_id(&state),
    )?;

    let txn = state.storage.begin_read().map_err(internal)?;
    let account = state
        .storage
        .state()
        .get_account_or_default(&txn, &address)
        .map_err(internal)?;
    Ok(quantity(account.balance))
}

/// `kovanica_getNonce(address)` — account nonce.
pub async fn handle_get_nonce(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let address = parse_address(
        required(&args, 0, "address")?,
        "address",
        served_chain_id(&state),
    )?;

    let txn = state.storage.begin_read().map_err(internal)?;
    let account = state
        .storage
        .state()
        .get_account_or_default(&txn, &address)
        .map_err(internal)?;
    Ok(quantity(account.nonce))
}

/// `kovanica_getCode(address)` — contract bytecode as hex.
pub async fn handle_get_code(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let address = parse_address(
        required(&args, 0, "address")?,
        "address",
        served_chain_id(&state),
    )?;

    let txn = state.storage.begin_read().map_err(internal)?;
    let account = state
        .storage
        .state()
        .get_account_or_default(&txn, &address)
        .map_err(internal)?;

    let code = if account.code_hash == [0u8; 32] {
        Vec::new()
    } else {
        state
            .storage
            .state()
            .get_contract_code(&txn, &account.code_hash)
            .map_err(internal)?
            .unwrap_or_default()
    };
    Ok(json!(to_hex(&code)))
}

/// `kovanica_getStorageAt(address, key)` — raw contract storage slot as hex.
pub async fn handle_get_storage_at(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let address = parse_address(
        required(&args, 0, "address")?,
        "address",
        served_chain_id(&state),
    )?;
    let key = parse_storage_key(required(&args, 1, "storage key")?, "storage key")?;

    let txn = state.storage.begin_read().map_err(internal)?;
    let value = state
        .storage
        .state()
        .get_storage(&txn, &address, &key)
        .map_err(internal)?
        .unwrap_or_default();
    Ok(json!(to_hex(&value)))
}

// ============================================================================
// Staking methods
// ============================================================================

/// `kovanica_getValidators()` — active validator set (legacy / non-hybrid only).
pub async fn handle_get_validators(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    reject_on_hybrid(
        &state,
        "kovanica_getValidators",
        "there is no validator set",
    )?;
    let staking = state.staking.read().await;
    let validators: Vec<Value> = staking
        .validators
        .iter()
        .map(|v| {
            json!({
                "address": v.address.to_string(),
                "stake": quantity(v.stake),
                "commission_bps": v.commission_bps,
                "active": v.active,
                "payout_address": v.payout_address.to_string(),
            })
        })
        .collect();
    Ok(Value::Array(validators))
}

/// `kovanica_getStake(address)` — total stake attributable to an address.
///
/// Sums the address's own validator stake (if any) and any delegations it
/// has made.
pub async fn handle_get_stake(params: Value, state: RpcState) -> Result<Value, RpcError> {
    reject_on_hybrid(
        &state,
        "kovanica_getStake",
        "stake is not used for consensus",
    )?;
    let args = params_vec(&params);
    let address = parse_address(
        required(&args, 0, "address")?,
        "address",
        served_chain_id(&state),
    )?;

    let staking = state.staking.read().await;
    let own_stake: u64 = staking
        .validators
        .iter()
        .filter(|v| v.address == address)
        .map(|v| v.stake)
        .sum();
    let delegated: u64 = staking
        .delegations
        .iter()
        .filter(|d| d.delegator == address)
        .map(|d| d.amount)
        .sum();
    Ok(quantity(own_stake.saturating_add(delegated)))
}

/// `kovanica_getRewards(address)` — cumulative rewards for an address.
pub async fn handle_get_rewards(params: Value, state: RpcState) -> Result<Value, RpcError> {
    reject_on_hybrid(
        &state,
        "kovanica_getRewards",
        "staking rewards are not used on hybrid networks",
    )?;
    let args = params_vec(&params);
    let address = parse_address(
        required(&args, 0, "address")?,
        "address",
        served_chain_id(&state),
    )?;
    let rewards = state.staking.read().await.reward_total(&address);
    Ok(quantity(rewards as u128))
}

// ============================================================================
// Mempool methods
// ============================================================================

/// `kovanica_getPendingTransactions()` — hashes of transactions in the mempool.
pub async fn handle_get_pending_transactions(
    _params: Value,
    state: RpcState,
) -> Result<Value, RpcError> {
    let hashes = state.mempool.pending_hashes();
    let mut out = Vec::with_capacity(hashes.len());
    for h in hashes {
        out.push(Value::String(format!("0x{}", hex::encode(h.0))));
    }
    Ok(Value::Array(out))
}

/// `kovanica_estimateFee()` — suggested fee rate in atoms per byte.
pub async fn handle_estimate_fee(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let stats = state.mempool.stats();
    let rate = stats
        .fee_rates
        .iter()
        .map(|(rate, _)| *rate)
        .min()
        .unwrap_or(DEFAULT_FEE_RATE)
        .max(DEFAULT_FEE_RATE);
    Ok(quantity(rate))
}

/// `kovanica_getFeeSchedule()` — canonical fixed operation fee floors, fee split,
/// and round-gated activation status for this chain.
pub async fn handle_get_fee_schedule(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let chain_id = served_chain_id(&state);
    let tip_height = state
        .storage
        .begin_read()
        .ok()
        .and_then(|txn| {
            state
                .storage
                .consensus()
                .get_committed_leader_height(&txn)
                .ok()
        })
        .unwrap_or(0);
    let active_from_round = kovanica_params::fixed_fees_active_from_round_for_chain(chain_id);
    let active = kovanica_params::fixed_fees_active_from_for_chain(chain_id, tip_height);
    let wave_a_active_from_round = kovanica_params::wave_a_active_from_round_for_chain(chain_id);
    let wave_a_active = kovanica_params::wave_a_active_from_for_chain(chain_id, tip_height);
    let (burn_bps, miner_bps) = if chain_id == kovanica_params::CHAIN_ID_DEVNET {
        (10_000u64, 0u64)
    } else {
        (7_500u64, 2_500u64)
    };
    let base_fee_per_byte = state
        .storage
        .begin_read()
        .ok()
        .and_then(|txn| state.storage.state().load_base_fee_per_byte(&txn).ok())
        .unwrap_or(kovanica_params::MIN_BASE_FEE_PER_BYTE);
    Ok(json!({
        "chain_id": quantity(chain_id),
        "active_from_round": quantity(active_from_round),
        "active": active,
        "wave_a_active_from_round": quantity(wave_a_active_from_round),
        "wave_a_active": wave_a_active,
        "fee_split_burn_bps": burn_bps,
        "fee_split_miner_bps": miner_bps,
        "base_fee_per_byte": quantity(base_fee_per_byte),
        "target_block_bytes": quantity(kovanica_params::TARGET_BLOCK_BYTES as u64),
        "storage_deposit_per_byte": quantity(kovanica_params::STORAGE_DEPOSIT_PER_BYTE),
        "default_gas_price_atoms": quantity(kovanica_params::DEFAULT_GAS_PRICE_ATOMS),
        "fixed_fees": {
            "deploy": quantity(kovanica_params::FIXED_FEE_CONTRACT_DEPLOY),
            "token_create": quantity(kovanica_params::FIXED_FEE_TOKEN_CREATE),
            "nft_create_collection": quantity(kovanica_params::FIXED_FEE_NFT_CREATE_COLLECTION),
            "nft_mint": quantity(kovanica_params::FIXED_FEE_NFT_MINT),
            "rwa_create": quantity(kovanica_params::FIXED_FEE_RWA_CREATE),
            "rwa_mint": quantity(kovanica_params::FIXED_FEE_RWA_MINT),
        }
    }))
}

/// `kovanica_getBaseFee()` — current persisted EIP-1559 dynamic base fee per byte
/// plus bounds and storage deposit pricing parameters (Wave B).
pub async fn handle_get_base_fee(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let base_fee_per_byte = state
        .storage
        .begin_read()
        .ok()
        .and_then(|txn| state.storage.state().load_base_fee_per_byte(&txn).ok())
        .unwrap_or(kovanica_params::MIN_BASE_FEE_PER_BYTE);
    Ok(json!({
        "base_fee_per_byte": quantity(base_fee_per_byte),
        "min_base_fee_per_byte": quantity(kovanica_params::MIN_BASE_FEE_PER_BYTE),
        "max_base_fee_per_byte": quantity(100_000u64),
        "target_block_bytes": quantity(kovanica_params::TARGET_BLOCK_BYTES as u64),
        "storage_deposit_per_byte": quantity(kovanica_params::STORAGE_DEPOSIT_PER_BYTE),
        "default_gas_price_atoms": quantity(kovanica_params::DEFAULT_GAS_PRICE_ATOMS),
    }))
}

/// `kovanica_getStorageDeposit([contract_address])` — refundable storage deposit
/// state (`bytes` and `deposit_atoms`) for a contract (Wave B).
pub async fn handle_get_storage_deposit(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let chain_id = served_chain_id(&state);
    let contract = parse_address(required(&args, 0, "contract")?, "contract", chain_id)?;
    let txn = state
        .storage
        .begin_read()
        .map_err(|e| RpcError::InternalError(e.to_string()))?;
    let (bytes, deposit_atoms) = state
        .storage
        .state()
        .load_storage_deposit(&txn, &contract)
        .map_err(|e| RpcError::InternalError(e.to_string()))?;
    Ok(json!({
        "contract": contract.to_string(),
        "bytes": quantity(bytes),
        "deposit_atoms": quantity(deposit_atoms),
        "deposit_per_byte": quantity(kovanica_params::STORAGE_DEPOSIT_PER_BYTE),
    }))
}

/// `kovanica_getSessionKey([owner_address, session_pubkey_hex])` — look up a
/// persisted scoped session key policy (Wave C), or `null` if absent/revoked.
pub async fn handle_get_session_key(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let chain_id = served_chain_id(&state);
    let owner = parse_address(required(&args, 0, "owner")?, "owner", chain_id)?;
    let session_pubkey = parse_bytes32(required(&args, 1, "session_pubkey")?, "session_pubkey")?;
    let txn = state
        .storage
        .begin_read()
        .map_err(|e| RpcError::InternalError(e.to_string()))?;
    let policy = state
        .storage
        .state()
        .load_session_key(&txn, &owner, &session_pubkey)
        .map_err(|e| RpcError::InternalError(e.to_string()))?;
    match policy {
        Some(p) => Ok(json!({
            "owner": p.owner.to_string(),
            "session_pubkey": to_hex(&p.session_pubkey.0),
            "allowed_contracts": p.allowed_contracts.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            "allowed_methods": p.allowed_methods,
            "max_spend_atoms": quantity(p.max_spend_atoms),
            "spent_atoms": quantity(p.spent_atoms),
            "expires_round": quantity(p.expires_round),
            "revoked": p.revoked,
        })),
        None => Ok(Value::Null),
    }
}

/// Overflow-safe nearest-rank percentile over an ascending-sorted `u64` slice.
///
/// Uses `u128` intermediate arithmetic so large slice lengths and `u64::MAX`
/// fee rates never overflow. Percentiles above `100` are clamped to `100`, and
/// `0` selects the minimum element when non-empty.
pub(crate) fn compute_nearest_rank_percentile(sorted: &[u64], percentile: u8) -> Option<u64> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    if percentile == 0 {
        return sorted.first().copied();
    }
    let p = u128::from(percentile.min(100));
    let rank = (n as u128).saturating_mul(p).div_ceil(100);
    let idx = usize::try_from(rank.saturating_sub(1))
        .unwrap_or(n - 1)
        .min(n - 1);
    sorted.get(idx).copied()
}

/// Summary fee-per-byte percentiles derived from a slice of fee rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct FeeRatePercentiles {
    pub min: Option<u64>,
    pub p50: Option<u64>,
    pub p90: Option<u64>,
    pub max: Option<u64>,
}

/// Compute `min`, `p50`, `p90`, and `max` fee-per-byte statistics over an
/// arbitrary (possibly unsorted) slice of fee rates using overflow-safe
/// nearest-rank percentiles.
#[allow(dead_code)]
pub(crate) fn summarize_fee_rates(rates: &[u64]) -> FeeRatePercentiles {
    if rates.is_empty() {
        return FeeRatePercentiles::default();
    }
    let mut sorted = rates.to_vec();
    sorted.sort_unstable();
    let min = sorted.first().copied();
    let max = sorted.last().copied();
    let p50 = compute_nearest_rank_percentile(&sorted, 50);
    let p90 = compute_nearest_rank_percentile(&sorted, 90);
    FeeRatePercentiles { min, p50, p90, max }
}

/// Normalize a [`kovanica_mempool::MempoolFeeStats`] snapshot before returning
/// it over JSON-RPC, guaranteeing empty-pool nullability and monotonic
/// `min <= p50 <= p90 <= max` bounds without integer overflow.
fn normalize_mempool_fee_stats(
    stats: kovanica_mempool::MempoolFeeStats,
) -> kovanica_mempool::MempoolFeeStats {
    if stats.pending_count == 0 {
        return kovanica_mempool::MempoolFeeStats {
            pending_count: 0,
            total_bytes: 0,
            min_fee_per_byte: None,
            p50_fee_per_byte: None,
            p90_fee_per_byte: None,
            max_fee_per_byte: None,
        };
    }

    let min = stats.min_fee_per_byte;
    let max = stats.max_fee_per_byte.map(|mx| match min {
        Some(mn) => mx.max(mn),
        None => mx,
    });
    let p50 = stats.p50_fee_per_byte.or(min).map(|v| {
        let lo = min.unwrap_or(0);
        let hi = max.unwrap_or(u64::MAX);
        v.clamp(lo, hi)
    });
    let p90 = stats.p90_fee_per_byte.or(p50).or(max).map(|v| {
        let lo = p50.or(min).unwrap_or(0);
        let hi = max.unwrap_or(u64::MAX);
        v.clamp(lo, hi)
    });

    kovanica_mempool::MempoolFeeStats {
        pending_count: stats.pending_count,
        total_bytes: stats.total_bytes,
        min_fee_per_byte: min,
        p50_fee_per_byte: p50,
        p90_fee_per_byte: p90,
        max_fee_per_byte: max,
    }
}

/// `kovanica_mempoolStats()` — read-only mempool size and fee-per-byte
/// percentile snapshot.
pub async fn handle_mempool_stats(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let stats = normalize_mempool_fee_stats(state.mempool.fee_stats());
    Ok(json!({
        "pending_count": stats.pending_count,
        "total_bytes": stats.total_bytes,
        "min_fee_per_byte": stats.min_fee_per_byte,
        "p50_fee_per_byte": stats.p50_fee_per_byte,
        "p90_fee_per_byte": stats.p90_fee_per_byte,
        "max_fee_per_byte": stats.max_fee_per_byte,
    }))
}

/// Helper to simulate a call or estimate gas consumption.
fn simulate_call_internal(call_obj: &Value, state: &RpcState) -> Result<(u64, Vec<u8>), RpcError> {
    let chain_id = served_chain_id(state);

    // Parse "from" (optional, default to Address([0; 32]))
    let caller = if let Some(from_val) = call_obj.get("from") {
        if !from_val.is_null() {
            parse_address(from_val, "from", chain_id)?
        } else {
            Address([0u8; 32])
        }
    } else {
        Address([0u8; 32])
    };

    // Parse "to" (optional)
    let contract_addr = if let Some(to_val) = call_obj.get("to") {
        if !to_val.is_null() {
            Some(parse_address(to_val, "to", chain_id)?)
        } else {
            None
        }
    } else {
        None
    };

    // Parse "value" (optional)
    let value = if let Some(val) = call_obj.get("value") {
        if !val.is_null() {
            parse_u64(val, "value")?
        } else {
            0
        }
    } else {
        0
    };

    // Parse "data" or "input"
    let raw_data = call_obj
        .get("data")
        .or_else(|| call_obj.get("input"))
        .and_then(|d| d.as_str());

    let data_bytes = if let Some(hex_str) = raw_data {
        let clean = hex_str
            .strip_prefix("0x")
            .or_else(|| hex_str.strip_prefix("0X"))
            .unwrap_or(hex_str);
        hex::decode(clean)
            .map_err(|e| RpcError::InvalidParams(format!("data: invalid hex: {e}")))?
    } else {
        Vec::new()
    };

    // Parse "gas" / gas_limit (strictly capped to MAX_TX_GAS_LIMIT so callers
    // cannot pass u64::MAX and stall Wasmi execution).
    let gas_limit = if let Some(gas_val) = call_obj.get("gas") {
        if !gas_val.is_null() {
            parse_u64(gas_val, "gas")?.min(kovanica_execution::MAX_TX_GAS_LIMIT)
        } else {
            kovanica_execution::MAX_TX_GAS_LIMIT
        }
    } else {
        kovanica_execution::MAX_TX_GAS_LIMIT
    };

    let Some(target) = contract_addr else {
        // No target -> contract creation or dummy transfer
        return Ok((21_000, Vec::new()));
    };

    let txn = state.storage.begin_read().map_err(internal)?;
    let account = state
        .storage
        .state()
        .get_account_or_default(&txn, &target)
        .map_err(internal)?;

    if account.code_hash == [0u8; 32] {
        // Plain account transfer
        let base_gas = 21_000u64;
        return Ok((base_gas, Vec::new()));
    }

    let code = state
        .storage
        .state()
        .get_contract_code(&txn, &account.code_hash)
        .map_err(internal)?
        .unwrap_or_default();

    if code.is_empty() {
        return Ok((21_000, Vec::new()));
    }

    // Determine entry point:
    let explicit_entry = call_obj
        .get("entry")
        .or_else(|| call_obj.get("method"))
        .and_then(|m| m.as_str());

    let (entry, args): (&str, &[u8]) = if let Some(entry_name) = explicit_entry {
        (entry_name, &data_bytes)
    } else if let Some((matched_entry, remaining_args)) = detect_entry_point(&data_bytes) {
        (matched_entry, remaining_args)
    } else {
        ("call", &data_bytes)
    };

    let latest_height = state
        .consensus_store
        .get_committed_leader_height()
        .unwrap_or(0);

    let config = kovanica_execution::ExecutionConfig {
        gas_limit,
        memory_limit_pages: kovanica_execution::DEFAULT_CONTRACT_MEMORY_PAGES,
        gas_hardening_active: false,
    };

    let mut runner = kovanica_execution::ContractRunner::new();
    let wasm_call = kovanica_execution::WasmCall {
        wasm: &code,
        entry,
        contract: target,
        caller,
        height: latest_height,
        timestamp: kovanica_common::contract_time_from_height(latest_height),
        args,
        storage: &state.storage,
        txn: None,
        value,
        config: &config,
    };

    let mut gas_used = 0u64;
    match runner.simulate_wasm_call(wasm_call, &mut gas_used) {
        Ok(out) => {
            let total_gas = 21_000u64.saturating_add(gas_used);
            Ok((total_gas, out))
        }
        Err(e) => Err(RpcError::ExecutionError(format!(
            "Execution reverted or failed: {e}"
        ))),
    }
}

fn detect_entry_point(data: &[u8]) -> Option<(&'static str, &[u8])> {
    for &entry in kovanica_execution::ENTRY_POINTS {
        let entry_bytes = entry.as_bytes();
        if data.starts_with(entry_bytes) {
            let rest = &data[entry_bytes.len()..];
            let rest = rest.strip_prefix(&[0u8]).unwrap_or(rest);
            return Some((entry, rest));
        }
    }
    None
}

/// Bounds concurrent blocking Wasmi simulations (`eth_call` / `eth_estimateGas`)
/// so RPC callers cannot saturate the blocking thread pool or RAM on 2-4 GB hosts.
static SIMULATE_CALL_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

async fn run_simulate_call_blocking(
    call_obj: Value,
    state: RpcState,
) -> Result<(u64, Vec<u8>), RpcError> {
    let _permit = SIMULATE_CALL_SEMAPHORE
        .acquire()
        .await
        .map_err(|_| RpcError::InternalError("simulation semaphore closed".into()))?;
    tokio::task::spawn_blocking(move || simulate_call_internal(&call_obj, &state))
        .await
        .map_err(|e| internal(format!("simulation task failed: {e}")))?
}

/// `kovanica_estimateGas` and `eth_estimateGas`
pub async fn handle_estimate_gas(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let call_obj = args
        .first()
        .cloned()
        .ok_or_else(|| RpcError::InvalidParams("estimateGas: missing call object".into()))?;
    let (gas_estimate, _) = run_simulate_call_blocking(call_obj, state).await?;
    Ok(quantity(gas_estimate))
}

/// `kovanica_call` and `eth_call`
pub async fn handle_call(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let call_obj = args
        .first()
        .cloned()
        .ok_or_else(|| RpcError::InvalidParams("call: missing call object".into()))?;
    let (_, output) = run_simulate_call_blocking(call_obj, state).await?;
    Ok(json!(format!("0x{}", hex::encode(output))))
}

// ============================================================================
// Consensus methods
// ============================================================================

/// Returns the next `count` LEADER rounds strictly after `anchor_round`.
///
/// Leader rounds are the multiples of `WAVE_LENGTH`. `anchor_round` is the last
/// already-decided round (any round, not just a leader round); the first
/// returned round is the first leader round strictly greater than it.
///
/// All arithmetic is saturating so a near-`u64::MAX` anchor cannot panic.
pub fn leader_schedule_rounds(anchor_round: u64, count: usize) -> Vec<u64> {
    if count == 0 {
        return Vec::new();
    }
    // The anchor's own leader slot is already behind us, so step to the
    // following multiple of the wave length. `saturating_*` keeps this safe
    // for anchors close to `u64::MAX`.
    let first = (anchor_round / WAVE_LENGTH)
        .saturating_add(1)
        .saturating_mul(WAVE_LENGTH);
    (0..count)
        .map(|offset| first.saturating_add((offset as u64).saturating_mul(WAVE_LENGTH)))
        .collect()
}

/// `kovanica_getLeaderSchedule(count)` — upcoming round leaders.
///
/// The schedule is the **round-robin** leader, i.e. [`CommitteeInfo::leader`],
/// and is therefore **provisional**: it is *not* the canonical leader
/// assignment and must not be treated as authoritative. Under VRF leader
/// election (PRO-7, retired) the real leader of round `L` is only
/// determined from committed data at round `L-6`, so this method can never be
/// exact for future rounds.
///
/// Only **leader rounds** are returned — the multiples of `WAVE_LENGTH` — and
/// they start at the first leader round strictly after the highest already
/// decided round. Each entry has the shape
/// `{ "round", "leader_index", "leader_address" }`.
pub async fn handle_get_leader_schedule(params: Value, state: RpcState) -> Result<Value, RpcError> {
    reject_on_hybrid(
        &state,
        "kovanica_getLeaderSchedule",
        "there is no committee leader schedule",
    )?;
    let args = params_vec(&params);
    let count = match args.first() {
        Some(value) => parse_u64(value, "count")?,
        None => DEFAULT_LEADER_SCHEDULE_LEN,
    };
    if count > MAX_LEADER_SCHEDULE_LEN {
        return Err(RpcError::InvalidParams(format!(
            "count: at most {MAX_LEADER_SCHEDULE_LEN}, got {count}"
        )));
    }

    // Anchor on the highest already decided ROUND (not on the committed
    // leader height, which counts committed leaders and is a different unit).
    let anchor = {
        let decided = state
            .consensus_store
            .get_decided_rounds(u64::MAX)
            .map_err(internal)?;
        match decided.iter().copied().max() {
            Some(max) => max,
            // Nothing decided yet: fall back to the local DAG tip round.
            None => state
                .consensus_store
                .max_dag_round()
                .map_err(internal)?
                .unwrap_or(0),
        }
    };

    let rounds = leader_schedule_rounds(anchor, count as usize);

    let committee = committee_from_state(&state).await;
    let schedule: Vec<Value> = rounds
        .into_iter()
        .map(|round| {
            let leader_index = committee.leader(round);
            let leader_address = committee
                .get_by_index(leader_index)
                .map(|a| a.address.to_string())
                .unwrap_or_default();
            json!({
                "round": quantity(round),
                "leader_index": leader_index,
                "leader_address": leader_address,
            })
        })
        .collect();
    Ok(Value::Array(schedule))
}

/// JSON for a sealed leader header and the seals stored at its height.
pub fn sealed_header_json(header: &LeaderHeader, seals: &[CommitSeal]) -> Value {
    json!({
        "header": leader_header_json(header, None),
        "seals": seals.iter().map(seal_json).collect::<Vec<_>>(),
    })
}

fn leader_header_json(header: &LeaderHeader, pow_timestamp: Option<u64>) -> Value {
    json!({
        "committedHeight": quantity(header.committed_height),
        "leaderRound": quantity(header.leader_round),
        "leaderDigest": to_hex(header.leader_digest.as_ref()),
        "leaderAuthor": header.leader_author,
        "parentLeaderDigest": to_hex(header.parent_leader_digest.as_ref()),
        "txMerkleRoot": to_hex(header.tx_merkle_root.as_ref()),
        "executedTxRoot": to_hex(header.executed_tx_root.as_ref()),
        "nonBlueRoot": to_hex(header.non_blue_root.as_ref()),
        "blueRoot": to_hex(header.blue_root.as_ref()),
        "mysticghost": header.mysticghost,
        "stateRoot": to_hex(header.state_root.as_ref()),
        "epoch": quantity(header.epoch),
        "committeeHash": to_hex(header.committee_hash.as_ref()),
        "timestamp": quantity(header.timestamp),
        "hash": to_hex(header.hash().as_ref()),
        "pow_timestamp": pow_timestamp.map(|t| json!(t)).unwrap_or(Value::Null),
        "powTimestamp": pow_timestamp.map(|t| json!(quantity(t))).unwrap_or(Value::Null),
    })
}

fn seal_json(seal: &CommitSeal) -> Value {
    json!({
        "authorityIndex": seal.authority_index,
        "signature": to_hex(seal.signature.as_bytes()),
    })
}

fn proof_json(index: usize, proof: &MerkleProof) -> Value {
    json!({
        "index": quantity(index as u64),
        "steps": proof.steps.iter().map(step_json).collect::<Vec<_>>(),
    })
}

fn step_json(step: &MerkleStep) -> Value {
    match step {
        MerkleStep::Promote => json!({"type": "promote"}),
        MerkleStep::Sibling { hash, is_left } => json!({
            "type": "sibling",
            "hash": to_hex(hash.as_ref()),
            "isLeft": is_left,
        }),
    }
}

/// `kovanica_getLeaderHeader(height?)` — sealed header at `height`, or the latest.
///
/// Missing headers are JSON `null`. Returns the stored leader header with its
/// canonical hash and timestamp `0x0`, with the derived canonical PoW timestamp
/// returned in `pow_timestamp` (and `powTimestamp`).
pub async fn handle_get_leader_header(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let txn = state.storage.begin_read().map_err(internal)?;
    let header = if let Some(value) = args.first() {
        let height = parse_u64(value, "height")?;
        state
            .storage
            .state()
            .get_leader_header(&txn, height)
            .map_err(internal)?
    } else {
        state
            .storage
            .state()
            .get_latest_leader_header(&txn)
            .map_err(internal)?
    };
    Ok(header
        .map(|h| {
            let pow_ts = derive_pow_timestamp(&state, &h);
            leader_header_json(&h, pow_ts)
        })
        .unwrap_or(Value::Null))
}

/// `kovanica_getCommitSeals(height)` — seals stored for one committed height.
pub async fn handle_get_commit_seals(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let height = parse_u64(required(&args, 0, "height")?, "height")?;
    let txn = state.storage.begin_read().map_err(internal)?;
    let header = state
        .storage
        .state()
        .get_leader_header(&txn, height)
        .map_err(internal)?;
    let seals = state
        .storage
        .state()
        .seals_for(&txn, height)
        .map_err(internal)?;
    Ok(json!({
        "height": quantity(height),
        "headerHash": header.as_ref().map(|header| to_hex(header.hash().as_ref())),
        "seals": seals.iter().map(seal_json).collect::<Vec<_>>(),
    }))
}

/// `kovanica_getTxProof(height, txHash)` — inclusion in the executed-tx root.
///
/// A leader-block proof is included when the leader block is still in the
/// DAG and its stored merkle root matches the header.
pub async fn handle_get_tx_proof(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let height = parse_u64(required(&args, 0, "height")?, "height")?;
    let tx_hash = parse_hash(required(&args, 1, "txHash")?, "txHash")?;
    let txn = state.storage.begin_read().map_err(internal)?;
    let Some(header) = state
        .storage
        .state()
        .get_leader_header(&txn, height)
        .map_err(internal)?
    else {
        return Ok(Value::Null);
    };
    let hashes = state
        .storage
        .state()
        .get_executed_tx_hashes(&txn, height)
        .map_err(internal)?
        .unwrap_or_default();
    if merkle::root(&hashes) != header.executed_tx_root {
        return Err(internal(
            "executed transaction list does not match the header root",
        ));
    }
    let executed = hashes
        .iter()
        .position(|hash| *hash == tx_hash)
        .and_then(|index| merkle::proof(&hashes, index).map(|proof| proof_json(index, &proof)));
    let leader = leader_tx_proof(&state, &header, &tx_hash);
    Ok(json!({
        "header": leader_header_json(&header, derive_pow_timestamp(&state, &header)),
        "executed": executed,
        "leader": leader,
    }))
}

fn leader_tx_proof(state: &RpcState, header: &LeaderHeader, tx_hash: &Hash) -> Value {
    let block = match state.consensus_store.get_block(&header.leader_digest) {
        Ok(block) => block,
        Err(_) => return Value::Null,
    };
    if block.merkle_root != header.tx_merkle_root {
        return Value::Null;
    }
    let hashes: Vec<Hash> = block.transactions.iter().map(|tx| tx.hash).collect();
    if merkle::root(&hashes) != header.tx_merkle_root {
        return Value::Null;
    }
    let Some(index) = hashes.iter().position(|hash| hash == tx_hash) else {
        return Value::Null;
    };
    let Some(proof) = merkle::proof(&hashes, index) else {
        return Value::Null;
    };
    proof_json(index, &proof)
}

/// `kovanica_getAccountProof(address, height?)` — balance and nonce at the latest height.
///
/// Only the latest committed height is honest: older heights keep the root,
/// not the account rows. A requested older height is rejected.
pub async fn handle_get_account_proof(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let args = params_vec(&params);
    let address = parse_address(
        required(&args, 0, "address")?,
        "address",
        served_chain_id(&state),
    )?;
    let requested = match args.get(1) {
        Some(value) => Some(parse_u64(value, "height")?),
        None => None,
    };
    let txn = state.storage.begin_read().map_err(internal)?;
    let Some((latest_height, saved_root)) = state
        .storage
        .state()
        .get_latest_state_root(&txn)
        .map_err(internal)?
    else {
        return Ok(Value::Null);
    };
    if let Some(height) = requested {
        if height != latest_height {
            return Err(RpcError::InvalidParams(format!(
                "account proofs are served only at the latest committed height 0x{latest_height:x}"
            )));
        }
    }
    let proof = state
        .storage
        .state()
        .prove_account(&txn, &address)
        .map_err(internal)?;
    if proof.state_root != saved_root {
        return Err(internal(
            "live account tree does not match the stored state root",
        ));
    }
    if !proof.verify() {
        return Err(internal("account proof did not verify against its root"));
    }
    Ok(json!({
        "height": quantity(latest_height),
        "stateRoot": to_hex(proof.state_root.as_ref()),
        "address": address.to_string(),
        "balance": quantity(proof.balance),
        "nonce": quantity(proof.nonce),
        "present": proof.present,
        "siblings": proof.siblings.iter().map(|hash| to_hex(hash.as_ref())).collect::<Vec<_>>(),
    }))
}

/// `kovanica_getLightSet()` — registered light nodes and the epoch beacon.
///
/// `rewardBps` is [`kovanica_staking::LIGHT_REWARD_BPS`] (20% of `block_reward`).
pub async fn handle_get_light_set(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let txn = state.storage.begin_read().map_err(internal)?;
    let height = match state.storage.state().load_staking_state(&txn) {
        Ok(staking) => staking.committed_leader_height,
        Err(_) => 0,
    };
    // Light-set epoch is derived from the committed leader HEIGHT, matching
    // execution's beacon indexing (`note_light_beacon` / `pay_light_escrow`
    // index the light set by `epoch_for_height(committed_height)`). It is a
    // deliberately distinct unit from the round-based committee epoch: the
    // light-set beacon must line up with the height at which execution wrote
    // it, not with the leader round of any seal. The arithmetic is the same
    // 8 h epoch length (2 400 heights); using the shared helper keeps the
    // divisor canonical.
    let epoch = kovanica_types::epoch_for_height(height);
    let Some(set) = state
        .storage
        .state()
        .load_light_set(&txn)
        .map_err(internal)?
    else {
        return Ok(json!({
            "rewardBps": kovanica_staking::LIGHT_REWARD_BPS,
            "epoch": quantity(epoch),
            "beacon": Value::Null,
            "nodes": [],
        }));
    };
    let beacon = set.beacon(epoch).map(|hash| to_hex(hash.as_ref()));
    let winners = set.winners(epoch);
    let nodes: Vec<Value> = set
        .nodes()
        .iter()
        .map(|node| {
            let witnessed = set
                .witnesses(epoch)
                .iter()
                .any(|witness| witness.address == node.address);
            json!({
                "address": node.address.to_string(),
                "stake": quantity(node.stake),
                "vrfPublicKey": to_hex(node.vrf_public_key.as_bytes()),
                "effectiveEpoch": quantity(node.effective_epoch),
                "exitEpoch": node.exit_epoch.map(quantity),
                "active": node.effective_epoch <= epoch
                    && node.exit_epoch.map(|end| epoch <= end).unwrap_or(true),
                "witnessed": witnessed,
                "selected": winners.contains(&node.address),
            })
        })
        .collect();
    Ok(json!({
        "rewardBps": kovanica_staking::LIGHT_REWARD_BPS,
        "epoch": quantity(epoch),
        "beacon": beacon,
        "nodes": nodes,
    }))
}

/// Serialise a committee's authorities into the member-row shape shared by
/// [`handle_get_committee`] and [`handle_get_committee_info`]. Kept in one
/// place so both methods stay byte-identical.
fn committee_members_json(committee: &kovanica_consensus::CommitteeInfo) -> Vec<Value> {
    committee
        .authorities()
        .iter()
        .map(|a| {
            json!({
                "index": a.index,
                "address": a.address.to_string(),
                "stake": quantity(a.stake),
                "publicKey": to_hex(a.public_key.as_bytes()),
                "network_address": a.network_address,
            })
        })
        .collect::<Vec<Value>>()
}

/// Dereference the committee from the RPC state's RwLock.
async fn committee_from_state(
    state: &RpcState,
) -> tokio::sync::RwLockReadGuard<'_, kovanica_consensus::CommitteeInfo> {
    state.committee.read().await
}

/// `kovanica_getCommittee(epoch?)` — current legacy committee snapshot.
///
/// Chains 1 and 2 have no consensus committee; this reflects the stored
/// staking/seal committee and must not be read as the block-producer set.
///
/// Returns a bare JSON array of member rows; the Android client parses the
/// no-param response directly as a `JSONArray`, so that shape is preserved.
/// Committee history is not retained by the node: when an optional `epoch`
/// parameter is supplied and does not match the live committee epoch this
/// returns an invalid-params error rather than silently answering with the
/// wrong epoch's committee.
pub async fn handle_get_committee(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let committee = committee_from_state(&state).await;
    let args = params_vec(&params);
    if let Some(requested) = args.first() {
        let requested = parse_u64(requested, "epoch")?;
        let current = committee.epoch();
        if requested != current {
            return Err(RpcError::InvalidParams(format!(
                "committee history is not retained; only the current epoch ({current}) is available"
            )));
        }
    }
    Ok(Value::Array(committee_members_json(&committee)))
}

/// `kovanica_getCommitteeInfo()` — current committee together with its epoch.
///
/// Object form of [`handle_get_committee`]: `{ epoch, members }`, where
/// `members` is exactly the same row array. A light client needs the epoch to
/// recompute `committee_seal_hash(epoch, members)` against a sealed leader
/// header's `committee_hash`.
pub async fn handle_get_committee_info(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let committee = committee_from_state(&state).await;
    Ok(json!({
        "epoch": quantity(committee.epoch()),
        "members": committee_members_json(&committee),
    }))
}

// ============================================================================
// Light Client (client-only / read-only) — P15 B-lane
// ============================================================================

/// Parse `kovanica_lightClientCheckpoint` parameters into `(height, hash)`.
///
/// Accepts:
/// - `null`, `[]`, `[null]`, `{}` -> `(None, None)` (latest committed checkpoint)
/// - `[height]` or bare scalar `height` -> `(Some(height), None)`
/// - `[hash]` or bare 32-byte hex `hash` -> `(None, Some(hash))`
/// - `[height, hash]` -> `(Some(height), Some(hash))` (with `null` allowed in either slot)
/// - `{ "height": ..., "hash": ... }` -> optional height and/or hash
fn parse_light_client_checkpoint_params(
    params: &Value,
) -> Result<(Option<u64>, Option<Hash>), RpcError> {
    if params.is_null() {
        return Ok((None, None));
    }
    if let Some(obj) = params.as_object() {
        let height = match obj.get("height") {
            None | Some(Value::Null) => None,
            Some(v) => Some(parse_u64(v, "height")?),
        };
        let hash = match obj.get("hash") {
            None | Some(Value::Null) => None,
            Some(v) => Some(parse_hash(v, "hash")?),
        };
        return Ok((height, hash));
    }
    let args = params_vec(params);
    if args.is_empty() {
        return Ok((None, None));
    }
    if args.len() == 1 {
        let first = &args[0];
        if first.is_null() {
            return Ok((None, None));
        }
        if let Some(obj) = first.as_object() {
            let height = match obj.get("height") {
                None | Some(Value::Null) => None,
                Some(v) => Some(parse_u64(v, "height")?),
            };
            let hash = match obj.get("hash") {
                None | Some(Value::Null) => None,
                Some(v) => Some(parse_hash(v, "hash")?),
            };
            return Ok((height, hash));
        }
        // Distinguish a 32-byte block/header hash string from a height quantity.
        if let Some(s) = first.as_str() {
            let raw = s.strip_prefix("0x").unwrap_or(s);
            if raw.len() == 64 {
                return Ok((None, Some(parse_hash(first, "hash")?)));
            }
        }
        return Ok((Some(parse_u64(first, "height")?), None));
    }
    if args.len() > 2 {
        return Err(RpcError::InvalidParams(
            "expected at most 2 parameters: [height?, hash?]".into(),
        ));
    }
    let height = match &args[0] {
        Value::Null => None,
        v => Some(parse_u64(v, "height")?),
    };
    let hash = match &args[1] {
        Value::Null => None,
        v => {
            let parsed = parse_hash(v, "hash")?;
            if parsed == Hash::zero() && height.is_some() {
                None
            } else {
                Some(parsed)
            }
        }
    };
    Ok((height, hash))
}

/// Find a committed [`LeaderHeader`] by leader block digest or header hash.
///
/// The lookup is the `leader_digest_to_height` index. A miss, including an
/// index row whose stored header does not carry this digest or hash, is
/// `None` (JSON `null` at the RPC boundary).
fn find_leader_header_by_hash(
    storage: &kovanica_storage::Storage,
    target: &Hash,
) -> Result<Option<LeaderHeader>, RpcError> {
    if *target == Hash::zero() {
        return Ok(None);
    }
    let txn = storage.begin_read().map_err(internal)?;
    let state_store = storage.state();
    let Some(height) = state_store
        .get_leader_height_by_digest(&txn, target)
        .map_err(internal)?
    else {
        return Ok(None);
    };
    let Some(hdr) = state_store
        .get_leader_header(&txn, height)
        .map_err(internal)?
    else {
        return Ok(None);
    };
    if hdr.leader_digest == *target || hdr.hash() == *target {
        Ok(Some(hdr))
    } else {
        Ok(None)
    }
}

/// Resolve the [`kovanica_types::Committee`] for `epoch` from persisted epoch
/// snapshots first, falling back to the live committee when its epoch matches.
async fn resolve_epoch_committee(
    state: &RpcState,
    epoch: u64,
) -> Result<Option<kovanica_types::Committee>, RpcError> {
    let snapshot = {
        let txn = state.storage.begin_read().map_err(internal)?;
        state
            .storage
            .state()
            .get_epoch_committee(&txn, epoch)
            .map_err(internal)?
    };
    if let Some(snapshot) = snapshot {
        let authorities = snapshot
            .into_iter()
            .map(|m| kovanica_types::Authority {
                index: m.index,
                public_key: m.public_key,
                vrf_public_key: m.vrf_public_key,
                address: Address::from_public_key(&m.public_key),
                stake: m.stake,
                network_address: String::new(),
            })
            .collect();
        return Ok(Some(kovanica_types::Committee::new(epoch, authorities)));
    }
    let live = committee_from_state(state).await;
    if live.epoch() == epoch {
        let authorities = live
            .authorities()
            .iter()
            .map(|a| kovanica_types::Authority {
                index: a.index,
                public_key: a.public_key,
                vrf_public_key: a.vrf_public_key,
                address: a.address,
                stake: a.stake,
                network_address: a.network_address.clone(),
            })
            .collect();
        return Ok(Some(kovanica_types::Committee::new(epoch, authorities)));
    }
    Ok(None)
}

/// Reconstruct a [`ColouringCertificate`] for `header` from the local DAG store
/// so [`verify_colouring`] can re-verify MysticGhost blue and non-blue roots.
fn build_colouring_certificate(
    state: &RpcState,
    header: &LeaderHeader,
) -> Option<ColouringCertificate> {
    use std::collections::{HashSet, VecDeque};

    let mut prior_committed = HashSet::new();
    if header.parent_leader_digest != Hash::zero() {
        let mut queue = VecDeque::from([header.parent_leader_digest]);
        while let Some(digest) = queue.pop_front() {
            if !prior_committed.insert(digest) {
                continue;
            }
            if let Ok(block) = state.consensus_store.get_block(&digest) {
                for parent in &block.parents {
                    if !prior_committed.contains(&parent.digest) {
                        queue.push_back(parent.digest);
                    }
                }
            }
        }
    }

    let mut visited = HashSet::new();
    let mut blocks = Vec::new();
    let mut previous_tips = Vec::new();
    let mut tip_set = HashSet::new();
    let mut queue = VecDeque::from([header.leader_digest]);

    while let Some(digest) = queue.pop_front() {
        if !visited.insert(digest) {
            continue;
        }
        let block = state.consensus_store.get_block(&digest).ok()?;
        let mut parent_digests = Vec::with_capacity(block.parents.len());
        for parent in &block.parents {
            parent_digests.push(parent.digest);
            if prior_committed.contains(&parent.digest) {
                if tip_set.insert(parent.digest) {
                    previous_tips.push(parent.digest);
                }
            } else if !visited.contains(&parent.digest) {
                queue.push_back(parent.digest);
            }
        }
        blocks.push(ColourBlock {
            digest: block.digest,
            round: block.round,
            parents: parent_digests,
        });
    }

    Some(ColouringCertificate {
        blocks,
        previous_tips,
        leader: header.leader_digest,
    })
}

/// Read-only light-client checkpoint endpoint (`kovanica_lightClientCheckpoint`).
///
/// Accepts committed height or block/header hash (or empty/`null` for latest),
/// looks up the committed leader header, commit seals, consensus votes, and
/// state root from storage, populates [`LightClientCheckpoint`] and
/// [`WaveCommitCertificate`], and sets `verified` using [`WaveCommitCertificate::verify_quorum`]
/// and [`verify_colouring`] (or linearizer root validation) against the epoch
/// committee. Returns `null` when the requested point is not yet committed or
/// not found.
pub async fn handle_light_client_checkpoint(
    params: Value,
    state: RpcState,
) -> Result<Value, RpcError> {
    let (requested_height, requested_hash) = parse_light_client_checkpoint_params(&params)?;
    let txn = state.storage.begin_read().map_err(internal)?;
    let state_store = state.storage.state();

    let header = match (requested_height, requested_hash) {
        (Some(height), maybe_hash) => {
            let Some(hdr) = state_store
                .get_leader_header(&txn, height)
                .map_err(internal)?
            else {
                return Ok(Value::Null);
            };
            if let Some(hash) = maybe_hash {
                if hdr.leader_digest != hash && hdr.hash() != hash {
                    return Err(RpcError::InvalidParams(format!(
                        "leader at height 0x{height:x} has digest {}, not {}",
                        to_hex(hdr.leader_digest.as_ref()),
                        to_hex(hash.as_ref())
                    )));
                }
            }
            hdr
        }
        (None, Some(hash)) => {
            let Some(hdr) = find_leader_header_by_hash(&state.storage, &hash)? else {
                return Ok(Value::Null);
            };
            hdr
        }
        (None, None) => {
            let Some(hdr) = state_store
                .get_latest_leader_header(&txn)
                .map_err(internal)?
            else {
                return Ok(Value::Null);
            };
            hdr
        }
    };

    let height = header.committed_height;
    let leader_round = header.leader_round;
    let leader_hash = header.leader_digest;
    let state_root = if header.state_root != Hash::zero() {
        header.state_root
    } else {
        state_store
            .get_state_root(&txn, height)
            .map_err(internal)?
            .unwrap_or(Hash::zero())
    };

    let seals = state_store.seals_for(&txn, height).map_err(internal)?;
    let votes = state
        .storage
        .consensus()
        .get_votes_for_round(&txn, leader_round)
        .map_err(internal)?;
    drop(txn);

    let mut signatures = std::collections::BTreeMap::new();
    for vote in &votes {
        if vote.leader_hash == leader_hash {
            signatures.insert(vote.voter, vote.signature);
        }
    }
    for seal in &seals {
        signatures
            .entry(seal.authority_index)
            .or_insert(seal.signature);
    }

    let committee = resolve_epoch_committee(&state, header.epoch).await?;
    let computed_committee_hash = committee.as_ref().map(|c| {
        let members: Vec<kovanica_types::SealCommitteeMember> = c
            .authorities
            .iter()
            .map(|a| (a.index, a.public_key, a.stake))
            .collect();
        kovanica_types::committee_seal_hash(c.epoch, &members)
    });
    let committee_hash = if header.committee_hash != Hash::zero() {
        header.committee_hash
    } else {
        computed_committee_hash.unwrap_or(Hash::zero())
    };

    let wave = WaveCommitCertificate::new(
        leader_hash,
        leader_round,
        height,
        signatures,
        committee_hash,
    );

    let quorum_ok = committee.as_ref().is_some_and(|c| wave.verify_quorum(c));
    let colouring_ok = if header.mysticghost {
        build_colouring_certificate(&state, &header)
            .is_some_and(|cert| verify_colouring(&header, &cert).is_ok())
    } else {
        header.colouring_roots_match_flag()
    };
    let verified = quorum_ok && colouring_ok;

    let mut checkpoint = LightClientCheckpoint::new(
        height,
        leader_hash,
        state_root,
        committee_hash,
        wave,
        header.timestamp,
    );
    checkpoint.header = Some(header.clone());
    checkpoint.seals = seals;

    Ok(json!({
        "checkpoint": checkpoint,
        "verified": verified,
        "height": quantity(height),
        "hash": to_hex(leader_hash.as_ref()),
        "headerHash": to_hex(header.hash().as_ref()),
        "leaderRound": quantity(leader_round),
        "stateRoot": to_hex(state_root.as_ref()),
        "txMerkleRoot": to_hex(header.tx_merkle_root.as_ref()),
        "executedTxRoot": to_hex(header.executed_tx_root.as_ref()),
        "committeeHash": to_hex(committee_hash.as_ref()),
        "note": "read-only / client-only; no consensus change",
    }))
}

// ============================================================================
// Sync / catch-up status (read-only)
// ============================================================================

/// One connected peer as reported by `kovanica_syncStatus`.
///
/// Carries only non-sensitive transport metadata: the libp2p peer id, a last
/// known network address when one was learned, and the last DAG tip round the
/// peer advertised. No validator key or signing material is ever included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPeerStatus {
    /// libp2p peer id (transport identity, not the validator key).
    pub peer_id: String,
    /// Last DAG tip round the peer reported, if it has answered a probe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_tip_round: Option<u64>,
}

/// Point-in-time sync / catch-up status of the node, returned by
/// `kovanica_syncStatus`.
///
/// All counters are plain JSON integers (this is an operator status surface,
/// like `/health`, not an Ethereum-compatible quantity endpoint). `None` means
/// "not known right now": the local DAG tip is `None` only when storage could
/// not be read, and `catch_up_target`/`behind_by` are `None` while the node is
/// not actively catching up.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    /// Local DAG tip round (`max_dag_round`); `None` if storage cannot be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_tip_round: Option<u64>,
    /// Latest committed leader height, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub committed_height: Option<u64>,
    /// Local committed height (alias for committed_height for clarity).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_height: Option<u64>,
    /// Whether the node is actively pulling a peer's rounds (a catch-up session
    /// is in the `CatchingUp` phase; probing counts as not catching up).
    pub catching_up: bool,
    /// Highest peer-advertised tip round being chased, when catching up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catch_up_target: Option<u64>,
    /// How many rounds behind the catch-up target the local tip is, when both
    /// are known and the node is catching up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behind_by: Option<u64>,
    /// Number of connected peers (equals `peers.len()`).
    pub peer_count: usize,
    /// Connected peers, bounded by the node's `max_peers`.
    pub peers: Vec<SyncPeerStatus>,
    /// `<chain_id>-<first 16 hex chars of the genesis digest>`. The same
    /// string the node logs at startup (`network identity: peers must share
    /// this tag`). `None` only when the process has no sync-status source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_tag: Option<String>,
}

/// Callable the node installs into [`RpcState`] to produce a fresh
/// [`SyncStatus`] from its live catch-up tracker, DAG store and peer set.
///
/// A closure (rather than a concrete shared type) keeps `kovanica-rpc`
/// independent of the node binary and the network crate while still reading
/// live state at call time. `None` disables `kovanica_syncStatus` beyond a bare
/// peer count (tests, RPC-only setups).
pub type SyncStatusSource = Arc<dyn Fn() -> SyncStatus + Send + Sync>;

/// `kovanica_syncStatus()` — read-only sync / catch-up and peer status.
///
/// Reports the local DAG tip, the committed height, whether the node is
/// catching up (and how far behind), the connected peers with their last
/// reported tip rounds, and this process's `networkTag`. No parameters; needs
/// no auth token (read-only).
pub async fn handle_sync_status(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let status = match &state.sync_status {
        Some(source) => source(),
        // Without an installed source still report the shared peer count so the
        // method never fails outright.
        None => SyncStatus {
            peer_count: state.peer_count.load(Ordering::Relaxed),
            ..SyncStatus::default()
        },
    };
    serde_json::to_value(&status).map_err(internal)
}

/// Generate a PoW mining work template for Chain 2.
pub async fn handle_get_work(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let chain_id = state.mempool.signing_context().chain_id;
    if !kovanica_types::signing::chain_id::is_hybrid(chain_id) {
        return Err(RpcError::InvalidRequest(format!(
            "kovanica_getWork is only available on hybrid PoW networks; node is running on chain_id {chain_id}"
        )));
    }
    let (author, payout_addr): (u16, kovanica_types::Address) = match params {
        Value::Object(ref map) => {
            let auth = map
                .get("author")
                .and_then(|v| v.as_u64())
                .map(|a| a as u16)
                .unwrap_or(0);
            let addr_val = map.get("address").or_else(|| map.get("payout_address"));
            let addr = if let Some(addr_str) = addr_val.and_then(|v| v.as_str()) {
                kovanica_types::Address::parse_for_chain(addr_str, chain_id)
                    .map_err(|e| RpcError::InvalidParams(format!("invalid payout address: {e}")))?
            } else {
                return Err(RpcError::InvalidParams(
                    "missing required 'address' or 'payout_address' parameter in getWork".into(),
                ));
            };
            (auth, addr)
        }
        Value::Array(ref arr) if !arr.is_empty() => {
            if let Some(addr_str) = arr[0].as_str() {
                let addr = kovanica_types::Address::parse_for_chain(addr_str, chain_id)
                    .map_err(|e| RpcError::InvalidParams(format!("invalid payout address: {e}")))?;
                let auth = arr
                    .get(1)
                    .and_then(|v| v.as_u64())
                    .map(|a| a as u16)
                    .unwrap_or(0);
                (auth, addr)
            } else {
                return Err(RpcError::InvalidParams(
                    "first parameter of getWork must be a valid address string".into(),
                ));
            }
        }
        Value::String(ref addr_str) => {
            let addr = kovanica_types::Address::parse_for_chain(addr_str, chain_id)
                .map_err(|e| RpcError::InvalidParams(format!("invalid payout address: {e}")))?;
            (0, addr)
        }
        _ => {
            return Err(RpcError::InvalidParams(
                "missing required payout address parameter in getWork".into(),
            ));
        }
    };

    let parent_hashes = kovanica_consensus::select_parents_from_tips(
        &state.consensus_store,
        kovanica_params::GHOSTDAG_K as usize,
    );
    let parent_refs: Vec<kovanica_types::BlockReference> = parent_hashes
        .iter()
        .map(|h| {
            if let Ok(b) = state.consensus_store.get_block(h) {
                b.reference()
            } else {
                kovanica_types::BlockReference {
                    author: 0,
                    round: 0,
                    digest: *h,
                }
            }
        })
        .collect();

    let max_parent_round = parent_refs.iter().map(|p| p.round).max().unwrap_or(0);
    let round = max_parent_round + 1;

    let timestamps = kovanica_consensus::extract_ancestor_timestamps(
        &state.consensus_store,
        &parent_hashes,
        chain_id,
        kovanica_params::DAA_WINDOW_BLOCKS as usize,
    )
    .map_err(|e| RpcError::ExecutionError(format!("ancestor timestamp extraction failed: {e}")))?;

    let daa_config = kovanica_consensus::DaaConfig::for_chain(chain_id);
    let target_bits = kovanica_consensus::try_required_target_bits(
        &state.consensus_store,
        &parent_refs,
        chain_id,
        &daa_config,
    )
    .map_err(|e| RpcError::ExecutionError(format!("DAA target derivation failed: {e}")))?;

    let txs = state.mempool.peek_next_transactions(128);
    let merkle_root = kovanica_types::StatementBlock::compute_merkle_root(&txs);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let min_timestamp = timestamps.last().copied().unwrap_or(0) + 1;
    let timestamp = now_ms.max(min_timestamp);

    let target_bytes = kovanica_types::compact_to_target(target_bits);

    let template_header = kovanica_types::BlockHeader::new_with_payout(
        chain_id,
        round,
        author,
        parent_refs,
        merkle_root,
        timestamp,
        target_bits,
        0,
        payout_addr,
    );
    let preimage = template_header.preimage();

    Ok(serde_json::json!({
        "chain_id": chain_id,
        "round": round,
        "author": author,
        "payout_address": payout_addr.to_string(),
        "parents": parent_hashes.iter().map(|h| format!("0x{}", hex::encode(h.0))).collect::<Vec<_>>(),
        "parent_refs": template_header.parents,
        "merkle_root": format!("0x{}", hex::encode(merkle_root.0)),
        "timestamp": timestamp,
        "target_bits": format!("0x{:08x}", target_bits),
        "target": format!("0x{}", hex::encode(target_bytes)),
        "preimage": format!("0x{}", hex::encode(preimage)),
        "transactions_count": txs.len(),
        "header": template_header
    }))
}

/// Submit a solved PoW block header to the network.
pub async fn handle_submit_work(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let chain_id = state.mempool.signing_context().chain_id;
    if !kovanica_types::signing::chain_id::is_hybrid(chain_id) {
        return Err(RpcError::InvalidRequest(format!(
            "kovanica_submitWork is only available on hybrid PoW networks; node is running on chain_id {chain_id}"
        )));
    }

    let header: kovanica_types::BlockHeader = match params {
        Value::Object(ref map) => {
            if let Some(h) = map.get("header") {
                serde_json::from_value(h.clone())
                    .map_err(|e| RpcError::InvalidParams(format!("invalid header: {e}")))?
            } else {
                serde_json::from_value(params.clone())
                    .map_err(|e| RpcError::InvalidParams(format!("invalid header: {e}")))?
            }
        }
        Value::String(ref hex_str) => {
            let hex_clean = hex_str.trim_start_matches("0x");
            let bytes = hex::decode(hex_clean)
                .map_err(|e| RpcError::InvalidParams(format!("invalid hex string: {e}")))?;
            bincode_deserialize_bounded(&bytes)
                .map_err(|e| RpcError::InvalidParams(format!("deserialize header failed: {e}")))?
        }
        Value::Array(ref arr) if !arr.is_empty() => {
            if let Some(first_str) = arr[0].as_str() {
                let hex_clean = first_str.trim_start_matches("0x");
                let bytes = hex::decode(hex_clean)
                    .map_err(|e| RpcError::InvalidParams(format!("invalid hex string: {e}")))?;
                bincode_deserialize_bounded(&bytes).map_err(|e| {
                    RpcError::InvalidParams(format!("deserialize header failed: {e}"))
                })?
            } else {
                serde_json::from_value(arr[0].clone())
                    .map_err(|e| RpcError::InvalidParams(format!("invalid header: {e}")))?
            }
        }
        _ => {
            return Err(RpcError::InvalidParams(
                "expected header object or hex string".into(),
            ))
        }
    };

    if header.chain_id != chain_id {
        return Err(RpcError::InvalidParams(format!(
            "chain_id mismatch: header {} != node {}",
            header.chain_id, chain_id
        )));
    }

    if kovanica_types::signing::chain_id::is_hybrid(chain_id) && header.payout.is_none() {
        return Err(RpcError::InvalidParams(
            "hybrid PoW block header missing payout address".into(),
        ));
    }

    let block = header.to_statement_block(Vec::new());
    let digest = block.digest;
    let pow_hash = header.pow_hash.unwrap_or_default();

    if let Some(ref submission_tx) = state.block_submission {
        let (respond_to, resp_rx) = tokio::sync::oneshot::channel();
        let submission = crate::LocalBlockSubmission {
            block: block.clone(),
            respond_to,
        };
        match submission_tx.try_send(submission) {
            Ok(()) => match resp_rx.await {
                Ok(Ok(_outcome)) => {
                    // Block successfully admitted or buffered as an orphan in consensus pipeline
                }
                Ok(Err(err)) => {
                    return Err(RpcError::ExecutionError(err.to_string()));
                }
                Err(_) => {
                    return Err(RpcError::InternalError(
                        "node admission channel closed during processing".into(),
                    ));
                }
            },
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                return Err(RpcError::InternalError(
                    "local block admission queue is full".into(),
                ));
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err(RpcError::InternalError("node is shutting down".into()));
            }
        }
    } else {
        // Fallback for isolated RPC tests without a running node event loop:
        // Cheap check 1: Timestamp future drift check against local clock
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if header.timestamp > now_ms.saturating_add(kovanica_params::MAX_FUTURE_TIMESTAMP_DRIFT_MS)
        {
            return Err(RpcError::InvalidParams(format!(
                "header timestamp {} ms exceeds maximum future drift (local clock {} ms + {} ms)",
                header.timestamp,
                now_ms,
                kovanica_params::MAX_FUTURE_TIMESTAMP_DRIFT_MS
            )));
        }

        // Cheap check 2: Structural parent validation BEFORE expensive PoW hashing
        if header.parents.len() > kovanica_params::GHOSTDAG_K as usize {
            return Err(RpcError::InvalidParams(format!(
                "too many parents: {} (max {})",
                header.parents.len(),
                kovanica_params::GHOSTDAG_K
            )));
        }
        let mut parent_set = std::collections::HashSet::new();
        for p in &header.parents {
            if !parent_set.insert(p.digest) {
                return Err(RpcError::InvalidParams("duplicate parent reference".into()));
            }
            if p.round >= header.round {
                return Err(RpcError::InvalidParams(format!(
                    "parent round {} is not before header round {}",
                    p.round, header.round
                )));
            }
            if header.round - p.round > kovanica_types::MAX_PARENT_ROUND_GAP {
                return Err(RpcError::InvalidParams(format!(
                    "parent round {} is too far behind header round {}",
                    p.round, header.round
                )));
            }
        }

        // Expensive check: Verify PoW with clock
        header
            .verify_pow_with_clock(Some(now_ms))
            .map_err(|e| RpcError::ExecutionError(format!("PoW verification failed: {e}")))?;

        // Missing parent check and parent metadata validation
        if header.round > 0 {
            for p in &header.parents {
                let parent_blk = state.consensus_store.get_block(&p.digest).map_err(|_| {
                    RpcError::InvalidParams(format!("parent block {} not found", p.digest))
                })?;
                if parent_blk.author != p.author || parent_blk.round != p.round {
                    return Err(RpcError::InvalidParams(format!(
                        "parent reference metadata mismatch for {}",
                        p.digest
                    )));
                }
                if let Ok(parent_hdr) = parent_blk.extract_pow_header(chain_id) {
                    if header.timestamp <= parent_hdr.timestamp {
                        return Err(RpcError::InvalidParams(format!(
                            "timestamp {} not strictly greater than parent timestamp {}",
                            header.timestamp, parent_hdr.timestamp
                        )));
                    }
                }
            }
        }

        // Enforce required DAA target from deterministic block-bound ancestry
        let daa_config = kovanica_consensus::DaaConfig::for_chain(chain_id);
        let required_bits = kovanica_consensus::try_required_target_bits(
            &state.consensus_store,
            &header.parents,
            chain_id,
            &daa_config,
        )
        .map_err(|e| RpcError::ExecutionError(format!("DAA target derivation failed: {e}")))?;
        if header.target_bits != required_bits {
            return Err(RpcError::ExecutionError(format!(
                "target bits 0x{:08x} does not match required DAA target 0x{:08x}",
                header.target_bits, required_bits
            )));
        }
        if !kovanica_types::check_pow_hash_meets_target(
            &header.pow_hash.unwrap_or_default(),
            required_bits,
        ) {
            return Err(RpcError::ExecutionError(
                "PoW hash does not meet required DAA target".into(),
            ));
        }

        state
            .consensus_store
            .put_block(&block)
            .map_err(|e| RpcError::InternalError(format!("store block failed: {e}")))?;

        if let Some(ref tx) = state.block_gossip {
            let _ = tx.send(block);
        }
    }

    Ok(serde_json::json!({
        "accepted": true,
        "digest": format!("0x{}", hex::encode(digest.0)),
        "pow_hash": format!("0x{}", hex::encode(pow_hash.0))
    }))
}

/// Query current PoW mining metrics and parameters.
pub async fn handle_get_mining_info(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let chain_id = state.mempool.signing_context().chain_id;
    if !kovanica_types::signing::chain_id::is_hybrid(chain_id) {
        return Err(RpcError::InvalidRequest(format!(
            "kovanica_getMiningInfo is only available on hybrid PoW networks; node is running on chain_id {chain_id}"
        )));
    }
    let parent_hashes = kovanica_consensus::select_parents_from_tips(
        &state.consensus_store,
        kovanica_params::GHOSTDAG_K as usize,
    );
    let parent_refs: Vec<kovanica_types::BlockReference> = parent_hashes
        .iter()
        .map(|h| {
            if let Ok(b) = state.consensus_store.get_block(h) {
                b.reference()
            } else {
                kovanica_types::BlockReference {
                    author: 0,
                    round: 0,
                    digest: *h,
                }
            }
        })
        .collect();

    let daa_config = kovanica_consensus::DaaConfig::for_chain(chain_id);
    let target_bits = kovanica_consensus::try_required_target_bits(
        &state.consensus_store,
        &parent_refs,
        chain_id,
        &daa_config,
    )
    .map_err(|e| RpcError::ExecutionError(format!("DAA target derivation failed: {e}")))?;

    let work = kovanica_consensus::calculate_work_from_target(target_bits);
    let target_sec = kovanica_params::TARGET_BLOCK_MS as u128 / 1000;
    let hashrate_estimate = if target_sec > 0 {
        work / target_sec
    } else {
        work
    };
    let target_bytes = kovanica_types::compact_to_target(target_bits);

    let (cumulative_fees_burned, cumulative_fees_to_miners) = {
        if let Ok(txn) = state.storage.begin_read() {
            state
                .storage
                .state()
                .load_fee_accounting_state(&txn)
                .ok()
                .flatten()
                .map(|s| (s.cumulative_fees_burned, s.cumulative_fees_to_miners))
                .unwrap_or((0, 0))
        } else {
            (0, 0)
        }
    };

    Ok(serde_json::json!({
        "chain_id": chain_id,
        "mining_enabled": state.mining_enabled,
        "mining_threads": state.mining_threads,
        "target_bits": format!("0x{:08x}", target_bits),
        "target": format!("0x{}", hex::encode(target_bytes)),
        "difficulty": work.to_string(),
        "target_block_time_ms": kovanica_params::TARGET_BLOCK_MS,
        "ghostdag_k": kovanica_params::GHOSTDAG_K,
        "network_hashrate_estimate": hashrate_estimate.min(u64::MAX as u128) as u64,
        "dag_tips_count": parent_hashes.len(),
        "cumulative_fees_burned": cumulative_fees_burned,
        "cumulative_fees_to_miners": cumulative_fees_to_miners,
    }))
}

/// Query current active DAG tips on the network.
pub async fn handle_get_dag_tips(_params: Value, state: RpcState) -> Result<Value, RpcError> {
    let chain_id = state.mempool.signing_context().chain_id;
    let max_round = state
        .consensus_store
        .max_dag_round()
        .ok()
        .flatten()
        .unwrap_or(0);
    let tips = kovanica_consensus::select_parents_from_tips(
        &state.consensus_store,
        kovanica_params::GHOSTDAG_K as usize,
    );

    Ok(serde_json::json!({
        "chain_id": chain_id,
        "tips": tips.iter().map(|h| format!("0x{}", hex::encode(h.0))).collect::<Vec<_>>(),
        "count": tips.len(),
        "max_round": max_round,
        "ghostdag_k": kovanica_params::GHOSTDAG_K
    }))
}

/// Request devnet tokens (airdrop).
///
/// Strictly forbidden on mainnet (chain_id 1) and public testnet (chain_id 2),
/// because direct database balance mutation outside consensus would diverge a
/// node's local state root from its peers (public testnet uses `kovanica-faucet`
/// which broadcasts signed transactions).
/// Allowed on devnet (chain_id 3) only.
pub async fn handle_request_airdrop(params: Value, state: RpcState) -> Result<Value, RpcError> {
    let chain_id = served_chain_id(&state);
    if chain_id == kovanica_types::signing::chain_id::MAINNET {
        return Err(RpcError::InvalidRequest(
            "kovanica_requestAirdrop is strictly forbidden on mainnet (chain 1)".into(),
        ));
    }
    if chain_id != kovanica_types::signing::chain_id::DEVNET {
        return Err(RpcError::InvalidRequest(format!(
            "kovanica_requestAirdrop is only allowed on devnet (chain 3); forbidden on chain {chain_id} (use kovanica-faucet for signed testnet payouts)"
        )));
    }

    let args = params_vec(&params);
    let addr_val = required(&args, 0, "address")?;
    let address = parse_address(addr_val, "address", chain_id)?;

    // Amount in atoms. Default: 10 KVNC (10_000_000_000 atoms).
    // Maximum single dispense: 100 KVNC (100_000_000_000 atoms).
    let amount = if let Some(amt_val) = args.get(1) {
        match amt_val {
            Value::Number(n) => n.as_u64().ok_or_else(|| {
                RpcError::InvalidParams("amount must be an integer (in atoms)".into())
            })?,
            Value::String(s) => {
                let s_clean = s.strip_prefix("0x").unwrap_or(s.as_str());
                s_clean
                    .parse::<u64>()
                    .or_else(|_| u64::from_str_radix(s_clean, 16))
                    .map_err(|e| RpcError::InvalidParams(format!("invalid amount string: {e}")))?
            }
            _ => {
                return Err(RpcError::InvalidParams(
                    "amount must be an integer (atoms) or decimal/hex string".into(),
                ))
            }
        }
    } else {
        10_000_000_000 // 10 KVNC default
    };

    if amount == 0 {
        return Err(RpcError::InvalidParams(
            "amount must be greater than zero".into(),
        ));
    }
    const MAX_AIRDROP_ATOMS: u64 = 100_000_000_000; // 100 KVNC
    let amount = amount.min(MAX_AIRDROP_ATOMS);

    let txn = state
        .storage
        .begin_write()
        .map_err(|e| RpcError::InternalError(format!("storage begin_write: {e}")))?;

    let new_balance = state
        .storage
        .state()
        .add_balance(&txn, &address, amount)
        .map_err(|e| RpcError::InternalError(format!("add_balance: {e}")))?;

    txn.commit()
        .map_err(|e| RpcError::InternalError(format!("storage commit: {e}")))?;

    tracing::info!(
        chain_id,
        to = %address,
        amount_atoms = amount,
        new_balance_atoms = new_balance,
        "kovanica_requestAirdrop credited account"
    );

    Ok(serde_json::json!({
        "success": true,
        "address": address.to_string(),
        "amount": amount,
        "amount_atoms": amount,
        "balance": new_balance,
        "balance_atoms": new_balance,
        "chain_id": chain_id,
        "message": format!("Dispensed {} KVNC", amount / 1_000_000_000)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kovanica_consensus::{AuthorityInfo, CommitteeInfo};
    use kovanica_dag::DagStore;
    use kovanica_mempool::{Mempool, MempoolConfig};
    use kovanica_staking::{StakingState, MIN_VALIDATOR_STAKE};
    use kovanica_storage::Storage;
    use kovanica_types::crypto::PublicKey;
    use kovanica_types::signing::chain_id::{DEVNET, MAINNET, TESTNET};
    use std::sync::Arc;
    use tokio::sync::RwLock;

    fn hex32(byte: u8) -> String {
        format!("0x{}", hex::encode([byte; 32]))
    }

    /// Canonical (base32) address string. Every chain accepts this form.
    fn addr32(byte: u8) -> String {
        Address([byte; 32]).to_string()
    }

    fn test_state(storage: Arc<Storage>) -> RpcState {
        let authority = AuthorityInfo {
            index: 0,
            stake: MIN_VALIDATOR_STAKE,
            public_key: PublicKey([7u8; 32]),
            vrf_public_key: None,
            address: Address([9u8; 32]),
            network_address: "127.0.0.1:9000".to_string(),
        };
        RpcState {
            health: crate::NodeHealth::new(),
            consensus_store: Arc::new(DagStore::from_storage(storage.clone())),
            mempool: Arc::new(Mempool::new(
                MempoolConfig::default(),
                storage.clone(),
                kovanica_types::SigningContext::new(kovanica_types::signing::chain_id::DEVNET),
            )),
            storage,
            staking: Arc::new(RwLock::new(StakingState::new())),
            committee: Arc::new(RwLock::new(
                CommitteeInfo::try_new(0, vec![authority]).expect("test committee is valid"),
            )),
            peer_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            events: crate::EventBus::new(),
            rate_limiter: Arc::new(crate::RateLimiterState::new(
                crate::RateLimitConfig::default(),
            )),
            auth_config: Arc::new(crate::AuthConfig::default()),
            tx_gossip: None,
            sync_status: None,
            block_gossip: None,
            block_submission: None,
            mining_enabled: false,
            mining_threads: 0,
            bootstrap_addresses: Vec::new(),
        }
    }

    fn open_storage() -> (tempfile::TempDir, Arc<Storage>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(Storage::new(dir.path().join("state.db")).expect("storage"));
        (dir, storage)
    }

    #[test]
    fn parses_hash_and_address_hex() {
        let value = Value::String(hex32(0xab));
        assert_eq!(parse_hash(&value, "hash").unwrap(), Hash([0xab; 32]));
        assert_eq!(
            parse_address(&value, "address", DEVNET).unwrap(),
            Address([0xab; 32])
        );

        assert!(parse_hash(&Value::String("0x1234".into()), "hash").is_err());
        assert!(parse_hash(&Value::String("not-hex".into()), "hash").is_err());
    }

    #[tokio::test]
    async fn request_airdrop_rejects_mainnet_and_credits_testnet() {
        let (_dir, storage) = open_storage();

        // 1. Mainnet state: must reject request_airdrop
        let mut mainnet_state = test_state(storage.clone());
        mainnet_state.mempool = Arc::new(Mempool::new(
            MempoolConfig::default(),
            storage.clone(),
            kovanica_types::SigningContext::new(MAINNET),
        ));
        let recipient = addr32(0x42);
        let params = json!([recipient]);
        let err = handle_request_airdrop(params.clone(), mainnet_state)
            .await
            .expect_err("mainnet must reject request_airdrop");
        match err {
            RpcError::InvalidRequest(msg) => {
                assert!(msg.contains("strictly forbidden on mainnet"));
            }
            other => panic!("unexpected error type: {other:?}"),
        }

        // 1b. Public testnet (chain 2) state: must also reject direct DB request_airdrop
        let mut public_testnet_state = test_state(storage.clone());
        public_testnet_state.mempool = Arc::new(Mempool::new(
            MempoolConfig::default(),
            storage.clone(),
            kovanica_types::SigningContext::new(TESTNET),
        ));
        let err_testnet = handle_request_airdrop(params.clone(), public_testnet_state)
            .await
            .expect_err("public testnet (chain 2) must reject direct DB request_airdrop");
        match err_testnet {
            RpcError::InvalidRequest(msg) => {
                assert!(msg.contains("only allowed on devnet"));
            }
            other => panic!("unexpected error type: {other:?}"),
        }

        // 2. Devnet state: credits balance
        let testnet_state = test_state(storage.clone());
        let res = handle_request_airdrop(params, testnet_state.clone())
            .await
            .expect("devnet must accept request_airdrop");
        assert_eq!(res["success"], true);
        assert_eq!(res["amount"], 10_000_000_000u64); // 10 KVNC default
        assert_eq!(res["balance"], 10_000_000_000u64);

        // Check via getBalance
        let balance_res = handle_get_balance(json!([recipient]), testnet_state.clone())
            .await
            .expect("get_balance succeeds");
        assert_eq!(balance_res, quantity(10_000_000_000u64));

        // Custom amount airdrop
        let custom_params = json!([recipient, 5_000_000_000u64]);
        let res2 = handle_request_airdrop(custom_params, testnet_state.clone())
            .await
            .expect("custom amount accepted");
        assert_eq!(res2["amount"], 5_000_000_000u64);
        assert_eq!(res2["balance"], 15_000_000_000u64);

        let balance_res2 = handle_get_balance(json!([recipient]), testnet_state.clone())
            .await
            .expect("get_balance succeeds");
        assert_eq!(balance_res2, quantity(15_000_000_000u64));
    }

    #[tokio::test]
    async fn airdrop_funded_account_can_immediately_transact_and_execute() {
        use kovanica_consensus::CommittedSubDag;
        use kovanica_types::crypto::Signature;

        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());

        // 1. Fresh keypair / address
        let (sk, pk) = kovanica_crypto::generate_keypair();
        let sender = Address::from_public_key(&pk);
        let recipient = Address([0x55; 32]);

        // Initially 0 balance
        let initial_balance = handle_get_balance(json!([sender.to_string()]), state.clone())
            .await
            .expect("get balance succeeds");
        assert_eq!(initial_balance, quantity(0));

        // 2. Request airdrop of 10 KVNC
        let airdrop_res = handle_request_airdrop(
            json!([sender.to_string(), 10_000_000_000u64]),
            state.clone(),
        )
        .await
        .expect("airdrop succeeds");
        assert_eq!(airdrop_res["success"], true);
        assert_eq!(airdrop_res["balance"], 10_000_000_000u64);

        // 3. Construct and sign a transfer transaction
        let send_amount = 2_000_000_000u64; // 2 KVNC
        let fee = 10_000u64;
        let mut tx = Transaction {
            sender,
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: recipient,
                amount: send_amount,
            },
            fee,
            signature: Signature([0; 64]),
            hash: Hash::zero(),
        };
        let signing_hash = tx.signing_hash(&state.mempool.signing_context());
        tx.signature = kovanica_crypto::sign(&sk, signing_hash.as_ref());
        tx.hash = signing_hash;

        // 4. Send raw transaction via RPC
        let raw_hex = format!("0x{}", hex::encode(bincode::serialize(&tx).unwrap()));
        let send_res = handle_send_raw_transaction(json!([raw_hex]), state.clone())
            .await
            .expect("send_raw_transaction accepted into mempool");
        assert_eq!(send_res, json!(format!("0x{}", hex::encode(tx.hash.0))));

        // 5. Verify transaction is in mempool
        assert!(state.mempool.contains(&tx.hash));
        let pulled = state.mempool.get_next_transactions(10);
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].hash, tx.hash);

        // 6. Before execution: status pending, no receipt
        let hash_param = json!([format!("0x{}", hex::encode(tx.hash.0))]);
        let pending_tx = handle_get_transaction_by_hash(hash_param.clone(), state.clone())
            .await
            .unwrap();
        assert_eq!(pending_tx["status"], json!("pending"));
        let receipt_pre = handle_get_transaction_receipt(hash_param.clone(), state.clone())
            .await
            .unwrap();
        assert_eq!(receipt_pre, Value::Null);

        // 7. Execute the transaction inside a committed block
        let block = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: vec![tx.clone()],
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], &[tx.clone()]),
            merkle_root: StatementBlock::compute_merkle_root(&[tx.clone()]),
        };
        {
            let txn = storage.begin_write().unwrap();
            storage
                .blocks()
                .put_block(&txn, &block, &block.transactions)
                .unwrap();
            txn.commit().unwrap();
        }

        let mut ctx = kovanica_execution::ExecutionContext::new();
        ctx.staking
            .join_validator(
                Address([9u8; 32]),
                MIN_VALIDATOR_STAKE,
                0,
                Some(Address([8u8; 32])),
                None,
                None,
            )
            .expect("join validator");
        let leader = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: Vec::new(),
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], &[]),
            merkle_root: Default::default(),
        };
        let subdag = CommittedSubDag {
            leader,
            blocks: vec![block.clone()],
            leader_round: 1,
            leader_author: 0,
            non_blue: Vec::new(),
        };
        let executed = ctx
            .execute_committed_subdag(&subdag, &storage)
            .expect("execute committed subdag");
        assert_eq!(executed.receipts.len(), 1);
        assert!(executed.receipts[0].success);

        // 8. Verify receipt via RPC
        let receipt_post = handle_get_transaction_receipt(hash_param.clone(), state.clone())
            .await
            .unwrap();
        assert_ne!(receipt_post, Value::Null);
        assert_eq!(receipt_post["status"], json!("0x1"));
        assert_eq!(receipt_post["success"], json!(true));
        assert_eq!(
            receipt_post["transactionHash"],
            json!(format!("0x{}", hex::encode(tx.hash.0)))
        );

        let confirmed_tx = handle_get_transaction_by_hash(hash_param.clone(), state.clone())
            .await
            .unwrap();
        assert_eq!(confirmed_tx["sender"], json!(sender.to_string()));
        assert_eq!(confirmed_tx["kind"]["type"], json!("transfer"));
        assert_eq!(confirmed_tx["kind"]["to"], json!(recipient.to_string()));
        assert_ne!(confirmed_tx["blockHash"], Value::Null);
        assert_eq!(confirmed_tx["blockNumber"], quantity(1));

        // 9. Verify balances and sender nonce
        let sender_bal = handle_get_balance(json!([sender.to_string()]), state.clone())
            .await
            .unwrap();
        assert_eq!(sender_bal, quantity(10_000_000_000u64 - send_amount - fee));

        let recipient_bal = handle_get_balance(json!([recipient.to_string()]), state.clone())
            .await
            .unwrap();
        assert_eq!(recipient_bal, quantity(send_amount));

        let sender_nonce = handle_get_nonce(json!([sender.to_string()]), state.clone())
            .await
            .unwrap();
        assert_eq!(sender_nonce, quantity(1));
    }

    #[test]
    fn parses_canonical_and_hex_addresses() {
        let address = Address([0x2a; 32]);
        assert_eq!(address.to_string(), address.encode());
        assert_eq!(address.to_string().len(), 64);
        for chain in [MAINNET, TESTNET, DEVNET] {
            assert_eq!(
                parse_address(&json!(address.to_string()), "address", chain).unwrap(),
                address
            );
        }
        // Legacy hex: devnet. Refused on mainnet and testnet.
        for legacy in [hex32(0x2a), address.encode_legacy_hex()] {
            assert_eq!(
                parse_address(&json!(legacy), "address", DEVNET).unwrap(),
                address,
                "{legacy} on the devnet"
            );
            for chain in [MAINNET, TESTNET] {
                let err = parse_address(&json!(legacy), "address", chain).unwrap_err();
                assert!(format!("{err:?}").contains("legacy"), "{err:?}");
            }
        }

        // Correct affixes but a wrong checksum must be rejected.
        let mut bad = address.encode();
        bad.replace_range(10..11, if &bad[10..11] == "q" { "p" } else { "q" });
        assert!(parse_address(&json!(bad), "address", MAINNET).is_err());
        let bad_legacy = json!(format!("kvnc{}dag", "00".repeat(36)));
        assert!(parse_address(&bad_legacy, "address", DEVNET).is_err());
    }

    #[test]
    fn parses_quantities_in_decimal_and_hex() {
        assert_eq!(parse_u64(&json!(42), "n").unwrap(), 42);
        assert_eq!(parse_u64(&json!("0x2a"), "n").unwrap(), 42);
        assert!(parse_u64(&json!("nope"), "n").is_err());
        assert_eq!(quantity(0u64), json!("0x0"));
        assert_eq!(quantity(255u64), json!("0xff"));
    }

    #[test]
    fn parses_storage_key_as_slot_or_hash() {
        let mut expected = [0u8; 32];
        expected[31] = 5;
        assert_eq!(parse_storage_key(&json!(5), "key").unwrap(), expected);
        assert_eq!(
            parse_storage_key(&Value::String(hex32(0x01)), "key").unwrap(),
            [0x01u8; 32]
        );
    }

    #[test]
    fn normalises_params_forms() {
        assert_eq!(params_vec(&json!([1, 2])).len(), 2);
        assert_eq!(params_vec(&json!("x")), vec![json!("x")]);
        assert!(params_vec(&Value::Null).is_empty());
    }

    #[test]
    fn get_logs_filter_helpers_parse_and_match() {
        use kovanica_common::events;

        // Block references: tags and quantities.
        assert_eq!(parse_block_ref(&json!("latest"), 7, "b").unwrap(), 7);
        assert_eq!(parse_block_ref(&json!("earliest"), 7, "b").unwrap(), 0);
        assert_eq!(parse_block_ref(&json!("pending"), 7, "b").unwrap(), 7);
        assert_eq!(parse_block_ref(&json!("safe"), 7, "b").unwrap(), 7);
        assert_eq!(parse_block_ref(&json!("finalized"), 7, "b").unwrap(), 7);
        assert_eq!(parse_block_ref(&json!("0x2a"), 0, "b").unwrap(), 42);
        assert_eq!(parse_block_ref(&json!(42), 0, "b").unwrap(), 42);
        assert!(parse_block_ref(&json!("nope"), 0, "b").is_err());

        // Block target for getBlockByNumber: only latest, earliest, or quantity/integer
        assert_eq!(
            parse_block_target(&json!("latest"), "b").unwrap(),
            BlockTarget::Latest
        );
        assert_eq!(
            parse_block_target(&json!("earliest"), "b").unwrap(),
            BlockTarget::Earliest
        );
        assert_eq!(
            parse_block_target(&json!("0x2a"), "b").unwrap(),
            BlockTarget::Height(42)
        );
        assert_eq!(
            parse_block_target(&json!(42), "b").unwrap(),
            BlockTarget::Height(42)
        );
        assert!(parse_block_target(&json!("pending"), "b").is_err());
        assert!(parse_block_target(&json!("finalized"), "b").is_err());
        assert!(parse_block_target(&json!("nope"), "b").is_err());

        // Address filter: single, list, absent, invalid.
        assert!(parse_address_filter(None, DEVNET).unwrap().is_none());
        assert_eq!(
            parse_address_filter(Some(&json!(hex32(0x11))), DEVNET)
                .unwrap()
                .unwrap(),
            vec![Address([0x11; 32])]
        );
        assert_eq!(
            parse_address_filter(Some(&json!([hex32(0x11), hex32(0x22)])), DEVNET)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        assert!(parse_address_filter(Some(&json!(5)), DEVNET).is_err());

        // Topic matching: empty/None wildcard, exact, and out-of-range position.
        assert!(topics_match(&[], events::TOKEN_TRANSFER));
        assert!(topics_match(&[None], events::TOKEN_TRANSFER));
        assert!(topics_match(
            &[Some(vec![events::TOKEN_TRANSFER.to_vec()])],
            events::TOKEN_TRANSFER
        ));
        assert!(!topics_match(
            &[Some(vec![events::TOKEN_MINT.to_vec()])],
            events::TOKEN_TRANSFER
        ));
        assert!(!topics_match(
            &[None, Some(vec![b"x".to_vec()])],
            events::TOKEN_TRANSFER
        ));

        // OR alternatives and hex decoding.
        let or = parse_topics_filter(Some(&json!([["mint", "transfer"]]))).unwrap();
        assert!(topics_match(&or, events::TOKEN_TRANSFER));
        assert_eq!(
            parse_topic(&json!("0x7472616e73666572"), "topics").unwrap(),
            Some(b"transfer".to_vec())
        );
        assert!(parse_topic(&json!(5), "topics").is_err());
    }

    #[tokio::test]
    async fn query_handlers_read_real_storage() {
        let (_dir, storage) = open_storage();
        let state = test_state(storage);

        assert_eq!(
            handle_block_number(Value::Null, state.clone())
                .await
                .unwrap(),
            json!("0x0")
        );
        assert_eq!(
            handle_get_balance(json!([addr32(0x11)]), state.clone())
                .await
                .unwrap(),
            json!("0x0")
        );
        assert_eq!(
            handle_get_nonce(json!([addr32(0x11)]), state.clone())
                .await
                .unwrap(),
            json!("0x0")
        );
        assert_eq!(
            handle_get_code(json!([addr32(0x11)]), state.clone())
                .await
                .unwrap(),
            json!("0x")
        );
        assert_eq!(
            handle_get_block_by_hash(json!([hex32(0x22)]), state.clone())
                .await
                .unwrap(),
            Value::Null
        );

        let committee = handle_get_committee(Value::Null, state.clone())
            .await
            .unwrap();
        assert_eq!(committee.as_array().unwrap().len(), 1);
        assert_eq!(
            committee[0]["address"],
            json!(Address([0x09; 32]).to_string())
        );

        let schedule = handle_get_leader_schedule(Value::Null, state.clone())
            .await
            .unwrap();
        assert_eq!(
            schedule.as_array().unwrap().len(),
            DEFAULT_LEADER_SCHEDULE_LEN as usize
        );
        let max = handle_get_leader_schedule(json!([MAX_LEADER_SCHEDULE_LEN]), state.clone())
            .await
            .unwrap();
        assert_eq!(
            max.as_array().unwrap().len(),
            MAX_LEADER_SCHEDULE_LEN as usize
        );
        assert!(matches!(
            handle_get_leader_schedule(json!([MAX_LEADER_SCHEDULE_LEN + 1]), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));

        let validators = handle_get_validators(Value::Null, state.clone())
            .await
            .unwrap();
        assert!(validators.as_array().unwrap().is_empty());

        let pending = handle_get_pending_transactions(Value::Null, state.clone())
            .await
            .unwrap();
        assert!(pending.as_array().unwrap().is_empty());

        assert_eq!(
            handle_estimate_fee(Value::Null, state).await.unwrap(),
            json!("0x1")
        );
    }

    #[tokio::test]
    async fn hybrid_chains_reject_validator_stake_and_leader_schedule_rpcs() {
        for chain_id in [
            kovanica_types::signing::chain_id::MAINNET,
            kovanica_types::signing::chain_id::TESTNET,
        ] {
            let (_dir, storage) = open_storage();
            let mut state = test_state(storage.clone());
            state.mempool = Arc::new(Mempool::new(
                MempoolConfig::default(),
                storage,
                kovanica_types::SigningContext::new(chain_id),
            ));

            assert!(matches!(
                handle_get_validators(Value::Null, state.clone()).await,
                Err(RpcError::InvalidRequest(_))
            ));
            assert!(matches!(
                handle_get_stake(json!([Address([0x11; 32]).to_string()]), state.clone()).await,
                Err(RpcError::InvalidRequest(_))
            ));
            assert!(matches!(
                handle_get_rewards(json!([Address([0x11; 32]).to_string()]), state.clone()).await,
                Err(RpcError::InvalidRequest(_))
            ));
            assert!(matches!(
                handle_get_leader_schedule(Value::Null, state.clone()).await,
                Err(RpcError::InvalidRequest(_))
            ));
        }
    }

    #[tokio::test]
    async fn committee_info_matches_committee_and_rejects_other_epochs() {
        let (_dir, storage) = open_storage();
        let state = test_state(storage);

        // `kovanica_getCommitteeInfo` reports the live epoch (0 in the fixture)
        // and the exact same member rows as the bare-array `kovanica_getCommittee`.
        let info = handle_get_committee_info(Value::Null, state.clone())
            .await
            .unwrap();
        assert_eq!(info["epoch"], json!("0x0"));
        let members = info["members"].as_array().expect("members is an array");
        assert_eq!(members.len(), 1);
        assert_eq!(
            members[0]["address"],
            json!(Address([0x09; 32]).to_string())
        );

        let committee = handle_get_committee(Value::Null, state.clone())
            .await
            .unwrap();
        assert_eq!(info["members"], committee);

        // The epoch-matching parameter behaves like the no-param call.
        let same = handle_get_committee(json!(["0x0"]), state.clone())
            .await
            .unwrap();
        assert_eq!(same, committee);

        // A different epoch is rejected instead of silently answering with the
        // current committee (history is not retained).
        assert!(matches!(
            handle_get_committee(json!(["0x5"]), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));
    }

    #[tokio::test]
    async fn estimate_fee_uses_minimum_observed_rate_and_floor() {
        use kovanica_storage::state_store::Account;
        use kovanica_types::crypto::{Signature, SigningKey};

        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());

        // Two distinct funded senders so both fee-rate samples are admissible
        // (a valid signature is required now that addresses are public keys).
        let (sk_a, pk_a) = kovanica_crypto::generate_keypair();
        let (sk_b, pk_b) = kovanica_crypto::generate_keypair();
        let sender_a = Address::from_public_key(&pk_a);
        let sender_b = Address::from_public_key(&pk_b);

        let txn = storage.begin_write().unwrap();
        {
            let st = storage.state();
            let account = Account {
                balance: 1_000_000,
                nonce: 0,
                code_hash: [0; 32],
                code: Vec::new(),
            };
            st.set_account(&txn, &sender_a, &account).unwrap();
            st.set_account(&txn, &sender_b, &account).unwrap();
        }
        txn.commit().unwrap();

        let make_signed = |sender: Address, to: Address, fee: u64, sk: &SigningKey| {
            let mut tx = Transaction {
                sender,
                nonce: 0,
                kind: TransactionKind::Transfer { to, amount: 1 },
                fee,
                signature: Signature([0; 64]),
                hash: Hash::zero(),
            };
            let signing_hash = tx.signing_hash(&state.mempool.signing_context());
            tx.signature = kovanica_crypto::sign(sk, signing_hash.as_ref());
            tx.hash = signing_hash;
            tx
        };

        let low_rate_tx = make_signed(sender_a, Address([2; 32]), 1, &sk_a);
        let serialized_size = bincode::serialize(&low_rate_tx).unwrap().len() as u64;
        let higher_rate_tx = make_signed(sender_b, Address([3; 32]), serialized_size * 4, &sk_b);

        state
            .mempool
            .add_transaction(low_rate_tx)
            .expect("admit nonzero-fee transaction");
        state
            .mempool
            .add_transaction(higher_rate_tx)
            .expect("admit higher-fee transaction");

        assert_eq!(
            state.mempool.stats().fee_rates,
            vec![(0, 1), (4, 1)],
            "fixture must contain distinct observed rates"
        );
        assert_eq!(
            handle_estimate_fee(Value::Null, state).await.unwrap(),
            json!("0x1"),
            "the minimum observed zero rate is advisory and floored at 1 atom/byte"
        );
    }

    #[tokio::test]
    async fn send_raw_transaction_gossips_only_accepted_transactions() {
        use kovanica_storage::state_store::Account;
        use kovanica_types::crypto::Signature;

        let (_dir, storage) = open_storage();
        let mut state = test_state(storage.clone());
        let (gossip_tx, mut gossip_rx) = tokio::sync::mpsc::unbounded_channel();
        state.tx_gossip = Some(gossip_tx);

        let (sk, pk) = kovanica_crypto::generate_keypair();
        let sender = Address::from_public_key(&pk);
        let txn = storage.begin_write().unwrap();
        {
            let account = Account {
                balance: 1_000_000,
                nonce: 0,
                code_hash: [0; 32],
                code: Vec::new(),
            };
            storage
                .state()
                .set_account(&txn, &sender, &account)
                .unwrap();
        }
        txn.commit().unwrap();

        let mut tx = Transaction {
            sender,
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: Address([3u8; 32]),
                amount: 1,
            },
            fee: 10_000,
            signature: Signature([0; 64]),
            hash: Hash::zero(),
        };
        let signing_hash = tx.signing_hash(&state.mempool.signing_context());
        tx.signature = kovanica_crypto::sign(&sk, signing_hash.as_ref());
        tx.hash = signing_hash;
        let raw = |tx: &Transaction| json!([to_hex(&bincode::serialize(tx).unwrap())]);

        // Rejected (bad signature): error, nothing gossiped.
        let mut forged = tx.clone();
        forged.signature = Signature([1; 64]);
        assert!(handle_send_raw_transaction(raw(&forged), state.clone())
            .await
            .is_err());
        assert!(
            gossip_rx.try_recv().is_err(),
            "rejected tx must not be gossiped"
        );

        // Accepted: gossiped exactly once.
        handle_send_raw_transaction(raw(&tx), state.clone())
            .await
            .expect("valid tx is accepted");
        assert_eq!(
            gossip_rx.try_recv().expect("accepted tx gossiped").hash,
            tx.hash
        );

        // Duplicate: mempool rejects (AlreadyExists), no second gossip.
        assert!(handle_send_raw_transaction(raw(&tx), state.clone())
            .await
            .is_err());
        assert!(
            gossip_rx.try_recv().is_err(),
            "duplicate must not be re-gossiped"
        );
    }

    #[tokio::test]
    async fn returned_transaction_is_pending_without_receipt() {
        use kovanica_storage::state_store::Account;
        use kovanica_types::crypto::Signature;

        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());
        let (sk, pk) = kovanica_crypto::generate_keypair();
        let sender = Address::from_public_key(&pk);
        let txn = storage.begin_write().unwrap();
        storage
            .state()
            .set_account(
                &txn,
                &sender,
                &Account {
                    balance: 1_000_000,
                    nonce: 0,
                    code_hash: [0; 32],
                    code: Vec::new(),
                },
            )
            .unwrap();
        txn.commit().unwrap();
        let mut tx = Transaction {
            sender,
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: Address([3u8; 32]),
                amount: 1,
            },
            fee: 10_000,
            signature: Signature([0; 64]),
            hash: Hash::zero(),
        };
        let h = tx.signing_hash(&state.mempool.signing_context());
        tx.signature = kovanica_crypto::sign(&sk, h.as_ref());
        tx.hash = h;

        // Returned from a non-blue block (#13).
        let report = state.mempool.reinsert_returned(vec![tx.clone()], true);
        assert_eq!(
            report[0].outcome,
            kovanica_mempool::ReinsertOutcome::Accepted
        );

        let hash = json!([to_hex(&tx.hash.0)]);
        let receipt = handle_get_transaction_receipt(hash.clone(), state.clone())
            .await
            .unwrap();
        assert_eq!(receipt, Value::Null, "no receipt until in a blue block");
        let by_hash = handle_get_transaction_by_hash(hash, state.clone())
            .await
            .unwrap();
        assert_eq!(by_hash["status"], json!("pending"));
        assert_eq!(by_hash["blockHash"], Value::Null);

        // Unknown hash stays null.
        let unknown = handle_get_transaction_by_hash(json!([hex32(0x44)]), state)
            .await
            .unwrap();
        assert_eq!(unknown, Value::Null);
    }

    #[tokio::test]
    async fn transaction_receipt_reports_real_status_and_gas() {
        use kovanica_consensus::CommittedSubDag;
        use kovanica_storage::state_store::Account;
        use kovanica_types::block::BlockReference;
        use kovanica_types::crypto::Signature;

        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());

        let (sk, pk) = kovanica_crypto::generate_keypair();
        let sender = Address::from_public_key(&pk);

        // Fund the sender below the amount it will try to move.
        let txn = storage.begin_write().unwrap();
        storage
            .state()
            .set_account(
                &txn,
                &sender,
                &Account {
                    balance: 100_000,
                    nonce: 0,
                    code_hash: [0; 32],
                    code: Vec::new(),
                },
            )
            .unwrap();
        txn.commit().unwrap();

        // Signed transfer that must fail inside the body (overdraft).
        let mut failing = Transaction {
            sender,
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: Address([3u8; 32]),
                amount: 200_000,
            },
            fee: 1,
            signature: Signature([0; 64]),
            hash: Hash::zero(),
        };
        let h = failing.signing_hash(&state.mempool.signing_context());
        failing.signature = kovanica_crypto::sign(&sk, h.as_ref());
        failing.hash = h;

        // Store the block that carries it (round 1, no parents).
        let block = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: vec![failing.clone()],
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], &[failing.clone()]),
            merkle_root: StatementBlock::compute_merkle_root(&[failing.clone()]),
        };
        {
            let txn = storage.begin_write().unwrap();
            storage
                .blocks()
                .put_block(&txn, &block, &block.transactions)
                .unwrap();
            txn.commit().unwrap();
        }

        // Execute the committed sub-DAG carrying that block so a receipt is
        // written for the transaction (leader author 0 is the joined validator).
        let mut ctx = kovanica_execution::ExecutionContext::new();
        ctx.staking
            .join_validator(
                Address([9u8; 32]),
                MIN_VALIDATOR_STAKE,
                0,
                Some(Address([8u8; 32])),
                None,
                None,
            )
            .expect("join validator");
        let leader = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: Vec::new(),
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], &[]),
            merkle_root: Default::default(),
        };
        let subdag = CommittedSubDag {
            leader,
            blocks: vec![block.clone()],
            leader_round: 1,
            leader_author: 0,
            non_blue: Vec::new(),
        };
        let executed = ctx
            .execute_committed_subdag(&subdag, &storage)
            .expect("execute committed subdag");
        assert!(
            !executed.receipts[0].success,
            "fixture transaction must fail: {:?}",
            executed.receipts[0].error
        );

        // The RPC answer now carries the real outcome instead of a hard-coded
        // success: failed body, native gas 0, same inclusion metadata.
        let receipt =
            handle_get_transaction_receipt(json!([to_hex(&failing.hash.0)]), state.clone())
                .await
                .unwrap();
        assert_eq!(receipt["status"], json!("0x0"));
        assert_eq!(receipt["success"], json!(false));
        assert_eq!(receipt["gasUsed"], json!("0x0"));
        assert_eq!(receipt["blockHash"], json!(to_hex(&block.digest.0)));
        assert_eq!(receipt["transactionIndex"], json!("0x0"));

        // Fallback: a transaction in a stored-but-not-executed block keeps the
        // pre-existing optimistic shape (status 0x1, gasUsed 0).
        let pending_tx = Transaction {
            sender: Address([4u8; 32]),
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: Address([5u8; 32]),
                amount: 1,
            },
            fee: 1,
            signature: Signature([0; 64]),
            hash: Hash::new(b"rpc-receipt-fallback"),
        };
        let parents = vec![BlockReference {
            author: block.author,
            round: block.round,
            digest: block.digest,
        }];
        let digest =
            StatementBlock::compute_digest(0, 2, &parents, std::slice::from_ref(&pending_tx));
        let merkle_root = StatementBlock::compute_merkle_root(std::slice::from_ref(&pending_tx));
        let pending_block = StatementBlock {
            author: 0,
            round: 2,
            parents,
            transactions: vec![pending_tx.clone()],
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest,
            merkle_root,
        };
        {
            let txn = storage.begin_write().unwrap();
            storage
                .blocks()
                .put_block(&txn, &pending_block, &pending_block.transactions)
                .unwrap();
            txn.commit().unwrap();
        }
        let fallback = handle_get_transaction_receipt(json!([to_hex(&pending_tx.hash.0)]), state)
            .await
            .unwrap();
        assert_eq!(fallback["status"], json!("0x1"));
        assert_eq!(fallback["success"], json!(true));
        assert_eq!(fallback["gasUsed"], json!("0x0"));
    }

    #[tokio::test]
    async fn get_logs_queries_receipts_and_enforces_bounds() {
        use kovanica_storage::state_store::Account;
        use kovanica_types::crypto::Signature;

        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());

        let (sk, pk) = kovanica_crypto::generate_keypair();
        let sender = Address::from_public_key(&pk);
        let recipient = Address([0x33; 32]);

        let txn = storage.begin_write().unwrap();
        storage
            .state()
            .set_account(
                &txn,
                &sender,
                &Account {
                    balance: 1_000_000,
                    nonce: 0,
                    code_hash: [0; 32],
                    code: Vec::new(),
                },
            )
            .unwrap();
        txn.commit().unwrap();

        let mut tx = Transaction {
            sender,
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: recipient,
                amount: 10,
            },
            fee: 100,
            signature: Signature([0; 64]),
            hash: Hash::zero(),
        };
        let h = tx.signing_hash(&state.mempool.signing_context());
        tx.signature = kovanica_crypto::sign(&sk, h.as_ref());
        tx.hash = h;

        // Execute the committed sub-DAG that carries it so a receipt is stored.
        let mut ctx = kovanica_execution::ExecutionContext::new();
        ctx.staking
            .join_validator(
                Address([9u8; 32]),
                MIN_VALIDATOR_STAKE,
                0,
                Some(Address([8u8; 32])),
                None,
                None,
            )
            .expect("join validator");
        let block = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: vec![tx.clone()],
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], std::slice::from_ref(&tx)),
            merkle_root: StatementBlock::compute_merkle_root(std::slice::from_ref(&tx)),
        };
        let leader = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: Vec::new(),
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], &[]),
            merkle_root: Default::default(),
        };
        let subdag = kovanica_consensus::CommittedSubDag {
            leader,
            blocks: vec![block],
            leader_round: 1,
            leader_author: 0,
            non_blue: Vec::new(),
        };
        let executed = ctx
            .execute_committed_subdag(&subdag, &storage)
            .expect("execute committed subdag");
        assert!(
            executed.receipts[0].success,
            "{:?}",
            executed.receipts[0].error
        );

        let scanned_before = rpc_get_logs_blocks_scanned_total();
        let results_before = rpc_get_logs_results_total();
        let truncated_before = rpc_get_logs_truncated_total();

        // Unfiltered range query returns the native transfer log.
        let logs = handle_get_logs(
            json!([{ "fromBlock": "0x0", "toBlock": "0x1" }]),
            state.clone(),
        )
        .await
        .unwrap();
        let logs = logs.as_array().unwrap();
        assert_eq!(logs.len(), 1);
        assert!(rpc_get_logs_blocks_scanned_total() >= scanned_before + 2);
        assert!(rpc_get_logs_results_total() > results_before);
        assert_eq!(logs[0]["address"], json!(sender.to_string()));
        assert_eq!(
            logs[0]["topics"],
            json!([to_hex(kovanica_common::events::TOKEN_TRANSFER)])
        );
        assert_eq!(logs[0]["transactionHash"], json!(to_hex(&tx.hash.0)));
        assert_eq!(logs[0]["logIndex"], json!("0x0"));
        assert_eq!(logs[0]["removed"], json!(false));

        // Address filter: the sender matches, a stranger does not.
        let by_addr = handle_get_logs(
            json!([{ "fromBlock": "0x0", "address": sender.to_string() }]),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(by_addr.as_array().unwrap().len(), 1);
        let stranger = handle_get_logs(
            json!([{ "fromBlock": "0x0", "address": addr32(0x77) }]),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(stranger.as_array().unwrap().is_empty());

        // Topic filter: the plaintext topic matches, another one does not.
        let by_topic = handle_get_logs(
            json!([{ "fromBlock": "0x0", "topics": ["transfer"] }]),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(by_topic.as_array().unwrap().len(), 1);
        let wrong = handle_get_logs(
            json!([{ "fromBlock": "0x0", "topics": ["unstake"] }]),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(wrong.as_array().unwrap().is_empty());

        // A range wider than the bound is rejected, not silently truncated.
        let too_wide = handle_get_logs(
            json!([{
                "fromBlock": "0x0",
                "toBlock": format!("0x{:x}", MAX_GET_LOGS_BLOCK_RANGE)
            }]),
            state.clone(),
        )
        .await;
        assert!(matches!(too_wide, Err(RpcError::InvalidParams(_))));
        assert!(rpc_get_logs_truncated_total() > truncated_before);

        // A malformed filter is rejected.
        assert!(matches!(
            handle_get_logs(json!([42]), state).await,
            Err(RpcError::InvalidParams(_))
        ));
    }

    #[tokio::test]
    async fn get_logs_cursor_pagination_and_max_span_guard_telemetry() {
        use kovanica_execution::ExecutionContext;
        use kovanica_storage::state_store::Account;
        use kovanica_types::Signature;

        let (_dir, storage) = open_storage();
        let (sk, pk) = kovanica_crypto::generate_keypair();
        let sender = Address::from_public_key(&pk);
        let recipient_a = Address([0x22; 32]);
        let recipient_b = Address([0x23; 32]);
        {
            let txn = storage.begin_write().unwrap();
            storage
                .state()
                .set_account(
                    &txn,
                    &sender,
                    &Account {
                        balance: 1_000_000,
                        nonce: 0,
                        code_hash: [0; 32],
                        code: Vec::new(),
                    },
                )
                .unwrap();
            storage
                .consensus()
                .set_committed_leader_height(&txn, 1)
                .unwrap();
            txn.commit().unwrap();
        }
        let state = test_state(storage.clone());
        let signing_ctx = state.mempool.signing_context();

        let mut tx0 = Transaction {
            sender,
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: recipient_a,
                amount: 10,
            },
            fee: 100,
            signature: Signature([0; 64]),
            hash: Hash::zero(),
        };
        let h0 = tx0.signing_hash(&signing_ctx);
        tx0.signature = kovanica_crypto::sign(&sk, h0.as_ref());
        tx0.hash = h0;

        let mut tx1 = Transaction {
            sender,
            nonce: 1,
            kind: TransactionKind::Transfer {
                to: recipient_b,
                amount: 20,
            },
            fee: 100,
            signature: Signature([0; 64]),
            hash: Hash::zero(),
        };
        let h1 = tx1.signing_hash(&signing_ctx);
        tx1.signature = kovanica_crypto::sign(&sk, h1.as_ref());
        tx1.hash = h1;
        let block = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: vec![tx0.clone(), tx1.clone()],
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], &[tx0.clone(), tx1.clone()]),
            merkle_root: StatementBlock::compute_merkle_root(&[tx0.clone(), tx1.clone()]),
        };
        let leader = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: Vec::new(),
            statements: Vec::new(),
            signature: Signature([0; 64]),
            digest: StatementBlock::compute_digest(0, 1, &[], &[]),
            merkle_root: Default::default(),
        };
        let subdag = kovanica_consensus::CommittedSubDag {
            leader,
            blocks: vec![block],
            leader_round: 1,
            leader_author: 0,
            non_blue: Vec::new(),
        };
        let mut ctx = ExecutionContext::new();
        let executed = ctx
            .execute_committed_subdag(&subdag, &storage)
            .expect("execute committed subdag");
        assert!(executed.receipts.iter().all(|r| r.success));

        let cursor_req_before = rpc_get_logs_cursor_requests_total();
        let cursor_invalid_before = rpc_get_logs_cursor_invalid_total();
        let max_span_before = rpc_get_logs_max_span_rejected_total();
        let truncated_before = rpc_get_logs_truncated_total();

        // Both logs are returned without a cursor.
        let all = handle_get_logs(
            json!([{ "fromBlock": "0x0", "toBlock": "0x2" }]),
            state.clone(),
        )
        .await
        .unwrap();
        let all = all.as_array().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["logIndex"], json!("0x0"));
        assert_eq!(all[1]["logIndex"], json!("0x1"));
        let log_height_hex = all[0]["blockNumber"].as_str().unwrap();
        let log_height = u64::from_str_radix(log_height_hex.trim_start_matches("0x"), 16).unwrap();

        // Decimal cursor "<height>:0" resumes strictly after (height, logIndex=0).
        let after_first = handle_get_logs(
            json!([{
                "fromBlock": "0x0",
                "toBlock": "0x2",
                "cursor": format!("{log_height}:0")
            }]),
            state.clone(),
        )
        .await
        .unwrap();
        let after_first = after_first.as_array().unwrap();
        assert_eq!(after_first.len(), 1);
        assert_eq!(
            after_first[0]["transactionHash"],
            json!(to_hex(&tx1.hash.0))
        );
        assert_eq!(after_first[0]["logIndex"], json!("0x1"));

        // Hex cursor "0x<height>:0x1" resumes past the last log and returns empty.
        let after_last = handle_get_logs(
            json!([{
                "fromBlock": "0x0",
                "toBlock": "0x2",
                "cursor": format!("{log_height_hex}:0x1")
            }]),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(after_last.as_array().unwrap().is_empty());

        // Cursor advancing effective_from keeps span within MAX_GET_LOGS_BLOCK_RANGE.
        let cursor_narrows_span = handle_get_logs(
            json!([{
                "fromBlock": "0x0",
                "toBlock": format!("0x{:x}", MAX_GET_LOGS_BLOCK_RANGE + 10),
                "cursor": format!("{}:0", MAX_GET_LOGS_BLOCK_RANGE)
            }]),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(cursor_narrows_span.as_array().unwrap().is_empty());
        assert!(rpc_get_logs_cursor_requests_total() >= cursor_req_before + 3);

        // Malformed cursors are rejected and increment cursor_invalid_total.
        for bad in [
            json!("missing_colon"),
            json!("1:"),
            json!("0xzz:0"),
            json!(123),
        ] {
            let err = handle_get_logs(
                json!([{ "fromBlock": "0x0", "toBlock": "0x1", "cursor": bad }]),
                state.clone(),
            )
            .await;
            assert!(matches!(err, Err(RpcError::InvalidParams(_))));
        }
        assert!(rpc_get_logs_cursor_invalid_total() >= cursor_invalid_before + 4);

        // Max-span guard rejects oversized range and increments both counters.
        let too_wide = handle_get_logs(
            json!([{
                "fromBlock": "0x0",
                "toBlock": format!("0x{:x}", MAX_GET_LOGS_BLOCK_RANGE)
            }]),
            state.clone(),
        )
        .await;
        assert!(matches!(too_wide, Err(RpcError::InvalidParams(_))));
        assert!(rpc_get_logs_max_span_rejected_total() > max_span_before);
        assert!(rpc_get_logs_truncated_total() > truncated_before);
    }

    #[tokio::test]
    async fn light_reads_follow_the_latest_account_root() {
        use kovanica_storage::state_store::Account;

        let (_dir, storage) = open_storage();
        let address = Address([4u8; 32]);
        let tx_hash = Hash::new([9u8]);
        let header = LeaderHeader {
            committed_height: 2,
            leader_round: 6,
            leader_digest: Hash::new([2u8]),
            leader_author: 0,
            parent_leader_digest: Hash::zero(),
            tx_merkle_root: Hash::zero(),
            executed_tx_root: merkle::root(&[tx_hash]),
            non_blue_root: Hash::zero(),
            blue_root: Hash::zero(),
            mysticghost: false,
            state_root: Hash::zero(),
            epoch: 0,
            committee_hash: Hash::zero(),
            timestamp: 0,
        };
        {
            let txn = storage.begin_write().unwrap();
            storage
                .state()
                .set_account(
                    &txn,
                    &address,
                    &Account {
                        balance: 5,
                        nonce: 1,
                        code_hash: [0; 32],
                        code: Vec::new(),
                    },
                )
                .unwrap();
            let root = storage.state().commit_account_smt(&txn, 2).unwrap();
            let mut header = header;
            header.state_root = root;
            storage.state().save_leader_header(&txn, &header).unwrap();
            storage
                .state()
                .save_executed_tx_hashes(&txn, 2, &[tx_hash])
                .unwrap();
            txn.commit().unwrap();
        }
        let state = test_state(storage);
        let got = handle_get_leader_header(json!([2]), state.clone())
            .await
            .unwrap();
        assert_eq!(got["committedHeight"], json!("0x2"));
        assert_eq!(got["timestamp"], json!("0x0"));
        assert!(handle_get_leader_header(json!([9]), state.clone())
            .await
            .unwrap()
            .is_null());
        let seals = handle_get_commit_seals(json!([2]), state.clone())
            .await
            .unwrap();
        assert_eq!(seals["seals"], json!([]));
        let proof = handle_get_tx_proof(
            json!([2, format!("0x{}", hex::encode(tx_hash.0))]),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(proof["executed"].is_object());
        assert!(proof["leader"].is_null());
        let account = handle_get_account_proof(json!([address.to_string()]), state.clone())
            .await
            .unwrap();
        assert_eq!(account["height"], json!("0x2"));
        assert_eq!(account["present"], json!(true));
        assert_eq!(account["balance"], json!("0x5"));
        let err = handle_get_account_proof(json!([address.to_string(), "0x1"]), state.clone())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("latest"));
        let set = handle_get_light_set(Value::Null, state).await.unwrap();
        assert_eq!(kovanica_staking::LIGHT_REWARD_BPS, 2_000);
        assert_eq!(set["rewardBps"], json!(2_000));
        assert_eq!(set["nodes"], json!([]));
    }

    // ------------------------------------------------------------------
    // kovanica_syncStatus
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn sync_status_without_a_source_reports_a_bare_peer_count() {
        let (_dir, storage) = open_storage();
        let mut state = test_state(storage);
        state.peer_count = Arc::new(std::sync::atomic::AtomicUsize::new(3));

        let got = handle_sync_status(Value::Null, state).await.unwrap();
        assert_eq!(got["peerCount"], json!(3));
        assert_eq!(got["catchingUp"], json!(false));
        assert_eq!(got["peers"], json!([]));
        // Absent optional fields are omitted rather than emitted as null.
        assert!(got.get("catchUpTarget").is_none());
        assert!(got.get("behindBy").is_none());
        assert!(got.get("networkTag").is_none());
    }

    #[tokio::test]
    async fn sync_status_reports_catch_up_and_peers() {
        let (_dir, storage) = open_storage();
        let mut state = test_state(storage);
        state.sync_status = Some(Arc::new(|| SyncStatus {
            local_tip_round: Some(120),
            committed_height: Some(300),
            local_height: Some(300),
            catching_up: true,
            catch_up_target: Some(200),
            behind_by: Some(80),
            peer_count: 2,
            peers: vec![
                SyncPeerStatus {
                    peer_id: "12D3KooWpeer-a".to_string(),
                    reported_tip_round: Some(200),
                },
                SyncPeerStatus {
                    peer_id: "12D3KooWpeer-b".to_string(),
                    reported_tip_round: None,
                },
            ],
            network_tag: Some("3-0123456789abcdef".to_string()),
        }));

        let got = handle_sync_status(Value::Null, state).await.unwrap();
        assert_eq!(got["localTipRound"], json!(120));
        assert_eq!(got["committedHeight"], json!(300));
        assert_eq!(got["localHeight"], json!(300));
        assert_eq!(got["catchingUp"], json!(true));
        assert_eq!(got["catchUpTarget"], json!(200));
        assert_eq!(got["behindBy"], json!(80));
        assert_eq!(got["peerCount"], json!(2));
        assert_eq!(got["peers"][0]["peerId"], json!("12D3KooWpeer-a"));
        assert_eq!(got["peers"][0]["reportedTipRound"], json!(200));
        assert_eq!(got["networkTag"], json!("3-0123456789abcdef"));
        // Peer b has no tip: those fields are omitted.
        assert!(got["peers"][1].get("reportedTipRound").is_none());
        // listenAddr should not be present
        assert!(got["peers"][0].get("listenAddr").is_none());
    }

    // ------------------------------------------------------------------
    // leader_schedule_rounds
    // ------------------------------------------------------------------

    #[test]
    fn leader_schedule_anchor_on_a_leader_round_returns_the_next_one() {
        // 3 and 6 are leader rounds (multiples of WAVE_LENGTH == 3).
        assert_eq!(leader_schedule_rounds(3, 1), vec![6]);
        assert_eq!(leader_schedule_rounds(6, 1), vec![9]);
        assert_eq!(
            leader_schedule_rounds(WAVE_LENGTH * 10, 1),
            vec![WAVE_LENGTH * 11]
        );
    }

    #[test]
    fn leader_schedule_anchor_on_a_non_leader_round_returns_the_next_leader_round() {
        // Rounds 4 and 5 are vote/decide rounds, not leader rounds.
        assert_eq!(leader_schedule_rounds(4, 1), vec![6]);
        assert_eq!(leader_schedule_rounds(5, 1), vec![6]);
        // The anchor itself must never be returned.
        assert!(leader_schedule_rounds(4, 8)
            .iter()
            .all(|r| *r % WAVE_LENGTH == 0));
        assert!(leader_schedule_rounds(4, 8).iter().all(|r| *r > 4));
    }

    #[test]
    fn leader_schedule_anchor_zero_starts_at_the_first_leader_round() {
        // Round 0 is already past, so the first leader round is WAVE_LENGTH.
        assert_eq!(leader_schedule_rounds(0, 1), vec![WAVE_LENGTH]);
        assert_eq!(
            leader_schedule_rounds(0, 3),
            vec![WAVE_LENGTH, WAVE_LENGTH * 2, WAVE_LENGTH * 3]
        );
    }

    #[test]
    fn leader_schedule_count_zero_is_empty() {
        assert!(leader_schedule_rounds(0, 0).is_empty());
        assert!(leader_schedule_rounds(42, 0).is_empty());
        assert!(leader_schedule_rounds(u64::MAX, 0).is_empty());
    }

    #[test]
    fn leader_schedule_entries_are_spaced_by_one_wave_length() {
        let rounds = leader_schedule_rounds(7, 10);
        assert_eq!(rounds.len(), 10);
        for pair in rounds.windows(2) {
            assert_eq!(pair[1] - pair[0], WAVE_LENGTH);
        }
        // Every entry is a leader round and strictly after the anchor.
        assert!(rounds.iter().all(|r| *r % WAVE_LENGTH == 0));
        assert!(rounds.iter().all(|r| *r > 7));
    }

    fn history_tx(
        sender: Address,
        to: Address,
        amount: u64,
        n: u64,
        success: bool,
    ) -> (kovanica_types::Transaction, bool) {
        let mut raw = [0u8; 32];
        raw[24..].copy_from_slice(&n.to_be_bytes());
        let tx = kovanica_types::Transaction {
            sender,
            nonce: n,
            kind: TransactionKind::Transfer { to, amount },
            fee: 9,
            signature: kovanica_types::Signature([0u8; 64]),
            hash: Hash(raw),
        };
        (tx, success)
    }

    fn index_rows(storage: &Storage, rows: &[(u64, kovanica_types::Transaction, bool)]) {
        let mut by_height: Vec<(u64, Vec<(&kovanica_types::Transaction, bool)>)> = Vec::new();
        for (height, tx, success) in rows {
            if let Some(group) = by_height.iter_mut().find(|(h, _)| h == height) {
                group.1.push((tx, *success));
            } else {
                by_height.push((*height, vec![(tx, *success)]));
            }
        }
        for (height, txs) in by_height {
            let txn = storage.begin_write().unwrap();
            kovanica_storage::index_committed_txs(&txn, height, &txs).unwrap();
            txn.commit().unwrap();
        }
    }

    #[tokio::test]
    async fn transaction_history_pages_filters_and_rejects_bad_input() {
        let (_dir, storage) = open_storage();
        let alice = Address([0x11; 32]);
        let bob = Address([0x22; 32]);
        let mut owned = Vec::new();
        for n in 1..=110u64 {
            let (tx, success) = history_tx(alice, bob, n, n, n != 110);
            owned.push((n, tx, success));
        }
        let stake = kovanica_types::Transaction {
            sender: alice,
            nonce: 200,
            kind: TransactionKind::Stake { amount: 8 },
            fee: 2,
            signature: kovanica_types::Signature([0u8; 64]),
            hash: Hash([0xab; 32]),
        };
        owned.push((111, stake, true));
        index_rows(
            &storage,
            &owned
                .iter()
                .map(|(h, tx, ok)| (*h, tx.clone(), *ok))
                .collect::<Vec<_>>(),
        );

        let state = test_state(storage.clone());
        let params = json!({
            "address": alice.to_string(),
            "limit": 2,
            "direction": "sent",
        });
        let first = handle_get_transaction_history(params, state.clone())
            .await
            .unwrap();
        assert_eq!(first["entries"].as_array().unwrap().len(), 2);
        assert_eq!(first["entries"][0]["height"], json!("0x6f"));
        assert_eq!(first["entries"][0]["kind"], json!("stake"));
        assert_eq!(first["entries"][0]["status"], json!("success"));
        assert_eq!(first["entries"][0]["to"], Value::Null);
        assert_eq!(first["entries"][0]["timestamp"], Value::Null);
        assert_eq!(first["entries"][0]["from"], json!(alice.to_string()));
        assert!(first["next_cursor"].is_string());

        let mut cursor = first["next_cursor"].as_str().unwrap().to_string();
        let mut seen = vec![
            first["entries"][0]["hash"].as_str().unwrap().to_string(),
            first["entries"][1]["hash"].as_str().unwrap().to_string(),
        ];
        loop {
            let page = handle_get_transaction_history(
                json!({
                    "address": hex32(0x11),
                    "limit": 10,
                    "cursor": cursor,
                    "direction": "sent",
                }),
                state.clone(),
            )
            .await
            .unwrap();
            let entries = page["entries"].as_array().unwrap();
            assert!(entries.len() <= 10);
            for entry in entries {
                let hash = entry["hash"].as_str().unwrap().to_string();
                assert!(!seen.contains(&hash), "duplicate {hash}");
                seen.push(hash);
            }
            match page["next_cursor"].as_str() {
                Some(next) => cursor = next.to_string(),
                None => break,
            }
        }
        assert_eq!(seen.len(), 111);

        let received = handle_get_transaction_history(
            json!([{ "address": bob.to_string(), "direction": "received" }]),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(received["entries"].as_array().unwrap().len(), 20);
        assert!(received["next_cursor"].is_string());
        assert_eq!(received["entries"][0]["kind"], json!("transfer"));
        assert_eq!(received["entries"][0]["to"], json!(bob.to_string()));
        assert_eq!(received["entries"][0]["amount"], json!("0x6e"));
        assert_eq!(received["entries"][0]["status"], json!("failed"));
        assert!(received["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["kind"] == json!("transfer")));

        let clamped = handle_get_transaction_history(
            json!({ "address": alice.to_string(), "limit": 10_000 }),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(clamped["entries"].as_array().unwrap().len(), 100);
        assert!(clamped["next_cursor"].is_string());

        let zero = handle_get_transaction_history(
            json!({ "address": alice.to_string(), "limit": 0 }),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(zero["entries"].as_array().unwrap().is_empty());
        assert!(zero["next_cursor"].is_null());

        assert!(matches!(
            handle_get_transaction_history(json!({ "address": "not-an-address" }), state.clone())
                .await,
            Err(RpcError::InvalidParams(_))
        ));
        let bad_checksum = format!("kvnc{}dag", "00".repeat(36));
        assert!(matches!(
            handle_get_transaction_history(json!({ "address": bad_checksum }), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));
        assert!(matches!(
            handle_get_transaction_history(
                json!({ "address": alice.to_string(), "cursor": "zz" }),
                state.clone()
            )
            .await,
            Err(RpcError::InvalidParams(_))
        ));
        assert!(matches!(
            handle_get_transaction_history(
                json!({ "address": alice.to_string(), "direction": "outgoing" }),
                state.clone()
            )
            .await,
            Err(RpcError::InvalidParams(_))
        ));
        assert!(matches!(
            handle_get_transaction_history(json!(["0x11"]), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));

        // A non-zero leader-header timestamp is returned; the placeholder 0 is not.
        {
            let txn = storage.begin_write().unwrap();
            storage
                .state()
                .save_leader_header(
                    &txn,
                    &LeaderHeader {
                        committed_height: 111,
                        leader_round: 3,
                        leader_digest: Hash([1u8; 32]),
                        leader_author: 0,
                        parent_leader_digest: Hash([0u8; 32]),
                        tx_merkle_root: Hash([0u8; 32]),
                        executed_tx_root: Hash([0u8; 32]),
                        non_blue_root: Hash([0u8; 32]),
                        blue_root: Hash([0u8; 32]),
                        mysticghost: false,
                        state_root: Hash([2u8; 32]),
                        epoch: 0,
                        committee_hash: Hash([3u8; 32]),
                        timestamp: 42,
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }
        let stamped = handle_get_transaction_history(
            json!({ "address": alice.to_string(), "limit": 1 }),
            state,
        )
        .await
        .unwrap();
        assert_eq!(stamped["entries"][0]["timestamp"], json!("0x2a"));
        assert_eq!(stamped["entries"][0]["fee"], json!("0x2"));
        assert_eq!(stamped["entries"][0]["amount"], json!("0x8"));
    }

    #[tokio::test]
    async fn transaction_history_follows_an_executed_commit() {
        let (_dir, storage) = open_storage();
        let key = kovanica_types::SigningKey::from_bytes(&[0x31; 32]);
        let sender = Address(key.verifying_key().to_bytes());
        let bob = Address([0x44; 32]);
        {
            let txn = storage.begin_write().unwrap();
            storage
                .state()
                .set_account(
                    &txn,
                    &sender,
                    &kovanica_storage::state_store::Account {
                        balance: 1_000,
                        ..Default::default()
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }
        let sign_ctx =
            kovanica_types::SigningContext::new(kovanica_types::signing::chain_id::DEVNET);
        let mut transfer = kovanica_types::Transaction {
            sender,
            nonce: 0,
            kind: TransactionKind::Transfer {
                to: bob,
                amount: 15,
            },
            fee: 1,
            signature: kovanica_types::Signature([0u8; 64]),
            hash: Hash([0u8; 32]),
        };
        transfer.hash = transfer.signing_hash(&sign_ctx);
        transfer.signature = kovanica_crypto::sign(&key, &transfer.signing_hash(&sign_ctx).0);
        let parents = Vec::new();
        let txs = vec![transfer.clone()];
        let digest = StatementBlock::compute_digest(0, 1, &parents, &txs);
        let block = StatementBlock {
            author: 0,
            round: 1,
            parents,
            transactions: txs,
            statements: Vec::new(),
            signature: kovanica_types::Signature([0u8; 64]),
            digest,
            merkle_root: Hash([0u8; 32]),
        };
        let leader_digest = StatementBlock::compute_digest(0, 1, &[], &[]);
        let leader = StatementBlock {
            author: 0,
            round: 1,
            parents: Vec::new(),
            transactions: Vec::new(),
            statements: Vec::new(),
            signature: kovanica_types::Signature([0u8; 64]),
            digest: leader_digest,
            merkle_root: Hash([0u8; 32]),
        };
        let subdag = kovanica_types::CommittedSubDag {
            blocks: vec![block],
            leader,
            leader_round: 1,
            leader_author: 0,
            non_blue: Vec::new(),
        };
        kovanica_execution::ExecutionContext::new()
            .execute_committed_subdag(&subdag, &storage)
            .expect("execute");

        let state = test_state(storage);
        let page = handle_get_transaction_history(
            json!({ "address": sender.to_string(), "direction": "sent" }),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["kind"], json!("transfer"));
        assert_eq!(page["entries"][0]["amount"], json!("0xf"));
        assert_eq!(page["entries"][0]["fee"], json!("0x1"));
        assert_eq!(page["entries"][0]["status"], json!("success"));
        assert_eq!(page["entries"][0]["from"], json!(sender.to_string()));
        assert_eq!(page["entries"][0]["to"], json!(bob.to_string()));
        assert_eq!(page["entries"][0]["height"], json!("0x0"));
        assert!(page["next_cursor"].is_null());

        let bob_page = handle_get_transaction_history(
            json!({ "address": bob.to_string(), "direction": "received" }),
            state,
        )
        .await
        .unwrap();
        assert_eq!(bob_page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(
            bob_page["entries"][0]["hash"],
            json!(to_hex(&transfer.hash.0))
        );
    }

    #[test]
    fn leader_schedule_saturates_instead_of_panicking_near_u64_max() {
        let rounds = leader_schedule_rounds(u64::MAX, 4);
        assert_eq!(rounds.len(), 4);
        assert!(rounds.iter().all(|r| *r >= u64::MAX - WAVE_LENGTH));
        // A round that is itself a multiple of WAVE_LENGTH must not overflow.
        let rounds = leader_schedule_rounds(u64::MAX - 1, 3);
        assert_eq!(rounds.len(), 3);
        assert!(rounds.windows(2).all(|p| p[1] >= p[0]));
    }

    #[tokio::test]
    async fn light_client_checkpoint_returns_null_for_missing_or_uncommitted() {
        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());

        // Empty chain: latest, by height, and by hash all return null.
        assert_eq!(
            handle_light_client_checkpoint(Value::Null, state.clone())
                .await
                .unwrap(),
            Value::Null
        );
        assert_eq!(
            handle_light_client_checkpoint(json!([]), state.clone())
                .await
                .unwrap(),
            Value::Null
        );
        assert_eq!(
            handle_light_client_checkpoint(json!([0]), state.clone())
                .await
                .unwrap(),
            Value::Null
        );
        assert_eq!(
            handle_light_client_checkpoint(json!([hex32(0xaa)]), state.clone())
                .await
                .unwrap(),
            Value::Null
        );

        // An uncommitted block present in the DAG / block store is not yet a
        // committed checkpoint and must still return null.
        let uncommitted_digest = StatementBlock::compute_digest(0, 3, &[], &[]);
        let uncommitted = StatementBlock {
            author: 0,
            round: 3,
            parents: Vec::new(),
            transactions: Vec::new(),
            statements: Vec::new(),
            signature: kovanica_types::Signature([0u8; 64]),
            digest: uncommitted_digest,
            merkle_root: Hash::zero(),
        };
        state
            .consensus_store
            .put_block(&uncommitted)
            .expect("store uncommitted block in DAG");
        assert_eq!(
            handle_light_client_checkpoint(
                json!([to_hex(uncommitted_digest.as_ref())]),
                state.clone()
            )
            .await
            .unwrap(),
            Value::Null
        );
        assert_eq!(
            handle_light_client_checkpoint(json!([0]), state.clone())
                .await
                .unwrap(),
            Value::Null
        );

        // Malformed parameter shapes return InvalidParams.
        assert!(matches!(
            handle_light_client_checkpoint(json!(["not-a-height-or-hash"]), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));
        assert!(matches!(
            handle_light_client_checkpoint(json!([0, hex32(0x11), 2]), state).await,
            Err(RpcError::InvalidParams(_))
        ));
    }

    #[tokio::test]
    async fn light_client_checkpoint_populates_state_and_verifies_quorum() {
        let (_dir, storage) = open_storage();

        // Set up a 4-validator committee at epoch 0 so quorum requires 3 of 4.
        let authorities: Vec<AuthorityInfo> = (0..4u16)
            .map(|i| AuthorityInfo {
                index: i,
                stake: MIN_VALIDATOR_STAKE,
                public_key: PublicKey([i as u8 + 1; 32]),
                vrf_public_key: None,
                address: Address([i as u8 + 1; 32]),
                network_address: format!("127.0.0.1:900{i}"),
            })
            .collect();
        let snapshot_members: Vec<kovanica_types::SealCommitteeSnapshotMember> = authorities
            .iter()
            .map(|a| kovanica_types::SealCommitteeSnapshotMember {
                index: a.index,
                public_key: a.public_key,
                stake: a.stake,
                vrf_public_key: a.vrf_public_key,
            })
            .collect();
        let seal_members = kovanica_types::snapshot_seal_members(&snapshot_members);
        let expected_committee_hash = kovanica_types::committee_seal_hash(0, &seal_members);

        let tx_hash = Hash::new(b"checkpoint-tx-0");
        let executed_root = merkle::root(&[tx_hash]);
        let tx_merkle_root = Hash::new(b"leader-tx-merkle");
        let leader_digest = Hash::new(b"committed-leader-3");
        let state_root = Hash::new(b"state-root-height-1");
        let header = LeaderHeader {
            committed_height: 1,
            leader_round: 3,
            leader_digest,
            leader_author: 0,
            parent_leader_digest: Hash::zero(),
            tx_merkle_root,
            executed_tx_root: executed_root,
            non_blue_root: Hash::zero(),
            blue_root: Hash::zero(),
            mysticghost: false,
            state_root,
            epoch: 0,
            committee_hash: expected_committee_hash,
            timestamp: 12_345,
        };

        // Write header, state root, epoch committee, and only 2 signatures (below 3-of-4 quorum).
        {
            let txn = storage.begin_write().unwrap();
            storage.state().save_leader_header(&txn, &header).unwrap();
            storage
                .state()
                .save_state_root(&txn, 1, &state_root)
                .unwrap();
            storage
                .state()
                .put_epoch_committee_if_absent(&txn, 0, &snapshot_members)
                .unwrap();
            storage
                .state()
                .save_commit_seal(
                    &txn,
                    1,
                    &CommitSeal {
                        authority_index: 0,
                        signature: kovanica_types::Signature([0x10; 64]),
                    },
                )
                .unwrap();
            storage
                .consensus()
                .put_vote(
                    &txn,
                    &kovanica_types::Vote {
                        leader_round: 3,
                        leader_hash: leader_digest,
                        voter: 1,
                        signature: kovanica_types::Signature([0x11; 64]),
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }

        let mut state = test_state(storage.clone());
        state.committee = Arc::new(RwLock::new(
            CommitteeInfo::try_new(0, authorities).expect("4-validator committee"),
        ));

        // Sub-quorum (2 of 4 validators): checkpoint is returned with real roots, but verified == false.
        let unverified = handle_light_client_checkpoint(json!([1]), state.clone())
            .await
            .unwrap();
        assert_eq!(unverified["verified"], json!(false));
        assert_eq!(unverified["height"], json!("0x1"));
        assert_eq!(unverified["hash"], json!(to_hex(leader_digest.as_ref())));
        assert_eq!(unverified["stateRoot"], json!(to_hex(state_root.as_ref())));
        assert_eq!(
            unverified["txMerkleRoot"],
            json!(to_hex(tx_merkle_root.as_ref()))
        );
        assert_eq!(
            unverified["executedTxRoot"],
            json!(to_hex(executed_root.as_ref()))
        );
        assert_eq!(
            unverified["committeeHash"],
            json!(to_hex(expected_committee_hash.as_ref()))
        );

        // Add the 3rd validator's commit seal to reach quorum (3 of 4).
        {
            let txn = storage.begin_write().unwrap();
            storage
                .state()
                .save_commit_seal(
                    &txn,
                    1,
                    &CommitSeal {
                        authority_index: 2,
                        signature: kovanica_types::Signature([0x12; 64]),
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }

        // Lookup by height, by leader hash, by header hash, by object, and latest all return verified == true.
        let by_height = handle_light_client_checkpoint(json!([1]), state.clone())
            .await
            .unwrap();
        assert_eq!(by_height["verified"], json!(true));
        let cp = &by_height["checkpoint"];
        assert_eq!(cp["height"], json!(1));
        assert_eq!(
            cp["leader_hash"],
            serde_json::to_value(leader_digest).unwrap()
        );
        assert_eq!(cp["state_root"], serde_json::to_value(state_root).unwrap());
        assert_eq!(
            cp["committee_hash"],
            serde_json::to_value(expected_committee_hash).unwrap()
        );
        assert_eq!(cp["timestamp"], json!(12_345));
        assert_eq!(cp["header"], serde_json::to_value(&header).unwrap());
        assert_eq!(cp["seals"].as_array().unwrap().len(), 2);
        assert_eq!(
            cp["wave_certificate"]["leader_hash"],
            serde_json::to_value(leader_digest).unwrap()
        );
        assert_eq!(cp["wave_certificate"]["leader_round"], json!(3));
        assert_eq!(cp["wave_certificate"]["committed_height"], json!(1));
        assert_eq!(
            cp["wave_certificate"]["signatures"]
                .as_object()
                .unwrap()
                .len(),
            3
        );

        let by_leader_hash =
            handle_light_client_checkpoint(json!([to_hex(leader_digest.as_ref())]), state.clone())
                .await
                .unwrap();
        assert_eq!(by_leader_hash, by_height);

        let by_header_hash = handle_light_client_checkpoint(
            json!({ "hash": to_hex(header.hash().as_ref()) }),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(by_header_hash, by_height);

        let by_both = handle_light_client_checkpoint(
            json!([1, to_hex(leader_digest.as_ref())]),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(by_both, by_height);

        let latest = handle_light_client_checkpoint(Value::Null, state.clone())
            .await
            .unwrap();
        assert_eq!(latest, by_height);

        // Requesting an uncommitted future height returns null.
        assert_eq!(
            handle_light_client_checkpoint(json!([2]), state.clone())
                .await
                .unwrap(),
            Value::Null
        );

        // Supplying a height and a hash that disagree returns InvalidParams.
        assert!(matches!(
            handle_light_client_checkpoint(json!([1, hex32(0xff)]), state).await,
            Err(RpcError::InvalidParams(_))
        ));
    }

    #[tokio::test]
    async fn light_client_checkpoint_verifies_mysticghost_colouring() {
        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());

        // Store a committed MysticGhost wave in the DAG store (1-validator committee in test_state).
        let leader_digest = StatementBlock::compute_digest(0, 3, &[], &[]);
        let leader_block = StatementBlock {
            author: 0,
            round: 3,
            parents: Vec::new(),
            transactions: Vec::new(),
            statements: Vec::new(),
            signature: kovanica_types::Signature([0u8; 64]),
            digest: leader_digest,
            merkle_root: Hash::zero(),
        };
        state
            .consensus_store
            .put_block(&leader_block)
            .expect("store leader block");

        let subdag = kovanica_types::CommittedSubDag {
            blocks: vec![leader_block.clone()],
            leader: leader_block,
            leader_round: 3,
            leader_author: 0,
            non_blue: Vec::new(),
        };
        let state_root = Hash::new(b"ghost-state-root");
        let valid_ghost_header = kovanica_types::leader_header(
            &subdag,
            0,
            Hash::zero(),
            state_root,
            0,
            Hash::zero(),
            true,
        );

        {
            let txn = storage.begin_write().unwrap();
            storage
                .state()
                .save_leader_header(&txn, &valid_ghost_header)
                .unwrap();
            storage
                .state()
                .save_commit_seal(
                    &txn,
                    0,
                    &CommitSeal {
                        authority_index: 0,
                        signature: kovanica_types::Signature([0xaa; 64]),
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }

        let ok = handle_light_client_checkpoint(json!([0]), state.clone())
            .await
            .unwrap();
        assert_eq!(ok["verified"], json!(true));

        // Tamper with blue_root on a MysticGhost header at height 1: verify_colouring must fail.
        let mut bad_ghost_header = valid_ghost_header.clone();
        bad_ghost_header.committed_height = 1;
        bad_ghost_header.blue_root = Hash::new(b"tampered-blue-root");
        {
            let txn = storage.begin_write().unwrap();
            storage
                .state()
                .save_leader_header(&txn, &bad_ghost_header)
                .unwrap();
            storage
                .state()
                .save_commit_seal(
                    &txn,
                    1,
                    &CommitSeal {
                        authority_index: 0,
                        signature: kovanica_types::Signature([0xbb; 64]),
                    },
                )
                .unwrap();
            txn.commit().unwrap();
        }

        let bad = handle_light_client_checkpoint(json!([1]), state)
            .await
            .unwrap();
        assert_eq!(bad["verified"], json!(false));
    }

    #[tokio::test]
    async fn mining_and_dag_rpc_methods_work() {
        std::env::set_var("KOVANICA_TEST_TARGET_BITS", "0x207fffff");
        let (_dir, storage) = open_storage();
        let mut state = test_state(storage.clone());
        state.mempool = Arc::new(Mempool::new(
            MempoolConfig::default(),
            storage.clone(),
            kovanica_types::SigningContext::new(kovanica_params::CHAIN_ID_HYBRID_TESTNET),
        ));
        state.mining_enabled = true;
        state.mining_threads = 4;

        // 1. get_mining_info
        let info = handle_get_mining_info(json!([]), state.clone())
            .await
            .expect("mining info");
        assert_eq!(info["chain_id"], kovanica_params::CHAIN_ID_HYBRID_TESTNET);
        assert_eq!(info["mining_enabled"], true);
        assert_eq!(info["mining_threads"], 4);
        assert_eq!(info["target_block_time_ms"], 4000);
        assert_eq!(info["ghostdag_k"], 5);

        // 2. get_dag_tips (empty)
        let tips = handle_get_dag_tips(json!([]), state.clone())
            .await
            .expect("dag tips");
        assert_eq!(tips["chain_id"], kovanica_params::CHAIN_ID_HYBRID_TESTNET);
        assert_eq!(tips["count"], 0);

        // 3. get_work: rejects missing, empty, or invalid address
        let addr = kovanica_types::Address([0x42; 32]);
        assert!(matches!(
            handle_get_work(json!({ "author": 7 }), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));
        assert!(matches!(
            handle_get_work(json!([]), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));
        assert!(matches!(
            handle_get_work(json!(["invalid_garbage_address"]), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));
        assert!(matches!(
            handle_get_work(json!([addr.encode_legacy_hex()]), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));

        // Valid get_work with address in object
        let work = handle_get_work(
            json!({ "author": 7, "address": addr.encode() }),
            state.clone(),
        )
        .await
        .expect("get work");
        assert_eq!(work["chain_id"], kovanica_params::CHAIN_ID_HYBRID_TESTNET);
        assert_eq!(work["author"], 7);
        assert_eq!(work["round"], 1);
        assert_eq!(work["payout_address"], addr.encode());
        assert!(work["header"].is_object());
        assert!(work["parent_refs"].is_array());

        // Valid get_work with address in array
        let work_by_addr = handle_get_work(serde_json::json!([addr.encode()]), state.clone())
            .await
            .expect("get work by address");
        assert_eq!(
            work_by_addr["chain_id"],
            kovanica_params::CHAIN_ID_HYBRID_TESTNET
        );
        assert_eq!(work_by_addr["payout_address"], addr.encode());
        assert!(work_by_addr["header"].is_object());

        // 4. submit_work with a mined block
        let header: kovanica_types::BlockHeader =
            serde_json::from_value(work["header"].clone()).expect("valid header from template");
        assert_eq!(header.payout, Some(addr));
        let mined = kovanica_consensus::mine_header(header, 500_000).expect("should mine block");

        // Tampering with payout address must fail PoW verification
        let mut tampered_payout = mined.clone();
        tampered_payout.payout = Some(kovanica_types::Address([0x99; 32]));
        assert!(matches!(
            handle_submit_work(json!({ "header": tampered_payout }), state.clone()).await,
            Err(RpcError::ExecutionError(_))
        ));

        // Submitting with missing payout on hybrid must fail
        let mut no_payout = mined.clone();
        no_payout.payout = None;
        assert!(matches!(
            handle_submit_work(json!({ "header": no_payout }), state.clone()).await,
            Err(RpcError::InvalidParams(_))
        ));

        let submit_res = handle_submit_work(json!({ "header": mined }), state.clone())
            .await
            .expect("submit work");
        assert_eq!(submit_res["accepted"], true);

        // Verify block is now in DAG store
        let tips_after = handle_get_dag_tips(json!([]), state.clone())
            .await
            .expect("dag tips after submit");
        assert_eq!(tips_after["count"], 1);

        // Submitting an invalid block must fail
        let mut bad_header = mined.clone();
        bad_header.nonce = bad_header.nonce.wrapping_add(999_999);
        assert!(handle_submit_work(json!({ "header": bad_header }), state)
            .await
            .is_err());
        std::env::remove_var("KOVANICA_TEST_TARGET_BITS");
    }

    #[tokio::test]
    async fn legacy_submit_work_rejected_without_writes() {
        let (_dir, storage) = open_storage();
        let mut state = test_state(storage.clone());
        // Node running on devnet (3), a non-hybrid legacy chain
        state.mempool = Arc::new(Mempool::new(
            MempoolConfig::default(),
            storage.clone(),
            kovanica_types::SigningContext::new(kovanica_types::signing::chain_id::DEVNET),
        ));

        let header = kovanica_types::BlockHeader::new(
            kovanica_types::signing::chain_id::DEVNET,
            1,
            0,
            vec![],
            kovanica_types::Hash::zero(),
            1_700_000_000_000,
            0x207fffff,
            0,
        );
        let mined = kovanica_consensus::mine_header(header, 10_000).expect("mined header");

        // submitWork must be rejected because devnet is not a hybrid network
        let res = handle_submit_work(json!({ "header": mined }), state.clone()).await;
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("only available on hybrid PoW networks"),
            "Error was: {err_msg}"
        );

        // Verify NO blocks were written to consensus_store
        assert!(!state
            .consensus_store
            .has_block(&mined.to_statement_block(vec![]).digest)
            .unwrap());
    }

    #[tokio::test]
    async fn submit_work_easier_target_and_missing_parents_rejected() {
        let (_dir, storage) = open_storage();
        let mut state = test_state(storage.clone());
        state.mempool = Arc::new(Mempool::new(
            MempoolConfig::default(),
            storage.clone(),
            kovanica_types::SigningContext::new(kovanica_params::CHAIN_ID_HYBRID_TESTNET),
        ));

        // 1. Submit a block referencing a non-existent parent
        let missing_parent = kovanica_types::BlockReference {
            author: 1,
            round: 1,
            digest: kovanica_types::Hash([0x99; 32]),
        };
        let payout = kovanica_types::Address([0x12; 32]);
        let header_missing_parent = kovanica_types::BlockHeader::new_with_payout(
            kovanica_params::CHAIN_ID_HYBRID_TESTNET,
            2,
            0,
            vec![missing_parent],
            kovanica_types::Hash::zero(),
            1_700_000_010_000,
            0x207fffff,
            0,
            payout,
        );
        let mined_missing_parent =
            kovanica_consensus::mine_header(header_missing_parent, 10_000).unwrap();
        let err_missing =
            handle_submit_work(json!({ "header": mined_missing_parent }), state.clone())
                .await
                .unwrap_err();
        assert!(err_missing.to_string().contains("not found"));

        // 2. Submit a block with an easier self-declared target bits than required
        // Required for round 1 (empty parents) with test target is 0x207fffff.
        // Declare an even easier target: 0x2100ffff.
        let header_easy = kovanica_types::BlockHeader::new_with_payout(
            kovanica_params::CHAIN_ID_HYBRID_TESTNET,
            1,
            0,
            vec![],
            kovanica_types::Hash::zero(),
            1_700_000_000_000,
            0x2100ffff,
            0,
            payout,
        );
        let mined_easy = kovanica_consensus::mine_header(header_easy, 10_000).unwrap();
        let err_easy = handle_submit_work(json!({ "header": mined_easy }), state.clone())
            .await
            .unwrap_err();
        assert!(err_easy
            .to_string()
            .contains("does not match required DAA target"));
    }

    #[tokio::test]
    async fn test_submit_work_rejects_far_future_timestamp_with_clock_drift_check() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(Storage::new(dir.path().join("state.redb")).unwrap());
        let mut state = test_state(storage.clone());
        state.mempool = Arc::new(Mempool::new(
            MempoolConfig::default(),
            storage.clone(),
            kovanica_types::SigningContext::new(kovanica_params::CHAIN_ID_HYBRID_TESTNET),
        ));

        // Far-future timestamp (year 2128, 5_000_000_000_000 ms) on round 0 (no parents)
        let header_future = kovanica_types::BlockHeader::new_with_payout(
            kovanica_params::CHAIN_ID_HYBRID_TESTNET,
            0,
            0,
            vec![],
            kovanica_types::Hash::zero(),
            5_000_000_000_000u64,
            0x207fffff,
            0,
            kovanica_types::Address([0x12; 32]),
        );
        let mined_future = kovanica_consensus::mine_header(header_future, 10_000).unwrap();

        let res = handle_submit_work(json!({ "header": mined_future }), state).await;
        assert!(
            res.is_err(),
            "submitWork must reject block with far-future timestamp (year 2128)"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("drift") || err_msg.contains("timestamp"),
            "error must specify timestamp drift violation: {err_msg}"
        );
    }

    #[tokio::test]
    async fn test_submit_work_routes_through_block_submission_channel() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(Storage::new(dir.path().join("state.redb")).unwrap());
        let mut state = test_state(storage.clone());
        state.mempool = Arc::new(Mempool::new(
            MempoolConfig::default(),
            storage.clone(),
            kovanica_types::SigningContext::new(kovanica_params::CHAIN_ID_HYBRID_TESTNET),
        ));

        let (sub_tx, mut sub_rx) =
            tokio::sync::mpsc::channel(crate::LOCAL_BLOCK_SUBMISSION_CAPACITY);
        state.block_submission = Some(sub_tx);

        let header = kovanica_types::BlockHeader::new_with_payout(
            kovanica_params::CHAIN_ID_HYBRID_TESTNET,
            0,
            0,
            vec![],
            kovanica_types::Hash::zero(),
            1_700_000_000_000,
            0x207fffff,
            0,
            kovanica_types::Address([0x12; 32]),
        );
        let mined = kovanica_consensus::mine_header(header, 10_000).unwrap();
        let expected_digest = mined.to_statement_block(vec![]).digest;

        // Spawn mock handler for block_submission queue to verify routing
        tokio::spawn(async move {
            if let Some(sub) = sub_rx.recv().await {
                assert_eq!(sub.block.digest, expected_digest);
                let _ = sub
                    .respond_to
                    .send(Ok(crate::LocalBlockAdmissionOutcome::Admitted {
                        digest: expected_digest,
                    }));
            }
        });

        let res = handle_submit_work(json!({ "header": mined }), state.clone()).await;
        assert!(
            res.is_ok(),
            "submitWork successfully routes through block_submission"
        );
        let val = res.unwrap();
        assert_eq!(val["accepted"], true);
        assert_eq!(
            val["digest"],
            format!("0x{}", hex::encode(expected_digest.0))
        );
    }

    #[tokio::test]
    async fn estimate_gas_and_call_work_for_transfers_and_plain_accounts() {
        let (_dir, storage) = open_storage();
        let state = test_state(storage);

        // Missing params -> error
        let err = handle_estimate_gas(json!([]), state.clone()).await;
        assert!(err.is_err());

        let err = handle_call(json!([]), state.clone()).await;
        assert!(err.is_err());

        // Estimate gas for plain transfer: 21,000 gas = 0x5208
        let target = Address([0x44; 32]);
        let estimate = handle_estimate_gas(
            json!([{
                "from": format!("0x{}", hex::encode([0x11; 32])),
                "to": format!("0x{}", hex::encode(target.0)),
                "value": "0x100"
            }]),
            state.clone(),
        )
        .await
        .expect("estimateGas ok");
        assert_eq!(estimate, json!("0x5208"));

        // Call on plain address returns 0x
        let call_res = handle_call(
            json!([{
                "to": format!("0x{}", hex::encode(target.0)),
                "data": "0x1234"
            }]),
            state.clone(),
        )
        .await
        .expect("call ok");
        assert_eq!(call_res, json!("0x"));
    }

    #[tokio::test]
    async fn test_get_block_by_number_and_hash_and_leader_timestamp() {
        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());

        // Create genesis block at round 0 and two consecutive PoW leader blocks
        let ts0 = 1_700_000_096_000u64;
        let ts1 = 1_700_000_100_000u64;
        let ts2 = 1_700_000_104_000u64; // +4s later

        let pow_hash0 = Hash([0x10; 32]);
        let pow_hash1 = Hash([0x11; 32]);
        let pow_hash2 = Hash([0x12; 32]);

        let stmts0 = kovanica_types::encode_pow_statement(
            ts0,
            0x1f7f_ffff,
            100,
            Some(pow_hash0),
            Some(Address([0x00; 32])),
        );
        let block0 = StatementBlock {
            author: 0,
            round: 0,
            parents: vec![],
            transactions: vec![],
            statements: stmts0,
            signature: kovanica_types::Signature([0u8; 64]),
            digest: Hash([0x20; 32]),
            merkle_root: Hash::zero(),
        };

        let stmts1 = kovanica_types::encode_pow_statement(
            ts1,
            0x1f7f_ffff,
            101,
            Some(pow_hash1),
            Some(Address([0x01; 32])),
        );
        let block1 = StatementBlock {
            author: 0,
            round: 1,
            parents: vec![kovanica_types::BlockReference {
                author: 0,
                round: 0,
                digest: block0.digest,
            }],
            transactions: vec![],
            statements: stmts1,
            signature: kovanica_types::Signature([1u8; 64]),
            digest: Hash([0x21; 32]),
            merkle_root: Hash::zero(),
        };

        let stmts2 = kovanica_types::encode_pow_statement(
            ts2,
            0x1f7f_ffff,
            102,
            Some(pow_hash2),
            Some(Address([0x02; 32])),
        );
        let block2 = StatementBlock {
            author: 0,
            round: 2,
            parents: vec![kovanica_types::BlockReference {
                author: 0,
                round: 1,
                digest: block1.digest,
            }],
            transactions: vec![],
            statements: stmts2,
            signature: kovanica_types::Signature([2u8; 64]),
            digest: Hash([0x22; 32]),
            merkle_root: Hash::zero(),
        };

        // Put blocks in consensus_store
        state.consensus_store.put_block(&block0).unwrap();
        state.consensus_store.put_block(&block1).unwrap();
        state.consensus_store.put_block(&block2).unwrap();

        // Save leader headers at committed height 1 and 2, with timestamp 0
        // (canonical stored headers keep timestamp 0 for light verifier compatibility)
        let header1 = LeaderHeader {
            committed_height: 1,
            leader_round: 1,
            leader_digest: block1.digest,
            leader_author: 0,
            parent_leader_digest: block0.digest,
            tx_merkle_root: Hash::zero(),
            executed_tx_root: Hash::zero(),
            non_blue_root: Hash::zero(),
            blue_root: Hash::zero(),
            mysticghost: true,
            state_root: Hash([0x31; 32]),
            epoch: 0,
            committee_hash: Hash::zero(),
            timestamp: 0,
        };
        let header2 = LeaderHeader {
            committed_height: 2,
            leader_round: 2,
            leader_digest: block2.digest,
            leader_author: 0,
            parent_leader_digest: block1.digest,
            tx_merkle_root: Hash::zero(),
            executed_tx_root: Hash::zero(),
            non_blue_root: Hash::zero(),
            blue_root: Hash::zero(),
            mysticghost: true,
            state_root: Hash([0x32; 32]),
            epoch: 0,
            committee_hash: Hash::zero(),
            timestamp: 0,
        };

        {
            let txn = storage.begin_write().unwrap();
            storage.state().save_leader_header(&txn, &header1).unwrap();
            storage.state().save_leader_header(&txn, &header2).unwrap();
            storage
                .consensus()
                .set_committed_leader_height(&txn, 2)
                .unwrap();
            txn.commit().unwrap();
        }

        // Test 1: getBlockByNumber returns non-null block for height 1
        let res_num1 = handle_get_block_by_number(json!(["0x1", false]), state.clone())
            .await
            .expect("getBlockByNumber(1) should succeed");
        assert!(!res_num1.is_null());
        assert_eq!(
            res_num1["hash"],
            json!(format!("0x{}", hex::encode(block1.digest.0)))
        );
        assert_eq!(res_num1["number"], json!("0x1"));
        assert_eq!(res_num1["round"], json!("0x1"));
        assert_eq!(res_num1["timestamp"], json!(ts1));
        assert_eq!(res_num1["nonce"], json!(101));
        assert_eq!(
            res_num1["pow_hash"],
            json!(format!("0x{}", hex::encode(pow_hash1.0)))
        );
        assert_eq!(res_num1["transactions"], json!([]));

        // Test 2: getBlockByHash returns non-null matching block
        let block1_hash_hex = format!("0x{}", hex::encode(block1.digest.0));
        let res_hash1 = handle_get_block_by_hash(json!([block1_hash_hex, false]), state.clone())
            .await
            .expect("getBlockByHash should succeed");
        assert!(!res_hash1.is_null());
        assert_eq!(res_hash1["hash"], res_num1["hash"]);
        assert_eq!(res_hash1["number"], res_num1["number"]);
        assert_eq!(res_hash1["timestamp"], res_num1["timestamp"]);

        // Test 3: getBlockByNumber with integer number and full_transactions default
        let res_num2 = handle_get_block_by_number(json!([2]), state.clone())
            .await
            .expect("getBlockByNumber(2) should succeed");
        assert!(!res_num2.is_null());
        assert_eq!(res_num2["number"], json!("0x2"));
        assert_eq!(res_num2["timestamp"], json!(ts2));
        assert!(res_num2["transactions"].is_array());

        // Test 4: getBlockByHash with full_transactions default
        let res_hash_def = handle_get_block_by_hash(json!([block1_hash_hex]), state.clone())
            .await
            .expect("getBlockByHash(default) should succeed");
        assert!(!res_hash_def.is_null());
        assert!(res_hash_def["transactions"].is_array());

        // Test 5: "latest" and "earliest" tags
        let res_latest = handle_get_block_by_number(json!(["latest"]), state.clone())
            .await
            .expect("getBlockByNumber(latest) should succeed");
        assert_eq!(res_latest["number"], json!("0x2"));
        assert_eq!(
            res_latest["hash"],
            json!(format!("0x{}", hex::encode(block2.digest.0)))
        );

        let res_earliest = handle_get_block_by_number(json!(["earliest"]), state.clone())
            .await
            .expect("getBlockByNumber(earliest) should succeed");
        assert_eq!(res_earliest["round"], json!("0x0"));
        assert_eq!(
            res_earliest["hash"],
            json!(format!("0x{}", hex::encode(block0.digest.0)))
        );
        // Missing header fields on round 0 are JSON null, not omitted
        assert!(res_earliest.as_object().unwrap().contains_key("state_root"));
        assert_eq!(res_earliest["state_root"], Value::Null);
        assert_eq!(res_earliest["tx_merkle_root"], Value::Null);

        // Test 6: getBlockHeaderByNumber for latest and earliest
        let hdr_latest = handle_get_block_header_by_number(json!(["latest"]), state.clone())
            .await
            .expect("getBlockHeaderByNumber(latest) should succeed");
        assert!(!hdr_latest.is_null());

        let hdr_earliest = handle_get_block_header_by_number(json!(["earliest"]), state.clone())
            .await
            .expect("getBlockHeaderByNumber(earliest) should succeed");
        assert!(!hdr_earliest.is_null());

        // Test 7: Height above tip returns null
        let res_above_tip = handle_get_block_by_number(json!(["0x3"]), state.clone())
            .await
            .expect("getBlockByNumber(3) above tip should succeed");
        assert!(res_above_tip.is_null());

        let res_unknown = handle_get_block_by_number(json!(["0x999"]), state.clone())
            .await
            .expect("getBlockByNumber(999) should succeed");
        assert!(res_unknown.is_null());

        // Test 8: Unknown hash returns null (bounded, no scan)
        let res_unknown_hash = handle_get_block_by_hash(
            json!([format!("0x{}", hex::encode([0xff; 32]))]),
            state.clone(),
        )
        .await
        .expect("getBlockByHash(unknown) should succeed");
        assert!(res_unknown_hash.is_null());

        // Test 9: Unsupported tags return InvalidParams
        let res_pending = handle_get_block_by_number(json!(["pending"]), state.clone()).await;
        assert!(res_pending.is_err());
        let res_finalized = handle_get_block_by_number(json!(["finalized"]), state.clone()).await;
        assert!(res_finalized.is_err());

        // Test 10: getLeaderHeader hash == stored header hash (timestamp 0), pow_timestamp > 0 and non-decreasing
        let lh1 = handle_get_leader_header(json!(["0x1"]), state.clone())
            .await
            .expect("getLeaderHeader(1) should succeed");
        assert!(!lh1.is_null());
        assert_eq!(lh1["hash"], json!(to_hex(header1.hash().as_ref())));
        assert_eq!(lh1["timestamp"], json!("0x0"));
        let lh1_pow_ts = lh1["pow_timestamp"].as_u64().expect("pow_timestamp number");
        assert_eq!(lh1_pow_ts, ts1);
        assert!(lh1_pow_ts > 0);

        let lh2 = handle_get_leader_header(json!(["0x2"]), state.clone())
            .await
            .expect("getLeaderHeader(2) should succeed");
        assert!(!lh2.is_null());
        assert_eq!(lh2["hash"], json!(to_hex(header2.hash().as_ref())));
        assert_eq!(lh2["timestamp"], json!("0x0"));
        let lh2_pow_ts = lh2["pow_timestamp"].as_u64().expect("pow_timestamp number");
        assert_eq!(lh2_pow_ts, ts2);
        assert!(lh2_pow_ts > 0);

        // Timestamps are non-decreasing along the chain
        assert!(lh2_pow_ts >= lh1_pow_ts);

        // getBlockByHash by the leader header hash, not only the block digest.
        assert_ne!(header1.hash(), block1.digest);
        let by_header_hash = handle_get_block_by_hash(
            json!([to_hex(header1.hash().as_ref()), false]),
            state.clone(),
        )
        .await
        .expect("getBlockByHash(header hash)");
        assert_eq!(by_header_hash["hash"], res_num1["hash"]);
        assert_eq!(by_header_hash["height"], json!("0x1"));

        // Replacing the header drops the previous header hash.
        let old_hash = header1.hash();
        let mut replaced = header1.clone();
        replaced.state_root = Hash([0x99; 32]);
        assert_ne!(replaced.hash(), old_hash);
        {
            let txn = storage.begin_write().unwrap();
            storage.state().save_leader_header(&txn, &replaced).unwrap();
            txn.commit().unwrap();
        }
        let stale = handle_get_block_by_hash(json!([to_hex(old_hash.as_ref())]), state.clone())
            .await
            .unwrap();
        assert!(stale.is_null(), "replaced header hash must be a miss");
        let fresh = handle_get_block_by_hash(
            json!([to_hex(replaced.hash().as_ref()), false]),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(fresh["hash"], res_num1["hash"]);
        assert_eq!(fresh["height"], json!("0x1"));
        assert_eq!(
            fresh["state_root"],
            json!(to_hex(replaced.state_root.as_ref()))
        );
    }

    #[tokio::test]
    async fn legacy_block_height_fallback_does_not_report_a_round_as_height() {
        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());
        let mut block = StatementBlock {
            author: 0,
            round: 4,
            parents: vec![],
            transactions: vec![],
            statements: vec![],
            signature: kovanica_types::Signature([0u8; 64]),
            digest: Hash::zero(),
            merkle_root: Hash::zero(),
        };
        block.digest = StatementBlock::compute_digest(
            block.author,
            block.round,
            &block.parents,
            &block.transactions,
        );
        {
            let txn = storage.begin_write().unwrap();
            storage.blocks().put_block(&txn, &block, &[]).unwrap();
            storage
                .consensus()
                .set_committed_leader_height(&txn, 10)
                .unwrap();
            txn.commit().unwrap();
        }
        let res = handle_get_block_by_number(json!([4, false]), state)
            .await
            .expect("legacy round row");
        assert_eq!(res["round"], json!("0x4"));
        assert!(
            res["height"].is_null(),
            "a block_height key is a round, not a committed height"
        );
    }

    #[tokio::test]
    async fn get_block_by_hash_cost_stays_bounded_as_height_grows() {
        const ROWS: u64 = 4_096;
        const LOOKUPS: u64 = 32;

        let (_dir, storage) = open_storage();
        let state = test_state(storage.clone());
        let headers: Vec<LeaderHeader> = (0..ROWS).map(indexed_header).collect();
        {
            let txn = storage.begin_write().unwrap();
            for header in &headers {
                storage.state().save_leader_header(&txn, header).unwrap();
            }
            txn.commit().unwrap();
        }
        for step in 0..LOOKUPS {
            let header = &headers[(step * 127) as usize % headers.len()];
            let block = statement_block(header.leader_digest, header.leader_round);
            state.consensus_store.put_block(&block).unwrap();
        }

        let one_scan = median_header_scan(&storage);
        let mut index_samples = Vec::with_capacity(LOOKUPS as usize);
        let index_started = std::time::Instant::now();
        for step in 0..LOOKUPS {
            let header = &headers[(step * 127) as usize % headers.len()];
            let found = find_leader_header_by_hash(&storage, &header.hash())
                .unwrap()
                .expect("index hit");
            assert_eq!(found.committed_height, header.committed_height);
            index_samples.push(found.committed_height);
        }
        let index_time = index_started.elapsed();
        assert_eq!(index_samples.len(), LOOKUPS as usize);

        let rpc_started = std::time::Instant::now();
        for step in 0..LOOKUPS {
            let header = &headers[(step * 127) as usize % headers.len()];
            let res = handle_get_block_by_hash(
                json!([to_hex(header.hash().as_ref()), false]),
                state.clone(),
            )
            .await
            .expect("getBlockByHash");
            assert_eq!(res["height"], quantity(header.committed_height));
            assert_eq!(res["hash"], json!(to_hex(header.leader_digest.as_ref())));
        }
        let rpc_time = rpc_started.elapsed();

        assert!(
            index_time.saturating_mul(4) < one_scan.saturating_mul(LOOKUPS as u32),
            "getBlockByHash index cost grew with height: {LOOKUPS} lookups took {index_time:?}, one full scan took {one_scan:?}"
        );
        assert!(
            rpc_time < index_time.saturating_mul(15) + std::time::Duration::from_millis(250),
            "getBlockByHash took {rpc_time:?} against an index lookup of {index_time:?}"
        );
    }

    fn indexed_header(height: u64) -> LeaderHeader {
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&height.to_le_bytes());
        digest[8] = 0xA5;
        LeaderHeader {
            committed_height: height,
            leader_round: height,
            leader_digest: Hash(digest),
            leader_author: 0,
            parent_leader_digest: Hash::zero(),
            tx_merkle_root: Hash::zero(),
            executed_tx_root: Hash::zero(),
            non_blue_root: Hash::zero(),
            blue_root: Hash::zero(),
            mysticghost: false,
            state_root: Hash(digest),
            epoch: 0,
            committee_hash: Hash::zero(),
            timestamp: 0,
        }
    }

    fn statement_block(digest: Hash, round: u64) -> StatementBlock {
        StatementBlock {
            author: 0,
            round,
            parents: vec![],
            transactions: vec![],
            statements: vec![],
            signature: kovanica_types::Signature([0u8; 64]),
            digest,
            merkle_root: Hash::zero(),
        }
    }

    fn median_header_scan(storage: &Storage) -> std::time::Duration {
        use redb::ReadableTable;

        let mut samples = [std::time::Duration::ZERO; 3];
        for sample in &mut samples {
            let started = std::time::Instant::now();
            let txn = storage.begin_read().unwrap();
            let table = txn
                .open_table(kovanica_storage::tables::LEADER_HEADERS)
                .unwrap();
            let mut checksum = 0u64;
            for entry in table.iter().unwrap() {
                let (_height, value) = entry.unwrap();
                let bytes = value.value();
                let header: LeaderHeader = bincode::deserialize(&bytes).unwrap();
                checksum = checksum.wrapping_add(header.committed_height);
            }
            assert!(checksum > 0);
            *sample = started.elapsed();
        }
        samples.sort();
        samples[1]
    }

    #[test]
    fn mempool_percentile_edge_cases_empty_single_two_uniform_and_extreme() {
        // 0 elements (empty)
        assert_eq!(
            summarize_fee_rates(&[]),
            FeeRatePercentiles {
                min: None,
                p50: None,
                p90: None,
                max: None,
            }
        );
        assert_eq!(compute_nearest_rank_percentile(&[], 0), None);
        assert_eq!(compute_nearest_rank_percentile(&[], 50), None);
        assert_eq!(compute_nearest_rank_percentile(&[], 90), None);
        assert_eq!(compute_nearest_rank_percentile(&[], 100), None);

        // 1 element
        assert_eq!(
            summarize_fee_rates(&[42]),
            FeeRatePercentiles {
                min: Some(42),
                p50: Some(42),
                p90: Some(42),
                max: Some(42),
            }
        );
        assert_eq!(compute_nearest_rank_percentile(&[42], 0), Some(42));
        assert_eq!(compute_nearest_rank_percentile(&[42], 100), Some(42));
        assert_eq!(compute_nearest_rank_percentile(&[42], 255), Some(42));

        // 2 elements: nearest-rank p50 = ceil(2*50/100) = 1 -> index 0; p90 = ceil(2*90/100) = 2 -> index 1
        assert_eq!(
            summarize_fee_rates(&[100, 10]),
            FeeRatePercentiles {
                min: Some(10),
                p50: Some(10),
                p90: Some(100),
                max: Some(100),
            }
        );

        // Uniform / identical fees
        assert_eq!(
            summarize_fee_rates(&[7, 7, 7, 7, 7]),
            FeeRatePercentiles {
                min: Some(7),
                p50: Some(7),
                p90: Some(7),
                max: Some(7),
            }
        );

        // Extreme u64::MAX fees (no overflow)
        assert_eq!(
            summarize_fee_rates(&[u64::MAX]),
            FeeRatePercentiles {
                min: Some(u64::MAX),
                p50: Some(u64::MAX),
                p90: Some(u64::MAX),
                max: Some(u64::MAX),
            }
        );
        assert_eq!(
            summarize_fee_rates(&[0, u64::MAX]),
            FeeRatePercentiles {
                min: Some(0),
                p50: Some(0),
                p90: Some(u64::MAX),
                max: Some(u64::MAX),
            }
        );
        assert_eq!(
            summarize_fee_rates(&[u64::MAX, u64::MAX - 2, u64::MAX - 1]),
            FeeRatePercentiles {
                min: Some(u64::MAX - 2),
                p50: Some(u64::MAX - 1),
                p90: Some(u64::MAX),
                max: Some(u64::MAX),
            }
        );
        assert_eq!(
            summarize_fee_rates(&[u64::MAX; 5]),
            FeeRatePercentiles {
                min: Some(u64::MAX),
                p50: Some(u64::MAX),
                p90: Some(u64::MAX),
                max: Some(u64::MAX),
            }
        );

        // Multi-element unsorted distribution (10 elements: 10..=100)
        assert_eq!(
            summarize_fee_rates(&[100, 10, 50, 20, 90, 30, 80, 40, 70, 60]),
            FeeRatePercentiles {
                min: Some(10),
                p50: Some(50),
                p90: Some(90),
                max: Some(100),
            }
        );
    }

    #[test]
    fn normalize_mempool_fee_stats_enforces_empty_and_monotonic_invariants() {
        // Empty pool must zero total_bytes and null all fee fields.
        let empty = normalize_mempool_fee_stats(kovanica_mempool::MempoolFeeStats {
            pending_count: 0,
            total_bytes: 999,
            min_fee_per_byte: Some(1),
            p50_fee_per_byte: Some(2),
            p90_fee_per_byte: Some(3),
            max_fee_per_byte: Some(4),
        });
        assert_eq!(empty, kovanica_mempool::MempoolFeeStats::default());

        // Extreme u64::MAX values stay exact and monotonic.
        let extreme = normalize_mempool_fee_stats(kovanica_mempool::MempoolFeeStats {
            pending_count: 2,
            total_bytes: 512,
            min_fee_per_byte: Some(u64::MAX),
            p50_fee_per_byte: Some(u64::MAX),
            p90_fee_per_byte: Some(u64::MAX),
            max_fee_per_byte: Some(u64::MAX),
        });
        assert_eq!(extreme.min_fee_per_byte, Some(u64::MAX));
        assert_eq!(extreme.p50_fee_per_byte, Some(u64::MAX));
        assert_eq!(extreme.p90_fee_per_byte, Some(u64::MAX));
        assert_eq!(extreme.max_fee_per_byte, Some(u64::MAX));

        // Out-of-order percentile bounds are clamped monotonically without overflow.
        let clamped = normalize_mempool_fee_stats(kovanica_mempool::MempoolFeeStats {
            pending_count: 3,
            total_bytes: 300,
            min_fee_per_byte: Some(50),
            p50_fee_per_byte: Some(10),
            p90_fee_per_byte: Some(200),
            max_fee_per_byte: Some(100),
        });
        assert_eq!(clamped.min_fee_per_byte, Some(50));
        assert_eq!(clamped.p50_fee_per_byte, Some(50));
        assert_eq!(clamped.p90_fee_per_byte, Some(100));
        assert_eq!(clamped.max_fee_per_byte, Some(100));
    }
}
