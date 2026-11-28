//! RPC method definitions and handlers for Kovanica contract entry points.

use crate::{RpcError, RpcState};
use kovanica_common::{Address, Amount, Hash, Timestamp};
use kovanica_vault::VestingSchedule;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn contract_needs_signature(entry: &str) -> RpcError {
    RpcError::NotImplemented(format!(
        "{entry}: contract calls over RPC are not wired to the node; submit a signed \
         transaction with kovanica_sendRawTransaction"
    ))
}

// ============================================================================
// HTLC Methods
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct HtlcCreateParams {
    pub claimer: Address,
    pub amount: Amount,
    pub hash_lock: Hash,
    pub expiry: Timestamp,
}

#[derive(Debug, Serialize)]
pub struct HtlcCreateResult {
    pub swap_id: Hash,
}

#[derive(Debug, Deserialize)]
pub struct HtlcClaimParams {
    pub id: Hash,
    pub preimage: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct HtlcClaimResult {
    pub ok: bool,
}

#[derive(Debug, Deserialize)]
pub struct HtlcRefundParams {
    pub id: Hash,
}

#[derive(Debug, Serialize)]
pub struct HtlcRefundResult {
    pub ok: bool,
}

pub async fn handle_htlc_create(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("htlc_create"))
}

pub async fn handle_htlc_claim(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("htlc_claim"))
}

pub async fn handle_htlc_refund(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("htlc_refund"))
}

// ============================================================================
// Vault Methods
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct VaultCreateParams {
    pub beneficiary: Address,
    pub amount: Amount,
    pub schedule: VestingSchedule,
}

#[derive(Debug, Serialize)]
pub struct VaultCreateResult {
    pub vault_id: Hash,
}

#[derive(Debug, Deserialize)]
pub struct VaultClaimParams {
    pub id: Hash,
}

#[derive(Debug, Serialize)]
pub struct VaultClaimResult {
    pub amount_claimed: Amount,
}

#[derive(Debug, Deserialize)]
pub struct VaultCancelParams {
    pub id: Hash,
}

#[derive(Debug, Serialize)]
pub struct VaultCancelResult {
    pub ok: bool,
}

pub async fn handle_vault_create(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("vault_create"))
}

pub async fn handle_vault_claim(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("vault_claim"))
}

pub async fn handle_vault_cancel(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("vault_cancel"))
}

// ============================================================================
// Multisig Methods
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct MultisigCreateParams {
    pub owners: Vec<Address>,
    pub threshold: u32,
}

#[derive(Debug, Serialize)]
pub struct MultisigCreateResult {
    pub multisig_id: Hash,
}

#[derive(Debug, Deserialize)]
pub struct MultisigProposeParams {
    pub multisig_id: Hash,
    pub to: Address,
    pub amount: Amount,
    pub data: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct MultisigProposeResult {
    pub tx_id: u64,
}

#[derive(Debug, Deserialize)]
pub struct MultisigConfirmParams {
    pub id: Hash,
    pub tx_id: u64,
}

#[derive(Debug, Serialize)]
pub struct MultisigConfirmResult {
    pub ok: bool,
}

#[derive(Debug, Deserialize)]
pub struct MultisigExecuteParams {
    pub id: Hash,
    pub tx_id: u64,
}

#[derive(Debug, Serialize)]
pub struct MultisigExecuteResult {
    pub ok: bool,
}

pub async fn handle_multisig_create(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("multisig_create"))
}

pub async fn handle_multisig_propose(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("multisig_propose"))
}

pub async fn handle_multisig_confirm(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("multisig_confirm"))
}

pub async fn handle_multisig_execute(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(contract_needs_signature("multisig_execute"))
}

// ============================================================================
// Token Methods
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct TokenCreateParams {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub initial_supply: Amount,
    /// Optional artwork (`https://…` or `data:image/…`), empty when absent.
    #[serde(default)]
    pub icon: String,
}

#[derive(Debug, Serialize)]
pub struct TokenCreateResult {
    pub contract_address: Address,
}

#[derive(Debug, Deserialize)]
pub struct TokenTransferParams {
    pub to: Address,
    pub amount: Amount,
}

#[derive(Debug, Serialize)]
pub struct TokenTransferResult {
    pub ok: bool,
}

#[derive(Debug, Deserialize)]
pub struct TokenMintParams {
    pub to: Address,
    pub amount: Amount,
}

#[derive(Debug, Serialize)]
pub struct TokenMintResult {
    pub ok: bool,
}

#[derive(Debug, Deserialize)]
pub struct TokenBurnParams {
    pub amount: Amount,
}

#[derive(Debug, Serialize)]
pub struct TokenBurnResult {
    pub ok: bool,
}

#[derive(Debug, Deserialize)]
pub struct TokenBalanceParams {
    pub address: Address,
}

#[derive(Debug, Serialize)]
pub struct TokenBalanceResult {
    pub amount: Amount,
}

/// Token mutation over RPC is impossible: the server holds no keys, and token
/// state lives in the contract's storage, written only by an executed
/// transaction. Answer honestly instead of faking a zero contract address.
fn token_needs_signature(method: &str, cli: &str) -> RpcError {
    RpcError::NotImplemented(format!(
        "{method}: token state changes only through signed transactions, and this RPC server \
         holds no keys; use `{cli}` (or sign a Call and submit it with \
         kovanica_sendRawTransaction)"
    ))
}

pub async fn handle_token_create(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(token_needs_signature(
        "token_create",
        "kovanica token create",
    ))
}

pub async fn handle_token_transfer(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(token_needs_signature(
        "token_transfer",
        "kovanica token transfer",
    ))
}

pub async fn handle_token_mint(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(token_needs_signature("token_mint", "kovanica token mint"))
}

pub async fn handle_token_burn(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    Err(token_needs_signature("token_burn", "kovanica token burn"))
}

pub async fn handle_token_balance(_params: Value, _state: RpcState) -> Result<Value, RpcError> {
    // A read, but scoped by contract address rather than by holder: the shape
    // this handler advertises cannot answer it. The CLI reads the contract's
    // state slot directly, which needs no node upgrade.
    Err(RpcError::NotImplemented(
        "token_balance: balances are per token contract; read the contract's state slot with \
         kovanica_getStorageAt or run `kovanica token balance --contract`"
            .into(),
    ))
}
