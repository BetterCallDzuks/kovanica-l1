# Kovanica Contract Layer (Lane 3b)

The contract crates — `kovanica-htlc`, `kovanica-vault`, `kovanica-multisig`,
`kovanica-token`, `kovanica-nft`, `kovanica-escrow`, `kovanica-name-registry`,
`kovanica-rwa`, `kovanica-scheduler`, and `kovanica-bridge` — are ordinary Rust libraries with a **typed API** and, on
`wasm32-unknown-unknown`, a fixed set of `extern "C"` **entry-point exports**.
Lane 3b wires them into the real execution path through
`kovanica-execution::contracts`; `kovanica-runtime` provides the gas-metered Wasmi
interpreter and the `env` host functions that back the ABI.

Two paths share **one** host state model (`ContractHost`) and therefore one set
of commit semantics:

| Path | Entry point | Runs |
|------|-------------|------|
| Native (canonical) | `execute_contract_call(entry, …)` | calls the typed Rust API directly |
| Wasmi | `ContractRunner::execute_wasm_call(WasmCall { … })` | instantiates the compiled `.wasm`, calls the exported entry point |

Both bincode-encode arguments and results identically, so a wasm call and a
native call over the same storage are byte-for-byte interchangeable
(cross-path interop is covered by the `wasmi_e2e_kovanica_token_wasm` test).

> Canonical tokenomics constants (supply cap, maturity, fee split, treasury
> vesting) live in [`docs/TOKENOMICS.md`](TOKENOMICS.md) §7.1 and
> `crates/kovanica-staking/src/lib.rs`. This document does not duplicate them.

Worked CLI flows for all four contracts live in
[`docs/EXAMPLES.md`](EXAMPLES.md).

---

## 1. Core types (`kovanica-common`)

| Type | Definition |
|------|------------|
| `Address` | `[u8; 32]` |
| `Hash` | `[u8; 32]` |
| `Amount` | `u128` (native base units, 9 decimals) |
| `Height` / `Timestamp` | `u64` |
| `ContractResult<T>` | `Result<T, ContractError>` |

`ContractError` and its stable ABI codes:

| Code | Variant | Code | Variant |
|-----:|---------|-----:|---------|
| 0 | `Unauthorized` | 6 | `NotExpired` |
| 1 | `InsufficientBalance` | 7 | `HashMismatch` |
| 2 | `InvalidInput` | 8 | `ThresholdNotMet` |
| 3 | `AlreadyExists` | 9 | `Paused` |
| 4 | `NotFound` | 10 | `Overflow` |
| 5 | `Expired` | 11 | `Custom(u32)` |

`hash(bytes)` is **BLAKE3-256** and is the canonical deterministic hash for all
derived IDs, escrow addresses, and storage namespacing.

## 2. The `Host` trait

Contracts never touch the ledger directly; every effect goes through
`kovanica_common::Host`:

```rust
pub trait Host {
    fn caller(&self) -> Address;                 // msg.sender
    fn contract_address(&self) -> Address;       // address(this)
    fn block_height(&self) -> Height;
    fn timestamp(&self) -> Timestamp;
    fn balance_of(&self, addr: &Address) -> Amount;
    fn transfer(&mut self, from: &Address, to: &Address, amount: Amount)
        -> ContractResult<()>;
    fn emit_event(&mut self, topic: &[u8], data: &[u8]);
    fn storage_get(&self, key: &[u8]) -> Option<Vec<u8>>;
    fn storage_set(&mut self, key: &[u8], value: &[u8]);
}
```

**Why `contract_address()` exists.** Escrow-style contracts must move funds
between the caller and *derived record addresses* (HTLC/vault escrow =
`hash(domain || id)`) and the multisig must pay out from the contract's own
account. The skeleton's zeroed `contract_self()` helper could not express that,
so every `Host` implementation must report the executing contract's address.

Implementations:

- `MemHost` (`kovanica-common::mem`) — in-memory host over a shared
  `Rc<RefCell<…>>`; used for native unit tests.
- `WasmHost` (`kovanica-common::wasm`, `wasm32` only) — forwards to the `env`
  imports below.
- `ContractHost` (`kovanica-execution::contracts`) — the production host over
  `kovanica-storage` with a per-call overlay (see §5).

## 3. Contract typed APIs

### kovanica-htlc (KVP-104)

| Function | Arguments | Result |
|----------|-----------|--------|
| `Htlc::create` | `claimer: Address, amount: Amount, hash_lock: Hash, expiry: Timestamp` | `SwapId` = `[u8; 32]` |
| `Htlc::claim` | `id: SwapId, preimage: &[u8]` | `()` |
| `Htlc::refund` | `id: SwapId` | `()` |
| `escrow_address(id)` | `&SwapId` | `Address` |

`create` moves `amount` from the caller into the per-record escrow address.
`claim` pays the designated claimer on a matching preimage before `expiry`;
`refund` returns funds to the sender after `expiry`.

### kovanica-vault (KVP-105)

| Function | Arguments | Result |
|----------|-----------|--------|
| `Vault::create` | `beneficiary: Address, amount: Amount, schedule: VestingSchedule` | `VaultId` = `[u8; 32]` |
| `Vault::claim` | `id: VaultId` | `Amount` (newly vested) |
| `Vault::cancel` | `id: VaultId` | `()` |
| `escrow_address(id)` | `&VaultId` | `Address` |

`VestingSchedule`:

```rust
enum VestingSchedule {
    Absolute { unlock_at: Timestamp },
    Linear { start: Timestamp, end: Timestamp, cliff: Option<Timestamp> },
}
```

### kovanica-multisig (KVP-101)

| Function | Arguments | Result |
|----------|-----------|--------|
| `Multisig::create` | `owners: Vec<Address>, threshold: u32` | `MultisigId` = `[u8; 32]` |
| `Multisig::propose` | `id: MultisigId, to: Address, amount: Amount, data: Vec<u8>` | `TxId` = `u64` |
| `Multisig::confirm` | `id: MultisigId, tx_id: TxId` | `()` |
| `Multisig::execute` | `id: MultisigId, tx_id: TxId` | `()` |

Singleton per contract address; the proposer auto-confirms; `execute` requires
`threshold` confirmations and moves the native balance.

### kovanica-token (KVP-102)

| Function | Arguments | Result |
|----------|-----------|--------|
| `Token::create` | `name: String, symbol: String, decimals: u8, initial_supply: Amount, icon: String` | `()` |
| `Token::transfer` | `to: Address, amount: Amount` | `()` |
| `Token::approve` | `spender: Address, amount: Amount` | `()` |
| `Token::transfer_from` | `from: Address, to: Address, amount: Amount` | `()` |
| `Token::mint` | `to: Address, amount: Amount` | `()` |
| `Token::burn` | `amount: Amount` | `()` |
| `Token::init_pool` | `kuna_in: Amount, tokens_in: Amount, fee_bps: u16` | `Amount` (LP minted) |
| `Token::buy` | `amount_in: Amount, min_out: Amount` | `Amount` (tokens out) |
| `Token::sell` | `amount_in: Amount, min_out: Amount` | `Amount` (KVNC out) |

Singleton per contract address; caller becomes owner + minter. Token balances
are internal to the token record — they do **not** touch native account
balances, except for the optional KVNC pool (§7b), where the native side is the
contract's own account and the token side is `balances[contract_address]`.

`icon` is optional artwork fixed **at creation** (there is no second entry point
for it, so the ABI stays unchanged). It must be empty, `https://…`, or a
`data:image/…` URI, at most 8 KiB, with no control characters; anything else is
`InvalidInput`. Wallets that decode the state read it as a trailing `String`
after `paused` and treat its absence as "no icon".

## 4. Dispatch entry points (the 49 names)

`kovanica-execution::contracts::ENTRY_POINTS` is the authoritative list. The native
dispatcher, the wasm exports, and this table must stay in sync (enforced by the
`dispatch_covers_all_entry_points` test). Arguments and results are
**bincode 1.x** encodings of the tuples below.

| Entry | bincode args | bincode result |
|-------|--------------|----------------|
| `htlc_create` | `(Address, Amount, Hash, Timestamp)` | `SwapId` |
| `htlc_claim` | `(SwapId, Vec<u8>)` | `()` |
| `htlc_refund` | `(SwapId,)` | `()` |
| `vault_create` | `(Address, Amount, VestingSchedule)` | `VaultId` |
| `vault_claim` | `(VaultId,)` | `Amount` |
| `vault_cancel` | `(VaultId,)` | `()` |
| `multisig_create` | `(Vec<Address>, u32)` | `MultisigId` |
| `multisig_propose` | `(MultisigId, Address, Amount, Vec<u8>)` | `TxId` |
| `multisig_confirm` | `(MultisigId, TxId)` | `()` |
| `multisig_execute` | `(MultisigId, TxId)` | `()` |
| `token_create` | `(String, String, u8, Amount, String icon)` | `()` |
| `token_transfer` | `(Address, Amount)` | `()` |
| `token_approve` | `(Address, Amount)` | `()` |
| `token_transfer_from` | `(Address, Address, Amount)` | `()` |
| `token_mint` | `(Address, Amount)` | `()` |
| `token_set_minter` | `(Address,)` | `()` |
| `token_burn` | `(Amount,)` | `()` |
| `nft_create_collection` | `(String, String, String, u64)` | `()` |
| `nft_mint` | `(Address, String)` | `TokenId` |
| `nft_transfer` | `(Address, TokenId)` | `()` |
| `nft_approve` | `(Address, TokenId)` | `()` |
| `nft_transfer_from` | `(Address, Address, TokenId)` | `()` |
| `nft_set_base_uri` | `(String,)` | `()` |
| `nft_burn` | `(TokenId,)` | `()` |
| `token_init_pool` | `(Amount kuna_in, Amount tokens_in, u16 fee_bps)` | `Amount` (LP) |
| `token_buy` | `(Amount amount_in, Amount min_out)` | `Amount` (tokens out) |
| `token_sell` | `(Amount amount_in, Amount min_out)` | `Amount` (KVNC out) |
| `escrow_create` | `(Vec<Address>, u8, Amount, Timestamp)` | `EscrowId` |
| `escrow_approve` | `(EscrowId, Address)` | `()` |
| `escrow_release` | `(EscrowId, Address)` | `()` |
| `escrow_refund` | `(EscrowId,)` | `()` |
| `name_register` | `(String, Vec<String>)` | `()` |
| `name_resolve` | `(String,)` | `Option<NameRecord>` |
| `name_update_endpoints` | `(String, Vec<String>)` | `()` |
| `name_transfer` | `(String, Address)` | `()` |
| `rwa_create` | `(String, String, AssetClass, String, u32, String, [u8; 32], String, u8, Amount, Amount)` | `()` |
| `rwa_mint` | `(Address, Amount)` | `()` |
| `rwa_transfer` | `(Address, Amount)` | `()` |
| `rwa_burn` | `(Amount,)` | `()` |
| `rwa_freeze` | `(Address, bool)` | `()` |
| `rwa_set_paused` | `(bool,)` | `()` |
| `rwa_update_metadata` | `([u8; 32], String)` | `()` |
| `scheduler_create_job` | `(Address, String, Vec<u8>, u64, u64, Amount)` | `JobId` |
| `scheduler_execute_job` | `(JobId,)` | `Vec<u8>` |
| `scheduler_cancel_job` | `(JobId,)` | `()` |
| `bridge_init` | `(Vec<Address>, u32, Amount)` | `()` |
| `bridge_attest_mint` | `(u64, [u8; 32], Address, Amount)` | `bool` |
| `bridge_request_withdraw` | `(u64, Vec<u8>, Amount)` | `u64` |
| `bridge_set_paused` | `(bool,)` | `()` |

**Entry-point gating is active from genesis.** `kovanica_types::CONTRACT_HARDENING_ACTIVE_FROM_ROUND`
is `0` since P4-6 (2026-11-17), so a wasm `Call` whose `method` is not one of
the 49 names above is rejected **before** the interpreter runs — the same set
the native `dispatch_entry` path already enforced. There is no pre-activation
window on a fresh chain: the check applies to every call.

## 4a. Deploy rules (activation-gated)

A `Deploy` transaction carries only the bytecode; the node stores it without
running it (compilation happens on the first `Call`). With
`CONTRACT_HARDENING_ACTIVE_FROM_ROUND = 0` (since P4-6), `execute_deploy`
additionally:

- refuses a deploy whose `code` does not compile as a valid wasm module
  (`ContractRunner::validate_module`, the same deterministic wasmi engine used
  for execution);
- refuses a deploy whose derived address (`hash(sender || (nonce + 1) LE)`)
  already holds non-empty code.

Both checks run **before** `deploy_contract`, so a rejected deploy writes no
code. The transaction still charges its fee and consumes its nonce, matching
every other body failure. Below the activation round both checks are skipped:
the bytecode is stored verbatim and an existing account is overwritten, exactly
as before.

`ContractHost` (in `kovanica-execution::contracts`) is created **per call** and
holds:

- an immutable context — contract address, caller, block height, timestamp;
- one redb `ReadTransaction` snapshot for the whole call (repeatable reads;
  redb is MVCC, so a read transaction may coexist with a concurrent writer);
- an in-memory overlay — pending storage writes, touched accounts, emitted
  events;
- a sticky read-error slot: a failed backing read makes `commit()` refuse to
  flush, so a transient storage failure can never be mistaken for "absent".

**Commit rules.** `commit()` runs only after the entry point returned `Ok`. It
drops the snapshot, opens one `WriteTransaction`, flushes all storage writes and
touched accounts, and commits. On any `ContractError`, runtime error, or trap
the host is dropped uncommitted: no storage write, no balance delta, and no
event is persisted.

**Native balances** use `kovanica_storage::state_store::Account.balance` (`u64`).
An `Amount > u64::MAX` maps to `ContractError::Overflow`; a shortfall to
`InsufficientBalance`. `balance_of` and `transfer` read/write through the
overlay.

### Raw contract keys

Contracts pass **raw, variable-length** keys. Current keys:

| Contract | Key | Size |
|----------|-----|------|
| `kovanica-htlc` | `b"kvnc/v1/htlc/" ++ id` | 13 + 32 |
| `kovanica-vault` | `b"kvnc/v1/vault/" ++ id` | 14 + 32 |
| `kovanica-multisig` | `b"kvnc/v1/state"` (singleton) | 13 |
| `kovanica-multisig` | `b"kvnc/v1/mtx/" ++ tx_id.to_le_bytes()` | 12 + 8 |
| `kovanica-token` | `b"kvnc/v1/state"` (singleton) | 13 |
| `kovanica-token` | `b"kvnc/v1/pool"` (singleton AMM) | 13 |
| `kovanica-token` | `b"kvnc/v1/lp/" ++ address` | 12 + 32 |

### Namespacing (fixed)

The redb `CONTRACT_STORAGE` table key is a fixed `([u8; 32], [u8; 32])` pair
`(contract_addr, table_key)`, but contract keys are variable length. The host
therefore derives the table key as:

```text
table_key = blake3(raw_key)          // kovanica_common::hash
```

`contract_addr` is the first tuple element, so two contracts can use the same
raw key without collision. `blake3` collisions within one contract are
negligible (256-bit).

## 6. Wasm ABI (FIXED)

### Imports (module `"env"`)

```text
kovanica_caller(out_ptr: i32)                            // writes 32 bytes
kovanica_contract_address(out_ptr: i32)                  // writes 32 bytes
kovanica_block_height() -> i64
kovanica_timestamp() -> i64
kovanica_call_value() -> i64                            // signed Call.value in atoms; -1 = cannot fit
kovanica_balance_of(ptr: i32, len: i32) -> i64           // u64 balance as i64; -1 = error
kovanica_transfer(fp, fl, tp, tl: i32, amount: i64) -> i32   // 0 = ok
kovanica_storage_get(kp, kl, out_ptr: i32, out_cap: i32) -> i32
kovanica_storage_set(kp, kl, vp, vl: i32) -> i32         // 0 = ok
kovanica_emit_event(tp, tl, dp, dl: i32)
```

`kovanica_storage_get` is two-step: `out_cap = 0` returns the needed length (or `-1`
when absent); a subsequent call with a sufficient `out_cap` returns the length,
and a too-small `out_cap` returns `-2`.

`kovanica_call_value` reports the `Call.value` the transaction signed — the
native KVNC the caller actually paid, in atoms. It is read-only (a contract can
observe it, never change it) and the guest maps a negative (overflow) result to
`0`, which fails closed: a module that requires value cannot be satisfied by a
host that cannot report it. The import is **additive** — modules that do not
declare it link and run exactly as before, but a module that does import it can
only be instantiated on a runtime that registers the import.

### Exports

- `kovanica_alloc(len: i32) -> i32` / `kovanica_dealloc(ptr: i32, len: i32)` — guest
  allocator used by the host to place arguments and to release results.
- The 19 entry points, each `(args_ptr: i32, args_len: i32) -> i64`.

### Return packing

```text
success:  ((out_ptr as u32 as i64) << 32) | (out_len as u32 as i64)
          out_len == 0  ⇒ null pointer; nothing to read or free
error:    -(1 + ContractError::code())      // always within -12..=-1
```

Arguments and results are bincode. Buffers with `out_len > 0` are
guest-allocated; the host **must** call `kovanica_dealloc(ptr, len)` for both its
argument buffer and the result buffer. `kovanica-runtime::Runtime::execute` decodes
the packed `i64`, maps `-12..=-1` to `RuntimeError::Contract(code)`, and enforces
`ExecutionConfig::gas_limit` (fuel) and `memory_limit_pages` (store limiter).

## 7. Building a contract wasm

```sh
cargo build -p kovanica-token --target wasm32-unknown-unknown --release
```

This requires the `wasm32-unknown-unknown` target
(`rustup target add wasm32-unknown-unknown`).

> **Fixed (2026-10-13).** The `env` externs in `crates/kovanica-common/src/wasm.rs`
> now declare `#[link(wasm_import_module = "env")]` on the imports module,
> so a plain `cargo build --target wasm32-unknown-unknown` works correctly.
> The previous workaround (`RUSTFLAGS="-C link-arg=--allow-undefined"`) is
> no longer needed.

## 7a. Creating a token from the CLI

One contract instance is one token, so creating a token is a **deploy followed
by a call**. `kovanica token …` performs both as ordinary signed transactions
(the same path as `kovanica deploy` / `kovanica call`), which means it works
against any node that accepts `kovanica_sendRawTransaction` — no node upgrade
needed.

```sh
kovanica token create \
  --name "Kovanica Gold" --symbol KGOLD --decimals 9 \
  --initial-supply 1000000000000000 \
  --icon 'data:image/png;base64,AA…' \
  --keystore keystore.json --chain-id 4
```

The command:

1. reads the sender nonce and derives the contract address
   `hash(sender || (nonce + 1) LE)` — the node bumps the nonce *before* running
   the deploy body (`docs/CONTRACTS.md` §4a);
2. submits `Deploy` with the token bytecode baked into the CLI
   (`contracts/kovanica-token.wasm`, embedded with `include_bytes!`; `--wasm`
   overrides it);
3. waits for `kovanica_getCode` at that address to become non-empty;
4. signs `Call { method: "token_create", args: bincode(name, symbol, decimals,
   initial_supply: u128, icon) }` with the **next** nonce, so the call cannot
   race its own contract;
5. decodes the resulting state from `kovanica_getStorageAt(contract,
   blake3("kvnc/v1/state"))` and verifies name, symbol, decimals, supply and
   icon before printing the address and both transaction hashes.

`--icon` accepts `""` (no artwork), an `https://` URL, or a `data:image/…` URI
of at most [`MAX_ICON_BYTES`] (8 KiB), and is validated locally before any fee is
paid. The rest of the family works against an existing contract:
`token transfer|mint|burn|approve --contract <kvnc…>` and
`token balance --contract <kvnc…> --address <kvnc…>` (a direct state read, no
transaction).

Each mutation waits for its own nonce to commit (`--timeout`, 300 s) and then
re-reads the contract and requires the state it asked for: sender/recipient
balance and an unchanged supply for a transfer, the recipient balance and the
supply for a mint, the burner balance and the supply for a burn, the allowance
for an approve. A rejected body still charges the fee and consumes the nonce, so
without that check a failed call would look like a successful one.

The `token_*` **RPC** methods are deliberately not implemented: a server holds
no keys, and token state only changes through an executed signed transaction.
They answer `-32004` with a pointer to the CLI instead of reporting success.

## 7b. KVNC ↔ token pool (P0a)

One token contract can host **one** constant-product pool against native KVNC.
It is reserve-backed conversion only: no KVNC is minted or burned, the token
supply is untouched, and there are no cross-contract calls; the only host
import beyond the base ABI is `kovanica_call_value` (§6), which the pool entry
points use to read the value the call actually paid. State lives beside the
token — `b"kvnc/v1/pool"` for the singleton `Pool` and `b"kvnc/v1/lp/" ++ address`
for LP shares — so the bincode `Token` layout is unchanged.

### Entry points

| Export | Args (bincode tuple) | Result | Caller |
|--------|----------------------|--------|--------|
| `token_init_pool` | `(kuna_in: u128, tokens_in: u128, fee_bps: u16)` | `lp: u128` | owner or minter |
| `token_buy` | `(amount_in: u128, min_out: u128)` | `tokens_out: u128` | anyone |
| `token_sell` | `(amount_in: u128, min_out: u128)` | `kuna_out: u128` | anyone |

`token_init_pool` is one-shot (`AlreadyExists` afterwards), requires a non-zero
`kuna_in`/`tokens_in` and `fee_bps <= MAX_FEE_BPS` (1000 = 10 %), moves
`tokens_in` from the caller into the contract's own token balance, and returns
`floor(sqrt(kuna_in * tokens_in))` LP shares to the caller. The native side is
the signed `Call.value`: `kuna_in` must be **exactly equal** to it, and
`kuna_reserve` is then set to the contract's whole balance, so a donation that
arrived before initialization is folded in rather than lost (safe, because
seeding is restricted to the owner/minter, i.e. the only LP at that point).

`token_buy` likewise requires `amount_in` to be **exactly equal** to the signed
`Call.value` (`kovanica_call_value()`), and `token_sell` requires the value to
be zero — a sale takes nothing native and any value attached to it would be
stranded. That closes the P0a hazard: a KVNC donation that arrives as an
ordinary transfer (or as value attached to some other entry point) does not
raise `call_value()`, so it cannot be declared as `amount_in`. The surplus is
instead swept into `kuna_reserve` by the next `token_buy` — the donation
accrues to the LPs and can never be claimed back by a caller. Token donations
run the other way and stay one-sided (see the invariant below).

`token_buy` and `token_sell` are disabled by either the pool's or the token's
`paused` flag. Both reject `amount_in == 0`, a zero quote, and a quote below
`min_out`; `token_buy` re-checks that `out <= token_reserve`. `token_sell` requires
`out <= u64::MAX` (`Overflow`) because the host transfers in `u64` atoms, and
debits the reserve *before* calling `host.transfer`, so a failed transfer
aborts the whole overlay instead of leaking pool state.

### Pricing

```text
in_after = amount_in * (10_000 - fee_bps) / 10_000     // integer, floored
out      = in_after * r_out / (r_in + in_after)        // floored
```

The fee stays inside the reserve (LP yield) and every division floors, so the
pool never pays out more than the constant-product curve allows. All arithmetic
is `u128` with `checked_*`; there are no floats and `isqrt` is a deterministic
Newton descent.

### Invariant

After every successful operation:

```text
pool.token_reserve <= token.balances[contract_address]
```

Equality holds at the end of every successful operation: `token_buy` debits the
contract's token balance as it credits the buyer (a purchase that only credited
the buyer would break the mirror), and `token_sell` credits it as it takes the
seller's tokens, so both sides move by the same amount.

The inequality is one-sided because a plain `token_transfer` to the pool address
raises only the ledger side — `token_reserve` is untouched and the difference
stays forever (there is no sweep and no remove-liquidity path). Those tokens are
a donation: **not claimable** by anyone, and they do not move the price. The
native side behaves the other way: a KVNC donation is swept into `kuna_reserve`
by the next `token_buy`, so it is not claimable either, but it does accrue to
the LPs.

The opposite inequality (`pool.token_reserve > token.balances[contract_address]`)
would mean the pool owes more than the contract holds — corruption, not a
donation. The CLI treats it as a hard failure (see below).

### CLI

```sh
# Seed the pool: 1.5 KVNC (attached as Call.value) + 1 000 000 token base units.
kovanica token init-pool --contract <kvnc…> --kuna 1.5KUNA \
  --tokens 1000000 --fee-bps 30

# Swap with a slippage floor; the KVNC spent is the call's attached value.
kovanica token buy  --contract <kvnc…> --kuna 0.5KUNA --min-out 300000
kovanica token sell --contract <kvnc…> --tokens 300000 --min-out 0.4KUNA

# Read-only: decoded reserves + local quotes for both directions.
kovanica token reserves --contract <kvnc…>
```

Every mutation waits for its nonce, then re-reads `kovanica_getStorageAt(
contract, blake3("kvnc/v1/pool"))` (`kovanica_token::pool_slot()`) and the token
state at `blake3("kvnc/v1/state")` and **exits non-zero** unless the committed
reserves and the caller's token balance satisfy the swap: exact deltas are
checked (the buyer's token gain for `buy`, the seller's token loss for `sell`)
along with `token_reserve <= balances[contract]` and an unchanged `lp_total`.
A ledger *above* the reserve is a token donation and only produces a warning;
a ledger *below* it is corruption and fails. Comparisons against the pre-submit
snapshot — the local quote, the reserve movement for this trade alone — are
reported as warnings instead, because another trade may land between that read
and the commit. Events are for indexers (§9), not for this check. A rejected
body still charges the fee and burns the nonce, so a silent "committed" would
look like success.

`--min-out` defaults to `0` for both directions, which means no slippage
protection at all: the swap still runs and exits zero, but the CLI prints
`warning: --min-out 0: no slippage protection; any pool movement between submit
and commit is accepted`.

There is still **no** remove-liquidity path, no token↔token pool, no upgrade
hook and no pause setter; those are PR-2/PR-3 scope.

## 8. Module cache

`ContractRunner` keeps a `HashMap<blake3(wasm), Module>` so a wasm module is
compiled once per runner. The cache is in-memory only — persisting it across
process restarts is a `TODO` (see `contracts.rs`).

## 9. Event topics

All contracts emit events through `Host::emit_event(topic, data)`. The
canonical topics are the byte-string constants in `kovanica_common::events`
(`crates/kovanica-common/src/events.rs`) — the indexer must match on these exact
bytes, and the emitted bytes must never change.

| Topic | Emitted by | Data payload |
|-------|------------|--------------|
| `htlc_created` | `Htlc::create` | 32-byte swap id |
| `htlc_claimed` | `Htlc::claim` | 32-byte swap id |
| `htlc_refunded` | `Htlc::refund` | 32-byte swap id |
| `vault_created` | `Vault::create` | 32-byte vault id |
| `vault_claimed` | `Vault::claim` | 32-byte vault id |
| `vault_cancelled` | `Vault::cancel` | 32-byte vault id |
| `multisig_created` | `Multisig::create` | 32-byte config-fingerprint id |
| `multisig_proposed` | `Multisig::propose` | 8-byte tx id, little-endian |
| `multisig_confirmed` | `Multisig::confirm` | 8-byte tx id, little-endian |
| `multisig_executed` | `Multisig::execute` | 8-byte tx id, little-endian |
| `token_created` | `Token::create` | empty |
| `transfer` | `Token::transfer` / `Token::transfer_from` | empty |
| `approval` | `Token::approve` | empty |
| `mint` | `Token::mint` | empty |
| `burn` | `Token::burn` | empty |
| `token_pool_initialized` | `Token::init_pool` | empty |
| `token_swap_buy` | `Token::buy` | empty |
| `token_swap_sell` | `Token::sell` | empty |

The contract crates reference these constants directly (no byte-string
literals at the call sites), and `kovanica-common` has a unit test guarding each
constant against typos.
