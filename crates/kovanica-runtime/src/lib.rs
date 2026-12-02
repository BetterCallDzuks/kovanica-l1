//! WASM Runtime for Kovanica based on Wasmi (deterministic interpreter).
//!
//! Provides gas-metered, sandboxed execution of smart contracts.
//!
//! ## Execution model (Lane 3b)
//!
//! [`Runtime::execute`] instantiates a compiled [`Module`] against a [`Linker`]
//! that defines every `env`-module import of the FIXED kovanica contract ABI
//! (see `kovanica-common/src/wasm.rs` and `docs/CONTRACTS.md`), places the bincode
//! argument buffer into guest memory through the module's `kovanica_alloc` export,
//! calls the requested entry point and decodes its packed `i64` return value:
//!
//! - error iff `-12 <= ret <= -1` → [`RuntimeError::Contract`] with
//!   `code = -(1 + ret)` (`ContractError::code()`, 0..=11);
//! - otherwise success: `out_ptr = (ret >> 32) as u32`,
//!   `out_len = (ret as u32)`; `out_len == 0` means a null/empty result.
//!
//! The host reads the result buffer out of guest memory and releases both the
//! result buffer and its own argument buffer through the guest's
//! `kovanica_dealloc` export. All `env` imports operate on the caller-supplied
//! [`kovanica_common::Host`] trait object — the runtime itself holds no ledger
//! state and can therefore be reused by any host implementation.

#![deny(unsafe_code)]

mod nan_guard;

use kovanica_common::{Address, Host};
use thiserror::Error;
use tracing::debug;
use wasmi::{
    core::TrapCode,
    errors::{ErrorKind, FuelError},
    Caller, Engine, Extern, Instance, Linker, Memory, Store, StoreLimits, StoreLimitsBuilder,
};

/// Re-export of the wasmi module type so downstream crates (e.g.
/// `kovanica-execution`'s module cache) do not need a direct `wasmi` dependency.
pub use wasmi::Module;

/// WebAssembly page size in bytes (fixed by the spec).
const WASM_PAGE_BYTES: usize = 64 * 1024;

/// Upper bound for argument/result buffers we copy through guest memory.
/// Keeps a corrupt packed return value from triggering a huge host-side
/// allocation (guest memory itself is capped by `memory_limit_pages`).
const MAX_BUFFER_BYTES: usize = 64 * 1024 * 1024;

#[derive(Error, Debug)]
pub enum RuntimeError {
    #[error("Compilation failed: {0}")]
    Compilation(String),
    #[error("Instantiation failed: {0}")]
    Instantiation(String),
    #[error("Execution failed: {0}")]
    Execution(String),
    #[error("Out of gas")]
    OutOfGas,
    #[error("Host function error: {0}")]
    Host(String),
    /// The contract rejected the call. `code` is the packed ABI code decoded
    /// from the entry point's negative return value: `ContractError::code()`
    /// (0..=11, see `kovanica-common`).
    #[error("Contract rejected the call (code {0})")]
    Contract(i32),
    /// A required export (`memory`, `kovanica_alloc`, `kovanica_dealloc` or the
    /// requested entry point) is missing from the module.
    #[error("Missing module export: {0}")]
    MissingExport(String),
}

/// Canonical per-transaction gas cap for `Call` transactions.
///
/// Re-exported from [`kovanica_types::MAX_TX_GAS_LIMIT`] (the single source of
/// truth) so existing `kovanica_runtime::MAX_TX_GAS_LIMIT` paths keep working.
/// `Call.gas_limit` is charged straight into wasmi's `Store::set_fuel`, so an
/// uncapped value is unbounded per-transaction interpreter work; every
/// admission path (mempool, block validation) rejects larger values.
/// [`ExecutionConfig::default`] uses the same value.
pub use kovanica_types::MAX_TX_GAS_LIMIT;

/// Re-exported from `kovanica-fee` (single source of truth).
pub use kovanica_fee::min_gas_for_module;
/// Minimum interpreter gas a `Call` must carry, per byte of target module
/// bytecode, for the call to be allowed to compile and instantiate the module.
///
/// Compiling a wasm module is host-side work that wasmi fuel does **not** pay
/// for: a `Call` with a tiny `gas_limit` would still force a full
/// `Module::compile()` of up to ~1 MiB. Charging a per-byte floor makes the
/// requested gas proportional to the compile work, so a block whose total gas
/// is bounded also bounds how many large modules it can force every validator
/// to compile. The value is deliberately small enough that any deployable
/// contract (bounded by the mempool's ~1 MiB transaction size) stays callable
/// with a gas limit below [`MAX_TX_GAS_LIMIT`].
/// Re-exported from `kovanica-fee` (single source of truth).
pub use kovanica_fee::GAS_PER_MODULE_BYTE;

/// Default linear memory page cap for contract execution (256 pages = 16 MiB).
/// Standard Rust-compiled contracts require more than the legacy 16-page (1 MiB) limit
/// for their stack and data segments.
pub use kovanica_params::DEFAULT_CONTRACT_MEMORY_PAGES;

/// Configuration for a single contract execution.
pub struct ExecutionConfig {
    pub gas_limit: u64,
    pub memory_limit_pages: u32, // 64 KiB pages
    /// Whether gas-hardening host-call charges apply. Defaults to false so
    /// legacy behavior is preserved unless explicitly activated.
    pub gas_hardening_active: bool,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            gas_limit: MAX_TX_GAS_LIMIT,
            memory_limit_pages: DEFAULT_CONTRACT_MEMORY_PAGES,
            gas_hardening_active: false,
        }
    }
}

/// Per-execution store state: the caller's [`Host`] plus the store-level
/// resource limiter (which enforces `ExecutionConfig::memory_limit_pages`).
struct ExecState<'a> {
    host: &'a mut dyn Host,
    limits: StoreLimits,
    gas_hardening_active: bool,
}

/// The Kovanica WASM runtime.
pub struct Runtime {
    engine: Engine,
}

impl Runtime {
    pub fn new() -> Self {
        // Wasmi engine is deterministic by design. Fuel metering must be
        // enabled at engine level or `Store::set_fuel` refuses to run.
        // Disable multi-memory (prevents N-memory host OOM).
        // Cross-architecture float NaN determinism (Audit B4) is enforced in
        // `Runtime::compile` via `nan_guard::reject_nan_producing_float_ops`,
        // which rejects all 24 NaN-producing float opcodes while preserving
        // inert `f64` type signatures emitted by `serde::de::Unexpected::Float`.
        let mut config = wasmi::Config::default();
        config.consume_fuel(true);
        config.wasm_multi_memory(false);
        config.enforced_limits(wasmi::EnforcedLimits::strict());
        let engine = Engine::new(&config);
        Self { engine }
    }

    /// Compile a WASM module (should be cached in production).
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<Module, RuntimeError> {
        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|e| RuntimeError::Compilation(e.to_string()))?;
        nan_guard::reject_nan_producing_float_ops(wasm_bytes)?;
        Ok(module)
    }

    /// Verify that `wasm_bytes` compiles as a valid module and confirms that it
    /// exports the required symbols for contract execution: `"memory"`,
    /// `"kovanica_alloc"`, and `"kovanica_dealloc"`.
    pub fn validate_contract_module(&self, wasm_bytes: &[u8]) -> Result<(), RuntimeError> {
        let module = self.compile(wasm_bytes)?;
        let mut has_memory = false;
        let mut has_alloc = false;
        let mut has_dealloc = false;
        for export in module.exports() {
            match export.name() {
                "memory" => has_memory = true,
                "kovanica_alloc" => has_alloc = true,
                "kovanica_dealloc" => has_dealloc = true,
                _ => {}
            }
        }
        if !has_memory {
            return Err(RuntimeError::MissingExport("memory".to_string()));
        }
        if !has_alloc {
            return Err(RuntimeError::MissingExport("kovanica_alloc".to_string()));
        }
        if !has_dealloc {
            return Err(RuntimeError::MissingExport("kovanica_dealloc".to_string()));
        }
        Ok(())
    }

    /// Execute a contract call with gas metering.
    ///
    /// Steps:
    /// 1. Create a [`Store`] with `config.gas_limit` fuel and a resource
    ///    limiter enforcing `config.memory_limit_pages`.
    /// 2. Link the `env` host functions (ABI-fixed, see module docs) over
    ///    `host`.
    /// 3. Instantiate the module and place `args` into guest memory via the
    ///    guest's `kovanica_alloc` export.
    /// 4. Call `func_name(args_ptr, args_len)`, decode the packed `i64`
    ///    result, free both guest buffers and return the raw result bytes.
    ///
    /// Contract-level failures surface as [`RuntimeError::Contract`]; out of
    /// fuel as [`RuntimeError::OutOfGas`]; missing exports as
    /// [`RuntimeError::MissingExport`].
    ///
    /// Thin wrapper over [`Runtime::execute_with_gas`] that discards the
    /// consumed-fuel report.
    pub fn execute(
        &self,
        module: &Module,
        func_name: &str,
        args: &[u8],
        config: &ExecutionConfig,
        host: &mut dyn Host,
    ) -> Result<Vec<u8>, RuntimeError> {
        let mut gas_used = 0u64;
        self.execute_with_gas(module, func_name, args, config, host, &mut gas_used)
    }

    /// Same as [`Runtime::execute`], but also reports the fuel actually
    /// consumed by the wasmi store into `gas_used`.
    ///
    /// `*gas_used` is written as soon as the store exists, i.e. on **every**
    /// interpreter outcome — success, contract rejection, out of gas. On out of
    /// gas it equals `config.gas_limit` (the whole allotment is burnt; the
    /// store's small deterministic unspent residue is not reported). Failures
    /// before the interpreter starts (argument size check, fuel-metering setup)
    /// leave it at `0`.
    ///
    /// Fuel consumption is deterministic: the same module, arguments and
    /// host behaviour always burn the same amount.
    pub fn execute_with_gas(
        &self,
        module: &Module,
        func_name: &str,
        args: &[u8],
        config: &ExecutionConfig,
        host: &mut dyn Host,
        gas_used: &mut u64,
    ) -> Result<Vec<u8>, RuntimeError> {
        debug!(
            target: "kovanica-runtime",
            "Executing {} ({} arg bytes) with gas_limit={}",
            func_name,
            args.len(),
            config.gas_limit
        );
        if args.len() > MAX_BUFFER_BYTES {
            return Err(RuntimeError::Execution(
                "argument buffer exceeds the maximum copy size".to_string(),
            ));
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size((config.memory_limit_pages as usize).saturating_mul(WASM_PAGE_BYTES))
            .memories(1)
            .tables(4)
            .table_elements(16_384)
            .instances(1)
            .trap_on_grow_failure(true)
            .build();
        let gas_hardening_active = config.gas_hardening_active;
        let mut store = Store::new(
            &self.engine,
            ExecState {
                host,
                limits,
                gas_hardening_active,
            },
        );
        // Enforces `memory_limit_pages` on memory creation and `memory.grow`.
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(config.gas_limit)
            .map_err(|e| RuntimeError::Execution(format!("fuel metering unavailable: {e}")))?;

        let result = self.execute_inner(&mut store, module, func_name, args);

        let remaining = store.get_fuel().unwrap_or(0);
        *gas_used = config.gas_limit.saturating_sub(remaining);
        if matches!(&result, Err(RuntimeError::OutOfGas)) {
            // All provided gas is burnt when the call runs out: wasmi traps as
            // soon as the next instruction cannot be paid for, which can leave
            // a small, deterministic residue in the store. Reporting the whole
            // limit matches the ledger convention that a failing call consumes
            // its gas despite the body being rolled back.
            *gas_used = config.gas_limit;
        }
        debug!(
            target: "kovanica-runtime",
            "contract call finished, {} fuel consumed",
            gas_used
        );
        result
    }

    /// Interpreter body of [`Runtime::execute_with_gas`], running against an
    /// already-created (fuelled, limited) store. Extracted so the caller can
    /// read the store's remaining fuel after *any* outcome.
    fn execute_inner(
        &self,
        store: &mut Store<ExecState<'_>>,
        module: &Module,
        func_name: &str,
        args: &[u8],
    ) -> Result<Vec<u8>, RuntimeError> {
        // `store` is a `&mut` parameter used at many points below; each use
        // reborrows explicitly (`&mut *store`) so no single call site moves
        // the reference out from under the rest of the body.
        let linker = build_linker(&self.engine)?;
        let instance = linker
            .instantiate(&mut *store, module)
            .and_then(|pre| pre.start(&mut *store))
            .map_err(|e| {
                if is_out_of_fuel(&e) {
                    RuntimeError::OutOfGas
                } else {
                    RuntimeError::Instantiation(e.to_string())
                }
            })?;

        let memory = instance
            .get_export(&mut *store, "memory")
            .and_then(Extern::into_memory)
            .ok_or_else(|| RuntimeError::MissingExport("memory".to_string()))?;

        // Copy the bincode argument buffer into guest memory.
        let (args_ptr, args_len) = place_args(&mut *store, &instance, &memory, args)?;

        let entry = instance
            .get_typed_func::<(i32, i32), i64>(&mut *store, func_name)
            .map_err(|_| RuntimeError::MissingExport(func_name.to_string()))?;

        let ret = match entry.call(&mut *store, (args_ptr, args_len)) {
            Ok(ret) => ret,
            Err(e) => {
                // Best-effort cleanup; the Store (and with it every guest
                // allocation) is discarded right after this call anyway.
                dealloc(&mut *store, &instance, args_ptr, args_len);
                return Err(map_call_error(e));
            }
        };

        // Packed return decode — see the module docs for the FIXED rule.
        if (-12..=-1).contains(&ret) {
            dealloc(&mut *store, &instance, args_ptr, args_len);
            return Err(RuntimeError::Contract((-1 - ret) as i32));
        }

        let out_ptr = ((ret >> 32) as u32) as usize;
        let out_len = (ret as u32) as usize;
        if out_len == 0 {
            // Null/empty result (e.g. `()` results) — nothing to read/free.
            dealloc(&mut *store, &instance, args_ptr, args_len);
            return Ok(Vec::new());
        }
        if out_len > MAX_BUFFER_BYTES
            || out_ptr.saturating_add(out_len) > memory.data_size(&mut *store)
        {
            dealloc(&mut *store, &instance, args_ptr, args_len);
            return Err(RuntimeError::Execution(format!(
                "packed result out of bounds (ptr={out_ptr}, len={out_len})"
            )));
        }
        let mut out = vec![0u8; out_len];
        memory
            .read(&mut *store, out_ptr, &mut out)
            .map_err(|e| RuntimeError::Execution(format!("result read out of bounds: {e}")))?;
        dealloc(&mut *store, &instance, out_ptr as i32, out_len as i32);
        dealloc(&mut *store, &instance, args_ptr, args_len);
        Ok(out)
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Guest-memory helpers (used by the `env` host functions)
// ---------------------------------------------------------------------------

/// The ABI requires every contract module to export its linear memory.
fn guest_memory(caller: &Caller<'_, ExecState<'_>>) -> Result<Memory, wasmi::Error> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmi::Error::new("module does not export `memory`"))
}

/// Charge `cost` fuel against the store when gas hardening is active.
/// Returns an out-of-fuel trap when insufficient fuel remains.
fn charge_host_gas(caller: &mut Caller<'_, ExecState<'_>>, cost: u64) -> Result<(), wasmi::Error> {
    if !caller.data().gas_hardening_active || cost == 0 {
        return Ok(());
    }
    let remaining = caller.get_fuel().unwrap_or(0);
    if cost > remaining {
        let _ = caller.set_fuel(0);
        return Err(wasmi::Error::from(TrapCode::OutOfFuel));
    }
    caller.set_fuel(remaining - cost)?;
    Ok(())
}

/// Bounds-checked read of `len` bytes at `ptr` from the caller's memory.
fn read_guest(
    caller: &Caller<'_, ExecState<'_>>,
    ptr: i32,
    len: i32,
) -> Result<Vec<u8>, wasmi::Error> {
    if len < 0 || ptr < 0 {
        return Err(wasmi::Error::new("negative guest memory offset"));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let memory = guest_memory(caller)?;
    // Check full pointer + length against total memory size *before* allocating —
    // `ptr`/`len` are guest-controlled.
    if (ptr as usize).saturating_add(len as usize) > memory.data_size(caller) {
        return Err(wasmi::Error::new(
            "guest memory slice exceeds linear memory size",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    memory
        .read(caller, ptr as usize, &mut buf)
        .map_err(|e| wasmi::Error::new(format!("guest memory read out of bounds: {e}")))?;
    Ok(buf)
}

/// Bounds-checked write of `bytes` at `ptr` into the caller's memory.
fn write_guest(
    caller: &mut Caller<'_, ExecState<'_>>,
    ptr: i32,
    bytes: &[u8],
) -> Result<(), wasmi::Error> {
    if ptr < 0 {
        return Err(wasmi::Error::new("negative guest memory offset"));
    }
    let memory = guest_memory(caller)?;
    if (ptr as usize).saturating_add(bytes.len()) > memory.data_size(&*caller) {
        return Err(wasmi::Error::new(
            "guest memory slice exceeds linear memory size",
        ));
    }
    memory
        .write(caller, ptr as usize, bytes)
        .map_err(|e| wasmi::Error::new(format!("guest memory write out of bounds: {e}")))?;
    Ok(())
}

/// Read a fixed 32-byte address argument (ABI: every address slot is 32B).
fn read_address(
    caller: &Caller<'_, ExecState<'_>>,
    ptr: i32,
    len: i32,
) -> Result<Address, wasmi::Error> {
    if len as usize != core::mem::size_of::<Address>() {
        return Err(wasmi::Error::new("expected a 32-byte address argument"));
    }
    let bytes = read_guest(caller, ptr, len)?;
    <Address>::try_from(bytes.as_slice())
        .map_err(|_| wasmi::Error::new("expected a 32-byte address argument"))
}

/// Pack a [`kovanica_common::ContractError`] into the host-function error slot.
/// The guest maps any non-zero rc to `Custom(rc.unsigned_abs())`; the
/// `-1 - code` shape mirrors the entry-point packing rule.
fn pack_contract_error(e: kovanica_common::ContractError) -> i32 {
    -1 - e.code()
}

// ---------------------------------------------------------------------------
// Buffer placement / release
// ---------------------------------------------------------------------------

/// Place `args` into guest memory via the guest's `kovanica_alloc` export.
fn place_args(
    store: &mut Store<ExecState<'_>>,
    instance: &Instance,
    memory: &Memory,
    args: &[u8],
) -> Result<(i32, i32), RuntimeError> {
    if args.is_empty() {
        // Note: entry path — a module without `kovanica_alloc` can still
        // be invoked with an empty argument buffer (ptr=0, len=0). Modules
        // that need arguments must export the fixed `kovanica_alloc`/`kovanica_dealloc`
        // pair; the ABI defines no other host→guest copy mechanism.
        return Ok((0, 0));
    }
    if args.len() > memory.data_size(&*store) {
        return Err(RuntimeError::Execution(
            "argument buffer larger than guest memory".to_string(),
        ));
    }
    let alloc = instance
        .get_typed_func::<(i32,), i32>(&*store, "kovanica_alloc")
        .map_err(|_| RuntimeError::MissingExport("kovanica_alloc".to_string()))?;
    let ptr = alloc
        .call(&mut *store, (args.len() as i32,))
        .map_err(map_call_error)?;
    if ptr <= 0 {
        return Err(RuntimeError::Execution(
            "kovanica_alloc returned a null pointer".to_string(),
        ));
    }
    memory
        .write(store, ptr as usize, args)
        .map_err(|e| RuntimeError::Execution(format!("argument write out of bounds: {e}")))?;
    Ok((ptr, args.len() as i32))
}

/// Best-effort release of a guest buffer via `kovanica_dealloc`.
///
/// Failures (missing export, exhausted fuel after a trap) are ignored: the
/// whole Store — and with it every guest allocation — is dropped as soon as
/// `execute` returns.
fn dealloc(store: &mut Store<ExecState<'_>>, instance: &Instance, ptr: i32, len: i32) {
    if ptr <= 0 || len <= 0 {
        return;
    }
    if let Ok(func) = instance.get_typed_func::<(i32, i32), ()>(&*store, "kovanica_dealloc") {
        let _ = func.call(store, (ptr, len));
    }
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

fn is_out_of_fuel(e: &wasmi::Error) -> bool {
    if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
        return true;
    }
    matches!(e.kind(), ErrorKind::Fuel(FuelError::OutOfFuel))
}

fn map_call_error(e: wasmi::Error) -> RuntimeError {
    if is_out_of_fuel(&e) {
        RuntimeError::OutOfGas
    } else {
        RuntimeError::Execution(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// The `env` linker (FIXED ABI — see kovanica-common/src/wasm.rs)
// ---------------------------------------------------------------------------

fn build_linker<'a>(engine: &Engine) -> Result<Linker<ExecState<'a>>, RuntimeError> {
    let mut linker: Linker<ExecState<'a>> = Linker::new(engine);

    // All definition names are distinct, so the linker cannot fail; the
    // Result is still surfaced rather than unwrapped.
    macro_rules! define {
        ($name:literal, $func:expr) => {
            linker.func_wrap("env", $name, $func).map_err(|e| {
                RuntimeError::Execution(format!("failed to define env/{}: {}", $name, e))
            })?;
        };
    }

    // kovanica_caller(out_ptr: i32) — writes 32 bytes.
    define!("kovanica_caller", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                out_ptr: i32|
     -> Result<(), wasmi::Error> {
        charge_host_gas(&mut caller, kovanica_fee::GAS_KOVANICA_CALLER)?;
        let addr = caller.data().host.caller();
        write_guest(&mut caller, out_ptr, &addr)
    });

    // kovanica_contract_address(out_ptr: i32) — writes 32 bytes.
    define!("kovanica_contract_address", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                          out_ptr: i32|
     -> Result<
        (),
        wasmi::Error,
    > {
        charge_host_gas(&mut caller, kovanica_fee::GAS_KOVANICA_CONTRACT_ADDRESS)?;
        let addr = caller.data().host.contract_address();
        write_guest(&mut caller, out_ptr, &addr)
    });

    // kovanica_block_height() -> i64
    define!("kovanica_block_height", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >|
     -> Result<i64, wasmi::Error> {
        charge_host_gas(&mut caller, kovanica_fee::GAS_KOVANICA_BLOCK_HEIGHT)?;
        // Values that do not fit the i64 host slot report -1; the guest
        // treats negatives as 0 (see kovanica-common/src/wasm.rs notes).
        Ok(i64::try_from(caller.data().host.block_height()).unwrap_or(-1))
    });

    // kovanica_timestamp() -> i64
    define!("kovanica_timestamp", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >|
     -> Result<i64, wasmi::Error> {
        charge_host_gas(&mut caller, kovanica_fee::GAS_KOVANICA_TIMESTAMP)?;
        Ok(i64::try_from(caller.data().host.timestamp()).unwrap_or(-1))
    });

    // kovanica_call_value() -> i64 — signed Call.value in atoms, -1 when it
    // cannot fit in i64 (the guest maps negatives to 0, fail-closed).
    define!("kovanica_call_value", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >|
     -> Result<i64, wasmi::Error> {
        charge_host_gas(&mut caller, kovanica_fee::GAS_KOVANICA_CALL_VALUE)?;
        Ok(i64::try_from(caller.data().host.call_value()).unwrap_or(-1))
    });

    // kovanica_balance_of(ptr: i32, len: i32) -> i64 — u64 balance as i64, -1 = error.
    define!("kovanica_balance_of", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                    ptr: i32,
                                    len: i32|
     -> Result<i64, wasmi::Error> {
        charge_host_gas(&mut caller, kovanica_fee::GAS_KOVANICA_BALANCE_OF)?;
        let addr = read_address(&caller, ptr, len)?;
        let balance = caller.data().host.balance_of(&addr);
        // ABI slot is i64: balances >= 2^63 read as -1 → guest sees 0.
        // (The native path carries the full u128 range.)
        Ok(i64::try_from(balance).unwrap_or(-1))
    });

    // kovanica_transfer(fp, fl, tp, tl: i32, amount: i64) -> i32 — 0 = ok.
    define!("kovanica_transfer", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                  fp: i32,
                                  fl: i32,
                                  tp: i32,
                                  tl: i32,
                                  amount: i64|
     -> Result<i32, wasmi::Error> {
        charge_host_gas(&mut caller, kovanica_fee::GAS_KOVANICA_TRANSFER)?;
        if amount < 0 {
            return Ok(pack_contract_error(
                kovanica_common::ContractError::Overflow,
            ));
        }
        let from = read_address(&caller, fp, fl)?;
        let to = read_address(&caller, tp, tl)?;
        match caller.data_mut().host.transfer(&from, &to, amount as u128) {
            Ok(()) => Ok(0),
            Err(e) => Ok(pack_contract_error(e)),
        }
    });

    // kovanica_storage_get(kp, kl, out_ptr, out_cap: i32) -> i32
    // Two-step protocol: out_cap = 0 → needed len (or -1 when absent);
    // a too-small out_cap → -2.
    define!("kovanica_storage_get", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                     kp: i32,
                                     kl: i32,
                                     out_ptr: i32,
                                     out_cap: i32|
     -> Result<i32, wasmi::Error> {
        if kl < 0 {
            return Err(wasmi::Error::new("negative guest slice length"));
        }
        let key_chunks = if kl == 0 {
            0
        } else {
            (kl as usize).div_ceil(32)
        };
        let key_cost = kovanica_fee::HOST_STORAGE_GET_BASE_GAS
            .saturating_add(kovanica_fee::HOST_STORAGE_GET_PER_CALL_GAS)
            .saturating_add(
                kovanica_fee::HOST_STORAGE_GET_PER_32_BYTES_GAS.saturating_mul(key_chunks as u64),
            );
        charge_host_gas(&mut caller, key_cost)?;
        let key = read_guest(&caller, kp, kl)?;
        let Some(value) = caller.data().host.storage_get(&key) else {
            return Ok(-1);
        };
        let val_chunks = if value.is_empty() {
            0
        } else {
            value.len().div_ceil(32)
        };
        let val_cost =
            kovanica_fee::HOST_STORAGE_GET_PER_32_BYTES_GAS.saturating_mul(val_chunks as u64);
        charge_host_gas(&mut caller, val_cost)?;
        if out_cap == 0 {
            // Note: a stored zero-length value also reports 0 here and is
            // therefore indistinguishable from "absent"; kovanica contracts
            // never persist empty values.
            return Ok(i32::try_from(value.len()).unwrap_or(-1));
        }
        if out_cap < 0 || value.len() > out_cap as usize {
            return Ok(-2);
        }
        write_guest(&mut caller, out_ptr, &value)?;
        Ok(value.len() as i32)
    });

    // kovanica_storage_set(kp, kl, vp, vl: i32) -> i32 — 0 = ok.
    // `Host::storage_set` has no error channel (overlay append is
    // infallible); only guest-memory faults can fail the call.
    define!("kovanica_storage_set", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                     kp: i32,
                                     kl: i32,
                                     vp: i32,
                                     vl: i32|
     -> Result<i32, wasmi::Error> {
        if kl < 0 || vl < 0 {
            return Err(wasmi::Error::new("negative guest slice length"));
        }
        let total_bytes = (kl as usize).saturating_add(vl as usize);
        let chunks = if total_bytes == 0 {
            0
        } else {
            total_bytes.div_ceil(32)
        };
        let cost = kovanica_fee::HOST_STORAGE_SET_BASE_GAS
            .saturating_add(kovanica_fee::HOST_STORAGE_SET_PER_CALL_GAS)
            .saturating_add(
                kovanica_fee::HOST_STORAGE_SET_PER_32_BYTES_GAS.saturating_mul(chunks as u64),
            );
        charge_host_gas(&mut caller, cost)?;
        let key = read_guest(&caller, kp, kl)?;
        let value = read_guest(&caller, vp, vl)?;
        caller.data_mut().host.storage_set(&key, &value);
        Ok(0)
    });

    // kovanica_emit_event(tp, tl, dp, dl: i32)
    define!("kovanica_emit_event", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                    tp: i32,
                                    tl: i32,
                                    dp: i32,
                                    dl: i32|
     -> Result<(), wasmi::Error> {
        if tl < 0 || dl < 0 {
            return Err(wasmi::Error::new("negative guest slice length"));
        }
        let total_bytes = (tl as usize).saturating_add(dl as usize);
        let cost = kovanica_fee::HOST_EMIT_EVENT_BASE_GAS
            .saturating_add(kovanica_fee::HOST_EMIT_EVENT_PER_CALL_GAS)
            .saturating_add(
                kovanica_fee::HOST_EMIT_EVENT_PER_BYTE_GAS.saturating_mul(total_bytes as u64),
            );
        charge_host_gas(&mut caller, cost)?;
        let topic = read_guest(&caller, tp, tl)?;
        let data = read_guest(&caller, dp, dl)?;
        caller.data_mut().host.emit_event(&topic, &data);
        Ok(())
    });

    // kovanica_call_contract(tp, tl, mp, ml, ap, al: i32, value: i64, out_ptr, out_cap: i32) -> i32
    // Cross-contract call (CPI). Returns >= 0 byte length written to `out_ptr`,
    // or a negative packed ContractError code.
    define!("kovanica_call_contract", |mut caller: Caller<
        '_,
        ExecState<'_>,
    >,
                                       tp: i32,
                                       tl: i32,
                                       mp: i32,
                                       ml: i32,
                                       ap: i32,
                                       al: i32,
                                       value: i64,
                                       out_ptr: i32,
                                       out_cap: i32|
     -> Result<i32, wasmi::Error> {
        if ml < 0 || al < 0 {
            return Err(wasmi::Error::new("negative guest slice length"));
        }
        let input_bytes = (ml as usize).saturating_add(al as usize);
        let input_chunks = if input_bytes == 0 {
            0
        } else {
            input_bytes.div_ceil(32)
        };
        let cpi_base_cost = kovanica_fee::GAS_KOVANICA_CALL_CONTRACT
            .saturating_add(kovanica_fee::CALL_BASE_GAS)
            .saturating_add(
                kovanica_fee::HOST_STORAGE_SET_PER_32_BYTES_GAS.saturating_mul(input_chunks as u64),
            );
        charge_host_gas(&mut caller, cpi_base_cost)?;
        if value < 0 {
            return Ok(pack_contract_error(
                kovanica_common::ContractError::Overflow,
            ));
        }
        let target = read_address(&caller, tp, tl)?;
        let method_bytes = read_guest(&caller, mp, ml)?;
        let Ok(method) = core::str::from_utf8(&method_bytes) else {
            return Ok(pack_contract_error(
                kovanica_common::ContractError::InvalidInput,
            ));
        };
        let args = read_guest(&caller, ap, al)?;
        match caller
            .data_mut()
            .host
            .call_contract(&target, method, &args, value as u128)
        {
            Ok(ret) => {
                let ret_chunks = if ret.is_empty() {
                    0
                } else {
                    ret.len().div_ceil(32)
                };
                let ret_cost = kovanica_fee::HOST_STORAGE_GET_PER_32_BYTES_GAS
                    .saturating_mul(ret_chunks as u64);
                charge_host_gas(&mut caller, ret_cost)?;
                if out_cap == 0 {
                    return Ok(i32::try_from(ret.len()).unwrap_or(-1));
                }
                if out_cap < 0 || ret.len() > out_cap as usize {
                    return Ok(-2);
                }
                write_guest(&mut caller, out_ptr, &ret)?;
                Ok(i32::try_from(ret.len()).unwrap_or(-1))
            }
            Err(e) => Ok(pack_contract_error(e)),
        }
    });

    Ok(linker)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct TestHost {
        caller: Address,
    }

    impl Host for TestHost {
        fn caller(&self) -> Address {
            self.caller
        }

        fn contract_address(&self) -> Address {
            [0xCD; 32]
        }

        fn block_height(&self) -> u64 {
            42
        }

        fn timestamp(&self) -> u64 {
            1234
        }

        fn balance_of(&self, _addr: &Address) -> u128 {
            0
        }

        fn transfer(
            &mut self,
            _from: &Address,
            _to: &Address,
            _amount: u128,
        ) -> kovanica_common::ContractResult<()> {
            Ok(())
        }

        fn emit_event(&mut self, _topic: &[u8], _data: &[u8]) {}

        fn storage_get(&self, _key: &[u8]) -> Option<Vec<u8>> {
            None
        }

        fn storage_set(&mut self, _key: &[u8], _value: &[u8]) {}
    }

    #[derive(Clone, Copy)]
    struct ModuleOptions {
        memory: bool,
        alloc_export: bool,
        dealloc_export: bool,
        entry_export: bool,
        caller_import: bool,
        initial_pages: u32,
    }

    impl Default for ModuleOptions {
        fn default() -> Self {
            Self {
                memory: true,
                alloc_export: true,
                dealloc_export: true,
                entry_export: true,
                caller_import: false,
                initial_pages: 1,
            }
        }
    }

    /// Build a minimal module using the runtime's `(i32, i32) -> i64` entry
    /// ABI. Defined function indices are alloc, dealloc, and entry, after any
    /// optional imported host function.
    fn test_module(entry_body: &[u8], options: ModuleOptions) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        // Types: entry, alloc, dealloc, and kovanica_caller.
        let mut types = vec![4];
        types.extend([0x60, 2, 0x7f, 0x7f, 1, 0x7e]);
        types.extend([0x60, 1, 0x7f, 1, 0x7f]);
        types.extend([0x60, 2, 0x7f, 0x7f, 0]);
        types.extend([0x60, 1, 0x7f, 0]);
        append_section(&mut wasm, 1, &types);

        if options.caller_import {
            let mut imports = vec![1];
            append_name(&mut imports, "env");
            append_name(&mut imports, "kovanica_caller");
            imports.extend([0, 3]); // function import, type index 3
            append_section(&mut wasm, 2, &imports);
        }

        append_section(&mut wasm, 3, &[3, 1, 2, 0]);

        if options.memory {
            let mut memory = vec![1, 0]; // one memory, limits with minimum only
            append_u32(&mut memory, options.initial_pages);
            append_section(&mut wasm, 5, &memory);
        }

        let imported_functions = u32::from(options.caller_import);
        let mut exports = Vec::new();
        let mut export_count = 0;
        if options.memory {
            append_name(&mut exports, "memory");
            exports.extend([2, 0]);
            export_count += 1;
        }
        if options.alloc_export {
            append_name(&mut exports, "kovanica_alloc");
            exports.push(0);
            append_u32(&mut exports, imported_functions);
            export_count += 1;
        }
        if options.dealloc_export {
            append_name(&mut exports, "kovanica_dealloc");
            exports.push(0);
            append_u32(&mut exports, imported_functions + 1);
            export_count += 1;
        }
        if options.entry_export {
            append_name(&mut exports, "entry");
            exports.push(0);
            append_u32(&mut exports, imported_functions + 2);
            export_count += 1;
        }
        if export_count > 0 {
            let mut section = Vec::new();
            append_u32(&mut section, export_count);
            section.extend(exports);
            append_section(&mut wasm, 7, &section);
        }

        let mut alloc_body = vec![0, 0x41]; // i32.const 64; end
        append_i32(&mut alloc_body, 64);
        alloc_body.push(0x0b);
        let dealloc_body = [0, 0x0b]; // end
        let mut code = vec![3];
        for body in [&alloc_body[..], &dealloc_body[..], entry_body] {
            append_u32(&mut code, body.len() as u32);
            code.extend(body);
        }
        append_section(&mut wasm, 10, &code);
        wasm
    }

    fn append_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
        wasm.push(id);
        append_u32(wasm, payload.len() as u32);
        wasm.extend(payload);
    }

    fn append_name(out: &mut Vec<u8>, name: &str) {
        append_u32(out, name.len() as u32);
        out.extend(name.as_bytes());
    }

    fn append_u32(out: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn append_i64(out: &mut Vec<u8>, mut value: i64) {
        loop {
            let byte = (value as u8) & 0x7f;
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            out.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
    }

    fn append_i32(out: &mut Vec<u8>, mut value: i32) {
        loop {
            let byte = (value as u8) & 0x7f;
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            out.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
    }

    fn execute(
        wasm: &[u8],
        args: &[u8],
        config: &ExecutionConfig,
        host: &mut TestHost,
    ) -> Result<Vec<u8>, RuntimeError> {
        let runtime = Runtime::new();
        let module = runtime.compile(wasm)?;
        runtime.execute(&module, "entry", args, config, host)
    }

    fn generous_config() -> ExecutionConfig {
        ExecutionConfig {
            gas_limit: 100_000,
            memory_limit_pages: 2,
            gas_hardening_active: false,
        }
    }

    #[test]
    fn packed_success_returns_guest_bytes_and_receives_argument_bytes() {
        // Return `(args_ptr << 32) | args_len` from the guest.
        let body = [0, 0x20, 0, 0xad, 0x42, 32, 0x86, 0x20, 1, 0xad, 0x84, 0x0b];
        let wasm = test_module(&body, ModuleOptions::default());
        let args = b"argument bytes are copied into guest memory";
        let result = execute(&wasm, args, &generous_config(), &mut TestHost::default())
            .expect("guest should return its argument buffer");
        assert_eq!(result, args);
    }

    #[test]
    fn packed_contract_error_codes_are_decoded() {
        for ret in (-12..=-1).rev() {
            let mut body = vec![0, 0x42]; // no locals; i64.const
            append_i64(&mut body, ret);
            body.push(0x0b);
            let wasm = test_module(&body, ModuleOptions::default());
            let error = execute(&wasm, &[], &generous_config(), &mut TestHost::default())
                .expect_err("negative ABI error return must reject the call");
            assert!(
                matches!(error, RuntimeError::Contract(code) if code == (-1 - ret) as i32),
                "return {ret} decoded incorrectly: {error:?}"
            );
        }
    }

    #[test]
    fn min_gas_for_module_scales_with_bytecode_size() {
        assert_eq!(min_gas_for_module(0), 0);
        assert_eq!(min_gas_for_module(1), GAS_PER_MODULE_BYTE);
        assert_eq!(min_gas_for_module(1024), 1024 * GAS_PER_MODULE_BYTE);
        // A deployable contract (bounded by the ~1 MiB mempool tx size) must
        // stay callable within the per-transaction gas cap.
        assert!(
            min_gas_for_module(1024 * 1024) < MAX_TX_GAS_LIMIT,
            "a 1 MiB module must remain callable below the per-tx gas cap"
        );
        // Saturating, never panics on absurd sizes.
        assert_eq!(min_gas_for_module(usize::MAX), u64::MAX);
    }

    #[test]
    fn low_gas_rejects_an_infinite_guest_loop() {
        let body = [0, 0x03, 0x40, 0x0c, 0, 0x0b, 0x42, 0, 0x0b];
        let wasm = test_module(&body, ModuleOptions::default());
        let config = ExecutionConfig {
            gas_limit: 100,
            memory_limit_pages: 1,
            gas_hardening_active: false,
        };
        let error = execute(&wasm, &[], &config, &mut TestHost::default())
            .expect_err("the loop must exhaust its fuel");
        assert!(matches!(error, RuntimeError::OutOfGas), "{error:?}");
    }

    #[test]
    fn execute_with_gas_reports_consumed_fuel_on_success_and_out_of_gas() {
        let runtime = Runtime::new();
        let mut host = TestHost::default();

        // Success: the entry point returns 0 (empty result) after burning a
        // small, strictly positive amount of fuel.
        let body = [0, 0x42, 0, 0x0b]; // i64.const 0; end
        let wasm = test_module(&body, ModuleOptions::default());
        let module = runtime.compile(&wasm).expect("compile");
        let config = generous_config();
        let mut gas_used = 0u64;
        let out = runtime
            .execute_with_gas(&module, "entry", &[], &config, &mut host, &mut gas_used)
            .expect("trivial entry succeeds");
        assert!(out.is_empty());
        assert!(
            gas_used > 0 && gas_used < config.gas_limit,
            "success must report real fuel consumption, got {gas_used}"
        );

        // Out of gas: the full limit is consumed.
        let loop_body = [0, 0x03, 0x40, 0x0c, 0, 0x0b, 0x42, 0, 0x0b];
        let wasm = test_module(&loop_body, ModuleOptions::default());
        let module = runtime.compile(&wasm).expect("compile");
        let config = ExecutionConfig {
            gas_limit: 100,
            memory_limit_pages: 1,
            gas_hardening_active: false,
        };
        let mut gas_used = 0u64;
        let error = runtime
            .execute_with_gas(&module, "entry", &[], &config, &mut host, &mut gas_used)
            .expect_err("the loop must exhaust its fuel");
        assert!(matches!(error, RuntimeError::OutOfGas), "{error:?}");
        assert_eq!(
            gas_used, config.gas_limit,
            "out-of-gas consumes the entire fuel allotment"
        );
    }

    #[test]
    fn required_exports_are_reported_as_missing() {
        let body = [0, 0x42, 0, 0x0b];
        let options = ModuleOptions {
            entry_export: false,
            ..ModuleOptions::default()
        };
        let wasm = test_module(&body, options);
        let error = execute(&wasm, &[], &generous_config(), &mut TestHost::default())
            .expect_err("missing entry point must be rejected");
        assert!(matches!(error, RuntimeError::MissingExport(name) if name == "entry"));

        let options = ModuleOptions {
            memory: false,
            ..ModuleOptions::default()
        };
        let wasm = test_module(&body, options);
        let error = execute(&wasm, &[], &generous_config(), &mut TestHost::default())
            .expect_err("missing memory must be rejected");
        assert!(matches!(error, RuntimeError::MissingExport(name) if name == "memory"));

        let options = ModuleOptions {
            alloc_export: false,
            ..ModuleOptions::default()
        };
        let wasm = test_module(&body, options);
        let error = execute(
            &wasm,
            b"non-empty",
            &generous_config(),
            &mut TestHost::default(),
        )
        .expect_err("missing allocator must be rejected for non-empty arguments");
        assert!(matches!(error, RuntimeError::MissingExport(name) if name == "kovanica_alloc"));
    }

    #[test]
    fn guest_can_call_host_caller_import() {
        let mut body = vec![0, 0x41];
        append_i32(&mut body, 128);
        body.extend([0x10, 0]); // caller(128)
        body.push(0x42);
        append_i64(&mut body, (128_i64 << 32) | 32);
        body.push(0x0b);
        let options = ModuleOptions {
            caller_import: true,
            ..ModuleOptions::default()
        };
        let wasm = test_module(&body, options);
        let mut host = TestHost { caller: [0xAB; 32] };
        let result = execute(&wasm, &[], &generous_config(), &mut host)
            .expect("kovanica_caller should be linked and callable");
        assert_eq!(result, [0xAB; 32]);
    }

    #[test]
    fn memory_grow_is_limited_by_configured_page_cap() {
        // Request one additional page from a module that starts with one page;
        // the store is configured with a one-page maximum.
        let body = [0, 0x41, 1, 0x40, 0, 0x1a, 0x42, 0, 0x0b];
        let wasm = test_module(&body, ModuleOptions::default());
        let config = ExecutionConfig {
            gas_limit: 10_000,
            memory_limit_pages: 1,
            gas_hardening_active: false,
        };
        let error = execute(&wasm, &[], &config, &mut TestHost::default())
            .expect_err("memory.grow past the configured page cap must trap");
        assert!(
            matches!(error, RuntimeError::Execution(_)),
            "memory limiter should reject growth as an execution trap: {error:?}"
        );
    }

    #[test]
    fn validate_contract_module_checks_required_exports() {
        let runtime = Runtime::new();
        let body = [0, 0x42, 0, 0x0b];

        // Valid module with memory, kovanica_alloc, and kovanica_dealloc
        let valid_wasm = test_module(&body, ModuleOptions::default());
        assert!(runtime.validate_contract_module(&valid_wasm).is_ok());

        // Missing memory
        let no_memory = test_module(
            &body,
            ModuleOptions {
                memory: false,
                ..ModuleOptions::default()
            },
        );
        assert!(matches!(
            runtime.validate_contract_module(&no_memory),
            Err(RuntimeError::MissingExport(name)) if name == "memory"
        ));

        // Missing kovanica_alloc
        let no_alloc = test_module(
            &body,
            ModuleOptions {
                alloc_export: false,
                ..ModuleOptions::default()
            },
        );
        assert!(matches!(
            runtime.validate_contract_module(&no_alloc),
            Err(RuntimeError::MissingExport(name)) if name == "kovanica_alloc"
        ));

        // Missing kovanica_dealloc
        let no_dealloc = test_module(
            &body,
            ModuleOptions {
                dealloc_export: false,
                ..ModuleOptions::default()
            },
        );
        assert!(matches!(
            runtime.validate_contract_module(&no_dealloc),
            Err(RuntimeError::MissingExport(name)) if name == "kovanica_dealloc"
        ));
    }

    #[test]
    fn fuel_consumption_arithmetic_loop_is_strictly_deterministic_across_repeated_runs() {
        let runtime = Runtime::new();

        // Guest module: sum 1..=20 in a loop with arithmetic operations.
        // Entry ABI: (i32, i32) -> i64
        // Locals: [2: count (i32), 3: sum (i32)]
        let mut loop_body = vec![1, 2, 0x7f]; // 1 local entry with 2 i32 locals
        loop_body.extend([0x41, 20, 0x21, 2]); // i32.const 20, local.set 2 (count)
        loop_body.extend([0x41, 0, 0x21, 3]); // i32.const 0, local.set 3 (sum)
        loop_body.extend([0x03, 0x40]); // loop (void)
        loop_body.extend([0x20, 3, 0x20, 2, 0x6a, 0x21, 3]); // sum += count
        loop_body.extend([0x20, 2, 0x41, 1, 0x6b, 0x22, 2]); // count -= 1, tee count
        loop_body.extend([0x0d, 0]); // br_if 0
        loop_body.extend([0x0b]); // end loop
        loop_body.extend([0x42, 0, 0x0b]); // i64.const 0, end function

        let wasm = test_module(&loop_body, ModuleOptions::default());
        let module = runtime
            .compile(&wasm)
            .expect("compile arithmetic loop module");
        let config = generous_config();

        let mut baseline_gas = 0u64;
        let mut baseline_host = TestHost::default();
        runtime
            .execute_with_gas(
                &module,
                "entry",
                &[],
                &config,
                &mut baseline_host,
                &mut baseline_gas,
            )
            .expect("baseline run 0");
        assert!(baseline_gas > 0, "gas consumed must be non-zero");

        // Repeat >= 50 executions (testing 60 runs) under identical inputs and configs
        for run in 1..=60 {
            let mut gas = 0u64;
            let mut host = TestHost::default();
            runtime
                .execute_with_gas(&module, "entry", &[], &config, &mut host, &mut gas)
                .unwrap_or_else(|e| panic!("run {run} failed: {e:?}"));
            assert_eq!(
                gas, baseline_gas,
                "Fuel drift detected on iteration {run}: expected {baseline_gas}, got {gas}"
            );
        }
    }

    #[test]
    fn fuel_consumption_memory_growth_and_store_is_strictly_deterministic_across_repeated_runs() {
        let runtime = Runtime::new();

        // Guest module: store to memory, grow memory by 1 page, store to newly grown page,
        // load and add values.
        let mut body = vec![0]; // 0 additional locals
                                // Store 42 at offset 0
        body.extend([0x41, 0, 0x41, 42, 0x36, 0, 0]);
        // Grow memory by 1 page
        body.extend([0x41, 1, 0x40, 0, 0x1a]); // memory.grow 0, drop
                                               // Store 99 at offset 65536 (page 1)
        body.extend([0x41]);
        append_i32(&mut body, 65536);
        body.extend([0x41, 99, 0x36, 0, 0]);
        // Load from 0 and 65536, add, drop
        body.extend([0x41, 0, 0x28, 0, 0]);
        body.extend([0x41]);
        append_i32(&mut body, 65536);
        body.extend([0x28, 0, 0, 0x6a, 0x1a]);
        // Return 0
        body.extend([0x42, 0, 0x0b]);

        let wasm = test_module(&body, ModuleOptions::default());
        let module = runtime.compile(&wasm).expect("compile memory module");
        let config = ExecutionConfig {
            gas_limit: 100_000,
            memory_limit_pages: 3,
            gas_hardening_active: false,
        };

        let mut baseline_gas = 0u64;
        let mut baseline_host = TestHost::default();
        runtime
            .execute_with_gas(
                &module,
                "entry",
                &[],
                &config,
                &mut baseline_host,
                &mut baseline_gas,
            )
            .expect("baseline memory run");
        assert!(baseline_gas > 0);

        // Verify across 50 repeated runs on shared runtime
        for run in 1..=50 {
            let mut gas = 0u64;
            let mut host = TestHost::default();
            runtime
                .execute_with_gas(&module, "entry", &[], &config, &mut host, &mut gas)
                .unwrap_or_else(|e| panic!("run {run} failed: {e:?}"));
            assert_eq!(
                gas, baseline_gas,
                "Memory fuel drift on iteration {run}: expected {baseline_gas}, got {gas}"
            );
        }

        // Verify across 10 fresh Runtime instances to ensure no cross-instance fuel variance
        for fresh_idx in 1..=10 {
            let fresh_runtime = Runtime::new();
            let fresh_module = fresh_runtime.compile(&wasm).expect("fresh compile");
            let mut gas = 0u64;
            let mut host = TestHost::default();
            fresh_runtime
                .execute_with_gas(&fresh_module, "entry", &[], &config, &mut host, &mut gas)
                .unwrap_or_else(|e| panic!("fresh runtime run {fresh_idx} failed: {e:?}"));
            assert_eq!(
                gas, baseline_gas,
                "Fresh runtime fuel drift on run {fresh_idx}: expected {baseline_gas}, got {gas}"
            );
        }
    }

    #[test]
    fn fuel_consumption_host_call_metering_determinism() {
        let runtime = Runtime::new();

        // Calls kovanica_caller(128) then returns empty result
        let mut body = vec![0, 0x41];
        append_i32(&mut body, 128);
        body.extend([0x10, 0]); // call host function 0 (kovanica_caller)
        body.extend([0x42, 0, 0x0b]); // return 0, end

        let options = ModuleOptions {
            caller_import: true,
            ..ModuleOptions::default()
        };
        let wasm = test_module(&body, options);
        let module = runtime.compile(&wasm).expect("compile host call module");

        // Mode 1: gas_hardening_active = false
        let unhardened_config = ExecutionConfig {
            gas_limit: 100_000,
            memory_limit_pages: 2,
            gas_hardening_active: false,
        };
        let mut unhardened_baseline = 0u64;
        let mut host = TestHost { caller: [0x55; 32] };
        runtime
            .execute_with_gas(
                &module,
                "entry",
                &[],
                &unhardened_config,
                &mut host,
                &mut unhardened_baseline,
            )
            .expect("unhardened run 0");
        assert!(unhardened_baseline > 0);

        for run in 1..=50 {
            let mut gas = 0u64;
            let mut h = TestHost { caller: [0x55; 32] };
            runtime
                .execute_with_gas(&module, "entry", &[], &unhardened_config, &mut h, &mut gas)
                .expect("unhardened execution");
            assert_eq!(
                gas, unhardened_baseline,
                "Unhardened host call fuel drift at run {run}"
            );
        }

        // Mode 2: gas_hardening_active = true
        let hardened_config = ExecutionConfig {
            gas_limit: 100_000,
            memory_limit_pages: 2,
            gas_hardening_active: true,
        };
        let mut hardened_baseline = 0u64;
        let mut host2 = TestHost { caller: [0x55; 32] };
        runtime
            .execute_with_gas(
                &module,
                "entry",
                &[],
                &hardened_config,
                &mut host2,
                &mut hardened_baseline,
            )
            .expect("hardened run 0");

        for run in 1..=50 {
            let mut gas = 0u64;
            let mut h = TestHost { caller: [0x55; 32] };
            runtime
                .execute_with_gas(&module, "entry", &[], &hardened_config, &mut h, &mut gas)
                .expect("hardened execution");
            assert_eq!(
                gas, hardened_baseline,
                "Hardened host call fuel drift at run {run}"
            );
        }

        // Assert that the difference is EXACTLY kovanica_fee::GAS_KOVANICA_CALLER
        assert_eq!(
            hardened_baseline.saturating_sub(unhardened_baseline),
            kovanica_fee::GAS_KOVANICA_CALLER,
            "Hardened gas fee must exactly match kovanica_fee::GAS_KOVANICA_CALLER"
        );
    }

    #[test]
    fn fuel_consumption_error_rejection_and_out_of_gas_determinism() {
        let runtime = Runtime::new();

        // 1. Negative contract error rejection determinism across 50 runs for each error code
        for err_ret in [-1i64, -3i64, -11i64] {
            let mut body = vec![0, 0x42];
            append_i64(&mut body, err_ret);
            body.push(0x0b);
            let wasm = test_module(&body, ModuleOptions::default());
            let module = runtime.compile(&wasm).expect("compile error module");
            let config = generous_config();

            let expected_code = (-1 - err_ret) as i32;
            let mut baseline_gas = 0u64;
            let mut host = TestHost::default();
            let err = runtime
                .execute_with_gas(&module, "entry", &[], &config, &mut host, &mut baseline_gas)
                .expect_err("must error");
            assert!(
                matches!(err, RuntimeError::Contract(code) if code == expected_code),
                "Expected Contract({expected_code}), got {err:?}"
            );
            assert!(baseline_gas > 0);

            for run in 1..=50 {
                let mut gas = 0u64;
                let mut h = TestHost::default();
                let e = runtime
                    .execute_with_gas(&module, "entry", &[], &config, &mut h, &mut gas)
                    .expect_err("must error");
                assert!(
                    matches!(e, RuntimeError::Contract(code) if code == expected_code),
                    "Expected Contract({expected_code}) on run {run}, got {e:?}"
                );
                assert_eq!(
                    gas, baseline_gas,
                    "Error return fuel drift for code {err_ret} at run {run}"
                );
            }
        }

        // 2. Out-of-gas determinism: infinite loop module always consumes full gas_limit
        let loop_body = [0, 0x03, 0x40, 0x0c, 0, 0x0b, 0x42, 0, 0x0b];
        let wasm = test_module(&loop_body, ModuleOptions::default());
        let module = runtime.compile(&wasm).expect("compile infinite loop");

        for gas_limit in [100u64, 500u64, 1_000u64] {
            let config = ExecutionConfig {
                gas_limit,
                memory_limit_pages: 1,
                gas_hardening_active: false,
            };

            for run in 1..=50 {
                let mut gas_used = 0u64;
                let mut host = TestHost::default();
                let err = runtime
                    .execute_with_gas(&module, "entry", &[], &config, &mut host, &mut gas_used)
                    .expect_err("must run out of gas");
                assert!(matches!(err, RuntimeError::OutOfGas));
                assert_eq!(
                    gas_used, gas_limit,
                    "Out of gas must deterministically report exact full gas_limit on run {run}"
                );
            }
        }
    }

    #[test]
    fn runtime_rejects_multi_memory_module() {
        let runtime = Runtime::new();
        // Minimal WASM binary with Memory section declaring 2 memories (min 1 page each)
        let multi_mem_wasm: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, // \0asm
            0x01, 0x00, 0x00, 0x00, // version 1
            0x05, 0x05, // Memory section, 5 bytes
            0x02, // 2 memories
            0x00, 0x01, // mem 0: min 1
            0x00, 0x01, // mem 1: min 1
        ];
        assert!(
            matches!(
                runtime.compile(multi_mem_wasm),
                Err(RuntimeError::Compilation(_))
            ),
            "multi-memory WASM modules must be rejected"
        );
    }

    #[test]
    fn runtime_enforced_limits_rejects_excessive_globals() {
        let runtime = Runtime::new();
        // EnforcedLimits::strict() caps globals at 1,000. Build a valid WASM
        // Global section declaring 1,001 immutable i32 globals (0).
        let mut globals = Vec::new();
        append_u32(&mut globals, 1_001);
        for _ in 0..1_001 {
            globals.extend([0x7f, 0x00, 0x41, 0x00, 0x0b]); // i32 const 0
        }
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        append_section(&mut wasm, 6, &globals);
        assert!(
            matches!(runtime.compile(&wasm), Err(RuntimeError::Compilation(_))),
            "modules exceeding EnforcedLimits::strict() max_globals must be rejected"
        );
    }

    struct MeteringHost {
        stored_value: Option<Vec<u8>>,
        cpi_return: Vec<u8>,
    }

    impl Host for MeteringHost {
        fn caller(&self) -> Address {
            [0x11; 32]
        }
        fn contract_address(&self) -> Address {
            [0x22; 32]
        }
        fn block_height(&self) -> u64 {
            1
        }
        fn timestamp(&self) -> u64 {
            1
        }
        fn balance_of(&self, _addr: &Address) -> u128 {
            0
        }
        fn transfer(
            &mut self,
            _from: &Address,
            _to: &Address,
            _amount: u128,
        ) -> kovanica_common::ContractResult<()> {
            Ok(())
        }
        fn emit_event(&mut self, _topic: &[u8], _data: &[u8]) {}
        fn storage_get(&self, _key: &[u8]) -> Option<Vec<u8>> {
            self.stored_value.clone()
        }
        fn storage_set(&mut self, _key: &[u8], _value: &[u8]) {}
        fn call_contract(
            &mut self,
            _target: &Address,
            _method: &str,
            _args: &[u8],
            _value: u128,
        ) -> kovanica_common::ContractResult<Vec<u8>> {
            Ok(self.cpi_return.clone())
        }
    }

    fn host_import_module(import_name: &str, import_sig: &[u8], entry_body: &[u8]) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Types: 0=entry (i32,i32)->i64, 1=alloc (i32)->i32, 2=dealloc (i32,i32)->(), 3=import
        let mut types = vec![4];
        types.extend([0x60, 2, 0x7f, 0x7f, 1, 0x7e]);
        types.extend([0x60, 1, 0x7f, 1, 0x7f]);
        types.extend([0x60, 2, 0x7f, 0x7f, 0]);
        types.extend(import_sig);
        append_section(&mut wasm, 1, &types);

        let mut imports = vec![1];
        append_name(&mut imports, "env");
        append_name(&mut imports, import_name);
        imports.extend([0, 3]);
        append_section(&mut wasm, 2, &imports);

        append_section(&mut wasm, 3, &[3, 1, 2, 0]);
        append_section(&mut wasm, 5, &[1, 0, 1]); // 1 memory, min 1 page

        let mut exports = Vec::new();
        append_u32(&mut exports, 4);
        append_name(&mut exports, "memory");
        exports.extend([2, 0]);
        append_name(&mut exports, "kovanica_alloc");
        exports.extend([0, 1]);
        append_name(&mut exports, "kovanica_dealloc");
        exports.extend([0, 2]);
        append_name(&mut exports, "entry");
        exports.extend([0, 3]);
        append_section(&mut wasm, 7, &exports);

        let mut alloc_body = vec![0, 0x41];
        append_i32(&mut alloc_body, 64);
        alloc_body.push(0x0b);
        let dealloc_body = [0, 0x0b];
        let mut code = vec![3];
        for body in [&alloc_body[..], &dealloc_body[..], entry_body] {
            append_u32(&mut code, body.len() as u32);
            code.extend(body);
        }
        append_section(&mut wasm, 10, &code);
        wasm
    }

    #[test]
    fn storage_get_charges_key_length_and_probe_value_bytes() {
        let runtime = Runtime::new();
        let sig = [0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]; // (i32,i32,i32,i32)->i32

        let build_probe = |key_len: i32| {
            let mut body = vec![0, 0x41, 0, 0x41];
            append_i32(&mut body, key_len);
            body.extend([0x41, 0, 0x41, 0]); // out_ptr=0, out_cap=0 (size probe)
            body.extend([0x10, 0, 0x1a, 0x42, 0, 0x0b]); // call 0; drop; return 0
            host_import_module("kovanica_storage_get", &sig, &body)
        };

        let cfg = ExecutionConfig {
            gas_limit: 500_000,
            memory_limit_pages: 2,
            gas_hardening_active: true,
        };

        // 1. Key length charging (absent value): 1024-byte key costs more than 4-byte key.
        let mut gas_small_key = 0;
        let m_small = runtime.compile(&build_probe(4)).unwrap();
        runtime
            .execute_with_gas(
                &m_small,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: None,
                    cpi_return: Vec::new(),
                },
                &mut gas_small_key,
            )
            .unwrap();

        let mut gas_large_key = 0;
        let m_large = runtime.compile(&build_probe(1024)).unwrap();
        runtime
            .execute_with_gas(
                &m_large,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: None,
                    cpi_return: Vec::new(),
                },
                &mut gas_large_key,
            )
            .unwrap();
        assert!(
            gas_large_key > gas_small_key,
            "1024-byte key ({gas_large_key}) must cost more gas than 4-byte key ({gas_small_key})"
        );

        // 2. out_cap == 0 probe must charge per-32-byte value read gas.
        let mut gas_small_val = 0;
        runtime
            .execute_with_gas(
                &m_small,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: Some(vec![0xAA; 4]),
                    cpi_return: Vec::new(),
                },
                &mut gas_small_val,
            )
            .unwrap();

        let mut gas_large_val = 0;
        runtime
            .execute_with_gas(
                &m_small,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: Some(vec![0xAA; 4096]),
                    cpi_return: Vec::new(),
                },
                &mut gas_large_val,
            )
            .unwrap();
        assert!(
            gas_large_val > gas_small_val,
            "out_cap==0 probe on 4096B value ({gas_large_val}) must cost more than 4B ({gas_small_val})"
        );
    }

    #[test]
    fn storage_set_charges_key_length_bytes() {
        let runtime = Runtime::new();
        let sig = [0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]; // (i32,i32,i32,i32)->i32

        let build_set = |key_len: i32| {
            let mut body = vec![0, 0x41, 0, 0x41];
            append_i32(&mut body, key_len);
            body.extend([0x41, 0, 0x41, 4]); // vp=0, vl=4
            body.extend([0x10, 0, 0x1a, 0x42, 0, 0x0b]);
            host_import_module("kovanica_storage_set", &sig, &body)
        };

        let cfg = ExecutionConfig {
            gas_limit: 500_000,
            memory_limit_pages: 2,
            gas_hardening_active: true,
        };

        let mut gas_small = 0;
        let m_small = runtime.compile(&build_set(4)).unwrap();
        runtime
            .execute_with_gas(
                &m_small,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: None,
                    cpi_return: Vec::new(),
                },
                &mut gas_small,
            )
            .unwrap();

        let mut gas_large = 0;
        let m_large = runtime.compile(&build_set(2048)).unwrap();
        runtime
            .execute_with_gas(
                &m_large,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: None,
                    cpi_return: Vec::new(),
                },
                &mut gas_large,
            )
            .unwrap();
        assert!(
            gas_large > gas_small,
            "storage_set with 2048B key ({gas_large}) must cost more than 4B key ({gas_small})"
        );
    }

    #[test]
    fn call_contract_charges_input_and_return_bytes() {
        let runtime = Runtime::new();
        // (tp, tl, mp, ml, ap, al: i32, value: i64, out_ptr, out_cap: i32) -> i32
        let sig = [
            0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f,
        ];

        let build_cpi = |args_len: i32| {
            let mut body = vec![0];
            body.extend([0x41, 0, 0x41, 32]); // tp=0, tl=32
            body.extend([0x41, 32, 0x41, 0]); // mp=32, ml=0 (empty utf-8)
            body.push(0x41);
            append_i32(&mut body, 64); // ap=64
            body.push(0x41);
            append_i32(&mut body, args_len); // al=args_len
            body.extend([0x42, 0]); // value=0i64
            body.extend([0x41, 0, 0x41, 0]); // out_ptr=0, out_cap=0
            body.extend([0x10, 0, 0x1a, 0x42, 0, 0x0b]);
            host_import_module("kovanica_call_contract", &sig, &body)
        };

        let cfg = ExecutionConfig {
            gas_limit: 500_000,
            memory_limit_pages: 2,
            gas_hardening_active: true,
        };

        let mut gas_small_args = 0;
        let m_small = runtime.compile(&build_cpi(4)).unwrap();
        runtime
            .execute_with_gas(
                &m_small,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: None,
                    cpi_return: vec![1u8; 4],
                },
                &mut gas_small_args,
            )
            .unwrap();

        let mut gas_large_args = 0;
        let m_large = runtime.compile(&build_cpi(2048)).unwrap();
        runtime
            .execute_with_gas(
                &m_large,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: None,
                    cpi_return: vec![1u8; 4],
                },
                &mut gas_large_args,
            )
            .unwrap();
        assert!(
            gas_large_args > gas_small_args,
            "CPI with 2048B args ({gas_large_args}) must cost more than 4B ({gas_small_args})"
        );

        let mut gas_large_ret = 0;
        runtime
            .execute_with_gas(
                &m_small,
                "entry",
                &[],
                &cfg,
                &mut MeteringHost {
                    stored_value: None,
                    cpi_return: vec![1u8; 4096],
                },
                &mut gas_large_ret,
            )
            .unwrap();
        assert!(
            gas_large_ret > gas_small_args,
            "CPI returning 4096B ({gas_large_ret}) must cost more than 4B ({gas_small_args})"
        );
    }
}
