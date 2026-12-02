//! Cross-architecture floating-point NaN determinism guard (Audit Blocker B4).
//!
//! WebAssembly 1.0 §4.3.3 allows hardware-dependent NaN bit patterns (sign bit
//! and quiet/signaling payload) from floating-point arithmetic and
//! demote/promote conversions (`0xFFF8...` on x86_64 vs `0x7FF8...` on ARM64).
//!
//! Disabling `wasmi::Config::floats(false)` unconditionally breaks standard
//! Rust `serde` + `bincode` contracts (including first-party `kovanica-vault`),
//! because `#[derive(serde::Deserialize)]` emits an inert `f64` type signature
//! via `serde::de::Unexpected::Float(f64)` even when zero float operations are
//! used.
//!
//! Instead, we keep inert float type signatures/moves permitted in `wasmi` and
//! reject all 24 NaN-producing WebAssembly floating-point operators at module
//! compilation time (enforced on both `DeployContract` and `Call`). Every
//! remaining WebAssembly float operator (bit copies, loads/stores, constants,
//! `abs`/`neg`/`copysign`, comparisons, and integer conversions) is strictly
//! bit-deterministic across x86_64 and ARM64 per the WebAssembly specification.

use wasmparser::{Operator, Parser, Payload};

use crate::RuntimeError;

/// Returns `true` if `op` can produce an architecture-dependent NaN bit pattern.
pub(crate) fn is_nan_producing_float_op(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::F32Ceil
            | Operator::F32Floor
            | Operator::F32Trunc
            | Operator::F32Nearest
            | Operator::F32Sqrt
            | Operator::F32Add
            | Operator::F32Sub
            | Operator::F32Mul
            | Operator::F32Div
            | Operator::F32Min
            | Operator::F32Max
            | Operator::F32DemoteF64
            | Operator::F64Ceil
            | Operator::F64Floor
            | Operator::F64Trunc
            | Operator::F64Nearest
            | Operator::F64Sqrt
            | Operator::F64Add
            | Operator::F64Sub
            | Operator::F64Mul
            | Operator::F64Div
            | Operator::F64Min
            | Operator::F64Max
            | Operator::F64PromoteF32
    )
}

/// Scans every code section body in `wasm_bytes` and rejects modules containing
/// any NaN-producing floating-point operator.
pub(crate) fn reject_nan_producing_float_ops(wasm_bytes: &[u8]) -> Result<(), RuntimeError> {
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| RuntimeError::Compilation(e.to_string()))?;
        if let Payload::CodeSectionEntry(body) = payload {
            let reader = body
                .get_operators_reader()
                .map_err(|e| RuntimeError::Compilation(e.to_string()))?;
            for entry in reader.into_iter_with_offsets() {
                let (op, offset) = entry.map_err(|e| RuntimeError::Compilation(e.to_string()))?;
                if is_nan_producing_float_op(&op) {
                    return Err(RuntimeError::Compilation(format!(
                        "non-deterministic floating-point operator `{op:?}` at byte offset \
                         {offset} is forbidden for cross-architecture consensus determinism"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{Runtime, RuntimeError};

    fn minimal_void_module(body: &[u8]) -> Vec<u8> {
        let mut wasm = vec![
            0x00, 0x61, 0x73, 0x6d, // \0asm
            0x01, 0x00, 0x00, 0x00, // version 1
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // Type section: () -> ()
            0x03, 0x02, 0x01, 0x00, // Function section: 1 func of type 0
        ];
        // Code section: 1 body with 0 locals + `body` + `end`
        let body_len = 1 + body.len() + 1;
        let sec_len = 1 + 1 + body_len;
        assert!(body_len < 128 && sec_len < 128);
        wasm.push(0x0a);
        wasm.push(sec_len as u8);
        wasm.push(0x01); // 1 function body
        wasm.push(body_len as u8);
        wasm.push(0x00); // 0 local declarations
        wasm.extend_from_slice(body);
        wasm.push(0x0b); // end
        wasm
    }

    #[test]
    fn runtime_rejects_f64_div_nan_producer() {
        let runtime = Runtime::new();
        // f64.const 0.0; f64.const 0.0; f64.div; drop
        let mut body = vec![0x44];
        body.extend_from_slice(&0.0f64.to_le_bytes());
        body.push(0x44);
        body.extend_from_slice(&0.0f64.to_le_bytes());
        body.push(0xa3); // f64.div
        body.push(0x1a); // drop
        let wasm = minimal_void_module(&body);

        let err = runtime
            .compile(&wasm)
            .expect_err("f64.div must be rejected for cross-arch NaN determinism");
        assert!(
            matches!(err, RuntimeError::Compilation(ref msg) if msg.contains("F64Div")),
            "expected Compilation error mentioning F64Div, got: {err:?}"
        );
    }

    #[test]
    fn runtime_rejects_f32_add_nan_producer() {
        let runtime = Runtime::new();
        // f32.const 0.0; f32.const 0.0; f32.add; drop
        let mut body = vec![0x43];
        body.extend_from_slice(&0.0f32.to_le_bytes());
        body.push(0x43);
        body.extend_from_slice(&0.0f32.to_le_bytes());
        body.push(0x92); // f32.add
        body.push(0x1a); // drop
        let wasm = minimal_void_module(&body);

        let err = runtime
            .compile(&wasm)
            .expect_err("f32.add must be rejected for cross-arch NaN determinism");
        assert!(
            matches!(err, RuntimeError::Compilation(ref msg) if msg.contains("F32Add")),
            "expected Compilation error mentioning F32Add, got: {err:?}"
        );
    }

    #[test]
    fn runtime_rejects_float_demote_and_promote() {
        let runtime = Runtime::new();

        // f64.const 0.0; f32.demote_f64; drop
        let mut demote_body = vec![0x44];
        demote_body.extend_from_slice(&0.0f64.to_le_bytes());
        demote_body.push(0xb6); // f32.demote_f64
        demote_body.push(0x1a); // drop
        assert!(matches!(
            runtime.compile(&minimal_void_module(&demote_body)),
            Err(RuntimeError::Compilation(ref msg)) if msg.contains("F32DemoteF64")
        ));

        // f32.const 0.0; f64.promote_f32; drop
        let mut promote_body = vec![0x43];
        promote_body.extend_from_slice(&0.0f32.to_le_bytes());
        promote_body.push(0xbb); // f64.promote_f32
        promote_body.push(0x1a); // drop
        assert!(matches!(
            runtime.compile(&minimal_void_module(&promote_body)),
            Err(RuntimeError::Compilation(ref msg)) if msg.contains("F64PromoteF32")
        ));
    }

    #[test]
    fn runtime_allows_inert_f64_type_signature_for_serde_compat() {
        let runtime = Runtime::new();
        // Minimal module with `(func (param f64))` and empty body — models
        // `serde::de::Unexpected::Float(f64)` emitted by `#[derive(Deserialize)]`.
        let wasm: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, // \0asm
            0x01, 0x00, 0x00, 0x00, // version 1
            0x01, 0x05, 0x01, 0x60, 0x01, 0x7c, 0x00, // Type: (f64) -> ()
            0x03, 0x02, 0x01, 0x00, // Function: 1 func of type 0
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // Code: empty body
        ];
        runtime
            .compile(wasm)
            .expect("inert f64 type signatures must remain allowed for serde contracts");
    }
}
