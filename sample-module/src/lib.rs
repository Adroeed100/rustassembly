/// A trivial sample WASM module used as the artifact for integrity verification.
///
/// These functions serve as stand-ins for real defense software module exports.
/// The module is intentionally simple — the focus of this project is the
/// integrity verification tooling, not the module itself.

/// Adds two 32-bit integers. Exported for use from the WASM host.
#[no_mangle]
pub extern "C" fn add(a: i32, b: i32) -> i32 {
    a + b
}

/// Multiplies two 32-bit integers. Exported for use from the WASM host.
#[no_mangle]
pub extern "C" fn multiply(a: i32, b: i32) -> i32 {
    a * b
}

/// Returns the absolute value of a 32-bit integer.
#[no_mangle]
pub extern "C" fn abs_val(x: i32) -> i32 {
    if x < 0 { -x } else { x }
}
