use wasm_bindgen::prelude::*;
#[wasm_bindgen]
pub fn abi_version() -> u32 { licensekit_core::ABI_VERSION }
/// JS supplies Unix seconds from Date.now(); browser/host clocks are not trusted authorities.
#[wasm_bindgen]
pub fn verify_json(request: &[u8], now_unix: f64) -> i32 {
    if !now_unix.is_finite() || now_unix.fract() != 0.0 || !(0.0..=253_402_300_799.0).contains(&now_unix) { return licensekit_core::Status::ClockInvalid as i32; }
    licensekit_core::verify_json_at(request, now_unix as i64) as i32
}
