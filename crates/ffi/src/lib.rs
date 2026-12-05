use licensekit_core::{Status, MAX_REQUEST};
#[no_mangle]
pub extern "C" fn lk_abi_version() -> u32 { licensekit_core::ABI_VERSION }
/// # Safety
/// `data` must point to `len` readable, immutable bytes for the duration of the call.
/// Null, zero length, or excessive length are rejected before dereferencing.
#[no_mangle]
pub unsafe extern "C" fn lk_verify_json(data: *const u8, len: usize) -> i32 {
    if data.is_null() || len == 0 || len > MAX_REQUEST { return Status::InvalidInput as i32; }
    std::panic::catch_unwind(|| {
        // SAFETY: caller's documented buffer contract; length checked above.
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        licensekit_core::verify_json(bytes) as i32
    }).unwrap_or(Status::Internal as i32)
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn abi_rejects_bad_buffers() { assert_eq!(lk_abi_version(), 1); unsafe { assert_eq!(lk_verify_json(std::ptr::null(), 1), 1); assert_eq!(lk_verify_json(b"{}".as_ptr(), 2), 1); assert_eq!(lk_verify_json(b"x".as_ptr(), MAX_REQUEST+1), 1); } }
}

/// Host callback: copy JSON reply to `out`, set length by return value; zero is failure.
pub type Exchange = unsafe extern "C" fn(*mut std::ffi::c_void,*const u8,usize,*mut u8,usize)->usize;
#[no_mangle]
pub extern "C" fn lk_managed_version()->u32{1}
/// # Safety
/// Request and callback must remain valid for the call. The callback must respect
/// output capacity, never unwind across the ABI, and avoid reentry.
#[no_mangle]
pub unsafe extern "C" fn lk_managed_execute(data:*const u8,len:usize,cb:Option<Exchange>,ctx:*mut std::ffi::c_void)->i32{
    if data.is_null()||len==0||len>MAX_REQUEST||cb.is_none(){return Status::InvalidInput as i32}
    std::panic::catch_unwind(||{
        let req=unsafe{std::slice::from_raw_parts(data,len)};
        licensekit_core::managed::execute_json(req,|effect|{
            let mut out=vec![0u8;262144];let n=unsafe{cb.unwrap()(ctx,effect.as_ptr(),effect.len(),out.as_mut_ptr(),out.len())};
            if n==0||n>out.len(){return None}out.truncate(n);Some(out)
        }) as i32
    }).unwrap_or(Status::Internal as i32)
}
