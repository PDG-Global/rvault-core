// SPDX-License-Identifier: AGPL-3.0-or-later
//! Boundary plumbing shared by every `extern "C"` function: panic containment,
//! borrowing/returning C strings, and copying the master password into a
//! zeroizing buffer.

use crate::error::{set_last_error_str, RVAULT_ERR_NULL_ARG, RVAULT_ERR_PANIC, RVAULT_OK};
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

/// Run a boundary body, converting any panic into `RVAULT_ERR_PANIC` so no
/// unwind can cross the C ABI (which is UB). The closure is wrapped in
/// `AssertUnwindSafe`: on a panic we return a code and never observe any
/// partially-mutated state through the closure's captures, so the assertion is
/// sound.
pub fn catch_boundary(f: impl FnOnce() -> i32) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => {
            // Deliberately generic: a panic payload could in principle name
            // caller data, so we never surface it.
            set_last_error_str("internal error (panic caught at FFI boundary)");
            RVAULT_ERR_PANIC
        }
    }
}

/// Result of borrowing a required C string argument.
pub enum CStrArg<'a> {
    /// A valid UTF-8 borrow, tied to the pointer's lifetime.
    Ok(&'a str),
    /// The pointer was null.
    Null,
    /// The bytes were not valid UTF-8.
    NotUtf8,
}

/// Borrow a required C string as `&str`.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated C string valid for the
/// returned borrow's lifetime.
pub unsafe fn cstr<'a>(p: *const c_char) -> CStrArg<'a> {
    if p.is_null() {
        return CStrArg::Null;
    }
    match CStr::from_ptr(p).to_str() {
        Ok(s) => CStrArg::Ok(s),
        Err(_) => CStrArg::NotUtf8,
    }
}

/// Move a Rust `String` out through an out-parameter as a freshly heap-allocated
/// C string (caller frees with `rvault_string_free`). Returns `RVAULT_OK` or
/// `RVAULT_ERR_NULL_ARG` if `out` is null.
///
/// # Safety
/// `out` must be null or a writable `*mut *mut c_char`.
pub unsafe fn out_string(s: String, out: *mut *mut c_char) -> i32 {
    if out.is_null() {
        return RVAULT_ERR_NULL_ARG;
    }
    // Interior NULs cannot occur in our JSON/id outputs, but strip defensively
    // so this never fails to hand back a value. `str::replace` always allocates
    // a fresh (non-zeroized) copy, so only take that path when a NUL is actually
    // present — the common path moves `s` straight into the CString with no
    // extra copy of the (possibly secret) bytes.
    let cstr = if s.contains('\0') {
        CString::new(s.replace('\0', " "))
    } else {
        CString::new(s)
    };
    match cstr {
        Ok(c) => {
            *out = c.into_raw();
            RVAULT_OK
        }
        Err(_) => RVAULT_ERR_NULL_ARG,
    }
}

/// Copy a master-password byte buffer into a zeroizing `Vec`. Returns `None` if
/// `p` is null. A zero length yields an empty buffer (a null pointer, not an
/// empty password, is the error case). The password is never required to be
/// UTF-8 and is wiped when the returned value drops.
///
/// # Safety
/// If `p` is non-null it must point to at least `len` readable bytes.
pub unsafe fn pw_bytes(p: *const u8, len: usize) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if p.is_null() {
        return None;
    }
    let slice = std::slice::from_raw_parts(p, len);
    Some(zeroize::Zeroizing::new(slice.to_vec()))
}

/// Free (and **zeroize**) a string previously returned by this library through
/// an out-parameter. A null pointer is a no-op. Returned strings can carry
/// secrets (item passwords, TOTP secrets, generated passwords), so the backing
/// bytes are wiped before the allocation is released.
///
/// # Safety
/// `s` must be null or a pointer previously returned by this library and not
/// yet freed. Double-free or freeing a foreign pointer is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn rvault_string_free(s: *mut c_char) {
    // Guarded for totality: no unwind may cross the C ABI even though this frees.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if s.is_null() {
            return;
        }
        // Reclaim ownership, take the bytes (incl. the trailing NUL), wipe, drop.
        let mut v = CString::from_raw(s).into_bytes_with_nul();
        v.zeroize();
        drop(v);
    }));
}
