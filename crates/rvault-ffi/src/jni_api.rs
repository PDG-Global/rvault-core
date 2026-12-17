// SPDX-License-Identifier: AGPL-3.0-or-later
//! The Android JNI surface. Every `Java_com_pdgglobal_rvault_core_RvaultCore_*`
//! function is a thin, panic-contained shell over the SAME [`crate::ffi_core`]
//! module the C ABI ([`crate::c_api`]) wraps — so the two native frontends can
//! never drift: all marshalling/validation logic lives once, in `ffi_core`.
//!
//! This whole module is `#[cfg(target_os = "android")]` (see `lib.rs`); the host
//! build compiles none of it, so no cross-platform JNI type stubs are needed.
//!
//! ## Design mirrors `c_api`
//! - **Handles cross as `jlong`** — the raw pointer of a `Box<T>`. `nativeOpen`/
//!   `nativeCreate` return `Box::into_raw(box) as jlong`; `nativeFree` reclaims
//!   it with `Box::from_raw` exactly once. Pairing-state handles cross the same
//!   way. `Vault`'s `Drop` zeroizes its keyring.
//! - **The master password crosses as a `jbyteArray`**, copied into a
//!   [`Zeroizing`] `Vec<u8>`, used, and wiped — never a Java `String`, never
//!   retained, never required to be UTF-8.
//! - **Errors throw** a `com/pdgglobal/rvault/core/RvaultException` whose message
//!   is `"<code>:<message>"` (see [`jni_exception_message`]) — the same stable
//!   code the C ABI returns. A `nativeLastError()` is kept for parity. On the
//!   error path a fallible method returns its default (`0` / `null`).
//! - **No panic crosses the JNI boundary** — every entry point runs its body
//!   inside [`catch_unwind`]; a caught panic throws `RVAULT_ERR_PANIC` and
//!   returns the default.
//!
//! ## Pair-state handle lifecycle (mirrors `c_api`)
//! `nativePairInvite`/`nativePairJoin` mint boxed state handles. The device-A
//! invite state is only ever BORROWED (`nativePairSas`/`nativePairApprove`) and
//! is released by `nativePairInviteStateFree`. The device-B join state is
//! released by `nativePairJoinStateFree` **or** CONSUMED by `nativePairFinish`,
//! partitioned exactly as in `c_api`: `nativePairFinish` validates every
//! argument BEFORE it reclaims the join-state box. **Mechanically actionable
//! rule for the Kotlin binding:** every pre-reclaim validation failure throws
//! `RvaultException` with code `-1` (`RVAULT_ERR_NULL_ARG`), so the caller must
//! free `joinState` (via `nativePairJoinStateFree`) IF AND ONLY IF the
//! `nativePairFinish` exception's code is exactly `-1`. For ANY other outcome —
//! success, a caught panic (`-3`), or any core error (`-4`..`-11`) — the state
//! has ALREADY been consumed and MUST NOT be freed again (double-freeing the box
//! that holds the X3DH shared secret is undefined behavior).

use crate::error::{
    code_of, jni_exception_message, last_error_ptr, set_last_error, set_last_error_str,
    RVAULT_ERR_NULL_ARG, RVAULT_ERR_PANIC, RVAULT_ERR_STORAGE, RVAULT_ERR_UTF8,
};
use crate::ffi_core;
use jni::objects::{JByteArray, JClass, JLongArray, JString};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use rvault_core::pair::{PairingInviteState, PairingJoinState};
use rvault_core::Vault;
use std::ffi::CStr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::{Zeroize, Zeroizing};

/// Fully-qualified (slash-separated, JNI style) name of the Kotlin exception
/// type thrown to carry an `rvault` error across the boundary.
const EXCEPTION_CLASS: &str = "com/pdgglobal/rvault/core/RvaultException";

// ---------------------------------------------------------------------------
// Boundary plumbing
// ---------------------------------------------------------------------------

/// Run a JNI entry-point body under [`catch_unwind`] so no unwind can cross the
/// JNI boundary (which is UB). The body itself throws (and returns `default`) on
/// an `ffi_core` error; this wrapper only handles the *unexpected* panic case —
/// on a caught panic it throws `RVAULT_ERR_PANIC` and returns `default`.
fn guard<'l, R>(env: JNIEnv<'l>, default: R, body: impl FnOnce(&mut JNIEnv<'l>) -> R) -> R {
    // `get_raw` copies the JVM-owned interface pointer; after an unwind the
    // moved `env` is gone, so we rebuild a throw-only wrapper from this pointer.
    let raw = env.get_raw();
    match catch_unwind(AssertUnwindSafe(move || {
        let mut env = env;
        body(&mut env)
    })) {
        Ok(r) => r,
        Err(_) => {
            // SAFETY: `raw` is the valid interface pointer the JVM handed to
            // this call; we use it solely to report the panic and never re-enter
            // user code, so it cannot itself unwind across the boundary.
            if let Ok(mut env) = unsafe { JNIEnv::from_raw(raw) } {
                throw_code(
                    &mut env,
                    RVAULT_ERR_PANIC,
                    "internal error (panic caught at JNI boundary)",
                );
            }
            default
        }
    }
}

/// Throw an `RvaultException` for a core error (and record it as this thread's
/// last error, for `nativeLastError` parity).
fn throw_err(env: &mut JNIEnv, e: &rvault_core::Error) {
    set_last_error(e);
    throw_raw(env, jni_exception_message(code_of(e), &e.to_string()));
}

/// Throw an `RvaultException` for a boundary-layer error (null/invalid argument,
/// panic) that has no core `Error` behind it.
fn throw_code(env: &mut JNIEnv, code: i32, msg: &str) {
    set_last_error_str(msg);
    throw_raw(env, jni_exception_message(code, msg));
}

/// Actually raise the Java exception, unless one is already pending (never stack
/// a second). Best-effort: a failure to throw is swallowed rather than unwound.
fn throw_raw(env: &mut JNIEnv, message: String) {
    if !matches!(env.exception_check(), Ok(true)) {
        let _ = env.throw_new(EXCEPTION_CLASS, message);
    }
}

/// Hand a Rust `String` back to the JVM as a `jstring`, then wipe the Rust
/// copy. Returned strings can carry secrets (item passwords, TOTP codes), so the
/// source buffer is zeroized after the JVM has its own (modified-UTF-8) copy.
/// Returns null (with any pending JNI exception cleared) if the string could not
/// be created.
fn ret_string(env: &mut JNIEnv, mut s: String) -> jstring {
    let out = match env.new_string(s.as_str()) {
        Ok(js) => js.into_raw(),
        Err(_) => {
            let _ = env.exception_clear();
            std::ptr::null_mut()
        }
    };
    s.zeroize();
    out
}

/// Read a required Java string argument as an owned Rust `String`. `None` when
/// the reference is null or could not be read (any pending JNI exception is
/// cleared so the caller can throw its own).
fn required_str(env: &mut JNIEnv, s: &JString) -> Option<String> {
    if s.is_null() {
        return None;
    }
    match env.get_string(s) {
        Ok(js) => Some(String::from(js)),
        Err(_) => {
            let _ = env.exception_clear();
            None
        }
    }
}

/// Copy a master-password `jbyteArray` into a zeroizing buffer (never a String,
/// never UTF-8-validated, wiped on drop). `None` when the array is null.
fn required_pw(env: &mut JNIEnv, pw: &JByteArray) -> Option<Zeroizing<Vec<u8>>> {
    if pw.is_null() {
        return None;
    }
    match env.convert_byte_array(pw) {
        Ok(v) => Some(Zeroizing::new(v)),
        Err(_) => {
            let _ = env.exception_clear();
            None
        }
    }
}

/// This thread's last-error message as an owned `String` (empty if none).
fn last_error_string() -> String {
    // SAFETY: `last_error_ptr` returns a valid, NUL-terminated pointer into this
    // thread's last-error slot, read before any other FFI call mutates it.
    unsafe { CStr::from_ptr(last_error_ptr()) }
        .to_string_lossy()
        .into_owned()
}

// ---------------------------------------------------------------------------
// Handle accessors — a `jlong` is the raw pointer of a `Box<T>`.
// ---------------------------------------------------------------------------

/// Borrow a vault handle as `&Vault`, or `None` if the handle is 0.
///
/// # Safety
/// `h` must be 0 or a live handle from `nativeOpen`/`nativeCreate`/finish, used
/// under the single-thread-per-handle contract.
unsafe fn vault_ref<'a>(h: jlong) -> Option<&'a Vault> {
    (h as *const Vault).as_ref()
}

/// Borrow a vault handle as `&mut Vault`, or `None` if the handle is 0.
///
/// # Safety
/// As [`vault_ref`], and no other reference to the handle may be live.
unsafe fn vault_mut<'a>(h: jlong) -> Option<&'a mut Vault> {
    (h as *mut Vault).as_mut()
}

/// Borrow a device-A invite-state handle, or `None` if 0.
///
/// # Safety
/// `h` must be 0 or a live invite-state handle from `nativePairInvite`.
unsafe fn invite_ref<'a>(h: jlong) -> Option<&'a PairingInviteState> {
    (h as *const PairingInviteState).as_ref()
}

/// Borrow a device-B join-state handle, or `None` if 0.
///
/// # Safety
/// `h` must be 0 or a live join-state handle from `nativePairJoin` that has not
/// been consumed by `nativePairFinish`.
unsafe fn join_ref<'a>(h: jlong) -> Option<&'a PairingJoinState> {
    (h as *const PairingJoinState).as_ref()
}

// ---------------------------------------------------------------------------
// Open / create / free / last-error
// ---------------------------------------------------------------------------

/// `RvaultCore.nativeOpen(path: String, pw: ByteArray): Long` — open an existing
/// vault, returning an opaque handle (`0` on error, with an `RvaultException`
/// thrown).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeOpen<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    path: JString<'l>,
    pw: JByteArray<'l>,
) -> jlong {
    guard(env, 0, |env| {
        let path = match required_str(env, &path) {
            Some(p) => p,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid path");
                return 0;
            }
        };
        let pw = match required_pw(env, &pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null master-password bytes");
                return 0;
            }
        };
        match ffi_core::open(&path, &pw) {
            Ok(v) => Box::into_raw(v) as jlong,
            Err(e) => {
                throw_err(env, &e);
                0
            }
        }
    })
}

/// `RvaultCore.nativeCreate(path: String, pw: ByteArray): Long` — create a new
/// vault at `path`. Same handle/error contract as [`nativeOpen`].
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeCreate<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    path: JString<'l>,
    pw: JByteArray<'l>,
) -> jlong {
    guard(env, 0, |env| {
        let path = match required_str(env, &path) {
            Some(p) => p,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid path");
                return 0;
            }
        };
        let pw = match required_pw(env, &pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null master-password bytes");
                return 0;
            }
        };
        match ffi_core::create(&path, &pw) {
            Ok(v) => Box::into_raw(v) as jlong,
            Err(e) => {
                throw_err(env, &e);
                0
            }
        }
    })
}

/// `RvaultCore.nativeFree(handle: Long)` — release a vault handle (a `0` handle
/// is a no-op). `Vault`'s `Drop` zeroizes its key material.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeFree<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    guard(env, (), |_env| {
        if handle != 0 {
            // SAFETY: reclaim the `Box<Vault>` this library minted, exactly once.
            unsafe { drop(Box::from_raw(handle as *mut Vault)) };
        }
    })
}

/// `RvaultCore.nativeLastError(): String` — this thread's last-error message
/// (empty if none). Kept for parity with the C ABI; the idiomatic path is to
/// catch the thrown `RvaultException`.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeLastError<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        ret_string(env, last_error_string())
    })
}

// ---------------------------------------------------------------------------
// Items: add / get / list
// ---------------------------------------------------------------------------

/// `RvaultCore.nativeAddLogin(handle: Long, loginJson: String): String` — add a
/// login from a JSON object, returning the new item id.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeAddLogin<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    login_json: JString<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        let json = match required_str(env, &login_json) {
            Some(j) => j,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid login JSON");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::add_login_json(v, &json) {
            Ok(id) => ret_string(env, id),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativeGet(handle: Long, id: String): String` — fetch one item as
/// a full JSON object (incl. secrets).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeGet<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    id: JString<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        let id = match required_str(env, &id) {
            Some(i) => i,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid id");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::get_json(v, &id) {
            Ok(j) => ret_string(env, j),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativeList(handle: Long): String` — all items as a JSON array of
/// secret-free summaries.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeList<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::list_json(v) {
            Ok(j) => ret_string(env, j),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

// ---------------------------------------------------------------------------
// generate / totp / sync
// ---------------------------------------------------------------------------

/// `RvaultCore.nativeGeneratePassword(length: Int): String` — a random password
/// of `length` characters. No vault required.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeGeneratePassword<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    length: jint,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let len = if length < 0 { 0 } else { length as usize };
        ret_string(env, ffi_core::generate(len))
    })
}

/// `RvaultCore.nativeTotpNow(handle: Long, id: String): String` — the current
/// TOTP for item `id` as `{"present":false}` or
/// `{"present":true,"code":..,"seconds_remaining":..}`. `code` is a secret.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeTotpNow<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    id: JString<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        let id = match required_str(env, &id) {
            Some(i) => i,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid id");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::totp_json(v, &id) {
            Ok(j) => ret_string(env, j),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativeSync(handle: Long, serverUrl: String): String` — run one
/// sync, returning the report JSON (`{"pushed":..,"pulled":..,..}`).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeSync<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    server_url: JString<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_mut(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        let url = match required_str(env, &server_url) {
            Some(u) => u,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid server URL");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::sync_json(v, &url) {
            Ok(j) => ret_string(env, j),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativeSyncServerUrl(handle: Long): String` — the URL of this
/// vault's most recent successful sync (empty if never synced).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeSyncServerUrl<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::sync_url(v) {
            Ok(j) => ret_string(env, j),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Pairing (X3DH device onboarding)
// ---------------------------------------------------------------------------

/// `RvaultCore.nativePairInvite(handle: Long, outState: LongArray): String` —
/// device A begins a ceremony. Returns the base32 invite `code1`; writes the
/// invite-state handle into `outState[0]` (free with
/// `nativePairInviteStateFree`).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairInvite<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    out_state: JLongArray<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        if out_state.is_null() {
            throw_code(env, RVAULT_ERR_NULL_ARG, "null out-state array");
            return std::ptr::null_mut();
        }
        match ffi_core::pair_invite(v) {
            Ok((code1, state)) => {
                let sh = Box::into_raw(Box::new(state)) as jlong;
                if env.set_long_array_region(&out_state, 0, &[sh]).is_err() {
                    // Could not hand back the state: reclaim it so it does not
                    // leak, then report.
                    unsafe { drop(Box::from_raw(sh as *mut PairingInviteState)) };
                    let _ = env.exception_clear();
                    throw_code(
                        env,
                        RVAULT_ERR_STORAGE,
                        "failed to write pairing state handle",
                    );
                    return std::ptr::null_mut();
                }
                ret_string(env, code1)
            }
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativePairSas(handle: Long, inviteState: Long, code2: String):
/// String` — device A computes its SAS for B's join code. Borrows the state.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairSas<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    invite_state: jlong,
    code2: JString<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        let st = match unsafe { invite_ref(invite_state) } {
            Some(s) => s,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null invite-state handle");
                return std::ptr::null_mut();
            }
        };
        let code2 = match required_str(env, &code2) {
            Some(c) => c,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid join code");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::pair_sas(v, st, &code2) {
            Ok(sas) => ret_string(env, sas),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativePairApprove(handle: Long, inviteState: Long, code2:
/// String)` — device A commits the pairing (authorize B + deposit the
/// X3DH-encrypted key). Borrows the state. Throws on error.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairApprove<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    invite_state: jlong,
    code2: JString<'l>,
) {
    guard(env, (), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return;
            }
        };
        let st = match unsafe { invite_ref(invite_state) } {
            Some(s) => s,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null invite-state handle");
                return;
            }
        };
        let code2 = match required_str(env, &code2) {
            Some(c) => c,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid join code");
                return;
            }
        };
        if let Err(e) = ffi_core::pair_approve(v, st, &code2) {
            throw_err(env, &e);
        }
    })
}

/// `RvaultCore.nativePairInviteStateFree(inviteState: Long)` — release a
/// device-A invite-state handle (a `0` handle is a no-op).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairInviteStateFree<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    invite_state: jlong,
) {
    guard(env, (), |_env| {
        if invite_state != 0 {
            // SAFETY: reclaim the `Box<PairingInviteState>` minted by invite.
            unsafe { drop(Box::from_raw(invite_state as *mut PairingInviteState)) };
        }
    })
}

/// `RvaultCore.nativePairJoin(code1: String, outState: LongArray): String` —
/// device B joins an invite. Returns a JSON object `{"code2":..,"sas":..}` (the
/// join code to hand back to A and B's 6-digit SAS to display); writes the
/// join-state handle into `outState[0]`. That handle is later CONSUMED by
/// `nativePairFinish` (see the module docs).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairJoin<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    code1: JString<'l>,
    out_state: JLongArray<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        if out_state.is_null() {
            throw_code(env, RVAULT_ERR_NULL_ARG, "null out-state array");
            return std::ptr::null_mut();
        }
        let code1 = match required_str(env, &code1) {
            Some(c) => c,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid invite code");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::pair_join(&code1) {
            Ok((code2, sas, state)) => {
                let sh = Box::into_raw(Box::new(state)) as jlong;
                if env.set_long_array_region(&out_state, 0, &[sh]).is_err() {
                    unsafe { drop(Box::from_raw(sh as *mut PairingJoinState)) };
                    let _ = env.exception_clear();
                    throw_code(
                        env,
                        RVAULT_ERR_STORAGE,
                        "failed to write pairing state handle",
                    );
                    return std::ptr::null_mut();
                }
                let payload = serde_json::json!({ "code2": code2, "sas": sas }).to_string();
                ret_string(env, payload)
            }
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativePairJoinSas(joinState: Long): String` — re-display B's SAS
/// from a join-state handle (recomputed, not stored). Borrows the state.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairJoinSas<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    join_state: jlong,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let st = match unsafe { join_ref(join_state) } {
            Some(s) => s,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null join-state handle");
                return std::ptr::null_mut();
            }
        };
        ret_string(env, ffi_core::pair_join_sas(st))
    })
}

/// `RvaultCore.nativePairFinish(path: String, pw: ByteArray, joinState: Long,
/// outVault: LongArray): String` — device B finishes the pairing. **CONSUMES
/// `joinState`** (moved by value into core). On success writes the new vault
/// handle into `outVault[0]` and returns the sync note (`""` if the bootstrap
/// sync succeeded, else the non-fatal sync error — pairing still succeeded).
///
/// Ownership of `joinState` (Kotlin-actionable rule): every argument is
/// validated BEFORE the state box is reclaimed, and every such pre-reclaim
/// failure throws with code `-1` (`RVAULT_ERR_NULL_ARG`). So the caller must
/// free `joinState` IF AND ONLY IF the thrown exception's code is exactly `-1`.
/// For ANY other outcome — success, a caught panic (`-3`), or a core error
/// (`-4`..`-11`) — the state has been consumed and MUST NOT be freed again
/// (a double-free of the X3DH-secret box is UB).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairFinish<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    path: JString<'l>,
    pw: JByteArray<'l>,
    join_state: jlong,
    out_vault: JLongArray<'l>,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        // Validate EVERY argument before consuming the state, so an argument
        // error leaves the caller still owning (and responsible for freeing)
        // the join-state handle.
        let path = match required_str(env, &path) {
            Some(p) => p,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid path");
                return std::ptr::null_mut();
            }
        };
        let pw = match required_pw(env, &pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null master-password bytes");
                return std::ptr::null_mut();
            }
        };
        if join_state == 0 {
            throw_code(env, RVAULT_ERR_NULL_ARG, "null join-state handle");
            return std::ptr::null_mut();
        }
        if out_vault.is_null() {
            throw_code(env, RVAULT_ERR_NULL_ARG, "null out-vault array");
            return std::ptr::null_mut();
        }
        // Consume the state exactly once: reclaim the box and move the inner
        // `PairingJoinState` out by value. From here the handle is dangling for
        // the caller. On the core-error path below `state` was moved into
        // `pair_finish` and is dropped (zeroized) there — no leak, no double-free.
        let state = *unsafe { Box::from_raw(join_state as *mut PairingJoinState) };
        match ffi_core::pair_finish(&path, &pw, state) {
            Ok((vault, note)) => {
                let vh = Box::into_raw(vault) as jlong;
                if env.set_long_array_region(&out_vault, 0, &[vh]).is_err() {
                    unsafe { drop(Box::from_raw(vh as *mut Vault)) };
                    let _ = env.exception_clear();
                    throw_code(env, RVAULT_ERR_STORAGE, "failed to write vault handle");
                    return std::ptr::null_mut();
                }
                ret_string(env, note)
            }
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativePairJoinStateFree(joinState: Long)` — release a device-B
/// join-state handle (a `0` handle is a no-op). Do NOT call after a
/// `nativePairFinish` that consumed the handle.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativePairJoinStateFree<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    join_state: jlong,
) {
    guard(env, (), |_env| {
        if join_state != 0 {
            // SAFETY: reclaim the `Box<PairingJoinState>` minted by join, iff it
            // was not already consumed by `nativePairFinish`.
            unsafe { drop(Box::from_raw(join_state as *mut PairingJoinState)) };
        }
    })
}

// ---------------------------------------------------------------------------
// Device management + key rotation
// ---------------------------------------------------------------------------

/// `RvaultCore.nativeDeviceList(handle: Long): String` — the verifiable
/// authorized devices as JSON `[{"pubkey_hex":..,"is_self":bool}]`.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeDeviceList<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::device_list_json(v) {
            Ok(j) => ret_string(env, j),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativeDeviceSelf(handle: Long): String` — this device's own
/// Ed25519 verifying key, lower-hex encoded.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeDeviceSelf<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) -> jstring {
    guard(env, std::ptr::null_mut(), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return std::ptr::null_mut();
            }
        };
        match ffi_core::device_self_hex(v) {
            Ok(h) => ret_string(env, h),
            Err(e) => {
                throw_err(env, &e);
                std::ptr::null_mut()
            }
        }
    })
}

/// `RvaultCore.nativeDeviceRevoke(handle: Long, pubkeyHex: String, rotate:
/// Boolean, serverUrl: String?)` — revoke a device, optionally rotate the key,
/// then (whenever `serverUrl` is non-null) sync. A null `serverUrl` skips the
/// sync. Throws on error.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeDeviceRevoke<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    pubkey_hex: JString<'l>,
    rotate: jboolean,
    server_url: JString<'l>,
) {
    guard(env, (), |env| {
        let v = match unsafe { vault_mut(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return;
            }
        };
        let pubkey_hex = match required_str(env, &pubkey_hex) {
            Some(p) => p,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid pubkey hex");
                return;
            }
        };
        // A null server URL is valid (revoke/rotate without a sync); a non-null
        // but unreadable one is an argument error.
        let server_url = if server_url.is_null() {
            None
        } else {
            match required_str(env, &server_url) {
                Some(u) => Some(u),
                None => {
                    throw_code(env, RVAULT_ERR_NULL_ARG, "invalid server URL");
                    return;
                }
            }
        };
        if let Err(e) = ffi_core::device_revoke(v, &pubkey_hex, rotate != 0, server_url.as_deref())
        {
            throw_err(env, &e);
        }
    })
}

/// `RvaultCore.nativeKeyRotate(handle: Long)` — rotate the vault key (mint a
/// fresh key + re-seal every item). Throws on error.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeKeyRotate<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    guard(env, (), |env| {
        let v = match unsafe { vault_mut(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return;
            }
        };
        if let Err(e) = ffi_core::key_rotate(v) {
            throw_err(env, &e);
        }
    })
}

/// `RvaultCore.nativeExportKdbx(handle: Long, curPw: ByteArray, outPath: String,
/// kdbxPw: ByteArray, force: Boolean)` — export every openable login to a KDBX4
/// file at `outPath`, KDBX-encrypted under `kdbxPw` (the minimum-length policy
/// is enforced in core — `-13` on violation). `curPw` is the CURRENT master
/// password, re-verified inside the call even on an open handle. The write is
/// atomic (create_new random-suffix temp + fsync + rename); an existing file
/// is only overwritten when `force` is true. Throws on error.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeExportKdbx<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    cur_pw: JByteArray<'l>,
    out_path: JString<'l>,
    kdbx_pw: JByteArray<'l>,
    force: jboolean,
) {
    guard(env, (), |env| {
        let v = match unsafe { vault_ref(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return;
            }
        };
        let out_path = match required_str(env, &out_path) {
            Some(p) => p,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid out path");
                return;
            }
        };
        let cur_pw = match required_pw(env, &cur_pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null current-password bytes");
                return;
            }
        };
        let mut kdbx_pw = match required_pw(env, &kdbx_pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null export-passphrase bytes");
                return;
            }
        };
        // The export passphrase must be valid UTF-8 for the KDBX key (see the
        // C ABI's matching contract). Move the zeroizing byte buffer directly
        // into the String (no intermediate copy) and keep the String itself
        // zeroizing; an invalid-UTF-8 buffer is wiped before the error return.
        let passphrase = match String::from_utf8(std::mem::take(&mut *kdbx_pw)) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                let mut bytes = e.into_bytes();
                bytes.zeroize();
                throw_code(env, RVAULT_ERR_UTF8, "export passphrase is not valid UTF-8");
                return;
            }
        };
        if let Err(e) = ffi_core::export_kdbx(v, &cur_pw, &out_path, &passphrase, force != 0) {
            throw_err(env, &e);
        }
    })
}

/// `RvaultCore.nativeChangePassword(handle: Long, curPw: ByteArray, newPw:
/// ByteArray, replaceKeychainSecret: Boolean)` — change the master password
/// of an open vault; `curPw` is re-verified inside the call even on an open
/// handle. Rotates the KWK, re-wraps every vault key, deletes the legacy
/// blob and any stale biometric wrap, bumps the wrap version — ONE
/// transaction — then purges freed pages. `replaceKeychainSecret` declares
/// the caller's Keychain-replace obligation (finding R11). Local-only.
/// Throws on error.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeChangePassword<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    cur_pw: JByteArray<'l>,
    new_pw: JByteArray<'l>,
    replace_keychain_secret: jboolean,
) {
    guard(env, (), |env| {
        let v = match unsafe { vault_mut(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return;
            }
        };
        let cur_pw = match required_pw(env, &cur_pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null current-password bytes");
                return;
            }
        };
        let new_pw = match required_pw(env, &new_pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null new-password bytes");
                return;
            }
        };
        if let Err(e) = ffi_core::change_password(v, &cur_pw, &new_pw, replace_keychain_secret != 0)
        {
            throw_err(env, &e);
        }
    })
}

/// `RvaultCore.nativeEnableBiometric(handle: Long, curPw: ByteArray, secret:
/// ByteArray)` — finding R11: seal the vault's KWK under the Keychain-held
/// random secret (NEVER the master password) and write the blob to the vault
/// file. `curPw` is re-verified in-call (enabling biometrics adds a lasting
/// way in — same rule as export and the password change). Throws on error.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeEnableBiometric<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    cur_pw: JByteArray<'l>,
    secret: JByteArray<'l>,
) {
    guard(env, (), |env| {
        let v = match unsafe { vault_mut(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return;
            }
        };
        let cur_pw = match required_pw(env, &cur_pw) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null current-password bytes");
                return;
            }
        };
        let secret = match required_pw(env, &secret) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null biometric-secret bytes");
                return;
            }
        };
        if let Err(e) = ffi_core::enable_biometric(v, &cur_pw, &secret) {
            throw_err(env, &e);
        }
    })
}

/// `RvaultCore.nativeDisableBiometric(handle: Long)` — finding R11: turn
/// biometric unlock OFF (delete the vault-file wrap). Requires NO master
/// password (removing an unlock path must always be possible). Throws on
/// error.
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeDisableBiometric<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    guard(env, (), |env| {
        let v = match unsafe { vault_mut(handle) } {
            Some(v) => v,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null vault handle");
                return;
            }
        };
        if let Err(e) = ffi_core::disable_biometric(v) {
            throw_err(env, &e);
        }
    })
}

/// `RvaultCore.nativeOpenBiometric(path: String, secret: ByteArray): Long` —
/// finding R11: open a vault from the Keychain-held secret alone. Wrong
/// secret or stale/absent wrap throws `RVAULT_ERR_BAD_PASSWORD`. Returns a
/// handle like `nativeOpen` (`0` on error, with an exception thrown).
#[no_mangle]
pub extern "system" fn Java_com_pdgglobal_rvault_core_RvaultCore_nativeOpenBiometric<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    path: JString<'l>,
    secret: JByteArray<'l>,
) -> jlong {
    guard(env, 0, |env| {
        let path = match required_str(env, &path) {
            Some(p) => p,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null or invalid path");
                return 0;
            }
        };
        let secret = match required_pw(env, &secret) {
            Some(b) => b,
            None => {
                throw_code(env, RVAULT_ERR_NULL_ARG, "null biometric-secret bytes");
                return 0;
            }
        };
        match ffi_core::open_biometric(&path, &secret) {
            Ok(v) => Box::into_raw(v) as jlong,
            Err(e) => {
                throw_err(env, &e);
                0
            }
        }
    })
}
