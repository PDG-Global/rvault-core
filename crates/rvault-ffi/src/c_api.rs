// SPDX-License-Identifier: AGPL-3.0-or-later
//! The C ABI surface. Each `extern "C"` function is a thin, panic-contained
//! shell: it null-checks its raw arguments, borrows/copies them safely, calls
//! into `ffi_core`, and maps the result to an FFI code. No panic may cross any
//! of these boundaries — the fallible `int32_t`-returning functions run inside
//! [`catch_boundary`]; the infallible `void`/pointer functions (`rvault_free`,
//! `rvault_last_error`) wrap their bodies in `catch_unwind` directly and simply
//! swallow a caught panic (returning null for `rvault_last_error`).
//!
//! ## Handle model
//! A vault handle is an opaque, heap-allocated [`RvaultVault`] returned by
//! `rvault_open`/`rvault_create` and released by `rvault_free`. The pointer is
//! produced solely by `Box::into_raw` and consumed solely by `Box::from_raw`,
//! so ownership is unambiguous and the box is freed exactly once. `Vault`'s
//! `Drop` zeroizes its keyring, so `rvault_free` wipes key material.
//!
//! ## Threading
//! A handle is single-thread-per-handle (`Vault` is `!Sync`); this layer adds
//! no internal locking. Callers must not use one handle from two threads at
//! once. The last-error slot is thread-local, so each thread reads its own.

use crate::error::*;
use crate::ffi_core;
use crate::ffi_util::*;
use rvault_core::pair::{PairingInviteState, PairingJoinState};
use rvault_core::Vault;
use std::ffi::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Opaque vault handle. C sees an incomplete type; only this crate dereferences
/// it. Newtype over `rvault_core::Vault` so cbindgen emits an opaque struct.
pub struct RvaultVault(Vault);

/// Opaque device-A pairing state handle, live between [`rvault_pair_invite`]
/// and [`rvault_pair_approve`]. Newtype over `PairingInviteState` (holds A's
/// private X3DH prekey material, which zeroizes on drop). Freed with
/// [`rvault_pair_invite_state_free`].
pub struct RvaultPairInviteState(PairingInviteState);

/// Opaque device-B join handle, live between [`rvault_pair_poll_join`] (A's
/// side) and [`rvault_pair_approve`]. Carries only B's public join values
/// (no secrets). Free with [`rvault_pair_join_free`].
pub struct RvaultPairJoin(#[allow(dead_code)] rvault_core::pair::PairingJoin);

/// Opaque device-B pairing state handle, live between [`rvault_pair_join`] and
/// [`rvault_pair_finish`]. Newtype over `PairingJoinState` (holds B's identity
/// key + the X3DH shared secret, which zeroize on drop). R6 (Victoria's
/// WAITING semantics): [`rvault_pair_finish`] BORROWS this handle and never
/// consumes it — a WAITING result keeps it valid for the retry, and after a
/// successful finish the caller frees it with [`rvault_pair_join_state_free`].
/// [`rvault_pair_cancel_join`] is safe any time before the free (a no-op
/// after success).
pub struct RvaultPairJoinState(PairingJoinState);

/// Turn an owned `Box<Vault>` into an opaque handle written to `*out`.
///
/// # Safety
/// `out` must be a valid, writable `*mut *mut RvaultVault`.
unsafe fn deliver_vault(v: Box<Vault>, out: *mut *mut RvaultVault) -> i32 {
    *out = Box::into_raw(Box::new(RvaultVault(*v)));
    RVAULT_OK
}

/// Open an existing vault at `path` using the master password bytes
/// `(pw, pw_len)`. On success writes an owned handle to `*out` and returns
/// `RVAULT_OK`.
///
/// # Safety
/// `path` must be a NUL-terminated C string; `pw` must point to `pw_len`
/// readable bytes; `out` must be a writable `*mut *mut RvaultVault`.
#[no_mangle]
pub unsafe extern "C" fn rvault_open(
    path: *const c_char,
    pw: *const u8,
    pw_len: usize,
    out: *mut *mut RvaultVault,
) -> i32 {
    catch_boundary(|| {
        if out.is_null() {
            return RVAULT_ERR_NULL_ARG;
        }
        let path = match cstr(path) {
            CStrArg::Ok(p) => p,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        let pw = match pw_bytes(pw, pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::open(path, &pw) {
            Ok(v) => deliver_vault(v, out),
            Err(e) => fail(&e),
        }
    })
}

/// Create a new vault at `path`. Fails with `RVAULT_ERR_STORAGE` if one already
/// exists there. Same argument contract as [`rvault_open`].
///
/// # Safety
/// See [`rvault_open`].
#[no_mangle]
pub unsafe extern "C" fn rvault_create(
    path: *const c_char,
    pw: *const u8,
    pw_len: usize,
    out: *mut *mut RvaultVault,
) -> i32 {
    catch_boundary(|| {
        if out.is_null() {
            return RVAULT_ERR_NULL_ARG;
        }
        let path = match cstr(path) {
            CStrArg::Ok(p) => p,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        let pw = match pw_bytes(pw, pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::create(path, &pw) {
            Ok(v) => deliver_vault(v, out),
            Err(e) => fail(&e),
        }
    })
}

/// Free a vault handle. A null pointer is a no-op. `Vault`'s `Drop` zeroizes its
/// key material.
///
/// # Safety
/// `v` must be null or a handle previously returned by this library and not yet
/// freed. Double-free is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn rvault_free(v: *mut RvaultVault) {
    // `Vault`'s `Drop` closes a rusqlite `Connection`; a Drop-time panic must
    // not unwind across the C ABI. Swallow it (there is no return channel).
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !v.is_null() {
            drop(Box::from_raw(v));
        }
    }));
}

/// Export every openable login to a KDBX4 file at `out_path`, KDBX-encrypted
/// under `(kdbx_pw, kdbx_pw_len)` (must be valid UTF-8; the minimum-length
/// policy is enforced in core — `RVAULT_ERR_WEAK_PASSWORD` on violation).
/// `(cur_pw, cur_pw_len)` is the CURRENT master password, re-verified inside
/// the call even on an open handle — an unlocked handle alone must not
/// authorize an export. Writes atomically (create_new temp with a RANDOM
/// suffix + fsync + rename); refuses to overwrite an existing file unless
/// `force` is true. Returns `RVAULT_ERR_EXPORT` on KDBX/IO failure;
/// `RVAULT_ERR_BAD_PASSWORD` on a wrong current password (no file is
/// written). Never logs item content. Borrows the handle.
///
/// # Safety
/// `v` a live handle; `out_path` a NUL-terminated C string; the password
/// arguments point to `*_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn rvault_export_kdbx(
    v: *mut RvaultVault,
    cur_pw: *const u8,
    cur_pw_len: usize,
    out_path: *const c_char,
    kdbx_pw: *const u8,
    kdbx_pw_len: usize,
    force: bool,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let out_path = match cstr(out_path) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        let cur_pw = match pw_bytes(cur_pw, cur_pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let mut kdbx_pw = match pw_bytes(kdbx_pw, kdbx_pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        // The export passphrase must be valid UTF-8 for the KDBX key (a human
        // passphrase typed interactively; never a raw byte blob). Move the
        // zeroizing byte buffer directly into the String (no intermediate
        // copy) and keep the String itself zeroizing, so every owned copy of
        // the passphrase is wiped on scope exit; an invalid-UTF-8 buffer is
        // wiped before the error return.
        let passphrase = match String::from_utf8(std::mem::take(&mut *kdbx_pw)) {
            Ok(s) => zeroize::Zeroizing::new(s),
            Err(e) => {
                let mut bytes = e.into_bytes();
                zeroize::Zeroize::zeroize(&mut bytes);
                return RVAULT_ERR_UTF8;
            }
        };
        match ffi_core::export_kdbx(v, &cur_pw, out_path, &passphrase, force) {
            Ok(_) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Change the master password of an already-open vault to
/// `(new_pw, new_pw_len)`. `(cur_pw, cur_pw_len)` is the CURRENT master
/// password, re-verified inside the call even on an open handle. Rotates the
/// KWK (re-wraps every vault key), wraps it under the new password at the
/// current Argon2 params, deletes the legacy `wrapped_key` blob and any stale
/// biometric wrap, bumps the wrap version — all in ONE transaction — then
/// purges freed pages (secure_delete + VACUUM, best-effort).
/// `replace_keychain_secret` declares the caller's obligation to update or
/// retire its biometric-unlock Keychain entry (a fresh random secret + a
/// fresh wrap of the new KWK, via `rvault_enable_biometric`, or biometrics
/// off) in the same user action (finding R11). Core never touches platform
/// keychains. Local-only: nothing is synced. `RVAULT_ERR_WEAK_PASSWORD` on a
/// weak, short, or UNCHANGED new password (nothing is written).
/// Borrows the handle mutably (single-thread-per-handle contract).
///
/// # Safety
/// `v` a live handle; the password arguments point to `*_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn rvault_change_password(
    v: *mut RvaultVault,
    cur_pw: *const u8,
    cur_pw_len: usize,
    new_pw: *const u8,
    new_pw_len: usize,
    replace_keychain_secret: bool,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow_mut(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let cur_pw = match pw_bytes(cur_pw, cur_pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let new_pw = match pw_bytes(new_pw, new_pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::change_password(v, &cur_pw, &new_pw, replace_keychain_secret) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Finding R11: seal the vault's KWK under `(secret, secret_len)` — a random
/// 32-byte secret held in the platform Keychain, NEVER the master password —
/// and write the sealed blob to the VAULT FILE. The Keychain holds only the
/// secret, so neither artifact alone opens anything. `(cur_pw, cur_pw_len)`
/// is the CURRENT master password, re-verified inside the call even on an
/// open handle (enabling biometrics adds a lasting way in — same rule as
/// export and the password change). The blob goes stale (and is deleted) on
/// any password change until re-created. Borrows the handle.
///
/// # Safety
/// `v` a live handle; the password/secret arguments point to `*_len`
/// readable bytes.
#[no_mangle]
pub unsafe extern "C" fn rvault_enable_biometric(
    v: *mut RvaultVault,
    cur_pw: *const u8,
    cur_pw_len: usize,
    secret: *const u8,
    secret_len: usize,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow_mut(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let cur_pw = match pw_bytes(cur_pw, cur_pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let secret = match pw_bytes(secret, secret_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::enable_biometric(v, &cur_pw, &secret) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Finding R11: turn biometric unlock OFF — delete the KWK wrap from the
/// vault file. Requires NO master password: removing an unlock path must
/// always be possible (Thomas's asymmetry — authority gates adding access,
/// never reducing it). Idempotent. Borrows the handle mutably.
///
/// # Safety
/// `v` a live handle.
#[no_mangle]
pub unsafe extern "C" fn rvault_disable_biometric(v: *mut RvaultVault) -> i32 {
    catch_boundary(|| {
        let v = match borrow_mut(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::disable_biometric(v) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Finding R11: open a vault at `path` from a Keychain-held
/// `(secret, secret_len)` alone: unwrap the vault-file blob and load
/// keyring from the KWK (no password, no Argon2). Wrong secret, or a
/// stale/absent wrap (e.g. after a password change) ->
/// `RVAULT_ERR_BAD_PASSWORD`. On success writes an owned handle to `*out`
/// (free with `rvault_free`), like `rvault_open`.
///
/// # Safety
/// `path` a NUL-terminated C string; `secret` points to `secret_len` readable
/// bytes; `out` a writable `*mut *mut RvaultVault`.
#[no_mangle]
pub unsafe extern "C" fn rvault_open_biometric(
    path: *const c_char,
    secret: *const u8,
    secret_len: usize,
    out: *mut *mut RvaultVault,
) -> i32 {
    catch_boundary(|| {
        if out.is_null() {
            return RVAULT_ERR_NULL_ARG;
        }
        let path = match cstr(path) {
            CStrArg::Ok(p) => p,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        let secret = match pw_bytes(secret, secret_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::open_biometric(path, &secret) {
            Ok(v) => deliver_vault(v, out),
            Err(e) => fail(&e),
        }
    })
}

/// Borrowed pointer to this thread's last-error message (never null in the
/// normal path; empty if none). Valid only until the next FFI call on this
/// thread.
#[no_mangle]
pub extern "C" fn rvault_last_error() -> *const c_char {
    // Guarded for totality; returns null only if reading the thread-local
    // itself panicked (should never happen).
    catch_unwind(AssertUnwindSafe(last_error_ptr)).unwrap_or(std::ptr::null())
}

/// Borrow an opaque handle as `&Vault`, or `None` if null.
///
/// # Safety
/// `v` must be null or a live handle.
unsafe fn borrow<'a>(v: *mut RvaultVault) -> Option<&'a Vault> {
    v.as_ref().map(|h| &h.0)
}

/// Borrow an opaque handle as `&Vault` from a const pointer, or `None` if
/// null.
///
/// # Safety
/// `v` must be null or a live handle.
unsafe fn borrow_const<'a>(v: *const RvaultVault) -> Option<&'a Vault> {
    v.as_ref().map(|h| &h.0)
}

/// Add a login item from a JSON object `{title,username,password,url?,notes?,
/// totp?}`. On success writes the new item id (a C string the caller frees with
/// `rvault_string_free`) to `*out_id`.
///
/// # Safety
/// `v` must be a live handle; `login_json` a NUL-terminated C string; `out_id`
/// a writable `*mut *mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn rvault_add_login(
    v: *mut RvaultVault,
    login_json: *const c_char,
    out_id: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let json = match cstr(login_json) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::add_login_json(v, json) {
            Ok(id) => out_string(id, out_id),
            Err(e) => fail(&e),
        }
    })
}

/// Update a login in place (same id, version + 1). `login_json` is the same
/// shape as `rvault_add_login`; every field is replaced — a missing or null
/// `totp`/`url`/`notes` CLEARS the field. A concurrent edit on another
/// device is detected on the next sync and kept as a recoverable conflict
/// copy; nothing is silently dropped. Returns 0 on success, or a negative
/// `RVAULT_ERR_*` (`RVAULT_ERR_CONTROL_TAMPERED` in the integrity state,
/// `RVAULT_ERR_DELETED` for an already-deleted item).
///
/// # Safety
/// `v` a live handle; `id` and `login_json` NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn rvault_update_login(
    v: *mut RvaultVault,
    id: *const c_char,
    login_json: *const c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let id = match cstr(id) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        let json = match cstr(login_json) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::update_login_json(v, id, json) {
            Ok(()) => 0,
            Err(e) => fail(&e),
        }
    })
}

/// Delete an item: a sealed delete marker at version + 1 that syncs like
/// any record — peers converge on the delete and a stale record can never
/// resurrect the item. Returns 0 on success, or a negative `RVAULT_ERR_*`
/// (`RVAULT_ERR_DELETED` when the item was already deleted).
///
/// # Safety
/// `v` a live handle; `id` a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn rvault_delete_item(v: *mut RvaultVault, id: *const c_char) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let id = match cstr(id) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::delete_item(v, id) {
            Ok(()) => 0,
            Err(e) => fail(&e),
        }
    })
}

/// Fetch one item by `id` as a full JSON object (incl. secrets), written to
/// `*out_json` (caller frees with `rvault_string_free`).
///
/// # Safety
/// `v` a live handle; `id` a NUL-terminated C string; `out_json` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_get(
    v: *mut RvaultVault,
    id: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let id = match cstr(id) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::get_json(v, id) {
            Ok(j) => out_string(j, out_json),
            Err(e) => fail(&e),
        }
    })
}

/// The R5 control-blob state of an open vault: 0 = `Verified`, 1 =
/// `Tampered`. The apps read this at unlock so the "vault changed outside
/// rvault" screen can appear immediately, not only after a refused sync;
/// any `-15` from an operation carries the same meaning. A `Tampered`
/// vault is read and export only (rvault-core).
///
/// # Safety
/// `v` a live handle.
#[no_mangle]
pub unsafe extern "C" fn rvault_control_state(v: *const RvaultVault) -> i32 {
    catch_boundary(|| {
        let v = match borrow_const(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match v.control_state() {
            rvault_core::control::ControlState::Verified => 0,
            rvault_core::control::ControlState::Tampered => 1,
        }
    })
}

/// List all items as a JSON array of secret-free summaries, written to
/// `*out_json` (caller frees with `rvault_string_free`).
///
/// # Safety
/// `v` a live handle; `out_json` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_list(v: *mut RvaultVault, out_json: *mut *mut c_char) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::list_json(v) {
            Ok(j) => out_string(j, out_json),
            Err(e) => fail(&e),
        }
    })
}

/// Generate a random password of `length` characters, written to
/// `*out_password` (caller frees with `rvault_string_free`, which zeroizes).
/// Does not require a vault handle.
///
/// # Safety
/// `out_password` must be a writable `*mut *mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn rvault_generate_password(
    length: usize,
    out_password: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| out_string(ffi_core::generate(length), out_password))
}

/// Borrow an opaque handle as `&mut Vault`, or `None` if null.
///
/// # Safety
/// `v` must be null or a live handle, and the single-thread-per-handle
/// contract (see the module docs) must hold: no other reference to this
/// handle may be live concurrently.
unsafe fn borrow_mut<'a>(v: *mut RvaultVault) -> Option<&'a mut Vault> {
    v.as_mut().map(|h| &mut h.0)
}

/// Compute the current TOTP code for item `id`, written to `*out_json` (caller
/// frees with `rvault_string_free`) as `{"present":false}` if the item has no
/// TOTP configured, or `{"present":true,"code":"123456","seconds_remaining":n}`
/// if it does. The `code` field is a secret.
///
/// # Safety
/// `v` a live handle; `id` a NUL-terminated C string; `out_json` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_totp_now(
    v: *mut RvaultVault,
    id: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let id = match cstr(id) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::totp_json(v, id) {
            Ok(j) => out_string(j, out_json),
            Err(e) => fail(&e),
        }
    })
}

/// Sync this vault against `server_url`, written as a JSON report
/// (`{"pushed":..,"pulled":..,"deltas_pushed":..,"deltas_applied":..,
/// "keys_installed":..}`) to `*out_report_json` (caller frees with
/// `rvault_string_free`). Borrows the handle mutably: the single-thread-per-
/// handle contract (see the module docs) must hold for the duration of the
/// call.
///
/// # Safety
/// `v` a live handle not concurrently used from another thread;
/// `server_url` a NUL-terminated C string; `out_report_json` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_sync(
    v: *mut RvaultVault,
    server_url: *const c_char,
    out_report_json: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow_mut(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let url = match cstr(server_url) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::sync_json(v, url) {
            Ok(j) => out_string(j, out_report_json),
            Err(e) => fail(&e),
        }
    })
}

/// The sync server URL persisted from this vault's most recent successful
/// sync, written to `*out_url_or_empty` (caller frees with
/// `rvault_string_free`) — an empty string if it has never synced.
///
/// # Safety
/// `v` a live handle; `out_url_or_empty` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_sync_server_url(
    v: *mut RvaultVault,
    out_url_or_empty: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::sync_url(v) {
            Ok(j) => out_string(j, out_url_or_empty),
            Err(e) => fail(&e),
        }
    })
}

// ===========================================================================
// Pairing (X3DH device onboarding)
//
// ## Pair-state handle lifecycle
// The two pair-state handles are opaque, heap-allocated boxes minted by
// `rvault_pair_invite` / `rvault_pair_join` and consumed exactly once:
//
// - `RvaultPairInviteState` (device A) is released by
//   `rvault_pair_invite_state_free`. `rvault_pair_sas`/`rvault_pair_approve`
//   only BORROW it, so the caller keeps ownership until it frees it.
// - `RvaultPairJoinState` (device B) is released by
//   `rvault_pair_join_state_free`, with one precise exception: passing it to
//   `rvault_pair_finish` MAY consume it. The partition is by return value —
//   `rvault_pair_finish` validates every argument BEFORE it touches the state,
//   so:
//     * It returns the handle STILL OWNED BY THE CALLER (who must free it with
//       `rvault_pair_join_state_free`) ONLY when it returns `RVAULT_ERR_NULL_ARG`
//       or `RVAULT_ERR_UTF8` — validation failed before the state was touched.
//     * For EVERY OTHER return value — `RVAULT_OK`, `RVAULT_ERR_PANIC`, and all
//       core error codes (`RVAULT_ERR_SYNC`, `RVAULT_ERR_CRYPTO`, ...) — the
//       handle HAS BEEN CONSUMED (moved into core and freed) and MUST NOT be
//       freed again. Freeing it is a double-free of the box holding the X3DH
//       shared secret.
// ===========================================================================

/// Device A: begin a pairing ceremony. On success writes the base32 invite
/// code (`code1`, a C string the caller frees with `rvault_string_free`) to
/// `*out_code1` and an owned pairing-state handle to `*out_state` (freed with
/// `rvault_pair_invite_state_free`). Requires the vault to have synced at least
/// once — otherwise returns `RVAULT_ERR_SYNC`.
///
/// # Safety
/// `v` a live handle; `out_code1` a writable `*mut *mut c_char`; `out_state` a
/// writable `*mut *mut RvaultPairInviteState`.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_invite(
    v: *mut RvaultVault,
    out_code1: *mut *mut c_char,
    out_state: *mut *mut RvaultPairInviteState,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        if out_code1.is_null() || out_state.is_null() {
            return RVAULT_ERR_NULL_ARG;
        }
        match ffi_core::pair_invite(v) {
            Ok((code1, state)) => {
                let rc = out_string(code1, out_code1);
                if rc != RVAULT_OK {
                    return rc;
                }
                *out_state = Box::into_raw(Box::new(RvaultPairInviteState(state)));
                RVAULT_OK
            }
            Err(e) => fail(&e),
        }
    })
}

/// Device A: poll ONCE for B's join (R6 — the join arrives through the
/// pairbox, not as a typed code2). While B hasn't joined yet, returns
/// [`RVAULT_ERR_PAIRING_WAITING`] (the app polls on a timer). On success
/// writes A's four SAS words (space-joined) to `*out_sas` (caller frees
/// with `rvault_string_free`) and an owned join handle to `*out_join` for
/// [`rvault_pair_approve`]. Borrows `st`.
///
/// # Safety
/// `v` a live handle; `st` a live invite-state handle; `out_sas` and
/// `out_join` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_poll_join(
    v: *mut RvaultVault,
    st: *mut RvaultPairInviteState,
    out_sas: *mut *mut c_char,
    out_join: *mut *mut RvaultPairJoin,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let st = match st.as_mut() {
            Some(s) => &mut s.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        if out_join.is_null() {
            return RVAULT_ERR_NULL_ARG;
        }
        match ffi_core::pair_poll_join(v, st) {
            Ok(Some((join, words))) => {
                let rc = out_string(words, out_sas);
                if rc != RVAULT_OK {
                    return rc;
                }
                *out_join = Box::into_raw(Box::new(RvaultPairJoin(join)));
                RVAULT_OK
            }
            Ok(None) => RVAULT_ERR_PAIRING_WAITING,
            Err(e) => fail(&e),
        }
    })
}

/// Free a device-B join handle. A null pointer is a no-op.
///
/// # Safety
/// `j` must be null or a join handle previously returned by
/// [`rvault_pair_poll_join`] and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_join_free(j: *mut RvaultPairJoin) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !j.is_null() {
            drop(Box::from_raw(j));
        }
    }));
}

/// Device A: commit the pairing — requires B's signed match confirmation
/// (returns [`RVAULT_ERR_PAIRING_WAITING`] until B taps Match; the app
/// re-polls), then authorizes B (device-chain op pre-genesis, epoch
/// post-genesis) and deposits the X3DH-encrypted vault key + capability
/// into the pairbox. Borrows `st` and `j`. Only call after the user
/// confirmed A's and B's words match.
///
/// # Safety
/// `v` a live handle; `st` a live invite-state handle; `j` a live join
/// handle from [`rvault_pair_poll_join`].
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_approve(
    v: *mut RvaultVault,
    st: *mut RvaultPairInviteState,
    j: *mut RvaultPairJoin,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let st = match st.as_mut() {
            Some(s) => &mut s.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let j = match j.as_ref() {
            Some(j) => &j.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::pair_approve(v, st, j) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Free a device-A pairing-invite state handle. A null pointer is a no-op.
///
/// # Safety
/// `st` must be null or an invite-state handle previously returned by this
/// library and not yet freed. Double-free is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_invite_state_free(st: *mut RvaultPairInviteState) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !st.is_null() {
            drop(Box::from_raw(st));
        }
    }));
}

/// Device A: burn the ceremony — Don't match, a closed sheet, or the app
/// backgrounding mid-ceremony (R6 review, Victoria's screen rules). The
/// delete tombstones the code server-side; idempotent; a no-op once the
/// deposit was committed. Best effort: a burn that can't reach the server
/// is still burned locally (the TTL sweeps the rest).
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_cancel_invite(
    v: *mut RvaultVault,
    st: *mut RvaultPairInviteState,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let st = match st.as_mut() {
            Some(s) => &mut s.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::pair_cancel_invite(v, st) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Device B: join a pairing invite (`code1`). On success writes the four
/// SAS words to `*out_sas` (a C string freed with `rvault_string_free`) and
/// an owned join-state handle to `*out_state`. No vault exists yet. R6
/// (Victoria's screens): there is NO code2 — the four words are the whole
/// human verification; the screen shows them with Match / Don't match
/// only. The state handle is NOT consumed by `rvault_pair_finish` (a
/// WAITING result keeps it valid for the retry); it is freed with
/// `rvault_pair_join_state_free` after a successful finish, or passed to
/// `rvault_pair_cancel_join` to burn the ceremony.
///
/// # Safety
/// `code1` a NUL-terminated C string; `out_code2`, `out_sas` writable
/// `*mut *mut c_char`; `out_state` a writable `*mut *mut RvaultPairJoinState`.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_join(
    code1: *const c_char,
    out_sas: *mut *mut c_char,
    out_state: *mut *mut RvaultPairJoinState,
) -> i32 {
    catch_boundary(|| {
        if out_sas.is_null() || out_state.is_null() {
            return RVAULT_ERR_NULL_ARG;
        }
        let code1 = match cstr(code1) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::pair_join(code1) {
            Ok((state, words)) => {
                let rc = out_string(words, out_sas);
                if rc != RVAULT_OK {
                    return rc;
                }
                *out_state = Box::into_raw(Box::new(RvaultPairJoinState(state)));
                RVAULT_OK
            }
            Err(e) => fail(&e),
        }
    })
}

/// Device B: the Match tap — signs and posts the match confirmation
/// (R6: A refuses to deposit until this verifies). Borrows `st`.
///
/// # Safety
/// `st` a live join-state handle.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_confirm_match(st: *mut RvaultPairJoinState) -> i32 {
    catch_boundary(|| {
        let st = match st.as_ref() {
            Some(s) => &s.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::pair_confirm_match(st) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Device B: re-display the SAS from a join-state handle (recomputed, not
/// stored), written to `*out_sas` (caller frees with `rvault_string_free`).
/// Borrows `st`.
///
/// # Safety
/// `st` a live join-state handle; `out_sas` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_join_sas(
    st: *mut RvaultPairJoinState,
    out_sas: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let st = match st.as_ref() {
            Some(s) => &s.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        out_string(ffi_core::pair_join_sas(st), out_sas)
    })
}

/// Device B: finish the pairing — creates the vault at `path` (wrapped under
/// the master password `(pw, pw_len)`) and bootstrap-syncs. On `RVAULT_OK`,
/// writes an owned vault handle to `*out_vault` and a sync note to
/// `*out_sync_note` (`""` if the bootstrap sync succeeded, else the non-fatal
/// sync error string — pairing still succeeded).
///
/// ## Ownership of `st` (R6 — the borrowing contract, Victoria's WAITING
/// semantics)
/// The join-state handle is BORROWED, never consumed. On
/// `RVAULT_ERR_PAIRING_WAITING` (A has not deposited yet) the state stays
/// valid and this function MUST be re-called on a timer. On `RVAULT_OK` the
/// ceremony is complete: the caller frees the handle with
/// `rvault_pair_join_state_free`. On every other return the handle likewise
/// stays owned by the caller. `rvault_pair_cancel_join` is safe any time
/// before the free — after a successful finish it is a no-op.
///
/// # Safety
/// `path` a NUL-terminated C string; `pw` points to `pw_len` readable bytes;
/// `st` a live join-state handle; `out_vault` a writable
/// `*mut *mut RvaultVault`; `out_sync_note` a writable `*mut *mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_finish(
    path: *const c_char,
    pw: *const u8,
    pw_len: usize,
    st: *mut RvaultPairJoinState,
    out_vault: *mut *mut RvaultVault,
    out_sync_note: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        // Validate EVERY argument before consuming the handle, so that on an
        // argument error the caller still owns `st` and can free it (the state
        // is consumed exactly once — either here by `Box::from_raw` + move into
        // core, or never).
        if st.is_null() || out_vault.is_null() || out_sync_note.is_null() {
            return RVAULT_ERR_NULL_ARG;
        }
        let path = match cstr(path) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        let pw = match pw_bytes(pw, pw_len) {
            Some(b) => b,
            None => return RVAULT_ERR_NULL_ARG,
        };
        // R6 (Victoria's WAITING semantics): finish BORROWS the handle —
        // a WAITING result keeps the state valid so the app re-calls on a
        // timer, and on success the state is marked so a later cancel
        // (`rvault_pair_cancel_join`) is a no-op. The caller frees the
        // handle with `rvault_pair_join_state_free` after success. Taking
        // ownership here (`Box::from_raw`) would free the box on every
        // return — a use-after-free on the WAITING retry (caught by
        // Victoria's review).
        let state = match st.as_mut() {
            Some(s) => &mut s.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::pair_finish(path, &pw, state) {
            Ok((vault, sync_note)) => {
                let rc = deliver_vault(vault, out_vault);
                if rc != RVAULT_OK {
                    return rc;
                }
                out_string(sync_note, out_sync_note)
            }
            Err(e) => fail(&e),
        }
    })
}

/// Free a device-B pairing-join state handle. A null pointer is a no-op. Do NOT
/// call this after a successful `rvault_pair_finish`, which already consumed
/// the handle.
///
/// # Safety
/// `st` must be null or a join-state handle previously returned by this library
/// and not yet freed or consumed. Double-free is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_join_state_free(st: *mut RvaultPairJoinState) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !st.is_null() {
            drop(Box::from_raw(st));
        }
    }));
}

/// Device B: burn the ceremony — Don't match, a closed sheet, or the app
/// backgrounding mid-ceremony. Same tombstone semantics as A's cancel;
/// idempotent; a no-op once the deposit was fetched (a successful finish).
#[no_mangle]
pub unsafe extern "C" fn rvault_pair_cancel_join(st: *mut RvaultPairJoinState) -> i32 {
    catch_boundary(|| {
        let st = match st.as_mut() {
            Some(s) => &mut s.0,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::pair_cancel_join(st) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

// ===========================================================================
// Device management + key rotation
// ===========================================================================

/// List the devices this vault can independently verify are authorized on its
/// bucket, written to `*out_json` (caller frees with `rvault_string_free`) as
/// `[{"pubkey_hex":..,"is_self":bool}]`. `is_self` marks this device's own
/// entry. Requires the vault to have synced (established a bucket) at least
/// once.
///
/// # Safety
/// `v` a live handle; `out_json` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_device_list(
    v: *mut RvaultVault,
    out_json: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::device_list_json(v) {
            Ok(j) => out_string(j, out_json),
            Err(e) => fail(&e),
        }
    })
}

/// The genesis ceremony's confirmation list (R1+R2 E3, §5.8), as JSON:
/// `[{device_pub_hex,authorized_by_hex,is_founder,is_self,last_seen_unix}]`.
/// `last_seen_unix` is best-effort display text (null when the device
/// never wrote). Free with `rvault_string_free`.
#[no_mangle]
pub unsafe extern "C" fn rvault_epoch_genesis_candidates(
    v: *mut RvaultVault,
    server_url: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let server_url = match cstr(server_url) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::epoch_genesis_candidates_json(v, server_url) {
            Ok(j) => out_string(j, out_json),
            Err(e) => fail(&e),
        }
    })
}

/// The ceremony's confirm button (R1+R2 E3, §5.7–§5.8): build the
/// genesis epoch from the user's choices, pin it locally, attempt the
/// upload. `confirmed_json` = `[{pubkey_hex,label}]`, `admins_json` =
/// `["<hex>"]` (exactly the ticked admins — the migrating device must
/// be among them). Returns JSON `{"status":"confirmed"|"retry",
/// "epoch_id":N}`; `retry` means pinned locally, every sync retries the
/// upload. Free with `rvault_string_free`.
#[no_mangle]
pub unsafe extern "C" fn rvault_epoch_genesis_commit(
    v: *mut RvaultVault,
    confirmed_json: *const c_char,
    admins_json: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let confirmed_json = match cstr(confirmed_json) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        let admins_json = match cstr(admins_json) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::epoch_genesis_commit_json(v, confirmed_json, admins_json) {
            Ok(j) => out_string(j, out_json),
            Err(e) => fail(&e),
        }
    })
}

/// The epoch state for the pending/fork screens (R1+R2 E3), as JSON:
/// `{current_epoch_id,flags,fork,pending,removed}`. Free with
/// `rvault_string_free`.
#[no_mangle]
pub unsafe extern "C" fn rvault_epoch_state(
    v: *mut RvaultVault,
    out_json: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::epoch_state_json(v) {
            Ok(j) => out_string(j, out_json),
            Err(e) => fail(&e),
        }
    })
}

/// This device's own Ed25519 verifying-key bytes, lower-hex encoded, written to
/// `*out_pubkey_hex` (caller frees with `rvault_string_free`).
///
/// # Safety
/// `v` a live handle; `out_pubkey_hex` writable.
#[no_mangle]
pub unsafe extern "C" fn rvault_device_self(
    v: *mut RvaultVault,
    out_pubkey_hex: *mut *mut c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::device_self_hex(v) {
            Ok(h) => out_string(h, out_pubkey_hex),
            Err(e) => fail(&e),
        }
    })
}

/// Revoke the device `pubkey_hex` (a 64-char lower/upper hex string), then
/// optionally rotate the vault key, then (whenever `server_url_or_null` is
/// non-null) sync. Ordering is load-bearing: revoke FIRST, then (if `rotate`)
/// rotate the key, then sync — so a rotated key never reaches the just-revoked
/// device. The sync runs whenever a server URL is provided, independently of
/// `rotate`: a revoke-only call (`rotate = false`) with a server URL still
/// pushes immediately, distributing the revocation tombstone to the other
/// devices right away. Pass a null `server_url_or_null` to skip the sync (the
/// tombstone then rides a later sync). Malformed hex returns
/// `RVAULT_ERR_STORAGE`. Borrows the handle mutably: the single-thread-per-
/// handle contract must hold.
///
/// # Safety
/// `v` a live handle not concurrently used from another thread; `pubkey_hex` a
/// NUL-terminated C string; `server_url_or_null` null or a NUL-terminated C
/// string.
#[no_mangle]
pub unsafe extern "C" fn rvault_device_revoke(
    v: *mut RvaultVault,
    pubkey_hex: *const c_char,
    rotate: bool,
    server_url_or_null: *const c_char,
) -> i32 {
    catch_boundary(|| {
        let v = match borrow_mut(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        let pubkey_hex = match cstr(pubkey_hex) {
            CStrArg::Ok(s) => s,
            CStrArg::Null => return RVAULT_ERR_NULL_ARG,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        // A null server URL is a valid input (revoke/rotate without a sync); a
        // non-UTF-8 one is an error.
        let server_url = match cstr(server_url_or_null) {
            CStrArg::Ok(s) => Some(s),
            CStrArg::Null => None,
            CStrArg::NotUtf8 => return RVAULT_ERR_UTF8,
        };
        match ffi_core::device_revoke(v, pubkey_hex, rotate, server_url) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

/// Rotate the vault key (mint a fresh key + re-seal every item). Borrows the
/// handle mutably: the single-thread-per-handle contract must hold.
///
/// # Safety
/// `v` a live handle not concurrently used from another thread.
#[no_mangle]
pub unsafe extern "C" fn rvault_key_rotate(v: *mut RvaultVault) -> i32 {
    catch_boundary(|| {
        let v = match borrow_mut(v) {
            Some(v) => v,
            None => return RVAULT_ERR_NULL_ARG,
        };
        match ffi_core::key_rotate(v) {
            Ok(()) => RVAULT_OK,
            Err(e) => fail(&e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::ffi::{CStr, CString};
    use std::ptr;

    /// A `tempfile::TempDir` (guaranteed-unique, auto-cleaned) plus a helper for
    /// the vault path inside it. Using `tempfile` avoids the collision that a
    /// pid+timestamp scheme suffers under parallel test execution.
    struct TempVaultDir(tempfile::TempDir);
    impl TempVaultDir {
        fn new() -> Self {
            TempVaultDir(tempfile::tempdir().unwrap())
        }
        fn vault_path(&self) -> CString {
            CString::new(self.0.path().join("vault.db").to_str().unwrap()).unwrap()
        }
    }

    #[test]
    fn control_state_reports_verified_then_tampered() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"correct horse battery staple";

            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );
            // A fresh vault is blob-protected and verifies.
            assert_eq!(rvault_control_state(handle), 0, "fresh vault is Verified");
            // Null handle is a clean error, not a panic.
            assert_eq!(rvault_control_state(ptr::null()), RVAULT_ERR_NULL_ARG);
            rvault_free(handle);

            // Edit a blob-governed field on disk: the next open is Tampered.
            let store = rvault_core::Store::open(std::path::Path::new(
                dir.0.path().join("vault.db").as_os_str().to_str().unwrap(),
            ))
            .unwrap();
            store
                .put_meta(
                    rvault_core::sync::META_SYNC_SERVER_URL,
                    b"https://evil.example",
                )
                .unwrap();
            drop(store);

            let mut handle2: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle2),
                RVAULT_OK
            );
            assert_eq!(
                rvault_control_state(handle2),
                1,
                "a disk edit of a governed field must read as Tampered at unlock"
            );
            rvault_free(handle2);
        }
    }

    unsafe fn take_string(p: *mut c_char) -> String {
        let s = CStr::from_ptr(p).to_str().unwrap().to_owned();
        rvault_string_free(p);
        s
    }

    #[test]
    fn update_and_delete_roundtrip_with_distinct_deleted_code() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"correct horse battery staple";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );
            let login = CString::new(
                r#"{"title":"Mail","username":"jez","password":"old","url":"https://m.example","notes":"n","totp":"JBSWY3DPEHPK3PXP"}"#,
            )
            .unwrap();
            let mut id_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_add_login(handle, login.as_ptr(), &mut id_out),
                RVAULT_OK
            );
            let id = take_string(id_out);
            let id_c = CString::new(id.clone()).unwrap();

            // Update: same id, every field replaced; a null url/notes/totp CLEARS them.
            let edited = CString::new(
                r#"{"title":"Mail 2","username":"jez","password":"new","url":null,"notes":null,"totp":null}"#,
            )
            .unwrap();
            assert_eq!(
                rvault_update_login(handle, id_c.as_ptr(), edited.as_ptr()),
                RVAULT_OK
            );
            let mut get_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_get(handle, id_c.as_ptr(), &mut get_out), RVAULT_OK);
            let got: Value = serde_json::from_str(&take_string(get_out)).unwrap();
            assert_eq!(got["title"], "Mail 2");
            assert_eq!(got["password"], "new");
            assert_eq!(got["version"], 2);
            assert!(got["url"].is_null(), "cleared field stays cleared");
            assert_eq!(got["has_totp"], false);

            // Delete: list empties; get and a second delete are the
            // DISTINCT deleted code (the screen says "already deleted").
            assert_eq!(rvault_delete_item(handle, id_c.as_ptr()), RVAULT_OK);
            let mut list_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_list(handle, &mut list_out), RVAULT_OK);
            let list: Value = serde_json::from_str(&take_string(list_out)).unwrap();
            assert_eq!(list.as_array().unwrap().len(), 0);
            let mut get_out2: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_get(handle, id_c.as_ptr(), &mut get_out2),
                RVAULT_ERR_DELETED
            );
            assert_eq!(
                rvault_delete_item(handle, id_c.as_ptr()),
                RVAULT_ERR_DELETED
            );
            rvault_free(handle);
        }
    }

    #[test]
    fn full_crud_roundtrip() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"correct horse battery staple";

            // create
            let mut handle: *mut RvaultVault = ptr::null_mut();
            let rc = rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle);
            assert_eq!(rc, RVAULT_OK, "create rc");
            assert!(!handle.is_null());

            // add_login with a TOTP secret
            let login = CString::new(
                r#"{"title":"GitHub","username":"octocat","password":"s3cr3t","url":"https://github.com","notes":"my note","totp":"JBSWY3DPEHPK3PXP"}"#,
            )
            .unwrap();
            let mut id_out: *mut c_char = ptr::null_mut();
            let rc = rvault_add_login(handle, login.as_ptr(), &mut id_out);
            assert_eq!(rc, RVAULT_OK, "add_login rc");
            let id = take_string(id_out);
            assert!(!id.is_empty());

            // get -> full detail incl. secrets
            let id_c = CString::new(id.clone()).unwrap();
            let mut get_out: *mut c_char = ptr::null_mut();
            let rc = rvault_get(handle, id_c.as_ptr(), &mut get_out);
            assert_eq!(rc, RVAULT_OK, "get rc");
            let got: Value = serde_json::from_str(&take_string(get_out)).unwrap();
            assert_eq!(got["title"], "GitHub");
            assert_eq!(got["username"], "octocat");
            assert_eq!(got["password"], "s3cr3t");
            assert_eq!(got["notes"], "my note");
            assert_eq!(got["item_type"], "login");
            assert!(got["totp"].is_string());
            assert_eq!(got["has_totp"], true);

            // list -> summary array, NO secret fields
            let mut list_out: *mut c_char = ptr::null_mut();
            let rc = rvault_list(handle, &mut list_out);
            assert_eq!(rc, RVAULT_OK, "list rc");
            let list: Value = serde_json::from_str(&take_string(list_out)).unwrap();
            let arr = list.as_array().unwrap();
            assert_eq!(arr.len(), 1);
            let e = &arr[0];
            assert_eq!(e["title"], "GitHub");
            assert_eq!(e["has_totp"], true);
            assert!(e.get("password").is_none(), "list must not leak password");
            assert!(e.get("notes").is_none(), "list must not leak notes");
            assert!(e.get("totp").is_none(), "list must not leak totp");

            rvault_free(handle);
        }
    }

    #[test]
    fn wrong_password_reports_bad_password() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"the right one";

            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );
            rvault_free(handle);

            let bad = b"the wrong one";
            let mut h2: *mut RvaultVault = ptr::null_mut();
            let rc = rvault_open(path.as_ptr(), bad.as_ptr(), bad.len(), &mut h2);
            assert_eq!(rc, RVAULT_ERR_BAD_PASSWORD, "wrong pw code");
            assert!(h2.is_null());
            let msg = CStr::from_ptr(rvault_last_error()).to_str().unwrap();
            assert!(!msg.is_empty(), "last_error should be set");
        }
    }

    #[test]
    fn null_args_are_safe() {
        unsafe {
            // null path
            let pw = b"x";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open(ptr::null(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_ERR_NULL_ARG
            );
            // null out
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), ptr::null_mut()),
                RVAULT_ERR_NULL_ARG
            );
            // null handle to list
            let mut out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_list(ptr::null_mut(), &mut out), RVAULT_ERR_NULL_ARG);
        }
    }

    #[test]
    fn string_free_null_is_noop() {
        unsafe {
            rvault_string_free(ptr::null_mut());
        }
    }

    #[test]
    fn non_utf8_path_reports_utf8_error() {
        unsafe {
            // A C string with a non-UTF8 byte (0xFF) where UTF-8 is required.
            let bad_path = CString::new(vec![0xffu8, b'/', b'x']).unwrap();
            let pw = b"pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            let rc = rvault_open(bad_path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle);
            assert_eq!(rc, RVAULT_ERR_UTF8, "non-UTF8 path should be UTF8 error");
            assert!(handle.is_null());
        }
    }

    #[test]
    fn get_unknown_id_reports_not_found() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );

            let unknown = CString::new("00000000-0000-0000-0000-000000000000").unwrap();
            let mut out: *mut c_char = ptr::null_mut();
            let rc = rvault_get(handle, unknown.as_ptr(), &mut out);
            assert_eq!(rc, RVAULT_ERR_NOT_FOUND, "unknown id should be NOT_FOUND");
            assert!(out.is_null());
            let msg = CStr::from_ptr(rvault_last_error()).to_str().unwrap();
            assert!(!msg.is_empty(), "last_error should be set for NOT_FOUND");

            rvault_free(handle);
        }
    }

    #[test]
    fn generate_password_returns_a_string_of_the_requested_length() {
        unsafe {
            let mut out: *mut c_char = ptr::null_mut();
            let rc = rvault_generate_password(20, &mut out);
            assert_eq!(rc, RVAULT_OK);
            let pw = take_string(out);
            assert_eq!(pw.chars().count(), 20);
        }
    }

    #[test]
    fn totp_now_reports_present_false_when_item_has_no_totp() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );

            let login =
                CString::new(r#"{"title":"NoTotp","username":"u","password":"p"}"#).unwrap();
            let mut id_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_add_login(handle, login.as_ptr(), &mut id_out),
                RVAULT_OK
            );
            let id = take_string(id_out);
            let id_c = CString::new(id).unwrap();

            let mut out: *mut c_char = ptr::null_mut();
            let rc = rvault_totp_now(handle, id_c.as_ptr(), &mut out);
            assert_eq!(rc, RVAULT_OK);
            let v: Value = serde_json::from_str(&take_string(out)).unwrap();
            assert_eq!(v["present"], false);

            rvault_free(handle);
        }
    }

    #[test]
    fn totp_now_reports_a_six_digit_code_when_item_has_totp() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );

            let login = CString::new(
                r#"{"title":"HasTotp","username":"u","password":"p","totp":"JBSWY3DPEHPK3PXP"}"#,
            )
            .unwrap();
            let mut id_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_add_login(handle, login.as_ptr(), &mut id_out),
                RVAULT_OK
            );
            let id = take_string(id_out);
            let id_c = CString::new(id).unwrap();

            let mut out: *mut c_char = ptr::null_mut();
            let rc = rvault_totp_now(handle, id_c.as_ptr(), &mut out);
            assert_eq!(rc, RVAULT_OK);
            let v: Value = serde_json::from_str(&take_string(out)).unwrap();
            assert_eq!(v["present"], true);
            let code = v["code"].as_str().unwrap();
            assert_eq!(code.len(), 6, "code should be 6 digits: {code:?}");
            assert!(code.chars().all(|c| c.is_ascii_digit()));
            assert!(v["seconds_remaining"].as_u64().unwrap() > 0);

            rvault_free(handle);
        }
    }

    #[test]
    fn sync_against_an_unreachable_server_reports_sync_error() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );

            // Port 0 is never a listening server; this connects-and-fails fast
            // rather than hanging, without depending on any real network state.
            let url = CString::new("http://127.0.0.1:0").unwrap();
            let mut out: *mut c_char = ptr::null_mut();
            let rc = rvault_sync(handle, url.as_ptr(), &mut out);
            assert_eq!(
                rc, RVAULT_ERR_SYNC,
                "unreachable server should be SYNC error"
            );
            assert!(out.is_null());
            let msg = CStr::from_ptr(rvault_last_error()).to_str().unwrap();
            assert!(!msg.is_empty());

            rvault_free(handle);
        }
    }

    /// An in-process rvault-server on an ephemeral loopback port, served on a
    /// background multi-thread Tokio runtime — mirrors the harness in
    /// `rvault_core::sync`'s own tests (see `crates/rvault-core/src/sync.rs`).
    /// The calling (test) thread never enters that runtime, so `rvault_sync`'s
    /// own (separate, current-thread) runtime never nests inside it.
    struct TestServer {
        _dir: tempfile::TempDir,
        url: String,
        _rt: tokio::runtime::Runtime,
    }

    fn start_server() -> TestServer {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("server.db");
        let store = std::sync::Arc::new(rvault_server::SqliteStore::open(&db_path).unwrap());
        let router = rvault_server::app(store, None, false);

        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        TestServer {
            _dir: dir,
            url: format!("http://{addr}"),
            _rt: rt,
        }
    }

    #[test]
    fn sync_round_trip_reports_counts_and_persists_the_server_url() {
        unsafe {
            let server = start_server();
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );

            let login =
                CString::new(r#"{"title":"GitHub","username":"octocat","password":"s3cr3t"}"#)
                    .unwrap();
            let mut id_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_add_login(handle, login.as_ptr(), &mut id_out),
                RVAULT_OK
            );
            take_string(id_out);

            let url_c = CString::new(server.url.clone()).unwrap();
            let mut report_out: *mut c_char = ptr::null_mut();
            let rc = rvault_sync(handle, url_c.as_ptr(), &mut report_out);
            assert_eq!(rc, RVAULT_OK, "sync rc");
            let report: Value = serde_json::from_str(&take_string(report_out)).unwrap();
            assert_eq!(report["pushed"], 1);
            assert_eq!(report["pulled"], 0);
            assert!(report["deltas_pushed"].is_number());
            assert!(report["deltas_applied"].is_number());
            assert!(report["keys_installed"].is_number());

            let mut url_out: *mut c_char = ptr::null_mut();
            let rc = rvault_sync_server_url(handle, &mut url_out);
            assert_eq!(rc, RVAULT_OK, "sync_server_url rc");
            let got_url = take_string(url_out);
            assert_eq!(got_url, server.url);

            rvault_free(handle);
        }
    }

    #[test]
    fn sync_server_url_is_empty_before_any_sync() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );

            let mut out: *mut c_char = ptr::null_mut();
            let rc = rvault_sync_server_url(handle, &mut out);
            assert_eq!(rc, RVAULT_OK);
            assert_eq!(take_string(out), "");

            rvault_free(handle);
        }
    }

    /// Create a synced vault A holding one login, ready to invite a pairing
    /// device. Returns the (still-live) handle and the item id.
    unsafe fn synced_vault_a(dir: &TempVaultDir, server_url: &str, pw: &[u8]) -> *mut RvaultVault {
        let path = dir.vault_path();
        let mut handle: *mut RvaultVault = ptr::null_mut();
        assert_eq!(
            rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
            RVAULT_OK
        );
        let login =
            CString::new(r#"{"title":"GitHub","username":"octocat","password":"s3cr3t"}"#).unwrap();
        let mut id_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            rvault_add_login(handle, login.as_ptr(), &mut id_out),
            RVAULT_OK
        );
        take_string(id_out);
        // A must have synced at least once before it can invite a device.
        let url = CString::new(server_url).unwrap();
        let mut report: *mut c_char = ptr::null_mut();
        assert_eq!(rvault_sync(handle, url.as_ptr(), &mut report), RVAULT_OK);
        take_string(report);
        handle
    }

    /// Run the full pairing ceremony through the FFI to bring a second device B
    /// onto A's bucket. Returns `(vault_b_handle, b_pubkey_hex)`. `a` must be a
    /// live, synced vault handle (the invite code carries A's server URL, so B
    /// needs no separate URL argument here).
    ///
    /// R6 flow: A invites → B joins on a worker thread (the FFI call blocks
    /// polling for A's reveal) → A polls its pairbox and publishes the
    /// reveal → words match on both sides → B confirms (signed `match`
    /// slot) → A approves (deposit gated on the match) → B finishes.
    /// Raw FFI handles are `!Send`; the test's worker thread moves them
    /// across a spawn boundary, so wrap them (test-only — the production
    /// code never sends these across threads).
    struct SendPtr<T>(T);
    unsafe impl<T> Send for SendPtr<T> {}

    unsafe fn pair_b_onto_a(
        a: *mut RvaultVault,
        dir_b: &TempVaultDir,
        pw_b: &[u8],
    ) -> (*mut RvaultVault, String) {
        let mut code1: *mut c_char = ptr::null_mut();
        let mut state_a: *mut RvaultPairInviteState = ptr::null_mut();
        assert_eq!(rvault_pair_invite(a, &mut code1, &mut state_a), RVAULT_OK);
        let code1_s = take_string(code1);

        // B's join blocks polling for the reveal — run it on a worker
        // thread while this thread drives A's side.
        let b_thread = std::thread::spawn(move || unsafe {
            let code1_c = CString::new(code1_s).unwrap();
            let mut words_b: *mut c_char = ptr::null_mut();
            let mut state_b: *mut RvaultPairJoinState = ptr::null_mut();
            let rc = rvault_pair_join(code1_c.as_ptr(), &mut words_b, &mut state_b);
            assert_eq!(rc, RVAULT_OK, "pair_join rc");
            (SendPtr(words_b), SendPtr(state_b))
        });

        // A: poll for B's join (transient WAITING while it isn't posted).
        let mut words_a: *mut c_char = ptr::null_mut();
        let mut join_h: *mut RvaultPairJoin = ptr::null_mut();
        loop {
            let rc = rvault_pair_poll_join(a, state_a, &mut words_a, &mut join_h);
            if rc == RVAULT_ERR_PAIRING_WAITING {
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            assert_eq!(rc, RVAULT_OK, "pair_poll_join rc");
            break;
        }

        let (SendPtr(words_b_ptr), SendPtr(state_b)) = b_thread.join().unwrap();
        let words_a_s = take_string(words_a);
        let words_b_s = take_string(words_b_ptr);
        assert_eq!(words_a_s, words_b_s, "the words must match on both sides");

        // B: user tapped Match → signed match slot.
        assert_eq!(rvault_pair_confirm_match(state_b), RVAULT_OK);

        // A: approve (transient WAITING until B's match slot lands).
        loop {
            let rc = rvault_pair_approve(a, state_a, join_h);
            if rc == RVAULT_ERR_PAIRING_WAITING {
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            assert_eq!(rc, RVAULT_OK, "pair_approve rc");
            break;
        }
        rvault_pair_join_free(join_h);
        rvault_pair_invite_state_free(state_a);

        let path_b = dir_b.vault_path();
        let mut vault_b: *mut RvaultVault = ptr::null_mut();
        let mut note: *mut c_char = ptr::null_mut();
        assert_eq!(
            rvault_pair_finish(
                path_b.as_ptr(),
                pw_b.as_ptr(),
                pw_b.len(),
                state_b,
                &mut vault_b,
                &mut note
            ),
            RVAULT_OK
        );
        take_string(note);

        let mut b_hex_out: *mut c_char = ptr::null_mut();
        assert_eq!(rvault_device_self(vault_b, &mut b_hex_out), RVAULT_OK);
        let b_hex = take_string(b_hex_out);
        (vault_b, b_hex)
    }

    /// The full two-vault pairing ceremony driven entirely through the C ABI:
    /// A invites → B joins → SAS matches on both sides → A approves → B finishes
    /// → B's vault opens and, after a sync, lists A's pre-existing item.
    #[test]
    fn full_pairing_ceremony_through_the_ffi() {
        unsafe {
            let server = start_server();
            let dir_a = TempVaultDir::new();
            let dir_b = TempVaultDir::new();
            let pw_a = b"a-master-pw";
            let pw_b = b"b-master-pw";

            let a = synced_vault_a(&dir_a, &server.url, pw_a);

            // --- A: invite ---
            let mut code1: *mut c_char = ptr::null_mut();
            let mut state_a: *mut RvaultPairInviteState = ptr::null_mut();
            let rc = rvault_pair_invite(a, &mut code1, &mut state_a);
            assert_eq!(rc, RVAULT_OK, "pair_invite rc");
            assert!(!state_a.is_null());
            let code1_s = take_string(code1);
            assert!(!code1_s.is_empty());

            // --- B: join on a worker thread (blocks polling the reveal) ---
            let b_thread = std::thread::spawn(move || {
                let code1_c = CString::new(code1_s).unwrap();
                let mut words_b_out: *mut c_char = ptr::null_mut();
                let mut state_b: *mut RvaultPairJoinState = ptr::null_mut();
                let rc = rvault_pair_join(code1_c.as_ptr(), &mut words_b_out, &mut state_b);
                assert_eq!(rc, RVAULT_OK, "pair_join rc");
                assert!(!state_b.is_null());
                (SendPtr(words_b_out), SendPtr(state_b))
            });

            // --- A: poll the pairbox for B's join; publish the reveal ---
            let mut words_a_out: *mut c_char = ptr::null_mut();
            let mut join_h: *mut RvaultPairJoin = ptr::null_mut();
            loop {
                let rc = rvault_pair_poll_join(a, state_a, &mut words_a_out, &mut join_h);
                if rc == RVAULT_ERR_PAIRING_WAITING {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                assert_eq!(rc, RVAULT_OK, "pair_poll_join rc");
                break;
            }

            let (SendPtr(words_b_out), SendPtr(state_b)) = b_thread.join().unwrap();
            let words_a = take_string(words_a_out);
            let words_b = take_string(words_b_out);
            // R6: four EFF-short words, space-joined — identical on both
            // sides (the thing that catches a MITM).
            assert_eq!(words_a.split(' ').count(), 4, "words: {words_a}");
            assert_eq!(words_a, words_b, "A's and B's words must match");

            // B can re-display the same words from its state handle.
            let mut words_b2: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_pair_join_sas(state_b, &mut words_b2), RVAULT_OK);
            assert_eq!(take_string(words_b2), words_b);

            // --- B: user tapped Match → signed match slot ---
            assert_eq!(rvault_pair_confirm_match(state_b), RVAULT_OK);

            // R6 (Victoria's WAITING pin, run under ASan): finish BEFORE
            // A's approve must return WAITING, the handle must stay valid
            // for the retry, and the handle is never consumed.
            {
                let path_b = dir_b.vault_path();
                let mut vault_b: *mut RvaultVault = ptr::null_mut();
                let mut sync_note: *mut c_char = ptr::null_mut();
                let rc = rvault_pair_finish(
                    path_b.as_ptr(),
                    pw_b.as_ptr(),
                    pw_b.len(),
                    state_b,
                    &mut vault_b,
                    &mut sync_note,
                );
                assert_eq!(rc, RVAULT_ERR_PAIRING_WAITING, "pre-approve finish rc");
                assert!(vault_b.is_null());
                assert!(!state_b.is_null(), "WAITING must not consume the handle");
                // The borrowed handle is still usable.
                let mut words_again: *mut c_char = ptr::null_mut();
                assert_eq!(rvault_pair_join_sas(state_b, &mut words_again), RVAULT_OK);
                assert_eq!(take_string(words_again), words_b);
            }

            // --- A: approve (authorize B + deposit; waits for the match) ---
            loop {
                let rc = rvault_pair_approve(a, state_a, join_h);
                if rc == RVAULT_ERR_PAIRING_WAITING {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                assert_eq!(rc, RVAULT_OK, "pair_approve rc");
                break;
            }
            rvault_pair_join_free(join_h);
            // A's invite state is not consumed by approve — free it.
            rvault_pair_invite_state_free(state_a);

            // --- B: finish (BORROWS state_b; R6 WAITING semantics) ---
            let path_b = dir_b.vault_path();
            let mut vault_b: *mut RvaultVault = ptr::null_mut();
            let mut sync_note: *mut c_char = ptr::null_mut();
            let rc = rvault_pair_finish(
                path_b.as_ptr(),
                pw_b.as_ptr(),
                pw_b.len(),
                state_b,
                &mut vault_b,
                &mut sync_note,
            );
            assert_eq!(rc, RVAULT_OK, "pair_finish rc");
            assert!(!vault_b.is_null());
            // Bootstrap sync succeeded, so the note is empty.
            assert_eq!(take_string(sync_note), "");
            // After a successful finish, cancel is a no-op (an onDisappear
            // after success must never burn anything), and the caller frees
            // the borrowed handle.
            assert_eq!(rvault_pair_cancel_join(state_b), RVAULT_OK);
            rvault_pair_join_state_free(state_b);

            // --- B: sync + list shows A's pre-existing item ---
            let url = CString::new(server.url.clone()).unwrap();
            let mut report: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_sync(vault_b, url.as_ptr(), &mut report), RVAULT_OK);
            take_string(report);

            let mut list_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_list(vault_b, &mut list_out), RVAULT_OK);
            let list: Value = serde_json::from_str(&take_string(list_out)).unwrap();
            let arr = list.as_array().unwrap();
            assert_eq!(arr.len(), 1, "B must see A's item after pairing");
            assert_eq!(arr[0]["title"], "GitHub");

            rvault_free(vault_b);
            rvault_free(a);
        }
    }

    #[test]
    fn epoch_ceremony_candidates_commit_and_state_round_trip() {
        unsafe {
            let server = start_server();
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );
            // Register the bucket (founder pin + capability), then add one
            // item so the candidate carries a real last-seen time.
            let url = CString::new(server.url.clone()).unwrap();
            let mut report: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_sync(handle, url.as_ptr(), &mut report), RVAULT_OK);
            take_string(report);
            let login = CString::new(r#"{"title":"GitHub","username":"jez","password":"hunter2"}"#)
                .unwrap();
            let mut id_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_add_login(handle, login.as_ptr(), &mut id_out),
                RVAULT_OK
            );
            take_string(id_out);
            let mut report: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_sync(handle, url.as_ptr(), &mut report), RVAULT_OK);
            take_string(report);

            // Candidates: exactly one device — self, founder, with a
            // last-seen time from its writes.
            let mut cands_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_epoch_genesis_candidates(handle, url.as_ptr(), &mut cands_out),
                RVAULT_OK
            );
            let cands: Value = serde_json::from_str(&take_string(cands_out)).unwrap();
            let arr = cands.as_array().unwrap();
            assert_eq!(arr.len(), 1);
            let me = &arr[0];
            assert!(me["is_self"].as_bool().unwrap());
            assert!(me["is_founder"].as_bool().unwrap());
            assert!(me["last_seen_unix"].as_i64().unwrap() > 0);
            assert_eq!(
                me["device_pub_hex"], me["authorized_by_hex"],
                "the founder anchors its own chain"
            );

            // Commit: confirm self, tick self as admin → confirmed.
            let confirmed = CString::new(format!(
                r#"[{{"pubkey_hex":"{}","label":"this phone"}}]"#,
                me["device_pub_hex"].as_str().unwrap()
            ))
            .unwrap();
            let admins =
                CString::new(format!(r#"["{}"]"#, me["device_pub_hex"].as_str().unwrap())).unwrap();
            let mut commit_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_epoch_genesis_commit(
                    handle,
                    confirmed.as_ptr(),
                    admins.as_ptr(),
                    &mut commit_out
                ),
                RVAULT_OK
            );
            let outcome: Value = serde_json::from_str(&take_string(commit_out)).unwrap();
            assert_eq!(outcome["status"], "confirmed");
            assert_eq!(outcome["epoch_id"], 1);

            // State: held at 1, nothing pending, no fork, not removed.
            let mut state_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_epoch_state(handle, &mut state_out), RVAULT_OK);
            let state: Value = serde_json::from_str(&take_string(state_out)).unwrap();
            assert_eq!(state["current_epoch_id"], 1);
            assert!(!state["pending"].as_bool().unwrap());
            assert!(!state["fork"].as_bool().unwrap());
            assert!(!state["removed"].as_bool().unwrap());

            // A commit with an unticked admin is refused at the boundary.
            let stranger = "aa".repeat(32);
            let confirmed2 = CString::new(format!(
                r#"[{{"pubkey_hex":"{}","label":"this phone"}},{{"pubkey_hex":"{stranger}","label":"ally"}}]"#,
                me["device_pub_hex"].as_str().unwrap()
            ))
            .unwrap();
            let admins2 = CString::new(format!(
                r#"["{}","{stranger}"]"#,
                me["device_pub_hex"].as_str().unwrap()
            ))
            .unwrap();
            let mut bad_out: *mut c_char = ptr::null_mut();
            let rc = rvault_epoch_genesis_commit(
                handle,
                confirmed2.as_ptr(),
                admins2.as_ptr(),
                &mut bad_out,
            );
            assert_ne!(rc, RVAULT_OK, "an untrusted admin must be refused");
            assert!(bad_out.is_null());

            rvault_free(handle);
        }
    }

    #[test]
    fn pair_invite_on_a_never_synced_vault_reports_sync_error() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );

            let mut code1: *mut c_char = ptr::null_mut();
            let mut state: *mut RvaultPairInviteState = ptr::null_mut();
            let rc = rvault_pair_invite(handle, &mut code1, &mut state);
            assert_eq!(
                rc, RVAULT_ERR_SYNC,
                "inviting before any sync must be a SYNC error, not a crash"
            );
            assert!(code1.is_null());
            assert!(state.is_null());
            let msg = CStr::from_ptr(rvault_last_error()).to_str().unwrap();
            assert!(!msg.is_empty());

            rvault_free(handle);
        }
    }

    #[test]
    fn device_list_marks_the_self_device() {
        unsafe {
            let server = start_server();
            let dir = TempVaultDir::new();
            let handle = synced_vault_a(&dir, &server.url, b"master pw");

            let mut self_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_device_self(handle, &mut self_out), RVAULT_OK);
            let self_hex = take_string(self_out);
            assert_eq!(self_hex.len(), 64);

            let mut list_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_device_list(handle, &mut list_out), RVAULT_OK);
            let list: Value = serde_json::from_str(&take_string(list_out)).unwrap();
            let arr = list.as_array().unwrap();
            assert!(!arr.is_empty(), "a synced vault lists at least itself");
            // Exactly one entry is is_self, and its pubkey equals device_self.
            let selves: Vec<&Value> = arr.iter().filter(|e| e["is_self"] == true).collect();
            assert_eq!(selves.len(), 1, "exactly one entry must be is_self");
            assert_eq!(selves[0]["pubkey_hex"], self_hex);

            rvault_free(handle);
        }
    }

    #[test]
    fn device_revoke_with_rotate_succeeds() {
        unsafe {
            // Pair A + B so there is a real second device to revoke, then A
            // revokes B and rotates. Deep revocation effects are core-tested;
            // here we assert the FFI orchestration returns OK.
            let server = start_server();
            let dir_a = TempVaultDir::new();
            let dir_b = TempVaultDir::new();
            let a = synced_vault_a(&dir_a, &server.url, b"a-master-pw");
            let (vault_b, b_hex) = pair_b_onto_a(a, &dir_b, b"b-master-pw");
            let b_hex = CString::new(b_hex).unwrap();

            // A revokes B, rotates its key, and syncs — all in one call.
            let url = CString::new(server.url.clone()).unwrap();
            let rc = rvault_device_revoke(a, b_hex.as_ptr(), true, url.as_ptr());
            assert_eq!(rc, RVAULT_OK, "revoke+rotate+sync must succeed");

            rvault_free(vault_b);
            rvault_free(a);
        }
    }

    /// A revoke-only call (`rotate = false`) with a non-null server URL must
    /// complete cleanly and drive the follow-up sync (the code path that used
    /// to be wrongly nested inside `if rotate`). End-to-end effect asserted
    /// here: after A revokes B, A's own re-verified device list no longer
    /// contains B — i.e. the revoke reached the server and A re-derives its
    /// trusted set without B. (The exact-successor tombstone distribution is
    /// core-tested; this guards the FFI orchestration and the revoke-only
    /// return contract.)
    #[test]
    fn device_revoke_only_with_server_url_removes_b_from_the_verified_list() {
        unsafe {
            let server = start_server();
            let dir_a = TempVaultDir::new();
            let dir_b = TempVaultDir::new();
            let a = synced_vault_a(&dir_a, &server.url, b"a-master-pw");
            let (vault_b, b_hex) = pair_b_onto_a(a, &dir_b, b"b-master-pw");

            // Sanity: before revocation A can verify B as an authorized device.
            let mut list_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_device_list(a, &mut list_out), RVAULT_OK);
            let before: Value = serde_json::from_str(&take_string(list_out)).unwrap();
            assert!(
                before
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["pubkey_hex"] == b_hex),
                "B should be listed before revocation"
            );

            // Revoke B with rotate = FALSE but a non-null server URL: the sync
            // must still run and push the tombstone.
            let b_hex_c = CString::new(b_hex.clone()).unwrap();
            let url = CString::new(server.url.clone()).unwrap();
            let rc = rvault_device_revoke(a, b_hex_c.as_ptr(), false, url.as_ptr());
            assert_eq!(rc, RVAULT_OK, "revoke-only with a server URL must succeed");

            // A re-verifies its device set (fetches the now-updated server
            // state): B must be gone. This only holds if the revoke actually
            // reached the server — i.e. the sync ran despite rotate = false.
            let mut list_out2: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_device_list(a, &mut list_out2), RVAULT_OK);
            let after: Value = serde_json::from_str(&take_string(list_out2)).unwrap();
            assert!(
                !after
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["pubkey_hex"] == b_hex),
                "B must be gone from A's device list after a revoke-only sync"
            );

            rvault_free(vault_b);
            rvault_free(a);
        }
    }

    #[test]
    fn device_revoke_with_bad_hex_is_an_error() {
        unsafe {
            let server = start_server();
            let dir = TempVaultDir::new();
            let handle = synced_vault_a(&dir, &server.url, b"master pw");

            let bad = CString::new("not-hex").unwrap();
            let rc = rvault_device_revoke(handle, bad.as_ptr(), false, ptr::null());
            assert_eq!(rc, RVAULT_ERR_STORAGE, "malformed hex must be an error");

            rvault_free(handle);
        }
    }

    #[test]
    fn key_rotate_succeeds_on_a_local_vault() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"master pw";
            let mut handle: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
                RVAULT_OK
            );
            let login =
                CString::new(r#"{"title":"GitHub","username":"u","password":"p"}"#).unwrap();
            let mut id_out: *mut c_char = ptr::null_mut();
            assert_eq!(
                rvault_add_login(handle, login.as_ptr(), &mut id_out),
                RVAULT_OK
            );
            let id = take_string(id_out);

            assert_eq!(rvault_key_rotate(handle), RVAULT_OK, "rotate rc");

            // Item still opens under the rotated key.
            let id_c = CString::new(id).unwrap();
            let mut get_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_get(handle, id_c.as_ptr(), &mut get_out), RVAULT_OK);
            let got: Value = serde_json::from_str(&take_string(get_out)).unwrap();
            assert_eq!(got["password"], "p");

            rvault_free(handle);
        }
    }

    #[test]
    fn pair_finish_with_null_state_is_a_null_arg_error() {
        unsafe {
            let dir = TempVaultDir::new();
            let path = dir.vault_path();
            let pw = b"pw";
            let mut vault: *mut RvaultVault = ptr::null_mut();
            let mut note: *mut c_char = ptr::null_mut();
            let rc = rvault_pair_finish(
                path.as_ptr(),
                pw.as_ptr(),
                pw.len(),
                ptr::null_mut(),
                &mut vault,
                &mut note,
            );
            assert_eq!(rc, RVAULT_ERR_NULL_ARG);
            assert!(vault.is_null());
        }
    }

    /// Create a vault with one login (master password > 12 chars) and return
    /// its handle. Used by the export tests.
    unsafe fn vault_with_login(dir: &TempVaultDir, pw: &[u8]) -> *mut RvaultVault {
        let path = dir.vault_path();
        let mut handle: *mut RvaultVault = ptr::null_mut();
        assert_eq!(
            rvault_create(path.as_ptr(), pw.as_ptr(), pw.len(), &mut handle),
            RVAULT_OK
        );
        let login = CString::new(
            r#"{"title":"GitHub","username":"octocat","password":"item-secret-value","notes":"note-body-abc"}"#,
        )
        .unwrap();
        let mut id_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            rvault_add_login(handle, login.as_ptr(), &mut id_out),
            RVAULT_OK
        );
        let _ = take_string(id_out);
        handle
    }

    unsafe fn export_path_c(dir: &TempVaultDir) -> CString {
        CString::new(dir.0.path().join("export.kdbx").to_str().unwrap()).unwrap()
    }

    #[test]
    fn export_kdbx_with_wrong_current_password_writes_nothing() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            let out = export_path_c(&dir);
            let wrong = b"wrong-password-123";
            let kdbx_pw = b"escrow-passphrase-1";
            let rc = rvault_export_kdbx(
                handle,
                wrong.as_ptr(),
                wrong.len(),
                out.as_ptr(),
                kdbx_pw.as_ptr(),
                kdbx_pw.len(),
                false,
            );
            assert_eq!(rc, RVAULT_ERR_BAD_PASSWORD);
            assert!(!dir.0.path().join("export.kdbx").exists());
            rvault_free(handle);
        }
    }

    #[test]
    fn export_kdbx_with_weak_passphrase_writes_nothing() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            let out = export_path_c(&dir);
            for weak in [&b""[..], &b"short"[..]] {
                let rc = rvault_export_kdbx(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    out.as_ptr(),
                    weak.as_ptr(),
                    weak.len(),
                    false,
                );
                assert_eq!(rc, RVAULT_ERR_WEAK_PASSWORD);
            }
            assert!(!dir.0.path().join("export.kdbx").exists());
            rvault_free(handle);
        }
    }

    #[test]
    fn export_kdbx_null_args_and_existing_without_force() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            let out = export_path_c(&dir);
            let kdbx_pw = b"escrow-passphrase-1";

            // null handle
            assert_eq!(
                rvault_export_kdbx(
                    ptr::null_mut(),
                    pw.as_ptr(),
                    pw.len(),
                    out.as_ptr(),
                    kdbx_pw.as_ptr(),
                    kdbx_pw.len(),
                    false,
                ),
                RVAULT_ERR_NULL_ARG
            );
            // null path
            assert_eq!(
                rvault_export_kdbx(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    ptr::null(),
                    kdbx_pw.as_ptr(),
                    kdbx_pw.len(),
                    false,
                ),
                RVAULT_ERR_NULL_ARG
            );
            // null current password
            assert_eq!(
                rvault_export_kdbx(
                    handle,
                    ptr::null(),
                    0,
                    out.as_ptr(),
                    kdbx_pw.as_ptr(),
                    kdbx_pw.len(),
                    false,
                ),
                RVAULT_ERR_NULL_ARG
            );

            // First export succeeds; a second without force refuses and leaves
            // the file untouched; force overwrites.
            assert_eq!(
                rvault_export_kdbx(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    out.as_ptr(),
                    kdbx_pw.as_ptr(),
                    kdbx_pw.len(),
                    false,
                ),
                RVAULT_OK
            );
            let before = std::fs::read(dir.0.path().join("export.kdbx")).unwrap();
            assert_eq!(
                rvault_export_kdbx(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    out.as_ptr(),
                    kdbx_pw.as_ptr(),
                    kdbx_pw.len(),
                    false,
                ),
                RVAULT_ERR_EXPORT
            );
            assert_eq!(
                std::fs::read(dir.0.path().join("export.kdbx")).unwrap(),
                before
            );
            assert_eq!(
                rvault_export_kdbx(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    out.as_ptr(),
                    kdbx_pw.as_ptr(),
                    kdbx_pw.len(),
                    true,
                ),
                RVAULT_OK
            );
            rvault_free(handle);
        }
    }

    #[test]
    fn export_kdbx_roundtrips_through_parse_kdbx() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            let out = export_path_c(&dir);
            let kdbx_pw = b"escrow-passphrase-1";
            assert_eq!(
                rvault_export_kdbx(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    out.as_ptr(),
                    kdbx_pw.as_ptr(),
                    kdbx_pw.len(),
                    false,
                ),
                RVAULT_OK
            );
            // The exported file is a real KDBX the importer reads back, with
            // the same login and no trace of any secret in the last-error slot.
            let out_str = CStr::from_ptr(out.as_ptr()).to_str().unwrap();
            let outcome =
                rvault_import::parse_kdbx(std::path::Path::new(out_str), "escrow-passphrase-1")
                    .expect("export must parse");
            assert_eq!(outcome.logins.len(), 1);
            assert_eq!(outcome.logins[0].title, "GitHub");
            assert_eq!(outcome.logins[0].password, "item-secret-value");

            let err = CStr::from_ptr(rvault_last_error()).to_string_lossy();
            assert!(
                !err.contains("item-secret-value"),
                "last error leaked: {err}"
            );
            assert!(!err.contains("master-pw-12345"), "last error leaked: {err}");
            rvault_free(handle);
        }
    }

    #[test]
    fn change_password_rejects_wrong_current_with_no_side_effects() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            let wrong = b"wrong-pw-12345";
            let new = b"new-pw-123456";
            assert_eq!(
                rvault_change_password(
                    handle,
                    wrong.as_ptr(),
                    wrong.len(),
                    new.as_ptr(),
                    new.len(),
                    true,
                ),
                RVAULT_ERR_BAD_PASSWORD
            );
            // Meta unchanged: the old password still opens a fresh handle.
            let path = dir.vault_path();
            let mut reopened: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open(path.as_ptr(), pw.as_ptr(), pw.len(), &mut reopened),
                RVAULT_OK
            );
            rvault_free(reopened);
            rvault_free(handle);
        }
    }

    #[test]
    fn change_password_rejects_weak_new_with_no_side_effects() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            for weak in [&b""[..], &b"short"[..], &b"master-pw-12345"[..]] {
                assert_eq!(
                    rvault_change_password(
                        handle,
                        pw.as_ptr(),
                        pw.len(),
                        weak.as_ptr(),
                        weak.len(),
                        true,
                    ),
                    RVAULT_ERR_WEAK_PASSWORD
                );
            }
            let path = dir.vault_path();
            let mut reopened: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open(path.as_ptr(), pw.as_ptr(), pw.len(), &mut reopened),
                RVAULT_OK
            );
            rvault_free(reopened);
            rvault_free(handle);
        }
    }

    #[test]
    fn change_password_happy_path_and_null_args() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            let new = b"new-pw-123456";
            // Null args.
            assert_eq!(
                rvault_change_password(
                    ptr::null_mut(),
                    pw.as_ptr(),
                    pw.len(),
                    new.as_ptr(),
                    new.len(),
                    true,
                ),
                RVAULT_ERR_NULL_ARG
            );
            assert_eq!(
                rvault_change_password(handle, ptr::null(), 0, new.as_ptr(), new.len(), true),
                RVAULT_ERR_NULL_ARG
            );
            assert_eq!(
                rvault_change_password(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    new.as_ptr(),
                    new.len(),
                    true
                ),
                RVAULT_OK
            );
            rvault_free(handle);

            // Old dead, new works, item still readable.
            let path = dir.vault_path();
            let mut reopened: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open(path.as_ptr(), pw.as_ptr(), pw.len(), &mut reopened),
                RVAULT_ERR_BAD_PASSWORD
            );
            assert_eq!(
                rvault_open(path.as_ptr(), new.as_ptr(), new.len(), &mut reopened),
                RVAULT_OK
            );
            let mut list_out: *mut c_char = ptr::null_mut();
            assert_eq!(rvault_list(reopened, &mut list_out), RVAULT_OK);
            let listing = take_string(list_out);
            assert!(listing.contains("GitHub"));
            rvault_free(reopened);
        }
    }

    const BIO_SECRET: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
    const BIO_SECRET2: &[u8; 32] = b"fedcba9876543210fedcba9876543210";

    #[test]
    fn biometric_enable_open_round_trip_and_rotation_invalidation() {
        unsafe {
            let dir = TempVaultDir::new();
            let pw = b"master-pw-12345";
            let handle = vault_with_login(&dir, pw);
            // Null args.
            assert_eq!(
                rvault_enable_biometric(
                    ptr::null_mut(),
                    pw.as_ptr(),
                    pw.len(),
                    BIO_SECRET.as_ptr(),
                    32
                ),
                RVAULT_ERR_NULL_ARG
            );
            // Wrong current password: no wrap written (Thomas's must-fix).
            assert_eq!(
                rvault_enable_biometric(
                    handle,
                    b"wrong-pw-12345".as_ptr(),
                    14,
                    BIO_SECRET.as_ptr(),
                    32
                ),
                RVAULT_ERR_BAD_PASSWORD
            );
            // Wrong-length secret.
            assert_eq!(
                rvault_enable_biometric(handle, pw.as_ptr(), pw.len(), BIO_SECRET.as_ptr(), 31),
                RVAULT_ERR_CRYPTO
            );
            assert_eq!(
                rvault_enable_biometric(handle, pw.as_ptr(), pw.len(), BIO_SECRET.as_ptr(), 32),
                RVAULT_OK
            );

            let path = dir.vault_path();
            let mut bio: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open_biometric(path.as_ptr(), BIO_SECRET.as_ptr(), 32, &mut bio),
                RVAULT_OK
            );
            assert!(!bio.is_null());
            rvault_free(bio);

            // Wrong secret -> BAD_PASSWORD (same as a stale/absent wrap).
            assert_eq!(
                rvault_open_biometric(path.as_ptr(), BIO_SECRET2.as_ptr(), 32, &mut bio),
                RVAULT_ERR_BAD_PASSWORD
            );

            // Password change deletes the stale wrap: the old secret no longer
            // opens; a fresh enable with a fresh secret works (the caller's
            // replace obligation, Victoria's rule).
            let new = b"new-pw-123456";
            assert_eq!(
                rvault_change_password(
                    handle,
                    pw.as_ptr(),
                    pw.len(),
                    new.as_ptr(),
                    new.len(),
                    true,
                ),
                RVAULT_OK
            );
            rvault_free(handle);
            assert_eq!(
                rvault_open_biometric(path.as_ptr(), BIO_SECRET.as_ptr(), 32, &mut bio),
                RVAULT_ERR_BAD_PASSWORD
            );
            let mut reopened: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open(path.as_ptr(), new.as_ptr(), new.len(), &mut reopened),
                RVAULT_OK
            );
            assert_eq!(
                rvault_enable_biometric(
                    reopened,
                    new.as_ptr(),
                    new.len(),
                    BIO_SECRET2.as_ptr(),
                    32
                ),
                RVAULT_OK
            );
            rvault_free(reopened);
            assert_eq!(
                rvault_open_biometric(path.as_ptr(), BIO_SECRET2.as_ptr(), 32, &mut bio),
                RVAULT_OK
            );
            rvault_free(bio);

            // Thomas's asymmetry: turning biometrics OFF requires NO master
            // password (removing an unlock path must always be possible), and
            // afterward the secret no longer opens.
            let mut bio2: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open_biometric(path.as_ptr(), BIO_SECRET2.as_ptr(), 32, &mut bio2),
                RVAULT_OK
            );
            assert_eq!(
                rvault_disable_biometric(ptr::null_mut()),
                RVAULT_ERR_NULL_ARG
            );
            assert_eq!(rvault_disable_biometric(bio2), RVAULT_OK);
            rvault_free(bio2);
            assert_eq!(
                rvault_open_biometric(path.as_ptr(), BIO_SECRET2.as_ptr(), 32, &mut bio),
                RVAULT_ERR_BAD_PASSWORD
            );
            // And all three add-access/read-secret ops reject an unlocked
            // handle with a wrong current password (Adam's pin).
            let mut unlocked: *mut RvaultVault = ptr::null_mut();
            assert_eq!(
                rvault_open(path.as_ptr(), new.as_ptr(), new.len(), &mut unlocked),
                RVAULT_OK
            );
            assert_eq!(
                rvault_change_password(
                    unlocked,
                    b"wrong-pw-12345".as_ptr(),
                    14,
                    b"third-pw-12345".as_ptr(),
                    15,
                    true,
                ),
                RVAULT_ERR_BAD_PASSWORD
            );
            assert_eq!(
                rvault_enable_biometric(
                    unlocked,
                    b"wrong-pw-12345".as_ptr(),
                    14,
                    BIO_SECRET.as_ptr(),
                    32,
                ),
                RVAULT_ERR_BAD_PASSWORD
            );
            let out_dir = TempVaultDir::new();
            let out2 = CString::new(out_dir.0.path().join("e.kdbx").to_str().unwrap()).unwrap();
            assert_eq!(
                rvault_export_kdbx(
                    unlocked,
                    b"wrong-pw-12345".as_ptr(),
                    14,
                    out2.as_ptr(),
                    b"escrow-pass-123".as_ptr(),
                    15,
                    false,
                ),
                RVAULT_ERR_BAD_PASSWORD
            );
            assert!(!out_dir.0.path().join("e.kdbx").exists());
            rvault_free(unlocked);
        }
    }
}
