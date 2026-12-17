// SPDX-License-Identifier: AGPL-3.0-or-later
//! FFI error codes, a thread-local last-error message, and the mapping from
//! `rvault_core::Error` to a stable integer code.
//!
//! Every code is a small negative integer (`RVAULT_OK` is 0) so a C caller can
//! test `rc != RVAULT_OK`. The `Display` text of a core error is non-secret
//! (verified in the core spec) and is stashed in a thread-local so the caller
//! can retrieve it via `rvault_last_error()` until the next FFI call on that
//! thread.

use rvault_core::Error;
use std::cell::RefCell;
use std::ffi::{c_char, CString};

pub const RVAULT_OK: i32 = 0;
pub const RVAULT_ERR_NULL_ARG: i32 = -1;
pub const RVAULT_ERR_UTF8: i32 = -2;
pub const RVAULT_ERR_PANIC: i32 = -3;
pub const RVAULT_ERR_BAD_PASSWORD: i32 = -4;
pub const RVAULT_ERR_NOT_FOUND: i32 = -5;
pub const RVAULT_ERR_UNKNOWN_KEY: i32 = -6;
pub const RVAULT_ERR_STORAGE: i32 = -7;
pub const RVAULT_ERR_CRYPTO: i32 = -8;
pub const RVAULT_ERR_SERDE: i32 = -9;
pub const RVAULT_ERR_IO: i32 = -10;
pub const RVAULT_ERR_SYNC: i32 = -11;
pub const RVAULT_ERR_EXPORT: i32 = -12;
pub const RVAULT_ERR_WEAK_PASSWORD: i32 = -13;
/// The item is a sealed delete marker — the screen says "already deleted".
pub const RVAULT_ERR_DELETED: i32 = -16;
/// The server rate-limited the request; the next sync retries.
pub const RVAULT_ERR_RATE_LIMITED: i32 = -17;
/// Not a failure: the other device hasn't posted the awaited pairbox slot
/// yet (B's join / match confirmation). The app re-polls on a timer.
pub const RVAULT_ERR_PAIRING_WAITING: i32 = -18;
/// The pairing ceremony aborted with a real failure (commitment
/// mismatch, malformed slot, crossed transcript) — not transient.
pub const RVAULT_ERR_PAIRING: i32 = -19;
/// The pairing code was BURNED (a Don't match, a commitment mismatch, or
/// a cancel on either side) — the ceremony is dead; start a new invite
/// (R6 review — typed, never string-matched).
pub const RVAULT_ERR_PAIRING_BURNED: i32 = -20;
/// A conflicting write arrived for this pairing code — the clearest sign
/// of interception; abort and start a new invite (R6 review).
pub const RVAULT_ERR_PAIRING_CONFLICT: i32 = -21;
/// Only an admin device may pair new devices into this vault (R1
/// post-genesis; R6 review — typed, never string-matched).
pub const RVAULT_ERR_NOT_ADMIN: i32 = -22;
/// Another writer changed the vault after this handle loaded it; the caller
/// must reopen. Distinct from `RVAULT_ERR_STORAGE` so apps don't match text.
pub const RVAULT_ERR_VAULT_CHANGED: i32 = -14;
/// The control blob failed integrity (R5): sync/pairing/rotation refused;
/// the app shows the plain-words integrity screen and leads to Export.
pub const RVAULT_ERR_CONTROL_TAMPERED: i32 = -15;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

/// Record a redacted, non-secret message as this thread's last error.
pub fn set_last_error_str(s: &str) {
    // `CString::new` fails only on an interior NUL; replace any with a space so
    // this never silently drops the message.
    let c = CString::new(s.replace('\0', " ")).unwrap_or_default();
    LAST_ERROR.with(|e| *e.borrow_mut() = c);
}

/// Record a core error's (non-secret) `Display` string as the last error.
pub fn set_last_error(e: &Error) {
    set_last_error_str(&e.to_string());
}

/// Borrowed pointer to this thread's last-error C string. Valid until the next
/// FFI call on this thread mutates the thread-local. Never null (defaults to an
/// empty string).
pub fn last_error_ptr() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// Map a core error to its stable FFI code. Exhaustive on purpose: if
/// `rvault_core::Error` gains a variant, this fails to compile until updated.
pub fn code_of(e: &Error) -> i32 {
    if rvault_core::store::is_vault_changed(e) {
        return RVAULT_ERR_VAULT_CHANGED;
    }
    match e {
        Error::Crypto(_) => RVAULT_ERR_CRYPTO,
        Error::BadPassword => RVAULT_ERR_BAD_PASSWORD,
        Error::NotFound(_) => RVAULT_ERR_NOT_FOUND,
        Error::UnknownKey(_) => RVAULT_ERR_UNKNOWN_KEY,
        Error::Storage(_) => RVAULT_ERR_STORAGE,
        Error::Serde(_) => RVAULT_ERR_SERDE,
        Error::Io(_) => RVAULT_ERR_IO,
        Error::Sync(_) => RVAULT_ERR_SYNC,
        Error::Export(_) => RVAULT_ERR_EXPORT,
        Error::WeakPassword(_) => RVAULT_ERR_WEAK_PASSWORD,
        Error::ControlTampered => RVAULT_ERR_CONTROL_TAMPERED,
        Error::Deleted(_) => RVAULT_ERR_DELETED,
        Error::RateLimited => RVAULT_ERR_RATE_LIMITED,
        Error::PairingWaiting => RVAULT_ERR_PAIRING_WAITING,
        Error::Pairing(_) => RVAULT_ERR_PAIRING,
        Error::PairingBurned => RVAULT_ERR_PAIRING_BURNED,
        Error::PairingConflict => RVAULT_ERR_PAIRING_CONFLICT,
        Error::NotAdmin(_) => RVAULT_ERR_NOT_ADMIN,
    }
}

/// Record a core error as the last error and return its code. Convenience for
/// the `Err` arm of a boundary function.
pub fn fail(e: &Error) -> i32 {
    set_last_error(e);
    code_of(e)
}

#[cfg(test)]
mod code_tests {
    use super::*;

    /// R6 (Thomas's review): each failure KIND carries its own code — the
    /// app matches on codes, never on strings.
    #[test]
    fn the_r6_pairing_failure_kinds_have_distinct_codes() {
        assert_eq!(code_of(&Error::PairingWaiting), RVAULT_ERR_PAIRING_WAITING);
        assert_eq!(code_of(&Error::PairingBurned), RVAULT_ERR_PAIRING_BURNED);
        assert_eq!(
            code_of(&Error::PairingConflict),
            RVAULT_ERR_PAIRING_CONFLICT
        );
        assert_eq!(
            code_of(&Error::NotAdmin("pair new devices".into())),
            RVAULT_ERR_NOT_ADMIN
        );
        assert_eq!(code_of(&Error::Pairing("x".into())), RVAULT_ERR_PAIRING);
        // All five pairwise distinct.
        let codes = [
            RVAULT_ERR_PAIRING_WAITING,
            RVAULT_ERR_PAIRING,
            RVAULT_ERR_PAIRING_BURNED,
            RVAULT_ERR_PAIRING_CONFLICT,
            RVAULT_ERR_NOT_ADMIN,
        ];
        for i in 0..codes.len() {
            for j in (i + 1)..codes.len() {
                assert_ne!(codes[i], codes[j]);
            }
        }
    }
}

/// Format the detail message carried by a thrown `RvaultException` on the
/// Android/JNI frontend: `"<code>:<message>"` (e.g. `"-4:bad password"`). The
/// leading integer is the same stable FFI code the C ABI returns, so the two
/// frontends surface one identical, parseable error contract. Factored here
/// (rather than inside the android-gated `jni_api`) so it is ordinary host code
/// with a unit test — the JNI entry points themselves cannot run without a JVM.
pub fn jni_exception_message(code: i32, msg: &str) -> String {
    format!("{code}:{msg}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_changed_has_its_own_code() {
        let e = Error::Storage(rvault_core::store::VAULT_CHANGED_REOPEN.into());
        assert_eq!(code_of(&e), RVAULT_ERR_VAULT_CHANGED);
        // Any other storage error keeps the generic code.
        let other = Error::Storage("disk full".into());
        assert_eq!(code_of(&other), RVAULT_ERR_STORAGE);
    }

    #[test]
    fn jni_exception_message_prefixes_the_stable_code() {
        assert_eq!(
            jni_exception_message(RVAULT_ERR_BAD_PASSWORD, "bad password"),
            "-4:bad password"
        );
        assert_eq!(jni_exception_message(RVAULT_OK, ""), "0:");
        // A message with a colon stays intact after the single code prefix, so
        // a Kotlin `split(':', limit = 2)` recovers (code, message) exactly.
        assert_eq!(
            jni_exception_message(RVAULT_ERR_SYNC, "http://host:0 unreachable"),
            "-11:http://host:0 unreachable"
        );
    }

    #[test]
    fn every_error_code_is_distinct() {
        // Victoria: a code collision mapped "already deleted" onto the
        // tamper screen (RVAULT_ERR_DELETED briefly shared -15 with
        // RVAULT_ERR_CONTROL_TAMPERED). Pin distinctness for every code.
        let codes = [
            RVAULT_ERR_NULL_ARG,
            RVAULT_ERR_UTF8,
            RVAULT_ERR_PANIC,
            RVAULT_ERR_BAD_PASSWORD,
            RVAULT_ERR_NOT_FOUND,
            RVAULT_ERR_UNKNOWN_KEY,
            RVAULT_ERR_STORAGE,
            RVAULT_ERR_CRYPTO,
            RVAULT_ERR_SERDE,
            RVAULT_ERR_IO,
            RVAULT_ERR_SYNC,
            RVAULT_ERR_EXPORT,
            RVAULT_ERR_WEAK_PASSWORD,
            RVAULT_ERR_VAULT_CHANGED,
            RVAULT_ERR_CONTROL_TAMPERED,
            RVAULT_ERR_DELETED,
            RVAULT_ERR_RATE_LIMITED,
        ];
        let mut sorted = codes.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            codes.len(),
            "every RVAULT_ERR_* must be distinct"
        );
    }
}
