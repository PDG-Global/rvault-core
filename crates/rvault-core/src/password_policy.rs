// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one password/passphrase policy, shared by the master-password change
//! and the KDBX export (R9 spec §3.4, Harry's must): a single core code path
//! and a single core error ([`Error::WeakPassword`]) so the CLI, the FFI, and
//! every future caller get the identical check for free.
//!
//! Reason strings are deliberately non-secret (see the crate's `Error`
//! contract): they name the rule that was violated, never anything about the
//! candidate.

use crate::{Error, Result};

/// Minimum accepted length for a master password or export passphrase
/// (spec §3.4, settled Q7 — no entropy meter, just a floor).
pub const MIN_PASSWORD_LEN: usize = 12;

/// Check `candidate` against the shared policy. `unchanged_check` is `Some(old)`
/// for a password CHANGE, where submitting the current password unchanged is
/// rejected (it defeats the raised-params purpose, spec §3.4); it is `None`
/// for the export passphrase, which has no "old" value.
pub fn check_password_policy(candidate: &[u8], unchanged_check: Option<&[u8]>) -> Result<()> {
    if candidate.is_empty() {
        return Err(Error::WeakPassword("empty".into()));
    }
    if candidate.len() < MIN_PASSWORD_LEN {
        return Err(Error::WeakPassword(format!(
            "shorter than minimum length {MIN_PASSWORD_LEN}"
        )));
    }
    if let Some(old) = unchanged_check {
        if candidate == old {
            return Err(Error::WeakPassword(
                "unchanged from the current password".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_rejected() {
        assert!(matches!(
            check_password_policy(b"", None),
            Err(Error::WeakPassword(r)) if r == "empty"
        ));
    }

    #[test]
    fn shorter_than_minimum_is_rejected() {
        let eleven = vec![b'x'; MIN_PASSWORD_LEN - 1];
        assert!(matches!(
            check_password_policy(&eleven, None),
            Err(Error::WeakPassword(r)) if r.starts_with("shorter than minimum length")
        ));
    }

    #[test]
    fn exactly_minimum_is_accepted() {
        let twelve = vec![b'x'; MIN_PASSWORD_LEN];
        assert!(check_password_policy(&twelve, None).is_ok());
    }

    #[test]
    fn unchanged_is_rejected_only_for_change() {
        let pw = b"correct horse battery";
        assert!(matches!(
            check_password_policy(pw, Some(pw)),
            Err(Error::WeakPassword(r)) if r == "unchanged from the current password"
        ));
        // Export mode (no old value) has no unchanged rule.
        assert!(check_password_policy(pw, None).is_ok());
    }

    #[test]
    fn error_display_never_embeds_the_candidate() {
        let candidate = "hunter2-secret-candidate";
        for result in [
            check_password_policy(candidate.as_bytes(), Some(candidate.as_bytes())),
            check_password_policy(b"short", None),
            check_password_policy(b"", None),
        ] {
            let msg = result.unwrap_err().to_string();
            assert!(
                !msg.contains(candidate),
                "policy error leaked the candidate: {msg}"
            );
        }
    }
}
