// SPDX-License-Identifier: AGPL-3.0-or-later
//! rvault-import: decrypt a KeePass `.kdbx` (Passbolt export format) entirely in
//! memory and map its entries to [`rvault_core::Login`]s, losslessly — and the
//! reverse direction, [`export`]: build a `.kdbx` (KDBX4) from a vault's logins
//! as a portable escrow file. One crate owns both directions of the KDBX
//! mapping (spec §2.7 Q4) so the field/notes grammar is defined and round-trip
//! tested in a single place.
//!
//! Folder structure and any non-standard custom string fields are preserved by
//! appending them to the login's notes (see [`compose_notes`]). TOTP secrets are
//! normalized to `otpauth://` URIs via [`rvault_core::totp::normalize_secret_or_uri`];
//! an entry whose TOTP field fails to normalize is still imported, just without a
//! `totp` value (import is resilient to a single bad OTP field) — the raw value is
//! never discarded, though: it is preserved verbatim as a `[custom] otp: <raw>`
//! line in that login's notes, and [`ImportOutcome::otp_parse_failures`] counts
//! how many entries this happened to, so the caller can warn the user.

use keepass::db::{fields, GroupRef};
use keepass::{Database, DatabaseKey};
use rvault_core::{totp, Login};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

pub mod export;
pub use export::{build_kdbx, export_kdbx, write_kdbx_file, ExportError, ExportStats};

/// Errors that can occur while importing a KDBX file.
///
/// `Display` output never embeds the passphrase or any decrypted secret value.
#[derive(Debug, Error)]
pub enum ImportError {
    /// The database could not be opened. Covers both a wrong passphrase and a
    /// corrupt/unsupported file — there is no oracle to distinguish the two, and
    /// distinguishing them would only help an attacker.
    #[error("could not open kdbx (wrong passphrase or corrupt file): {0}")]
    Open(String),
    /// An I/O error occurred while reading the file from disk.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Standard KDBX field names that are surfaced as first-class `Login` fields (or
/// consumed as the TOTP field) and therefore must never be re-emitted as a
/// `[custom]` note line.
const STANDARD_FIELDS: [&str; 6] = [
    fields::TITLE,
    fields::USERNAME,
    fields::PASSWORD,
    fields::URL,
    fields::NOTES,
    fields::OTP,
];

/// KeePassXC (and some other exporters) additionally use the field name `TOTP`
/// (as opposed to the KDBX-standard lowercase `otp`) for the raw OTP value.
const TOTP_FIELD_ALT: &str = "TOTP";

/// The result of a successful [`parse_kdbx`] call.
#[derive(Debug)]
pub struct ImportOutcome {
    /// Every entry (recursively, across all groups), mapped to a [`Login`].
    pub logins: Vec<Login>,
    /// Count of entries whose `otp`/`TOTP` field was present but could not be
    /// normalized to an `otpauth://` URI. The raw value is not dropped in this
    /// case — it is preserved in that login's notes as a `[custom] otp: <raw>`
    /// line — but callers should surface this count so the user knows to check.
    pub otp_parse_failures: usize,
}

/// Open and decrypt a KDBX database in memory, then map every entry (recursively,
/// across all groups) to a [`Login`].
///
/// The database is decrypted entirely in memory; no plaintext is ever written to
/// disk. `passphrase` is borrowed as `&str` — the caller (rvault-cli) is
/// responsible for holding the owning `String` in `Zeroizing`.
pub fn parse_kdbx(path: &Path, passphrase: &str) -> Result<ImportOutcome, ImportError> {
    let mut file = File::open(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;

    let key = DatabaseKey::new().with_password(passphrase);
    let db =
        Database::open(&mut data.as_slice(), key).map_err(|e| ImportError::Open(e.to_string()))?;
    // `data` holds the still-encrypted file bytes; wipe it now that the database
    // has been parsed into `db`, out of an abundance of caution.
    data.fill(0);

    let mut logins = Vec::new();
    let mut otp_parse_failures = 0;
    walk_group(
        db.root(),
        String::new(),
        &mut logins,
        &mut otp_parse_failures,
    );
    Ok(ImportOutcome {
        logins,
        otp_parse_failures,
    })
}

/// Recursively walk a group's entries and subgroups, appending mapped [`Login`]s
/// to `out`. `folder_path` is the slash-joined chain of group names leading to
/// `group` (empty for the root group). `otp_parse_failures` is incremented for
/// every entry whose `otp`/`TOTP` field could not be normalized.
fn walk_group(
    group: GroupRef<'_>,
    folder_path: String,
    out: &mut Vec<Login>,
    otp_parse_failures: &mut usize,
) {
    for entry in group.entries() {
        let title = entry.get_title().unwrap_or("").to_string();
        let username = entry.get_username().unwrap_or("").to_string();
        let password = entry.get_password().unwrap_or("").to_string();
        let url = entry
            .get_url()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let original_note = entry.get(fields::NOTES);

        let mut customs: Vec<(String, String)> = entry
            .fields
            .keys()
            .filter(|k| !STANDARD_FIELDS.contains(&k.as_str()) && k.as_str() != TOTP_FIELD_ALT)
            .map(|k| (k.clone(), entry.get(k).unwrap_or("").to_string()))
            .collect();

        // An entry can (rarely) carry both an `otp` and a `TOTP` field. Only one
        // is used for `Login.totp` (below, `otp` wins); preserve the other
        // losslessly by appending it as a custom note line instead of dropping it.
        let raw_otp_primary = entry.get(fields::OTP);
        let raw_otp_alt = entry.get(TOTP_FIELD_ALT);
        if let (Some(_), Some(alt)) = (raw_otp_primary, raw_otp_alt) {
            customs.push((TOTP_FIELD_ALT.to_string(), alt.to_string()));
        }

        let raw_otp = raw_otp_primary.or(raw_otp_alt);
        let totp = match raw_otp {
            Some(raw) => match normalize_otp(raw, &title) {
                Ok(uri) => Some(uri),
                Err(_) => {
                    // Normalization failed: don't silently drop a 2FA seed. Preserve
                    // the raw value losslessly in notes and count the failure so the
                    // caller (rvault-cli) can warn the user to go look at it.
                    customs.push((fields::OTP.to_string(), raw.to_string()));
                    *otp_parse_failures += 1;
                    None
                }
            },
            None => None,
        };

        // Deterministic ordering: HashMap iteration order is unspecified.
        customs.sort_by(|a, b| a.0.cmp(&b.0));

        let notes = compose_notes(original_note, &folder_path, &customs);

        out.push(Login {
            title,
            username,
            password,
            url,
            notes,
            totp,
            conflict_of: None,
            conflicted_at: None,
        });
    }

    for sub in group.groups() {
        let new_path = if folder_path.is_empty() {
            sub.name.clone()
        } else {
            format!("{folder_path}/{}", sub.name)
        };
        walk_group(sub, new_path, out, otp_parse_failures);
    }
}

/// Normalize a raw KDBX OTP field value to an `otpauth://` URI, handling the
/// shapes seen in the wild:
///   - a full `otpauth://...` URI (passed straight to `normalize_secret_or_uri`,
///     which validates and passes it through);
///   - the KeePassXC TOTP settings form `key=SECRET&step=30&size=6...` (the
///     secret is extracted from the `key=` component);
///   - a bare base32 secret.
///
/// Bare/extracted secrets are uppercased before normalization, matching
/// `normalize_secret_or_uri`'s strict-uppercase-base32 requirement.
fn normalize_otp(raw: &str, label: &str) -> rvault_core::Result<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("otpauth://") {
        return totp::normalize_secret_or_uri(trimmed, label);
    }
    let secret: Zeroizing<String> = match extract_keepassxc_secret(trimmed) {
        Some(s) => Zeroizing::new(s.to_uppercase()),
        None => Zeroizing::new(trimmed.to_uppercase()),
    };
    totp::normalize_secret_or_uri(&secret, label)
}

/// Extract the `key=` component of a KeePassXC TOTP settings string such as
/// `key=JBSWY3DPEHPK3PXP&step=30&size=6`. Returns `None` if no `key=` segment is
/// present (e.g. the input is a bare base32 secret or a full otpauth URI).
fn extract_keepassxc_secret(raw: &str) -> Option<&str> {
    raw.split('&').find_map(|part| part.strip_prefix("key="))
}

/// Append the folder path and any non-standard custom fields to the entry's
/// original note, losslessly. The original note (if any) is preserved verbatim
/// on top; nothing is ever dropped.
fn compose_notes(
    original: Option<&str>,
    folder_path: &str,
    customs: &[(String, String)],
) -> Option<String> {
    let mut out = String::new();
    if let Some(o) = original {
        if !o.is_empty() {
            out.push_str(o);
            out.push('\n');
        }
    }
    if !folder_path.is_empty() {
        out.push_str(&format!("[folder] {folder_path}\n"));
    }
    for (k, v) in customs {
        out.push_str(&format!("[custom] {k}: {v}\n"));
    }
    let out = out.trim_end().to_string();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::fields as kfields;
    use std::path::Path as StdPath;

    /// Build a small KDBX4 fixture at `path`, encrypted with `passphrase`, using
    /// the `keepass` crate's own write support (feature `save_kdbx4`, now a
    /// PRODUCTION feature of this crate — the shipped library carries the
    /// KDBX writer in `export`, so one crate owns both directions of the
    /// mapping; see that module's docs).
    /// Entries:
    ///   - "GitHub" at the root: title/username/password/url/notes.
    ///   - "Router" under group "Work/Infra": has a custom field `tier=gold`, no
    ///     original note (exercises folder-path-only notes composition).
    ///   - "Bank" at the root: carries an `otp` field as a full otpauth:// URI.
    pub(crate) fn build_fixture_kdbx(path: &StdPath, passphrase: &str) {
        let mut db = Database::new();
        {
            let mut root = db.root_mut();

            {
                let mut e = root.add_entry();
                e.set_unprotected(kfields::TITLE, "GitHub");
                e.set_unprotected(kfields::USERNAME, "jez");
                e.set_protected(kfields::PASSWORD, "hunter2");
                e.set_unprotected(kfields::URL, "https://github.com");
                e.set_unprotected(kfields::NOTES, "my original note");
            }

            {
                let mut work = root.add_group();
                work.name = "Work".to_string();
                let mut infra = work.add_group();
                infra.name = "Infra".to_string();
                let mut e = infra.add_entry();
                e.set_unprotected(kfields::TITLE, "Router");
                e.set_unprotected(kfields::USERNAME, "admin");
                e.set_protected(kfields::PASSWORD, "routerpw");
                e.set_unprotected("tier", "gold");
            }

            {
                let mut e = root.add_entry();
                e.set_unprotected(kfields::TITLE, "Bank");
                e.set_unprotected(kfields::USERNAME, "bankuser");
                e.set_protected(kfields::PASSWORD, "bankpw");
                e.set_unprotected(
                    kfields::OTP,
                    "otpauth://totp/Bank:bankuser?secret=JBSWY3DPEHPK3PXP&issuer=Bank",
                );
            }
        }

        let mut buf = Vec::new();
        db.save(&mut buf, DatabaseKey::new().with_password(passphrase))
            .expect("failed to save fixture kdbx");
        std::fs::write(path, &buf).expect("failed to write fixture kdbx to disk");
    }

    #[test]
    fn maps_entries_losslessly() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("t.kdbx");
        build_fixture_kdbx(&kdbx, "kp-pass");

        let outcome = parse_kdbx(&kdbx, "kp-pass").unwrap();
        let logins = outcome.logins;
        assert_eq!(logins.len(), 3);
        assert_eq!(outcome.otp_parse_failures, 0);

        let gh = logins.iter().find(|l| l.title == "GitHub").unwrap();
        assert_eq!(gh.username, "jez");
        assert_eq!(gh.password, "hunter2");
        assert_eq!(gh.url.as_deref(), Some("https://github.com"));
        assert_eq!(gh.notes.as_deref(), Some("my original note"));
        assert!(gh.totp.is_none());

        // folder path + custom field appended to notes losslessly
        let infra = logins.iter().find(|l| l.title == "Router").unwrap();
        let notes = infra.notes.clone().unwrap();
        assert!(notes.contains("[folder] Work/Infra"));
        assert!(notes.contains("[custom] tier: gold"));

        // TOTP normalized to an otpauth uri
        let otp = logins.iter().find(|l| l.title == "Bank").unwrap();
        assert!(otp.totp.as_deref().unwrap().starts_with("otpauth://"));
    }

    #[test]
    fn wrong_passphrase_errors_not_panics() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("t.kdbx");
        build_fixture_kdbx(&kdbx, "kp-pass");
        // Always `ImportError::Open` — no oracle distinguishing wrong-passphrase
        // from corrupt-file (see `corrupt_file_errors_not_panics`).
        assert!(matches!(
            parse_kdbx(&kdbx, "WRONG"),
            Err(ImportError::Open(_))
        ));
    }

    #[test]
    fn corrupt_file_errors_not_panics() {
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("bogus.kdbx");
        std::fs::write(&bogus, b"not a kdbx file at all").unwrap();
        assert!(matches!(
            parse_kdbx(&bogus, "whatever"),
            Err(ImportError::Open(_))
        ));
    }

    #[test]
    fn bare_base32_secret_and_keepassxc_settings_form_normalize() {
        // bare secret, lowercase (should be uppercased before validation)
        assert!(normalize_otp("jbswy3dpehpk3pxp", "label")
            .unwrap()
            .starts_with("otpauth://"));
        // KeePassXC settings form
        assert!(
            normalize_otp("key=jbswy3dpehpk3pxp&step=30&size=6", "label")
                .unwrap()
                .starts_with("otpauth://")
        );
        // garbage should fail to normalize but not panic
        assert!(normalize_otp("not-a-valid-secret!!", "label").is_err());
    }

    #[test]
    fn bad_totp_does_not_fail_whole_import() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("t2.kdbx");
        let passphrase = "kp-pass2";

        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(kfields::TITLE, "BrokenOtp");
            e.set_unprotected(kfields::USERNAME, "u");
            e.set_protected(kfields::PASSWORD, "p");
            e.set_unprotected(kfields::OTP, "totally-not-a-valid-otp-value!!");
        }
        let mut buf = Vec::new();
        db.save(&mut buf, DatabaseKey::new().with_password(passphrase))
            .unwrap();
        std::fs::write(&kdbx, &buf).unwrap();

        let outcome = parse_kdbx(&kdbx, passphrase).unwrap();
        assert_eq!(outcome.logins.len(), 1);
        assert_eq!(outcome.logins[0].title, "BrokenOtp");
        assert!(outcome.logins[0].totp.is_none());
        assert_eq!(outcome.otp_parse_failures, 1);
        let notes = outcome.logins[0].notes.clone().unwrap();
        assert!(notes.contains("[custom] otp: totally-not-a-valid-otp-value!!"));
    }

    /// The exact scenario from the "Important — silent 2FA loss" fix: an entry's
    /// primary `otp` field is present but unparseable. The raw value must not be
    /// dropped — it must survive in notes — and the failure must be counted so
    /// the CLI can warn the user instead of silently importing a login with no
    /// TOTP and no trace that one was ever there.
    #[test]
    fn unparseable_primary_otp_preserved_in_notes_and_counted() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("t4.kdbx");
        let passphrase = "kp-pass4";
        let raw_value = "this-is-not-base32-or-a-uri!!!";

        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(kfields::TITLE, "UnparseableOtp");
            e.set_unprotected(kfields::USERNAME, "u");
            e.set_protected(kfields::PASSWORD, "p");
            e.set_unprotected(kfields::OTP, raw_value);
        }
        let mut buf = Vec::new();
        db.save(&mut buf, DatabaseKey::new().with_password(passphrase))
            .unwrap();
        std::fs::write(&kdbx, &buf).unwrap();

        let outcome = parse_kdbx(&kdbx, passphrase).unwrap();
        assert_eq!(outcome.otp_parse_failures, 1);
        assert_eq!(outcome.logins.len(), 1);
        let login = &outcome.logins[0];
        assert!(login.totp.is_none());
        let notes = login.notes.clone().unwrap();
        assert!(notes.contains(&format!("[custom] otp: {raw_value}")));
    }

    #[test]
    fn second_otp_field_survives_in_notes_when_both_present() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("t3.kdbx");
        let passphrase = "kp-pass3";

        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(kfields::TITLE, "DualOtp");
            e.set_unprotected(kfields::USERNAME, "u");
            e.set_protected(kfields::PASSWORD, "p");
            // Both a standard `otp` field and a `TOTP` field present on the same
            // entry — `otp` wins for Login.totp, `TOTP` must not be dropped.
            e.set_unprotected(
                kfields::OTP,
                "otpauth://totp/DualOtp:u?secret=JBSWY3DPEHPK3PXP&issuer=DualOtp",
            );
            e.set_unprotected("TOTP", "some-other-secret-value");
        }
        let mut buf = Vec::new();
        db.save(&mut buf, DatabaseKey::new().with_password(passphrase))
            .unwrap();
        std::fs::write(&kdbx, &buf).unwrap();

        let outcome = parse_kdbx(&kdbx, passphrase).unwrap();
        assert_eq!(outcome.logins.len(), 1);
        assert_eq!(outcome.otp_parse_failures, 0);
        let login = &outcome.logins[0];
        // `otp` field used for the normalized TOTP.
        assert!(login.totp.as_deref().unwrap().starts_with("otpauth://"));
        // `TOTP` field preserved losslessly in notes instead of being dropped.
        let notes = login.notes.clone().unwrap();
        assert!(notes.contains("[custom] TOTP: some-other-secret-value"));
    }
}
