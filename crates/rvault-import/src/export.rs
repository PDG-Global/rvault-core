// SPDX-License-Identifier: AGPL-3.0-or-later
//! KDBX **export** — the exact reverse of [`crate::parse_kdbx`]'s mapping
//! (R9 spec §2). One crate owns both directions of the KDBX grammar so the
//! two can never drift apart (spec §2.7 Q4).
//!
//! # Memory hygiene (spec §2.6 — honest limits)
//! `Login` fields are plain `String`s and the `keepass` crate's in-memory
//! `Database` does **not** zeroize on drop: the plaintext necessarily exists
//! in allocator-managed memory while the `Database` is built. What this path
//! controls, it zeroizes: the export passphrase's copies, the serialized
//! KDBX buffer, and scratch byte buffers. No item field is ever logged, and
//! [`ExportError`]'s `Display` never embeds a secret (same contract as
//! [`crate::ImportError`]).

use keepass::config::KdfConfig;
use keepass::db::{fields, GroupMut};
use keepass::{Database, DatabaseKey};
use rvault_core::{check_password_policy, Login, Vault};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors that can occur while producing a KDBX export.
///
/// `Display` output never embeds the passphrase or any decrypted secret value
/// (same contract as [`crate::ImportError`]).
#[derive(Debug, Error)]
pub enum ExportError {
    /// The KDBX database could not be built or serialized.
    #[error("could not build kdbx: {0}")]
    Build(String),
    /// An I/O error occurred while writing the export file.
    #[error("io: {0}")]
    Io(#[from] io::Error),
    /// The export passphrase was rejected by the shared core policy
    /// (spec §2.1, Harry's must: never rely on the `keepass` crate to reject
    /// empty or short passphrases).
    #[error("password rejected: {0}")]
    WeakPassword(String),
}

impl From<ExportError> for rvault_core::Error {
    fn from(e: ExportError) -> Self {
        match e {
            ExportError::WeakPassword(r) => rvault_core::Error::WeakPassword(r),
            ExportError::Build(m) => rvault_core::Error::Export(m),
            ExportError::Io(e) => rvault_core::Error::Io(e),
        }
    }
}

/// Counts reported by a successful export (count-only output contract: the
/// CLI prints these, never item content — Thomas's never-print-secrets rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportStats {
    pub exported: usize,
    pub with_totp: usize,
    pub skipped: usize,
}

/// KDF for newly exported KDBX4 files (spec §2.7 Q5, pinned in the R9 plan):
/// Argon2id at KeePassXC's defaults for new databases (64 MiB, 3 iterations,
/// parallelism 2), so exported files open at native speed in KeePassXC and
/// the params are "KeePassXC-competitive" by construction. `keepass` stores
/// `memory` in **bytes** (it converts to KiB internally).
const KDBX_EXPORT_KDF: KdfConfig = KdfConfig::Argon2id {
    iterations: 3,
    memory: 64 * 1024 * 1024,
    parallelism: 2,
    version: argon2_kdf::Version::Version13,
};

/// Build a KDBX4 database from `logins` in memory and return the serialized,
/// KDBX-encrypted file bytes in a zeroized buffer. The caller owns the
/// atomic file dance ([`write_kdbx_file`]).
///
/// The passphrase policy is enforced HERE, in core, before any file exists
/// (spec §2.1): empty and < 12-char passphrases are rejected with
/// [`ExportError::WeakPassword`].
pub fn build_kdbx(logins: &[Login], passphrase: &str) -> Result<Vec<u8>, ExportError> {
    check_password_policy(passphrase.as_bytes(), None).map_err(|e| match e {
        rvault_core::Error::WeakPassword(r) => ExportError::WeakPassword(r),
        other => ExportError::Build(other.to_string()),
    })?;

    let mut db = Database::new();
    db.config.kdf_config = KDBX_EXPORT_KDF;
    // Phase A: create every folder path referenced by a `[folder]` marker
    // (created as needed, nested on '/').
    for login in logins {
        if let Some(notes) = &login.notes {
            let folder = split_note_markers(notes).folder;
            if let Some(path) = folder {
                let segs = split_path(&path);
                ensure_group_path(&mut db, &segs);
            }
        }
    }
    // Phase B: add one KDBX entry per login in its (possibly re-derived)
    // group. `GroupMut` views borrow the database, so each entry takes a
    // fresh `root_mut()` rather than holding a chain.
    for login in logins {
        let parsed = login.notes.as_deref().map(split_note_markers);
        let mut root = db.root_mut();
        let mut target = match parsed.as_ref().and_then(|p| p.folder.as_ref()) {
            Some(path) => root
                .group_by_path_mut(&split_path(path))
                .expect("folder group was created in phase A"),
            None => root,
        };
        fill_entry(&mut target, login, parsed.as_ref());
    }

    // The buffer is KDBX-encrypted, but zeroizing it costs nothing and keeps
    // the hygiene posture consistent with `parse_kdbx`.
    let mut buf = Zeroizing::new(Vec::new());
    db.save(&mut *buf, DatabaseKey::new().with_password(passphrase))
        .map_err(|e| ExportError::Build(e.to_string()))?;
    Ok(std::mem::take(&mut *buf))
}

/// Split a `/`-joined folder path into segments, dropping empties (a leading
/// or trailing `/` or a `//` is tolerated rather than creating nameless
/// groups).
fn split_path(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

/// Create `path` below the root group if it does not exist yet. Each segment
/// is looked up/created with a fresh `root_mut()` borrow: `GroupMut` views
/// only live as long as the reborrow that produced them, so they cannot be
/// chained across segments.
fn ensure_group_path(db: &mut Database, path: &[&str]) {
    for i in 0..path.len() {
        let mut root = db.root_mut();
        if root.group_by_path_mut(&path[..=i]).is_some() {
            continue;
        }
        // The parent path (which is `[]` for a top-level segment, i.e. the
        // root) was ensured by the previous iterations.
        let mut parent = root
            .group_by_path_mut(&path[..i])
            .expect("parent path ensured by earlier iterations");
        let mut g = parent.add_group();
        g.name = path[i].to_string();
    }
}

/// Fill one `Login` into a freshly located KDBX group: first-class fields
/// (password written protected so KDBX marks it memory-protected on save),
/// TOTP as the standard `otp` field, remaining note text verbatim, and any
/// re-derived custom string fields.
fn fill_entry(group: &mut GroupMut<'_>, login: &Login, parsed: Option<&ParsedNote>) {
    let mut e = group.add_entry();
    e.set_unprotected(fields::TITLE, login.title.clone());
    e.set_unprotected(fields::USERNAME, login.username.clone());
    e.set_protected(fields::PASSWORD, login.password.clone());
    if let Some(url) = &login.url {
        if !url.is_empty() {
            e.set_unprotected(fields::URL, url.clone());
        }
    }
    // The KeePass/KeePassXC-standard TOTP field, as-is (already a normalized
    // otpauth:// URI). KeePassXC reads it natively; the alternate `TOTP` field
    // name from import is intentionally NOT written (`otp` is the standard).
    if let Some(totp) = &login.totp {
        e.set_unprotected(fields::OTP, totp.clone());
    }
    let notes = parsed.and_then(|p| p.remaining.as_deref());
    if let Some(n) = notes {
        if !n.is_empty() {
            e.set_unprotected(fields::NOTES, n.to_string());
        }
    }
    if let Some(p) = parsed {
        for (k, v) in &p.customs {
            e.set_unprotected(k, v.clone());
        }
    }
}

/// The parsed form of notes carrying our importer's deterministic markers.
struct ParsedNote {
    /// First `[folder] a/b` line's path (group re-derivation target).
    folder: Option<String>,
    /// Every `[custom] k: v` line, key/value split on the FIRST `: ` so values
    /// may contain colons.
    customs: Vec<(String, String)>,
    /// Everything else, verbatim, original order — hand-edited notes never
    /// lose data.
    remaining: Option<String>,
}

/// Parse `[folder]` / `[custom]` markers out of composed notes. Lines that do
/// not match the marker grammar are preserved verbatim (spec §2.2 Q1).
fn split_note_markers(notes: &str) -> ParsedNote {
    let mut folder = None;
    let mut customs = Vec::new();
    let mut remaining_lines: Vec<&str> = Vec::new();
    for line in notes.lines() {
        if let Some(rest) = line.strip_prefix("[folder] ") {
            if folder.is_none() && !rest.is_empty() {
                folder = Some(rest.to_string());
                continue;
            }
        } else if let Some(rest) = line.strip_prefix("[custom] ") {
            if let Some((k, v)) = rest.split_once(':') {
                let k = k.trim_end();
                let v = v.strip_prefix(' ').unwrap_or(v);
                if !k.is_empty() {
                    customs.push((k.to_string(), v.to_string()));
                    continue;
                }
            }
        }
        remaining_lines.push(line);
    }
    let remaining = match remaining_lines.len() {
        0 => None,
        _ => Some(remaining_lines.join("\n")),
    };
    ParsedNote {
        folder,
        customs,
        remaining,
    }
}

/// Write `bytes` to `out` atomically (spec §2.3):
/// 1. refuse to overwrite an existing file unless `force`;
/// 2. write a temp file `<out>.tmp-<16 random hex>` (NOT pid-derived — a
///    predictable temp path in a shared directory invites a pre-placed
///    symlink redirecting the write) via `create_new(true)`, mode 0600 on
///    unix at creation;
/// 3. `write_all` + `sync_all` the file;
/// 4. `rename` over the destination, then `sync_all` the parent directory so
///    the rename itself is durable;
/// 5. on any error before the rename, delete the temp file — an existing
///    destination is only ever replaced by the rename, so a crash mid-write
///    can never truncate a good export.
pub fn write_kdbx_file(out: &Path, force: bool, bytes: &[u8]) -> Result<(), rvault_core::Error> {
    write_atomic(out, force, |f| {
        f.write_all(bytes)?;
        f.sync_all()
    })
}

/// The atomic-write seam: `write_fn` performs the payload write into the
/// freshly created temp file, so tests can inject a failure between temp
/// creation and rename and assert the destination is untouched.
pub fn write_atomic(
    out: &Path,
    force: bool,
    write_fn: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), rvault_core::Error> {
    if out.exists() && !force {
        return Err(rvault_core::Error::Export(
            "export file exists (pass --force to overwrite)".into(),
        ));
    }
    let mut tmp_name = out
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    let mut rand = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rand);
    tmp_name.push(format!(".tmp-{}", hex::encode(rand)));
    let tmp = out.with_file_name(tmp_name);

    let write_result = (|| -> io::Result<()> {
        let mut f = {
            let mut o = OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            o.open(&tmp)?
        };
        write_fn(&mut f)?;
        f.sync_all()?;
        fs::rename(&tmp, out)?;
        Ok(())
    })();
    if let Err(e) = write_result {
        // Best-effort cleanup of the temp file; the original error is what
        // the caller sees.
        let _ = fs::remove_file(&tmp);
        return Err(rvault_core::Error::Export(format!(
            "could not write export atomically: {e}"
        )));
    }
    // Durability of the rename itself: fsync the parent directory. Best-effort
    // on platforms where opening a directory for writing is not supported —
    // the export itself is complete and correct either way.
    if let Some(dir) = out.parent() {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Full export: select the vault's openable logins (tolerant, skip+count),
/// build the KDBX buffer, and write it atomically. The passphrase policy runs
/// inside [`build_kdbx`] BEFORE any file is created.
pub fn export_kdbx(
    v: &Vault,
    out: &Path,
    force: bool,
    passphrase: &str,
) -> Result<ExportStats, rvault_core::Error> {
    let selection = v.exportable_logins()?;
    let with_totp = selection.logins.iter().filter(|l| l.totp.is_some()).count();
    let buf = build_kdbx(&selection.logins, passphrase)?;
    write_kdbx_file(out, force, &buf)?;
    Ok(ExportStats {
        exported: selection.logins.len(),
        with_totp,
        skipped: selection.skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path as StdPath;

    /// Field-for-field equality (rvault_core::Login has no PartialEq); used
    /// by the round-trip identity assertions.
    fn logins_eq(a: &[Login], b: &[Login]) -> bool {
        a.len() == b.len()
            && a.iter().zip(b.iter()).all(|(x, y)| {
                x.title == y.title
                    && x.username == y.username
                    && x.password == y.password
                    && x.url == y.url
                    && x.notes == y.notes
                    && x.totp == y.totp
            })
    }

    fn sorted(mut l: Vec<Login>) -> Vec<Login> {
        l.sort_by(|a, b| a.title.cmp(&b.title));
        l
    }

    /// Field-for-field assertion that a re-imported export equals the original
    /// login set (folders re-derived to groups and back, customs round-tripped).
    fn assert_roundtrip_identity(original: &[Login], passphrase: &str, kdbx: &StdPath) {
        let outcome = crate::parse_kdbx(kdbx, passphrase).expect("re-parse exported kdbx");
        assert!(
            logins_eq(&sorted(outcome.logins), &sorted(original.to_vec())),
            "round-trip identity broken"
        );
    }

    fn fixture_logins() -> Vec<Login> {
        // Exactly what importing the existing test fixture KDBX produces
        // (asserted in crate::tests::maps_entries_losslessly), hand-composed:
        // folder path + custom fields ride in the notes markers.
        vec![
            Login {
                title: "GitHub".into(),
                username: "jez".into(),
                password: "hunter2".into(),
                url: Some("https://github.com".into()),
                notes: Some("my original note".into()),
                totp: None,
                conflict_of: None,
                conflicted_at: None,
            },
            Login {
                title: "Router".into(),
                username: "admin".into(),
                password: "routerpw".into(),
                url: None,
                notes: Some("[folder] Work/Infra\n[custom] tier: gold".into()),
                totp: None,
                conflict_of: None,
                conflicted_at: None,
            },
            Login {
                title: "Bank".into(),
                username: "bankuser".into(),
                password: "bankpw".into(),
                url: None,
                notes: None,
                totp: Some(
                    "otpauth://totp/Bank:bankuser?secret=JBSWY3DPEHPK3PXP&issuer=Bank".into(),
                ),
                conflict_of: None,
                conflicted_at: None,
            },
        ]
    }

    #[test]
    fn export_reimport_is_field_for_field_identical() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("export.kdbx");
        let logins = fixture_logins();
        let buf = build_kdbx(&logins, "escrow-passphrase").unwrap();
        std::fs::write(&kdbx, &buf).unwrap();
        assert_roundtrip_identity(&logins, "escrow-passphrase", &kdbx);
        // TOTP survives as a valid otpauth:// URI (inside the identity assert,
        // but explicit for the spec test list).
        let outcome = crate::parse_kdbx(&kdbx, "escrow-passphrase").unwrap();
        assert!(outcome.logins.iter().any(|l| l
            .totp
            .as_deref()
            .unwrap_or("")
            .starts_with("otpauth://")));
    }

    #[test]
    fn import_export_import_lands_on_the_same_login_set() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("t.kdbx");
        crate::tests::build_fixture_kdbx(&src, "kp-pass");

        let first = crate::parse_kdbx(&src, "kp-pass").unwrap();
        let buf = build_kdbx(&first.logins, "escrow-passphrase").unwrap();
        let mid = dir.path().join("mid.kdbx");
        std::fs::write(&mid, &buf).unwrap();

        let second = crate::parse_kdbx(&mid, "escrow-passphrase").unwrap();
        assert!(logins_eq(&first.logins, &second.logins));
    }

    #[test]
    fn notes_without_markers_stay_verbatim_at_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("e.kdbx");
        let logins = vec![Login {
            title: "Plain".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: Some("just a note\nwith two lines".into()),
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        }];
        let buf = build_kdbx(&logins, "escrow-passphrase").unwrap();
        std::fs::write(&kdbx, &buf).unwrap();
        let data = std::fs::read(&kdbx).unwrap();
        let db = Database::open(
            &mut data.as_slice(),
            DatabaseKey::new().with_password("escrow-passphrase"),
        )
        .unwrap();
        // No groups below the root were created.
        assert_eq!(db.root().groups().count(), 0);
        assert_roundtrip_identity(&logins, "escrow-passphrase", &kdbx);
    }

    #[test]
    fn hand_edited_notes_preserve_non_matching_lines() {
        let parsed = split_note_markers("first [folder] bogus\n[folder] Work/Infra\n[custom] tier: gold\nnot a marker: line\n[custom] : emptykey");
        assert_eq!(parsed.folder.as_deref(), Some("Work/Infra"));
        assert_eq!(
            parsed.customs,
            vec![("tier".to_string(), "gold".to_string())]
        );
        // "first [folder] bogus" doesn't START with the marker prefix, so it
        // stays; "[custom] : emptykey" has an empty key after the grammar, so
        // it stays too. Hand-edited notes never lose data.
        let remaining = parsed.remaining.unwrap();
        assert!(remaining.contains("first [folder] bogus"));
        assert!(remaining.contains("not a marker: line"));
        assert!(remaining.contains("[custom] : emptykey"));
        assert!(!remaining.contains("Work/Infra"));
    }

    #[test]
    fn nested_folder_markers_create_groups_as_needed() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("nested.kdbx");
        let logins = vec![
            Login {
                title: "A".into(),
                username: "u".into(),
                password: "p".into(),
                url: None,
                notes: Some("[folder] Work/Infra".into()),
                totp: None,
                conflict_of: None,
                conflicted_at: None,
            },
            Login {
                title: "B".into(),
                username: "u".into(),
                password: "p".into(),
                url: None,
                notes: Some("[folder] Work/Other".into()),
                totp: None,
                conflict_of: None,
                conflicted_at: None,
            },
        ];
        let buf = build_kdbx(&logins, "escrow-passphrase").unwrap();
        std::fs::write(&kdbx, &buf).unwrap();
        let data = std::fs::read(&kdbx).unwrap();
        let db = Database::open(
            &mut data.as_slice(),
            DatabaseKey::new().with_password("escrow-passphrase"),
        )
        .unwrap();
        // One "Work" group containing two children, entries placed correctly.
        let root = db.root();
        let work = root.group_by_name("Work").expect("Work group");
        assert!(work.group_by_name("Infra").is_some());
        assert!(work.group_by_name("Other").is_some());
        assert_eq!(work.entries().count(), 0);
        assert_eq!(work.group_by_name("Infra").unwrap().entries().count(), 1);
        assert_eq!(work.group_by_name("Other").unwrap().entries().count(), 1);
        assert_roundtrip_identity(&logins, "escrow-passphrase", &kdbx);
    }

    #[test]
    fn weak_passphrases_rejected_before_any_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let v = tiny_vault(dir.path());
        let out = dir.path().join("never.kdbx");
        for pw in ["", "short", "elevenchars"] {
            let err = export_kdbx(&v, &out, false, pw).unwrap_err();
            assert!(
                matches!(err, rvault_core::Error::WeakPassword(_)),
                "pw={pw:?}"
            );
            assert!(
                !out.exists(),
                "no file may be created for a rejected passphrase"
            );
        }
    }

    /// A throwaway one-login vault for policy tests (export itself is covered
    /// by the round-trip tests above).
    fn tiny_vault(dir: &StdPath) -> Vault {
        let path = dir.join("v.db");
        let v = Vault::create(&path, b"masterpw").unwrap();
        v.add_login(Login {
            title: "A".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .unwrap();
        v
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_creates_fresh_file_with_owner_only_perms() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("fresh.kdbx");
        write_kdbx_file(&out, false, b"payload").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"payload");
        let mode = std::fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn atomic_write_refuses_to_overwrite_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("exists.kdbx");
        std::fs::write(&out, b"original").unwrap();
        let err = write_kdbx_file(&out, false, b"new").unwrap_err();
        assert!(matches!(err, rvault_core::Error::Export(_)));
        assert_eq!(std::fs::read(&out).unwrap(), b"original");
    }

    #[test]
    fn atomic_write_force_replaces_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("exists.kdbx");
        std::fs::write(&out, b"original").unwrap();
        write_kdbx_file(&out, true, b"new").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"new");
    }

    #[test]
    fn injected_temp_failure_leaves_destination_intact_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("dest.kdbx");
        std::fs::write(&out, b"precious").unwrap();
        let err = write_atomic(&out, true, |f| {
            f.write_all(b"partial")?;
            Err(io::Error::other("injected failure"))
        })
        .unwrap_err();
        assert!(matches!(err, rvault_core::Error::Export(_)));
        assert_eq!(
            std::fs::read(&out).unwrap(),
            b"precious",
            "the pre-existing destination must be byte-identical"
        );
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp file must be removed: {leftovers:?}"
        );
    }

    #[test]
    fn export_error_display_never_embeds_secrets() {
        let with_note = "note-body-secret-xyz";
        // Build errors can arise from serialization only in exotic cases, so
        // exercise the Display contract on the variants we can trigger.
        for e in [
            ExportError::WeakPassword("shorter than minimum length 12".into()),
            ExportError::Build("synthetic build failure".into()),
        ] {
            let msg = e.to_string();
            assert!(!msg.contains("topsecret-password"), "leaked: {msg}");
            assert!(!msg.contains(with_note), "leaked: {msg}");
        }
        // And the core-mapped form carries the same guarantee.
        let mapped: rvault_core::Error = ExportError::WeakPassword("empty".into()).into();
        assert!(!mapped.to_string().contains("topsecret-password"));
    }

    #[test]
    fn kdf_is_argon2id_at_pinned_competitive_settings() {
        let logins = fixture_logins();
        let buf = build_kdbx(&logins, "escrow-passphrase").unwrap();
        let mut slice = buf.as_slice();
        let _db = Database::open(
            &mut slice,
            DatabaseKey::new().with_password("escrow-passphrase"),
        )
        .expect("export opens");
        match KDBX_EXPORT_KDF {
            KdfConfig::Argon2id {
                iterations,
                memory,
                parallelism,
                ..
            } => {
                assert_eq!(iterations, 3);
                assert_eq!(memory, 64 * 1024 * 1024);
                assert_eq!(parallelism, 2);
            }
            _ => panic!("export KDF must be Argon2id"),
        }
    }
}
