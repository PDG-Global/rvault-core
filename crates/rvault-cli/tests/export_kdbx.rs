// SPDX-License-Identifier: AGPL-3.0-or-later
//! CLI integration tests for `rvault export kdbx` (R9 spec §2.1): typed
//! double passphrase, count-only output (never a title, username, or item
//! content — Thomas's never-print-secrets rule), overwrite refusal unless
//! `--force`, core-side passphrase policy, and a round trip back through
//! `rvault_import::parse_kdbx`.

mod common;

use common::{run_on_pty, rvault, MASTER_PW};
use std::path::Path;

const EXPORT_PW: &str = "escrow-pass-123";
const ITEM_TITLE: &str = "ExportTarget";
const ITEM_USER: &str = "target-user";
const ITEM_PASSWORD: &str = "item-secret-value-1";

fn init_vault_with_login(dir: &Path) -> std::path::PathBuf {
    let vault = dir.join("vault.db");
    let status = rvault()
        .args(["--vault"])
        .arg(&vault)
        .arg("init")
        .status()
        .unwrap();
    assert!(status.success(), "init failed: {status}");
    let status = rvault()
        .args(["--vault"])
        .arg(&vault)
        .args([
            "add",
            "login",
            "--title",
            ITEM_TITLE,
            "--username",
            ITEM_USER,
            "--password-value",
            ITEM_PASSWORD,
            "--totp",
            "JBSWY3DPEHPK3PXP",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "add login failed: {status}");
    vault
}

fn export_args(vault: &Path, out: &Path, force: bool) -> Vec<std::ffi::OsString> {
    let mut v: Vec<std::ffi::OsString> = vec![
        "--vault".into(),
        vault.into(),
        "export".into(),
        "kdbx".into(),
        "--out".into(),
        out.into(),
    ];
    if force {
        v.push("--force".into());
    }
    v
}

fn run_export(vault: &Path, out: &Path, force: bool, passphrase: &str) -> (bool, String, String) {
    run_export_prompted(vault, out, force, passphrase, passphrase)
}

fn run_export_prompted(
    vault: &Path,
    out: &Path,
    force: bool,
    passphrase: &str,
    confirmation: &str,
) -> (bool, String, String) {
    run_on_pty(
        &export_args(vault, out, force),
        &[
            ("Export passphrase: ", passphrase),
            ("Confirm export passphrase: ", confirmation),
        ],
    )
}

#[test]
fn export_kdbx_happy_path_count_only_and_no_secrets_in_output() {
    let dir = tempfile::tempdir().unwrap();
    let vault = init_vault_with_login(dir.path());
    let out = dir.path().join("export.kdbx");

    let (ok, stdout, stderr) = run_export(&vault, &out, false, EXPORT_PW);
    assert!(ok, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("Exported 1 logins (1 with TOTP)"),
        "count-only output expected: {stdout}"
    );
    assert!(stdout.contains(&out.display().to_string()));

    // Never-print-secrets scan: neither stream may contain anything from
    // inside an item (titles are sensitive in this product), nor the master
    // or export passwords.
    let combined = format!("{stdout}{stderr}");
    for secret in [ITEM_TITLE, ITEM_USER, ITEM_PASSWORD, MASTER_PW, EXPORT_PW] {
        assert!(
            !combined.contains(secret),
            "output leaked {secret:?}: {combined}"
        );
    }

    // The file is a real KDBX that re-imports with the same content.
    let parsed = rvault_import::parse_kdbx(&out, EXPORT_PW).expect("export must parse");
    assert_eq!(parsed.logins.len(), 1);
    assert_eq!(parsed.logins[0].title, ITEM_TITLE);
    assert_eq!(parsed.logins[0].username, ITEM_USER);
    assert_eq!(parsed.logins[0].password, ITEM_PASSWORD);
    assert!(parsed.logins[0]
        .totp
        .as_deref()
        .unwrap()
        .starts_with("otpauth://"));
}

#[test]
fn export_kdbx_refuses_to_overwrite_without_force_and_force_replaces() {
    let dir = tempfile::tempdir().unwrap();
    let vault = init_vault_with_login(dir.path());
    let out = dir.path().join("export.kdbx");

    let (ok, _, _) = run_export(&vault, &out, false, EXPORT_PW);
    assert!(ok);
    let before = std::fs::read(&out).unwrap();

    let (ok, _, stderr) = run_export(&vault, &out, false, EXPORT_PW);
    assert!(!ok, "second export without --force must fail");
    assert!(
        stderr.contains("export file exists"),
        "refusal reason expected: {stderr}"
    );
    assert_eq!(
        std::fs::read(&out).unwrap(),
        before,
        "existing file untouched"
    );

    let (ok, _, _) = run_export(&vault, &out, true, EXPORT_PW);
    assert!(ok, "--force must overwrite");
}

#[test]
fn export_kdbx_rejects_weak_passphrase_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let vault = init_vault_with_login(dir.path());
    let out = dir.path().join("export.kdbx");

    for weak in ["short", ""] {
        let (ok, _, _) = run_export(&vault, &out, false, weak);
        assert!(!ok, "weak passphrase {weak:?} must be rejected");
        assert!(!out.exists(), "no file may be created for {weak:?}");
    }
}

#[test]
fn export_kdbx_mismatched_confirmation_aborts_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let vault = init_vault_with_login(dir.path());
    let out = dir.path().join("export.kdbx");

    let (ok, _, _) = run_export_prompted(&vault, &out, false, EXPORT_PW, "different-pass-1");
    assert!(!ok, "mismatched confirmation must abort");
    assert!(
        !out.exists(),
        "nothing may be written when the confirmation does not match"
    );
}
