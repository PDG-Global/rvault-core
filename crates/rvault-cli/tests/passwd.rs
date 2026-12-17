// SPDX-License-Identifier: AGPL-3.0-or-later
//! CLI integration tests for `rvault passwd` (spec §3.1/§5): typed new
//! password with confirmation, the shared core policy (min 12, reject
//! unchanged), the honest-limit printout, and end-to-end effect (old dead,
//! new works). The new-password prompts read `/dev/tty`, so these drive the
//! binary on a pty via the shared helper.

mod common;

use common::{run_on_pty, run_on_pty_as, rvault, MASTER_PW};
use std::path::Path;
use std::process::Command;

const NEW_PW: &str = "new-master-pw-1";

fn init_vault(dir: &Path) -> std::path::PathBuf {
    let vault = dir.join("vault.db");
    let status = rvault()
        .args(["--vault"])
        .arg(&vault)
        .arg("init")
        .status()
        .unwrap();
    assert!(status.success(), "init failed: {status}");
    vault
}

fn open_ok(vault: &Path, pw: &str) -> bool {
    let status = Command::new(env!("CARGO_BIN_EXE_rvault"))
        .env("RVAULT_PASSWORD", pw)
        .args(["--vault"])
        .arg(vault)
        .arg("list")
        .status()
        .unwrap();
    status.success()
}

fn passwd_args(vault: &Path) -> Vec<std::ffi::OsString> {
    vec!["--vault".into(), vault.into(), "passwd".into()]
}

#[test]
fn passwd_happy_path_prints_honest_lines_and_flips_the_password() {
    let dir = tempfile::tempdir().unwrap();
    let vault = init_vault(dir.path());

    let (ok, stdout, stderr) = run_on_pty(
        &passwd_args(&vault),
        &[
            ("New master password: ", NEW_PW),
            ("Confirm new master password: ", NEW_PW),
        ],
    );
    assert!(ok, "stdout: {stdout}\nstderr: {stderr}");

    // The honest-limit lines (spec §3.1 step 7), including the verbatim one.
    assert!(stdout.contains("Master password changed."));
    assert!(
        stdout.contains("local to this device"),
        "local-only line missing: {stdout}"
    );
    assert!(
        stdout.contains("Older backup copies of this vault file still open with the old password."),
        "verbatim backup line missing: {stdout}"
    );
    assert!(
        stdout.contains("If someone may know the old password, also run `rvault key rotate`"),
        "rotate advice missing: {stdout}"
    );
    assert!(
        stdout.contains("anything they copied before can't read new items"),
        "copied-data line missing: {stdout}"
    );
    // No biometric wrap existed on this vault: the "turned off" line must NOT
    // print (Victoria).
    assert!(
        !stdout.contains("Touch ID / Face ID"),
        "biometric line printed though no wrap existed: {stdout}"
    );

    // No secret printed (the new password is never echoed: rpassword
    // disables echo; assert anyway on both streams).
    let combined = format!("{stdout}{stderr}");
    assert!(
        !combined.contains(NEW_PW),
        "output leaked the new password: {combined}"
    );

    // End to end: old dead, new works.
    assert!(!open_ok(&vault, MASTER_PW), "old password must be dead");
    assert!(open_ok(&vault, NEW_PW), "new password must work");
}

#[test]
fn passwd_mismatched_confirmation_aborts_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let vault = init_vault(dir.path());

    let (ok, _, stderr) = run_on_pty(
        &passwd_args(&vault),
        &[
            ("New master password: ", NEW_PW),
            ("Confirm new master password: ", "different-pw-12"),
        ],
    );
    assert!(!ok, "mismatched confirmation must abort");
    assert!(
        stderr.contains("do not match"),
        "mismatch reason expected: {stderr}"
    );
    assert!(open_ok(&vault, MASTER_PW), "old password must still work");
    assert!(!open_ok(&vault, NEW_PW));
}

#[test]
fn passwd_weak_or_unchanged_new_password_is_rejected_before_any_write() {
    let dir = tempfile::tempdir().unwrap();
    let vault = init_vault(dir.path());

    for weak in ["short", ""] {
        let (ok, _, _) = run_on_pty(
            &passwd_args(&vault),
            &[
                ("New master password: ", weak),
                ("Confirm new master password: ", weak),
            ],
        );
        assert!(!ok, "weak new password {weak:?} must be rejected");
        assert!(open_ok(&vault, MASTER_PW), "old password must still work");
    }
    // Unchanged: a vault whose current password passes the length floor,
    // resubmitted as the new one, must be rejected by the unchanged rule
    // (MASTER_PW above is 6 chars, so it exits via the length check).
    let dir2 = tempfile::tempdir().unwrap();
    let vault2 = dir2.path().join("vault.db");
    let status = Command::new(env!("CARGO_BIN_EXE_rvault"))
        .env("RVAULT_PASSWORD", "unchanged-pw-12")
        .args(["--vault"])
        .arg(&vault2)
        .arg("init")
        .status()
        .unwrap();
    assert!(status.success());
    let (ok, _, _) = run_on_pty_as(
        &passwd_args(&vault2),
        &[
            ("New master password: ", "unchanged-pw-12"),
            ("Confirm new master password: ", "unchanged-pw-12"),
        ],
        "unchanged-pw-12",
    );
    assert!(!ok, "unchanged password must be rejected");
    assert!(open_ok(&vault2, "unchanged-pw-12"));
}
