// SPDX-License-Identifier: AGPL-3.0-or-later
use keepass::db::fields as kfields;
use keepass::{Database, DatabaseKey};
use rusqlite::OptionalExtension;
use std::process::Command;
use std::sync::Arc;

fn rvault() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rvault"));
    c.env("RVAULT_PASSWORD", "testpw");
    c
}

/// An in-process `rvault-server`, bound to an ephemeral loopback port and
/// served on a background multi-thread Tokio runtime, so the `rvault sync`
/// CLI subprocess under test has a real (localhost) server to talk to.
/// Mirrors `rvault-core`'s own `sync` module test harness.
struct TestServer {
    _dir: tempfile::TempDir,
    url: String,
    _rt: tokio::runtime::Runtime,
}

fn start_server() -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("server.db");
    let store = Arc::new(rvault_server::SqliteStore::open(&db_path).unwrap());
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

/// Builds a fresh vault database at `dst` that shares `src`'s wrapped vault
/// key, device identity, and sync capability — simulating "restore an
/// export of `src` onto a fresh device" for a same-device restore-and-pull
/// round trip. Mirrors `rvault-core::sync`'s own
/// `clone_vault_as_empty_restore` test helper; see that helper's docs for
/// why the `items` table and `sync_cursor` meta are deliberately *not*
/// copied.
fn clone_vault_as_empty_restore(src: &std::path::Path, dst: &std::path::Path) {
    let src_conn = rusqlite::Connection::open(src).unwrap();
    let dst_conn = rusqlite::Connection::open(dst).unwrap();
    dst_conn
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS items (
                id TEXT PRIMARY KEY, item_type TEXT NOT NULL, version INTEGER NOT NULL,
                nonce BLOB NOT NULL, ct BLOB NOT NULL);",
        )
        .unwrap();
    for key in [
        "wrapped_key",
        // KWK-model key material: without it, open migrates the legacy
        // wrapped_key into a FRESH KWK and the copied control blob's MAC
        // (derived from the original KWK) reads as tamper.
        "wrapped_kwk",
        "wrapped_keys",
        "device_identity",
        "sync_capability",
        // C2 Task 2: the founding-device trust anchor `pull_records` now
        // verifies every device-authorization chain against. A restore of
        // the same device must carry it over the same way it carries over
        // the device identity itself — see the identical fixture in
        // rvault-core's own `sync` test module for the full rationale.
        "sync_founder_pub",
        // R5: a missing control blob is tamper, so a backup restore must
        // carry the blob and its floor (MAC'd under the same KWK the
        // copied wrapped_key unwraps to) exactly like a real backup does.
        "control_blob_version",
        "control_blob",
        // …and the blob authenticates these, so the restore must carry
        // them or the blob reads as tamper (R5 field comparison).
        "current_key_id",
        "rotation_counter",
        "current_rotated_by",
        "sync_server_url",
    ] {
        let value: Option<Vec<u8>> = src_conn
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()
            .unwrap();
        if let Some(value) = value {
            dst_conn
                .execute(
                    "INSERT INTO meta(key,value) VALUES(?1,?2)",
                    rusqlite::params![key, value],
                )
                .unwrap();
        }
    }
}

/// Build a small KDBX4 fixture at `path`, encrypted with `passphrase`, using the
/// `keepass` crate's own write support (feature `save_kdbx4`, dev-only). Mirrors
/// the fixture built in `rvault-import`'s own unit tests. Entries:
///   - "GitHub" at the root: title/username/password/url/notes.
///   - "Router" under group "Work/Infra": has a custom field `tier=gold`.
///   - "Bank" at the root: carries an `otp` field as a full otpauth:// URI.
fn build_fixture_kdbx(path: &std::path::Path, passphrase: &str) {
    let mut db = Database::new();
    {
        let mut root = db.root_mut();

        {
            let mut e = root.add_entry();
            e.set_unprotected(kfields::TITLE, "GitHub");
            e.set_unprotected(kfields::USERNAME, "jez");
            e.set_protected(kfields::PASSWORD, "hunter2Import");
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
            e.set_protected(kfields::PASSWORD, "routerpwImport");
            e.set_unprotected("tier", "gold");
        }

        {
            let mut e = root.add_entry();
            e.set_unprotected(kfields::TITLE, "Bank");
            e.set_unprotected(kfields::USERNAME, "bankuser");
            e.set_protected(kfields::PASSWORD, "bankpwImport");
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

/// End-to-end: `rvault import keepass <file>` decrypts a KDBX fixture, imports
/// all entries into the (separately-encrypted) rvault vault, and the imported
/// data is reachable through the normal `list`/`get`/`totp` surface — while the
/// on-disk vault file itself never carries any of the imported cleartext
/// passwords (ciphertext-at-rest holds across the import path too, not just
/// the `add` path already covered by `vault_file_does_not_contain_cleartext_secrets`).
#[test]
fn import_keepass_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();
    let kdbx = dir.path().join("fixture.kdbx");
    build_fixture_kdbx(&kdbx, "kp-pass");

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());

    let import = rvault()
        .env("RVAULT_KDBX_PASSWORD", "kp-pass")
        .args(["--vault", dbs, "import", "keepass", kdbx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import_stdout = String::from_utf8_lossy(&import.stdout).into_owned();
    assert!(
        import_stdout.contains("Imported 3 logins"),
        "unexpected import output: {import_stdout:?}"
    );

    let list = rvault().args(["--vault", dbs, "list"]).output().unwrap();
    let list_stdout = String::from_utf8_lossy(&list.stdout).into_owned();
    for title in ["GitHub", "Router", "Bank"] {
        assert!(
            list_stdout.contains(title),
            "list output missing {title:?}: {list_stdout:?}"
        );
    }

    // Map title -> id from the `list` output (format: "{id}  {title}  ({username})").
    let id_for = |title: &str| -> String {
        list_stdout
            .lines()
            .find(|line| line.contains(title))
            .unwrap_or_else(|| panic!("no list line for {title:?}: {list_stdout:?}"))
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    };

    let router_id = id_for("Router");

    // Notes (which can carry secret-ish lossless-import material, e.g. a
    // secondary TOTP seed or a protected custom field) are masked by default,
    // matching the password's mask-by-default contract.
    let get_router_masked = rvault()
        .args(["--vault", dbs, "get", &router_id])
        .output()
        .unwrap();
    let get_router_masked_stdout = String::from_utf8_lossy(&get_router_masked.stdout).into_owned();
    assert!(
        !get_router_masked_stdout.contains("Work/Infra"),
        "default `get` output must not leak notes content: {get_router_masked_stdout:?}"
    );
    assert!(
        get_router_masked_stdout.contains("(hidden, use --show)"),
        "default `get` output must show the notes mask: {get_router_masked_stdout:?}"
    );

    let get_router = rvault()
        .args(["--vault", dbs, "get", &router_id, "--show"])
        .output()
        .unwrap();
    let get_router_stdout = String::from_utf8_lossy(&get_router.stdout).into_owned();
    assert!(
        get_router_stdout.contains("[folder] Work/Infra"),
        "folder entry `get --show` output missing folder note: {get_router_stdout:?}"
    );

    let bank_id = id_for("Bank");
    let totp = rvault()
        .args(["--vault", dbs, "totp", &bank_id])
        .output()
        .unwrap();
    let totp_code = String::from_utf8_lossy(&totp.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(totp_code.len(), 6);
    assert!(totp_code.chars().all(|c| c.is_ascii_digit()));

    // Ciphertext-at-rest: the raw vault .db bytes must contain none of the
    // imported cleartext passwords, even though they came in via `import`
    // rather than `add`.
    let raw = std::fs::read(&db).unwrap();
    let contains = |needle: &str| -> bool {
        let needle = needle.as_bytes();
        raw.windows(needle.len()).any(|window| window == needle)
    };
    for pw in ["hunter2Import", "routerpwImport", "bankpwImport"] {
        assert!(
            !contains(pw),
            "vault file must not contain imported cleartext password {pw:?}"
        );
    }
}

#[test]
fn init_add_list_get() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());
    let add = rvault()
        .args([
            "--vault",
            dbs,
            "add",
            "login",
            "--title",
            "GH",
            "--username",
            "jez",
            "--password-value",
            "pw",
        ])
        .output()
        .unwrap();
    assert!(add.status.success());
    let id = String::from_utf8(add.stdout).unwrap().trim().to_string();

    let list = rvault().args(["--vault", dbs, "list"]).output().unwrap();
    assert!(String::from_utf8_lossy(&list.stdout).contains("GH"));

    let get_masked = rvault()
        .args(["--vault", dbs, "get", &id])
        .output()
        .unwrap();
    let masked_stdout = String::from_utf8_lossy(&get_masked.stdout).into_owned();
    assert!(
        !masked_stdout.contains("pw"),
        "default `get` output must not leak the password: {masked_stdout:?}"
    );
    assert!(
        masked_stdout.contains("••••••••"),
        "default `get` output must show the mask: {masked_stdout:?}"
    );

    let get = rvault()
        .args(["--vault", dbs, "get", &id, "--show"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&get.stdout).contains("pw"));
}

#[test]
fn totp_add_and_generate() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();
    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());
    let add = rvault()
        .args([
            "--vault",
            dbs,
            "add",
            "login",
            "--title",
            "GH",
            "--username",
            "jez",
            "--password-value",
            "pw",
            "--totp",
            "JBSWY3DPEHPK3PXP",
        ])
        .output()
        .unwrap();
    assert!(add.status.success());
    let id = String::from_utf8(add.stdout).unwrap().trim().to_string();
    let code = rvault()
        .args(["--vault", dbs, "totp", &id])
        .output()
        .unwrap();
    let first = String::from_utf8_lossy(&code.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(first.len(), 6);
    assert!(first.chars().all(|c| c.is_ascii_digit()));
    let get = rvault()
        .args(["--vault", dbs, "get", &id])
        .output()
        .unwrap();
    let g = String::from_utf8_lossy(&get.stdout);
    assert!(g.contains("totp: configured"));
    assert!(!g.contains("JBSWY3DPEHPK3PXP"));
}

/// Some issuers emit lowercase base32 secrets; the CLI should accept them
/// (by uppercasing before validation) rather than rejecting valid secrets
/// purely because of case.
#[test]
fn totp_lowercase_secret_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();
    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());
    let add = rvault()
        .args([
            "--vault",
            dbs,
            "add",
            "login",
            "--title",
            "GH",
            "--username",
            "jez",
            "--password-value",
            "pw",
            "--totp",
            "jbswy3dpehpk3pxp",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let id = String::from_utf8(add.stdout).unwrap().trim().to_string();
    let code = rvault()
        .args(["--vault", dbs, "totp", &id])
        .output()
        .unwrap();
    let first = String::from_utf8_lossy(&code.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(first.len(), 6);
    assert!(first.chars().all(|c| c.is_ascii_digit()));
}

/// Zero-knowledge-at-rest: the vault database file on disk must never
/// contain the cleartext title, username, or password of an item — only
/// AEAD-sealed ciphertext (plus non-secret structural metadata like the
/// item id/uuid and the literal `login` type tag).
#[test]
fn vault_file_does_not_contain_cleartext_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());

    let title = "MySiteXYZ";
    let username = "alice_unique";
    let password = "ZZtopSecret123";

    let add = rvault()
        .args([
            "--vault",
            dbs,
            "add",
            "login",
            "--title",
            title,
            "--username",
            username,
            "--password-value",
            password,
        ])
        .output()
        .unwrap();
    assert!(add.status.success());

    let bytes = std::fs::read(&db).unwrap();

    let contains = |needle: &str| -> bool {
        let needle = needle.as_bytes();
        bytes.windows(needle.len()).any(|window| window == needle)
    };

    assert!(
        !contains(password),
        "vault file must not contain the cleartext password"
    );
    assert!(
        !contains(title),
        "vault file must not contain the cleartext title"
    );
    assert!(
        !contains(username),
        "vault file must not contain the cleartext username"
    );
}

/// End-to-end: `rvault sync --server <url>` pushes every locally-added
/// record to a real (in-process, localhost) `rvault-server`, and a repeat
/// sync with no local changes reports nothing to do in either direction.
/// No secret (capability, ciphertext) is ever printed by the command.
#[test]
fn sync_pushes_local_records_and_is_idempotent() {
    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());

    for (title, username) in [("GitHub", "jez"), ("Email", "jez2")] {
        let add = rvault()
            .args([
                "--vault",
                dbs,
                "add",
                "login",
                "--title",
                title,
                "--username",
                username,
                "--password-value",
                "hunter2",
            ])
            .output()
            .unwrap();
        assert!(
            add.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&add.stderr)
        );
    }

    let sync = rvault()
        .args(["--vault", dbs, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(
        sync.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let stdout = String::from_utf8_lossy(&sync.stdout).into_owned();
    assert!(
        stdout.contains("Pushed 2"),
        "unexpected sync output: {stdout:?}"
    );
    assert!(
        !stdout.contains("hunter2"),
        "sync output must never contain a vault secret: {stdout:?}"
    );

    // A repeat sync with nothing new locally, and nothing new remotely for
    // this device (the server already has exactly what was just pushed):
    // both counts must be zero.
    let sync2 = rvault()
        .args(["--vault", dbs, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(sync2.status.success());
    let stdout2 = String::from_utf8_lossy(&sync2.stdout).into_owned();
    assert!(
        stdout2.contains("Pushed 0, pulled 0"),
        "unexpected sync output: {stdout2:?}"
    );

    // The on-disk vault database must never contain the capability that
    // `Vault::sync` printed nothing about, nor the cleartext password.
    let raw = std::fs::read(&db).unwrap();
    let contains_bytes = |needle: &[u8]| raw.windows(needle.len()).any(|w| w == needle);
    assert!(!contains_bytes(b"hunter2"));
}

/// `rvault sync` with no `--server` flag falls back to the `RVAULT_SERVER`
/// environment variable.
#[test]
fn sync_falls_back_to_rvault_server_env() {
    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());
    let add = rvault()
        .args([
            "--vault",
            dbs,
            "add",
            "login",
            "--title",
            "GH",
            "--username",
            "jez",
            "--password-value",
            "pw",
        ])
        .output()
        .unwrap();
    assert!(add.status.success());

    let sync = rvault()
        .env("RVAULT_SERVER", &server.url)
        .args(["--vault", dbs, "sync"])
        .output()
        .unwrap();
    assert!(
        sync.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let stdout = String::from_utf8_lossy(&sync.stdout).into_owned();
    assert!(
        stdout.contains("Pushed 1"),
        "unexpected sync output: {stdout:?}"
    );
}

/// With neither `--server` nor `RVAULT_SERVER` set, a *second* sync reuses
/// the server URL persisted in vault meta from the first sync — the CLI
/// does not need to be told the server again on every invocation.
#[test]
fn second_sync_reuses_the_stored_server_url() {
    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());
    let add = rvault()
        .args([
            "--vault",
            dbs,
            "add",
            "login",
            "--title",
            "GH",
            "--username",
            "jez",
            "--password-value",
            "pw",
        ])
        .output()
        .unwrap();
    assert!(add.status.success());

    let first = rvault()
        .args(["--vault", dbs, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(first.status.success());

    let second = rvault()
        .env_remove("RVAULT_SERVER")
        .args(["--vault", dbs, "sync"])
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let stdout = String::from_utf8_lossy(&second.stdout).into_owned();
    assert!(
        stdout.contains("Pushed 0, pulled 0"),
        "unexpected sync output: {stdout:?}"
    );
}

/// `rvault sync` with neither `--server`, `RVAULT_SERVER`, nor a
/// previously-stored server URL fails with a clear error rather than
/// panicking or silently doing nothing.
#[test]
fn sync_without_any_server_url_fails_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());

    let sync = rvault()
        .env_remove("RVAULT_SERVER")
        .args(["--vault", dbs, "sync"])
        .output()
        .unwrap();
    assert!(!sync.status.success());
    let stderr = String::from_utf8_lossy(&sync.stderr).into_owned();
    assert!(
        stderr.contains("server"),
        "expected an error mentioning the missing server url: {stderr:?}"
    );
}

/// Full round trip: a vault restored from an export of a first vault
/// (same vault key, device identity, and sync capability — see
/// `clone_vault_as_empty_restore`'s docs) starts with zero local items,
/// and a `sync` on it pulls both records the first vault pushed —
/// decrypting them correctly on the way in.
#[test]
fn sync_restores_records_pushed_by_the_original_vault() {
    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.db");
    let path_b = dir.path().join("b.db");
    let a = path_a.to_str().unwrap();
    let b = path_b.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", a, "init"])
        .status()
        .unwrap()
        .success());
    for (title, username) in [("GitHub", "jez"), ("Email", "jez2")] {
        let add = rvault()
            .args([
                "--vault",
                a,
                "add",
                "login",
                "--title",
                title,
                "--username",
                username,
                "--password-value",
                "restorepw",
            ])
            .output()
            .unwrap();
        assert!(add.status.success());
    }
    let push = rvault()
        .args(["--vault", a, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(push.status.success());
    assert!(String::from_utf8_lossy(&push.stdout).contains("Pushed 2"));

    clone_vault_as_empty_restore(&path_a, &path_b);
    let list_before = rvault().args(["--vault", b, "list"]).output().unwrap();
    assert!(
        String::from_utf8_lossy(&list_before.stdout)
            .trim()
            .is_empty(),
        "a restored vault must start with zero local items"
    );

    let pull = rvault()
        .args(["--vault", b, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(
        pull.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pull.stderr)
    );
    let pull_stdout = String::from_utf8_lossy(&pull.stdout).into_owned();
    assert!(
        pull_stdout.contains("pulled 2"),
        "unexpected sync output: {pull_stdout:?}"
    );

    let list_after = rvault().args(["--vault", b, "list"]).output().unwrap();
    let list_stdout = String::from_utf8_lossy(&list_after.stdout).into_owned();
    assert!(list_stdout.contains("GitHub"));
    assert!(list_stdout.contains("Email"));

    let get_id = list_stdout
        .lines()
        .find(|l| l.contains("GitHub"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let get = rvault()
        .args(["--vault", b, "get", get_id, "--show"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&get.stdout).contains("restorepw"));
}

/// Drives the full two-way out-of-band `rvault pair` handshake between two
/// separate `rvault` invocations (device A at `a`, device B at `b`, which
/// must NOT already have a vault): A invites, B joins (capturing code2 +
/// B's SAS), A approves (auto-confirming the SAS via `--yes`, capturing
/// A's SAS), B finishes (auto-confirming via `--yes`). Asserts A's and B's
/// independently-displayed SAS match — the same security property
/// `rvault-core::pair`'s own test asserts, but here exercised across two
/// real, separate CLI process invocations per side (four processes total)
/// rather than in-process function calls, with the join code (code2)
/// literally passed as a `--` argument the way a user would copy/paste it,
/// never touching the sync server.
///
/// R6 ceremony via the CLI: B's `pair join` blocks waiting for A's
/// reveal, so it runs as a spawned child while `pair approve` (which
/// publishes the reveal and waits for B's signed match) runs on this
/// thread. Returns B's `pair finish` stdout so callers can assert on the
/// "Paired. Pulled N records." line themselves.
fn pair_devices(a: &str, b: &str) -> String {
    let invite = rvault()
        .args(["--vault", a, "pair", "invite"])
        .output()
        .unwrap();
    assert!(
        invite.status.success(),
        "pair invite stderr: {}",
        String::from_utf8_lossy(&invite.stderr)
    );
    let code1 = String::from_utf8_lossy(&invite.stdout).trim().to_string();
    assert!(!code1.is_empty(), "pair invite printed no code1");

    // B: join (posts the join slot, waits for A's reveal, prints its
    // words, posts the signed match — all inside one blocking call).
    let mut join_child = rvault()
        .args(["--vault", b, "pair", "join", &code1, "--yes"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // A: approve (polls the join, publishes the reveal, waits for B's
    // match, authorizes + deposits).
    let approve = rvault()
        .args(["--vault", a, "pair", "approve", "--yes"])
        .output()
        .unwrap();
    assert!(
        approve.status.success(),
        "pair approve stderr: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let sas_a = String::from_utf8_lossy(&approve.stdout)
        .lines()
        .find(|l| l.starts_with("SAS: "))
        .expect("pair approve must print A's words")
        .to_string();

    let join = join_child.wait_with_output().unwrap();
    assert!(
        join.status.success(),
        "pair join stderr: {}",
        String::from_utf8_lossy(&join.stderr)
    );
    let sas_b = String::from_utf8_lossy(&join.stdout)
        .lines()
        .find(|l| l.starts_with("SAS: "))
        .expect("pair join must print B's words")
        .to_string();
    assert_eq!(
        sas_a, sas_b,
        "A and B must display the identical words for a genuine, untampered pairing"
    );

    let finish = rvault()
        .args(["--vault", b, "pair", "finish", "--yes"])
        .output()
        .unwrap();
    assert!(
        finish.status.success(),
        "pair finish stderr: {}",
        String::from_utf8_lossy(&finish.stderr)
    );

    // No pending pairing state file should survive a completed ceremony
    // (both sides delete it once consumed).
    assert!(!std::path::Path::new(&format!("{a}.pair-invite.json")).exists());
    assert!(!std::path::Path::new(&format!("{b}.pair-join.json")).exists());

    String::from_utf8_lossy(&finish.stdout).into_owned()
}

/// Finds the hex pubkey `device list` marks as "(this device)" for `vault`.
fn own_device_pubkey(vault: &str) -> String {
    let out = rvault()
        .args(["--vault", vault, "device", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    stdout
        .lines()
        .find(|l| l.contains("(this device)"))
        .unwrap_or_else(|| panic!("no self-marked device in `device list` output: {stdout:?}"))
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

/// Full multi-device end-to-end: device A syncs first (establishing a
/// bucket with a real pre-existing item), device B pairs in via the CLI
/// handshake and bootstraps, and sync is genuinely bidirectional
/// afterward — a new item added on EITHER device, once synced, is pulled
/// by the other (the C2 Task 1 seq-cursor fix this whole feature depends
/// on). Also asserts `device list` agrees on both sides.
#[test]
fn pair_two_devices_end_to_end_and_bidirectional_multi_device_sync() {
    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.db");
    let path_b = dir.path().join("b.db");
    let a = path_a.to_str().unwrap();
    let b = path_b.to_str().unwrap();

    // --- A: init, add a login, sync (establishes the bucket) ---
    assert!(rvault()
        .args(["--vault", a, "init"])
        .status()
        .unwrap()
        .success());
    let add_a = rvault()
        .args([
            "--vault",
            a,
            "add",
            "login",
            "--title",
            "GitHub",
            "--username",
            "jez",
            "--password-value",
            "hunter2",
        ])
        .output()
        .unwrap();
    assert!(add_a.status.success());
    let a_item_id = String::from_utf8(add_a.stdout).unwrap().trim().to_string();

    let sync_a1 = rvault()
        .args(["--vault", a, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(
        sync_a1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sync_a1.stderr)
    );
    assert!(String::from_utf8_lossy(&sync_a1.stdout).contains("Pushed 1"));

    // --- Pair B in (device B has no vault at `b` yet) ---
    let finish_stdout = pair_devices(a, b);
    assert!(
        finish_stdout.contains("Paired. Pulled 1 records."),
        "unexpected pair finish output: {finish_stdout:?}"
    );

    // --- B can decrypt A's pre-existing item after bootstrap ---
    let list_b = rvault().args(["--vault", b, "list"]).output().unwrap();
    assert!(list_b.status.success());
    let list_b_stdout = String::from_utf8_lossy(&list_b.stdout).into_owned();
    assert!(
        list_b_stdout.contains("GitHub"),
        "B's list must include A's pre-existing item: {list_b_stdout:?}"
    );

    let get_b = rvault()
        .args(["--vault", b, "get", &a_item_id, "--show"])
        .output()
        .unwrap();
    assert!(
        get_b.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&get_b.stderr)
    );
    assert!(String::from_utf8_lossy(&get_b.stdout).contains("hunter2"));

    // --- B -> A: a NEW item added on B, synced, is pulled by A ---
    let add_b = rvault()
        .args([
            "--vault",
            b,
            "add",
            "login",
            "--title",
            "Email",
            "--username",
            "jez2",
            "--password-value",
            "b-secret",
        ])
        .output()
        .unwrap();
    assert!(add_b.status.success());
    let b_item_id = String::from_utf8(add_b.stdout).unwrap().trim().to_string();

    // No --server needed: `pair finish` already persisted the server url
    // it bootstrapped from.
    let sync_b = rvault().args(["--vault", b, "sync"]).output().unwrap();
    assert!(
        sync_b.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sync_b.stderr)
    );
    assert!(String::from_utf8_lossy(&sync_b.stdout).contains("Pushed 1"));

    let sync_a2 = rvault().args(["--vault", a, "sync"]).output().unwrap();
    assert!(
        sync_a2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sync_a2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&sync_a2.stdout).contains("pulled 1"),
        "A must pull B's new record: B's authorization chains back to A, the locally-pinned founder"
    );

    let get_a_new = rvault()
        .args(["--vault", a, "get", &b_item_id, "--show"])
        .output()
        .unwrap();
    assert!(
        get_a_new.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&get_a_new.stderr)
    );
    assert!(String::from_utf8_lossy(&get_a_new.stdout).contains("b-secret"));

    // --- `device list` agrees on both sides: exactly A + B ---
    let devices_a = rvault()
        .args(["--vault", a, "device", "list"])
        .output()
        .unwrap();
    assert!(devices_a.status.success());
    let devices_b = rvault()
        .args(["--vault", b, "device", "list"])
        .output()
        .unwrap();
    assert!(devices_b.status.success());

    let pubkeys = |out: &std::process::Output| -> std::collections::BTreeSet<String> {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.split_whitespace().next().unwrap().to_string())
            .collect()
    };
    let pubkeys_a = pubkeys(&devices_a);
    let pubkeys_b = pubkeys(&devices_b);
    assert_eq!(pubkeys_a.len(), 2, "expected exactly A + B: {pubkeys_a:?}");
    assert_eq!(
        pubkeys_a, pubkeys_b,
        "both devices must independently verify the same authorized set"
    );

    // No item secret ever printed by a sync/pair/device command's stdout.
    for out in [&sync_a1, &sync_b, &sync_a2, &devices_a, &devices_b] {
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(!s.contains("hunter2"));
        assert!(!s.contains("b-secret"));
    }
}

/// `rvault device revoke` removes a paired device from the independently-
/// verified authorized set on the revoking device's side.
#[test]
fn device_revoke_removes_the_target_from_the_verified_authorized_set() {
    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.db");
    let path_b = dir.path().join("b.db");
    let a = path_a.to_str().unwrap();
    let b = path_b.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", a, "init"])
        .status()
        .unwrap()
        .success());
    let sync_a1 = rvault()
        .args(["--vault", a, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(sync_a1.status.success());

    pair_devices(a, b);

    let a_pub = own_device_pubkey(a);
    let b_pub = own_device_pubkey(b);
    assert_ne!(a_pub, b_pub);

    let revoke = rvault()
        .args(["--vault", a, "device", "revoke", &b_pub])
        .output()
        .unwrap();
    assert!(
        revoke.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    assert!(String::from_utf8_lossy(&revoke.stdout).contains("Revoked device"));

    let devices_after = rvault()
        .args(["--vault", a, "device", "list"])
        .output()
        .unwrap();
    assert!(devices_after.status.success());
    let after_stdout = String::from_utf8_lossy(&devices_after.stdout).into_owned();
    assert!(
        !after_stdout.contains(&b_pub),
        "revoked device must no longer appear in A's verified device list: {after_stdout:?}"
    );
    assert!(after_stdout.contains(&a_pub));
}

/// Reads a raw value out of a vault sqlite file's `meta` table directly
/// (bypassing the CLI, which deliberately never prints a secret like the
/// bucket capability) — mirrors `clone_vault_as_empty_restore`'s own
/// meta-table access above.
fn read_meta_value(db_path: &std::path::Path, key: &str) -> Option<Vec<u8>> {
    let conn = rusqlite::Connection::open(db_path).unwrap();
    conn.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
        .optional()
        .unwrap()
}

fn contains_str(haystack: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Regression test for the pairing-pending-state-at-rest security fix: both
/// device A's persisted invite-state file and device B's persisted
/// join-state file must be genuinely encrypted on disk, never the old
/// cleartext JSON. Checks two independent things for each file:
///
/// 1. **Structural**: none of the old cleartext struct's field names
///    (`signed_prekey`, `capability`, `token`, `b_identity_seed`,
///    `shared_secret`, `server_url`) appear anywhere in the raw bytes —
///    the sealed envelope on disk only ever has `nonce`/`ct` (plus
///    `salt`/`m_cost`/`t_cost`/`p_cost` for B's password-sealed form).
/// 2. **Concrete**: the real bucket capability (read directly out of A's
///    vault sqlite `meta` table, since the CLI itself never prints it)
///    never appears as a byte run in either file.
#[test]
fn pending_pairing_state_files_are_encrypted_not_cleartext() {
    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.db");
    let path_b = dir.path().join("b.db");
    let a = path_a.to_str().unwrap();
    let b = path_b.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", a, "init"])
        .status()
        .unwrap()
        .success());
    let sync_a = rvault()
        .args(["--vault", a, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(sync_a.status.success());

    let capability = read_meta_value(&path_a, "sync_capability")
        .expect("A must have a stored bucket capability");
    assert!(!capability.is_empty());

    let invite = rvault()
        .args(["--vault", a, "pair", "invite"])
        .output()
        .unwrap();
    assert!(
        invite.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&invite.stderr)
    );
    let code1 = String::from_utf8_lossy(&invite.stdout).trim().to_string();

    // A's pending invite-state file exists between `pair invite` and
    // `pair approve` — check it now (approve deletes it on exit).
    let invite_state_bytes = std::fs::read(format!("{a}.pair-invite.json")).unwrap();
    assert!(
        !invite_state_bytes
            .windows(capability.len())
            .any(|w| w == capability.as_slice()),
        "A's pending invite-state file must not contain the cleartext bucket capability"
    );
    for field in ["signed_prekey", "\"capability\"", "\"token\""] {
        assert!(
            !contains_str(&invite_state_bytes, field),
            "A's pending invite-state file must not expose the cleartext field {field:?}"
        );
    }

    // R6: B's join blocks waiting for A's reveal — spawn it and drive A's
    // approve (which publishes that reveal) on this thread.
    let join_child = rvault()
        .args(["--vault", b, "pair", "join", &code1, "--yes"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let approve = rvault()
        .args(["--vault", a, "pair", "approve", "--yes"])
        .output()
        .unwrap();
    assert!(
        approve.status.success(),
        "approve stderr: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let join = join_child.wait_with_output().unwrap();
    assert!(
        join.status.success(),
        "join stderr: {}",
        String::from_utf8_lossy(&join.stderr)
    );

    // B's pending join-state file exists now (post-reveal, pre-finish).
    let join_state_bytes = std::fs::read(format!("{b}.pair-join.json")).unwrap();
    assert!(
        !join_state_bytes
            .windows(capability.len())
            .any(|w| w == capability.as_slice()),
        "B's pending join-state file must not contain the cleartext bucket capability"
    );
    for field in [
        "b_identity_seed",
        "shared_secret",
        "ephemeral_private",
        "\"capability\"",
        "\"token\"",
        "server_url",
    ] {
        assert!(
            !contains_str(&join_state_bytes, field),
            "B's pending join-state file must not expose the cleartext field {field:?}"
        );
    }

    // Complete the ceremony (also proves the sealed files were still
    // genuinely usable, not just "encrypted and therefore broken") and
    // sanity-check the capability we scanned for really was the live one.
    let finish = rvault()
        .args(["--vault", b, "pair", "finish", "--yes"])
        .output()
        .unwrap();
    assert!(
        finish.status.success(),
        "finish stderr: {}",
        String::from_utf8_lossy(&finish.stderr)
    );
    let b_capability = read_meta_value(&path_b, "sync_capability").unwrap();
    assert_eq!(
        b_capability, capability,
        "sanity: B ends up with the same bucket capability A started with"
    );

    // Both pending-state files are gone once consumed.
    assert!(!std::path::Path::new(&format!("{a}.pair-invite.json")).exists());
    assert!(!std::path::Path::new(&format!("{b}.pair-join.json")).exists());
}

#[test]
fn pending_pairing_state_file_is_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let server = start_server();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v.db");
    let dbs = db.to_str().unwrap();

    assert!(rvault()
        .args(["--vault", dbs, "init"])
        .status()
        .unwrap()
        .success());
    let sync = rvault()
        .args(["--vault", dbs, "sync", "--server", &server.url])
        .output()
        .unwrap();
    assert!(sync.status.success());

    let invite = rvault()
        .args(["--vault", dbs, "pair", "invite"])
        .output()
        .unwrap();
    assert!(
        invite.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&invite.stderr)
    );

    let state_path = format!("{dbs}.pair-invite.json");
    let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "pending pairing state file must be created owner-only (0600)"
    );
}
