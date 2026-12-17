// SPDX-License-Identifier: AGPL-3.0-or-later
use clap::{Parser, Subcommand};
use rvault_core::{
    generate_password, Login, PairingJoin, SealedPairingInviteState, SealedPairingJoinState, Vault,
};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "rvault",
    version,
    about = "Local zero-knowledge password vault"
)]
struct Cli {
    /// Path to the vault database
    #[arg(long, global = true)]
    vault: Option<PathBuf>,
    /// Master password (falls back to RVAULT_PASSWORD, then interactive prompt)
    #[arg(long, global = true, env = "RVAULT_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Initialize a new vault
    Init,
    /// Add an item
    Add {
        #[command(subcommand)]
        what: AddCmd,
    },
    /// Show an item by id
    Get {
        id: String,
        #[arg(long)]
        show: bool,
    },
    /// List all items
    List,
    /// Generate a password
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
    },
    /// Print the current TOTP code for an item
    Totp { id: String },
    /// Import items from another manager
    Import {
        #[command(subcommand)]
        what: ImportCmd,
    },
    /// Export items to a portable escrow file (KDBX4, KeePass-compatible).
    /// Local-only: nothing is synced; the export file is a second
    /// cleartext-capable secret — anyone with its passphrase gets every
    /// exported login, so store it accordingly.
    Export {
        #[command(subcommand)]
        what: ExportCmd,
    },
    /// Push local changes to, and pull remote changes from, an rvault sync
    /// server (encrypted backup/restore). Never prints a secret (the sync
    /// capability, or any decrypted item content).
    Sync {
        /// Sync server base URL (else RVAULT_SERVER, else the server this
        /// vault last synced with, persisted from a prior sync).
        #[arg(long, env = "RVAULT_SERVER")]
        server: Option<String>,
    },
    /// Pair a new device into this vault's sync bucket via X3DH and a
    /// four-word out-of-band comparison. The sync server never sees
    /// code1, the words or the vault key; it only relays the signed,
    /// encrypted pairing messages. See each subcommand's help; the
    /// intended flow is:
    ///   device A: `pair invite`  -> prints code1
    ///   device B: `pair join <code1>` -> prints the four SAS words;
    ///             confirm they match A's, then posts B's match
    ///   device A: `pair approve` -> prints A's four SAS words; confirm
    ///             they match B's, then authorizes B + deposits the
    ///             encrypted vault key
    ///   device B: `pair finish` -> decrypts and installs the vault key
    ///             and bootstraps
    Pair {
        #[command(subcommand)]
        what: PairCmd,
    },
    /// List or revoke devices authorized on this vault's sync bucket.
    Device {
        #[command(subcommand)]
        what: DeviceCmd,
    },
    /// Manage this vault's encryption key (e.g. rotate it).
    Key {
        #[command(subcommand)]
        what: KeyCmd,
    },
    /// Change the master password: rotates the key-wrapping key, re-wraps
    /// every vault key, and deletes the legacy password-wrapped copy — in one
    /// transaction, locally on this device. Older backup copies of this vault
    /// file still open with the old password (printed again after the change).
    Passwd,
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Rotate the vault key: generate a fresh key, re-seal every item under
    /// it locally, and make it current. Uses only the vault's key-wrapping
    /// key (the same master password as always unlocks it) and never sends
    /// the new key to the server. Run `rvault sync` afterward to distribute
    /// it to your other devices.
    Rotate {
        /// Sync server base URL to distribute the new key immediately (else
        /// RVAULT_SERVER, else the server this vault last synced with). If no
        /// server is known, rotation still completes locally and you are told
        /// to run `rvault sync` yourself.
        #[arg(long, env = "RVAULT_SERVER")]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
enum PairCmd {
    /// Device A: begin a pairing ceremony and print code1 for device B.
    /// Requires this vault to have synced at least once — pass --server to
    /// sync now if it hasn't.
    Invite {
        #[arg(long, env = "RVAULT_SERVER")]
        server: Option<String>,
    },
    /// Device B (no vault at --vault yet, or a fresh path): consume code1
    /// from device A. Posts this device's join to the pairing mailbox
    /// (R6 — no code2 to carry back), waits for A's reveal, prints the
    /// four SAS words, and — once you've confirmed they match A's — posts
    /// the match confirmation. Prompts for the master password you intend
    /// to use for this new vault (--password/RVAULT_PASSWORD, else
    /// interactive): it encrypts this device's pending pairing state at
    /// rest until `pair finish`, and you'll enter it again there, so use
    /// the same one both times. Run `pair finish` afterward, on this same
    /// device, to complete pairing.
    Join {
        code1: String,
        /// Skip the interactive SAS confirmation prompt (non-interactive
        /// use only — you are asserting you already compared the words
        /// yourself). `RVAULT_PAIR_ASSUME_SAS_OK=1` does the same.
        #[arg(long)]
        yes: bool,
    },
    /// Device A: wait for device B's join (no code2 to type — R6's
    /// pairbox carries it), print A's four SAS words, and — once you've
    /// confirmed they match B's — wait for B's match confirmation, then
    /// authorize B and deposit the encrypted vault key.
    Approve {
        /// Skip the interactive SAS confirmation prompt (non-interactive
        /// use only — you are asserting you already compared the SAS
        /// yourself). `RVAULT_PAIR_ASSUME_SAS_OK=1` does the same.
        #[arg(long)]
        yes: bool,
    },
    /// Device B: prompts for the SAME master password given to `pair join`
    /// (to decrypt this device's pending pairing state), then — after
    /// confirming (out of band) that your SAS matches device A's — fetches
    /// and decrypts the vault key, installs it (wrapped under that master
    /// password, same as `init`), and bootstraps by pulling every existing
    /// record.
    Finish {
        /// Skip the interactive SAS confirmation prompt (non-interactive
        /// use only — you are asserting you already compared the SAS
        /// yourself). `RVAULT_PAIR_ASSUME_SAS_OK=1` does the same.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// List the devices this client can independently verify are
    /// authorized on this vault's sync bucket (hex Ed25519 pubkeys).
    List,
    /// Revoke a device's write authorization (a device cannot revoke
    /// itself).
    Revoke {
        /// The device's Ed25519 public key, hex-encoded (as printed by
        /// `device list`).
        pubkey: String,
        /// Also rotate the vault key immediately after revoking, so data
        /// written from now on is sealed under a key the revoked device never
        /// held, and distribute it to your remaining devices on the same sync.
        /// The revoked device's ratchet session is torn down by the revoke
        /// first, so it is never a recipient of the new key. (Forward-only: the
        /// revoked device keeps whatever it already synced under the old key —
        /// change the actual account secrets it saw as well.)
        #[arg(long)]
        rotate: bool,
        /// Sync server base URL used to distribute the rotated key immediately
        /// (only with --rotate; else RVAULT_SERVER, else the server this vault
        /// last synced with).
        #[arg(long, env = "RVAULT_SERVER")]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
enum ImportCmd {
    /// Import a KeePass / Passbolt .kdbx export
    Keepass {
        file: PathBuf,
        /// KDBX passphrase (else RVAULT_KDBX_PASSWORD, else interactive prompt)
        #[arg(long, env = "RVAULT_KDBX_PASSWORD", hide_env_values = true)]
        kdbx_password: Option<String>,
    },
}

#[derive(Subcommand)]
enum ExportCmd {
    /// Export every login the vault can open to a KeePass .kdbx (KDBX4,
    /// Argon2id) escrow file. The export passphrase is typed twice (never a
    /// flag or an env var) and must be at least 12 characters. Output is
    /// count-only — never a title, username, or anything from inside an item.
    Kdbx {
        /// Destination path (created atomically with owner-only permissions;
        /// refuses to overwrite an existing file unless --force)
        #[arg(long)]
        out: PathBuf,
        /// Overwrite an existing file at --out (never silent for an escrow file)
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum AddCmd {
    Login {
        #[arg(long)]
        title: String,
        #[arg(long)]
        username: String,
        /// Provide the password inline (else generated)
        #[arg(long = "password-value")]
        password_value: Option<String>,
        #[arg(long)]
        url: Option<String>,
        /// Optional TOTP: an otpauth:// URI or a raw base32 secret
        #[arg(long)]
        totp: Option<String>,
    },
}

fn vault_path(cli: &Cli) -> PathBuf {
    cli.vault.clone().unwrap_or_else(|| {
        let mut p = dirs_home();
        p.push(".rvault");
        std::fs::create_dir_all(&p).ok();
        restrict_dir_perms(&p);
        p.push("vault.db");
        p
    })
}

fn dirs_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Restrict a directory to owner-only access (rwx------) on unix.
/// The default `~/.rvault` directory holds the vault database and should
/// not be group/world-readable. Best-effort: failures are ignored, matching
/// the existing `create_dir_all(&p).ok()` posture for this default path.
#[cfg(unix)]
fn restrict_dir_perms(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_perms(_p: &std::path::Path) {}

/// Restrict the vault database file to owner-only read/write (rw-------)
/// on unix, applied to the actual vault path used (default or `--vault`).
/// Best-effort: failures are ignored rather than aborting `init`.
#[cfg(unix)]
fn restrict_file_perms(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_perms(_p: &std::path::Path) {}

/// Read the master password. When it comes from `--password`/`RVAULT_PASSWORD`
/// it is used as-is (no prompting). Otherwise it is read interactively; when
/// `confirm` is set (the `init` path, where a typo would create an
/// unrecoverable zero-knowledge vault) it is prompted for a second time and
/// an error is returned if the two entries differ.
fn read_master_password(cli: &Cli, confirm: bool) -> rvault_core::Result<String> {
    if let Some(p) = &cli.password {
        return Ok(p.clone());
    }
    let pw = rpassword::prompt_password("Master password: ")?;
    if confirm {
        let confirmation = rpassword::prompt_password("Confirm master password: ")?;
        if pw != confirmation {
            return Err(rvault_core::Error::Storage("passwords do not match".into()));
        }
    }
    Ok(pw)
}

/// Where a device's pending pairing state (device A's invite, between
/// `pair invite` and `pair approve`; or device B's join, between
/// `pair join` and `pair finish`) is persisted between two separate CLI
/// invocations — a sibling of the vault path, e.g. `vault.db` ->
/// `vault.db.pair-invite.json`. This is the seam that lets a single
/// pairing ceremony span two independent process runs. **What's actually
/// written here is always an opaque, encrypted envelope** —
/// `rvault_core::{SealedPairingInviteState, SealedPairingJoinState}` — never
/// the cleartext pairing state itself: device A's envelope is sealed under
/// a subkey derived from A's own (already-open) vault key, device B's
/// under a key derived from the master password B provides at `pair join`
/// (see those types' docs). A leaked or backed-up copy of this file is
/// therefore useless without also compromising the corresponding vault/
/// password.
///
/// Chosen relative to `--vault`/the default vault path (rather than, say,
/// a fixed name under the OS temp dir) so concurrent pairing ceremonies
/// for different vaults on the same machine (e.g. this repo's own
/// multi-device CLI test) never collide.
fn pending_pair_state_path(vault_path: &Path, suffix: &str) -> PathBuf {
    let mut file_name = vault_path.file_name().unwrap_or_default().to_os_string();
    file_name.push(suffix);
    let mut p = vault_path.to_path_buf();
    p.set_file_name(file_name);
    p
}

/// Persists (already-encrypted) pairing state to `path`, atomically created
/// with owner-only (0600) permissions on unix — `open()` sets the mode at
/// creation time itself, rather than a separate `chmod` afterward, so there
/// is never a window where the file exists with broader permissions. Any
/// stale leftover from a previous, abandoned ceremony at the same path is
/// removed first so re-running `pair invite`/`pair join` isn't blocked by
/// it.
#[cfg(unix)]
fn write_pending_pair_state(path: &Path, bytes: &[u8]) -> rvault_core::Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(path);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| rvault_core::Error::Storage(format!("failed to save pairing state: {e}")))?;
    f.write_all(bytes)
        .map_err(|e| rvault_core::Error::Storage(format!("failed to save pairing state: {e}")))
}

/// Non-unix fallback: no atomic-mode-at-creation primitive is used here, so
/// this can only warn rather than guarantee owner-only access. The content
/// written is still always an encrypted envelope (see
/// [`pending_pair_state_path`]'s docs), so this is defense in depth rather
/// than the only thing standing between the file and a compromise.
#[cfg(not(unix))]
fn write_pending_pair_state(path: &Path, bytes: &[u8]) -> rvault_core::Result<()> {
    std::fs::write(path, bytes)
        .map_err(|e| rvault_core::Error::Storage(format!("failed to save pairing state: {e}")))?;
    eprintln!(
        "warning: this platform's pairing-state file at {} could not be restricted to \
         owner-only permissions (unix-only) — the contents are encrypted, but ensure other \
         users/processes on this machine can't read the file anyway.",
        path.display()
    );
    Ok(())
}

/// Inverse of [`write_pending_pair_state`]. A missing file most likely
/// means the matching `pair invite`/`pair join` was never run (or was
/// already consumed by a previous `pair approve`/`pair finish`), so the
/// error says that rather than a raw I/O message.
fn read_pending_pair_state(path: &Path) -> rvault_core::Result<Vec<u8>> {
    std::fs::read(path).map_err(|_| {
        rvault_core::Error::Storage(format!(
            "no pending pairing state at {} — run the matching `pair invite`/`pair join` first",
            path.display()
        ))
    })
}

/// RAII guard: best-effort deletes the file at `path` when dropped, on
/// every exit path of the enclosing scope — a clean finish, an early `?`
/// error return (a corrupt file, a wrong password, a rejected SAS
/// confirmation), or a panic-driven unwind all count. Used so a pending
/// pairing-ceremony state file never survives past the `pair approve`/
/// `pair finish` invocation that's meant to consume it: an abandoned or
/// failed ceremony must be restarted with a fresh invite/join, never
/// retried against a leftover file.
struct DeleteOnDrop<'a>(&'a Path);

impl Drop for DeleteOnDrop<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

/// Displays the SAS and gets the user's out-of-band confirmation that it
/// matches what the other device is showing — the whole point of the SAS
/// (see `rvault_core::pair`'s module docs on what this final integrity
/// check does and does not claim to defeat). Non-interactive callers (this
/// crate's own multi-device CLI test, or a scripted pairing) can skip the
/// prompt via `--yes` or `RVAULT_PAIR_ASSUME_SAS_OK=1`; both paths print an
/// explicit warning so an auto-confirmed run never silently looks, in a
/// transcript or log, like a real user actually compared the two codes.
fn confirm_sas(sas: &str, yes: bool) -> rvault_core::Result<()> {
    println!("SAS: {sas}");
    println!("Compare this code with the other device's SAS before continuing — they must match exactly.");
    let auto_ok = yes || std::env::var("RVAULT_PAIR_ASSUME_SAS_OK").as_deref() == Ok("1");
    if auto_ok {
        println!(
            "warning: auto-confirming via --yes/RVAULT_PAIR_ASSUME_SAS_OK without an interactive \
             check — only use this once you have verified the SAS yourself (e.g. scripted/tested pairing)."
        );
        return Ok(());
    }
    print!("Do the two SAS codes match? [y/N] ");
    std::io::stdout()
        .flush()
        .map_err(|e| rvault_core::Error::Storage(format!("failed to write prompt: {e}")))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| rvault_core::Error::Storage(format!("failed to read confirmation: {e}")))?;
    if line.trim().eq_ignore_ascii_case("y") {
        Ok(())
    } else {
        Err(rvault_core::Error::Storage(
            "pairing aborted: SAS not confirmed".into(),
        ))
    }
}

fn main() {
    let cli = Cli::parse();
    let path = vault_path(&cli);
    if let Err(e) = run(&cli, &path) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: &Cli, path: &std::path::Path) -> rvault_core::Result<()> {
    match &cli.cmd {
        Cmd::Init => {
            Vault::create(path, read_master_password(cli, true)?.as_bytes())?;
            restrict_file_perms(path);
            println!("Initialized vault at {}", path.display());
        }
        Cmd::Add {
            what:
                AddCmd::Login {
                    title,
                    username,
                    password_value,
                    url,
                    totp,
                },
        } => {
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let password = password_value
                .clone()
                .unwrap_or_else(|| generate_password(20));
            // A bare base32 secret must be uppercase to validate; some issuers
            // emit lowercase secrets, so accept those by uppercasing before
            // normalizing. A full otpauth:// URI is passed through unchanged.
            let totp = match totp {
                Some(t) => {
                    let input = if t.trim_start().starts_with("otpauth://") {
                        t.clone()
                    } else {
                        t.to_ascii_uppercase()
                    };
                    Some(rvault_core::totp::normalize_secret_or_uri(&input, title)?)
                }
                None => None,
            };
            let id = vault.add_login(Login {
                title: title.clone(),
                username: username.clone(),
                password,
                url: url.clone(),
                notes: None,
                totp,
                conflict_of: None,
                conflicted_at: None,
            })?;
            println!("{id}");
        }
        Cmd::Get { id, show } => {
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let item = vault.get(id)?;
            let rvault_core::ItemBody::Login(l) = &item.body else {
                unreachable!("get never yields a delete marker")
            };
            println!("title:    {}", l.title);
            println!("username: {}", l.username);
            println!("url:      {}", l.url.clone().unwrap_or_default());
            println!(
                "password: {}",
                if *show {
                    l.password.clone()
                } else {
                    "••••••••".into()
                }
            );
            if l.totp.is_some() {
                println!("totp: configured (use `rvault totp {id}`)");
            }
            if let Some(notes) = &l.notes {
                if *show {
                    println!("notes:    {notes}");
                } else {
                    println!("notes:    (hidden, use --show)");
                }
            }
        }
        Cmd::List => {
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            for item in vault.list()? {
                let rvault_core::ItemBody::Login(l) = &item.body else {
                    continue; // list filters markers, but be explicit
                };
                let conflict = if l.conflict_of.is_some() {
                    "  [conflict]"
                } else {
                    ""
                };
                println!("{}  {}  ({}){}", item.id, l.title, l.username, conflict);
            }
        }
        Cmd::Generate { length } => println!("{}", generate_password(*length)),
        Cmd::Totp { id } => {
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            match vault.totp_code(id)? {
                Some(c) => println!("{}  ({}s left)", c.code, c.seconds_remaining),
                None => println!("no TOTP configured for this item"),
            }
        }
        Cmd::Import {
            what:
                ImportCmd::Keepass {
                    file,
                    kdbx_password,
                },
        } => {
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let kdbx_pw = zeroize::Zeroizing::new(match kdbx_password {
                Some(p) => p.clone(),
                None => rpassword::prompt_password("KDBX passphrase: ")?,
            });
            let outcome = rvault_import::parse_kdbx(file, &kdbx_pw)
                .map_err(|e| rvault_core::Error::Storage(format!("import failed: {e}")))?;
            let total = outcome.logins.len();
            let with_totp = outcome.logins.iter().filter(|l| l.totp.is_some()).count();
            for login in outcome.logins {
                vault.add_login(login)?;
            }
            println!("Imported {total} logins ({with_totp} with TOTP)");
            if outcome.otp_parse_failures > 0 {
                let n = outcome.otp_parse_failures;
                let entries = if n == 1 { "entry" } else { "entries" };
                println!(
                    "Warning: {n} {entries} had a 2FA/OTP field that could not be parsed; the raw value was preserved in notes (view with --show)."
                );
            }
            println!(
                "Reminder: securely delete {} — it holds your passwords in a KeePass-encrypted file.",
                file.display()
            );
        }
        Cmd::Export {
            what: ExportCmd::Kdbx { out, force },
        } => {
            // The vault is opened with the usual master-password prompt — that
            // IS the re-prompt (an unlocked handle alone must not authorize an
            // export), and core re-verifies the password inside the export
            // call anyway. The export passphrase is always typed interactively
            // (twice), never a flag or an env var: export is a human escrow
            // ceremony, deliberately diverging from the import path's scripted
            // --kdbx-password.
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let pw = zeroize::Zeroizing::new(rpassword::prompt_password("Export passphrase: ")?);
            let confirm =
                zeroize::Zeroizing::new(rpassword::prompt_password("Confirm export passphrase: ")?);
            if *pw != *confirm {
                return Err(rvault_core::Error::Storage(
                    "export passphrases do not match".into(),
                ));
            }
            let stats = rvault_import::export_kdbx(&vault, out, *force, &pw)?;
            let skipped_note = if stats.skipped > 0 {
                format!(
                    " ({} skipped: unopenable or non-login items)",
                    stats.skipped
                )
            } else {
                String::new()
            };
            // Count-only output: never a title, username, or item content.
            println!(
                "Exported {} logins ({} with TOTP) to {}{skipped_note}",
                stats.exported,
                stats.with_totp,
                out.display()
            );
            eprintln!(
                "This export is a second cleartext-capable secret: anyone with its \
                 passphrase gets every exported login. Store it accordingly (e.g. the \
                 Passbolt procedure: a one-time password on an encrypted APFS image)."
            );
        }
        Cmd::Sync { server } => {
            let mut vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let server_url = match server {
                Some(s) => s.clone(),
                None => vault.sync_server_url()?.ok_or_else(|| {
                    rvault_core::Error::Storage(
                        "no sync server configured: pass --server, set RVAULT_SERVER, \
                         or sync once with --server first"
                            .into(),
                    )
                })?,
            };
            let report = vault.sync(&server_url)?;
            println!("Pushed {}, pulled {} records", report.pushed, report.pulled);
            if report.deltas_pushed > 0 || report.deltas_applied > 0 {
                println!(
                    "Delta channel: {} sent, {} applied",
                    report.deltas_pushed, report.deltas_applied
                );
            }
        }
        Cmd::Passwd => {
            // Read the CURRENT master password once: it opens the vault AND
            // is passed to the change as `cur` — core re-verifies it inside
            // the call even on an open handle (an unlocked machine alone must
            // not authorize a password change), so the re-verify happens
            // without a second prompt.
            let cur = zeroize::Zeroizing::new(read_master_password(cli, false)?);
            let mut vault = Vault::open(path, cur.as_bytes())?;
            let pw1 = zeroize::Zeroizing::new(rpassword::prompt_password("New master password: ")?);
            let pw2 = zeroize::Zeroizing::new(rpassword::prompt_password(
                "Confirm new master password: ",
            )?);
            if *pw1 != *pw2 {
                return Err(rvault_core::Error::Storage(
                    "new passwords do not match".into(),
                ));
            }
            // `true` iff a biometric wrap existed (and was deleted) — the
            // "turned off" line prints only then (Victoria).
            let had_biometric = vault.change_password(cur.as_bytes(), pw1.as_bytes())?;
            // Q8: password change is the natural moment to finish a pending
            // seal-format migration (a no-op for already-uniform vaults).
            vault.migrate_seal_format_if_needed()?;
            println!("Master password changed.");
            println!("This change is local to this device: your other devices keep their own master passwords and are unaffected.");
            println!("Older backup copies of this vault file still open with the old password.");
            println!(
                "If someone may know the old password, also run `rvault key rotate` \
                 so anything they copied before can't read new items."
            );
            if had_biometric {
                println!(
                    "Touch ID / Face ID unlock was turned off by this change. \
                     Turn it on again in the app."
                );
            }
        }
        Cmd::Pair { what } => run_pair(cli, path, what)?,
        Cmd::Device { what } => run_device(cli, path, what)?,
        Cmd::Key { what } => run_key(cli, path, what)?,
    }
    Ok(())
}

fn run_key(cli: &Cli, path: &std::path::Path, what: &KeyCmd) -> rvault_core::Result<()> {
    match what {
        KeyCmd::Rotate { server } => {
            // `rotate_key` needs `&mut` and uses only the KWK (no second
            // password prompt) — the master password read here is the usual
            // one every command reads to open the vault.
            let mut vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            vault.rotate_key()?;
            println!("Rotated the vault key. Every item was re-sealed under the new key.");
            // Distribute immediately if we know a server (explicit --server /
            // RVAULT_SERVER, or the one this vault last synced with). The new
            // key itself never crosses the server — sync only pushes the
            // re-sealed (higher-version) records; peer key distribution lands
            // in a later task. If no server is known, just instruct the user.
            let server_url = match server {
                Some(s) => Some(s.clone()),
                None => vault.sync_server_url()?,
            };
            match server_url {
                Some(url) => {
                    let report = vault.sync(&url)?;
                    println!("Pushed {}, pulled {} records", report.pushed, report.pulled);
                    println!(
                        "Run `rvault sync` on your other devices to pull the re-sealed items; \
                         re-pair any device that can't sync."
                    );
                }
                None => println!(
                    "Run `rvault sync` to distribute it to your other devices; \
                     re-pair any device that can't sync."
                ),
            }
        }
    }
    Ok(())
}

fn run_pair(cli: &Cli, path: &std::path::Path, what: &PairCmd) -> rvault_core::Result<()> {
    match what {
        PairCmd::Invite { server } => {
            let mut vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            // `pair_invite` requires a bucket to already exist (capability
            // + server url on record from a prior sync) — do that sync now
            // if the caller gave us a server, rather than making them run
            // a separate `rvault sync --server ...` first.
            if let Some(server_url) = server {
                vault.sync(server_url)?;
            }
            let (invite, state) = vault.pair_invite()?;
            let code1 = invite.encode()?;
            // Sealed under a key derived from this (already-open) vault's
            // own vault key — never the cleartext pending state — see
            // `SealedPairingInviteState`'s docs.
            let sealed = vault.seal_pairing_invite_state(&state)?;
            let state_path = pending_pair_state_path(path, ".pair-invite.json");
            write_pending_pair_state(&state_path, &sealed.to_bytes()?)?;
            println!("{code1}");
            eprintln!(
                "Send the code above to device B out-of-band (it embeds a one-time, \
                 10-minute pairing token — treat it like a password, don't post it publicly). \
                 It carries NO vault access — only a commitment to this device's key bundle."
            );
            eprintln!(
                "Once device B starts `pair join`, run `rvault pair approve` on this device \
                 (no second code to type — the join arrives through the pairing mailbox)."
            );
        }
        PairCmd::Join { code1, yes } => {
            // Device B has no vault yet, so its pending-join state can't be
            // sealed under a vault key (there isn't one). Instead, seal it
            // under B's intended master password — the SAME password `pair
            // finish` will use to create B's vault — so the file is
            // encrypted the whole time it sits on disk between the two
            // invocations, and B enters this password exactly twice across
            // the ceremony (once here, once at `pair finish`).
            let master_password = read_master_password(cli, true)?;
            // Posts the join and waits for A's reveal (device A must be
            // running `pair approve` — or about to).
            let (state, words) = Vault::pair_join(code1)?;
            let sealed = state.seal(master_password.as_bytes())?;
            let state_path = pending_pair_state_path(path, ".pair-join.json");
            write_pending_pair_state(&state_path, &sealed.to_bytes()?)?;
            confirm_sas(&words, *yes)?;
            Vault::pair_confirm_match(&state)?;
            eprintln!(
                "Match confirmed. Once device A approves, run `rvault pair finish` on this \
                 device (you'll need this same master password again)."
            );
        }
        PairCmd::Approve { yes } => {
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let state_path = pending_pair_state_path(path, ".pair-invite.json");
            // Deleted on every exit from here on — success, a corrupt/
            // undecryptable file, or a rejected SAS confirmation all count
            // as "this ceremony attempt is over."
            let _cleanup = DeleteOnDrop(&state_path);
            let sealed =
                SealedPairingInviteState::from_bytes(&read_pending_pair_state(&state_path)?)?;
            let mut state = vault.unseal_pairing_invite_state(&sealed)?;
            // Wait for B's join (posted when B runs `pair join`).
            eprintln!("Waiting for device B's join (up to the ceremony's 10-minute TTL)...");
            let (join, words) = loop {
                if let Some(found) = vault.pair_poll_join(&mut state)? {
                    break found;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            };
            confirm_sas(&words, *yes)?;
            // Wait for B's match confirmation (B taps Match after
            // comparing the words), then authorize + deposit.
            loop {
                match vault.pair_approve(&mut state, &join) {
                    Err(rvault_core::Error::PairingWaiting) => {
                        std::thread::sleep(std::time::Duration::from_secs(1));
                    }
                    done => {
                        done?;
                        break;
                    }
                }
            }
            println!(
                "Device authorized and vault key deposited. Once device B runs `pair finish`, \
                 it will have full sync access to this vault."
            );
        }
        PairCmd::Finish { yes } => {
            let state_path = pending_pair_state_path(path, ".pair-join.json");
            let _cleanup = DeleteOnDrop(&state_path);
            let master_password = read_master_password(cli, true)?;
            let sealed =
                SealedPairingJoinState::from_bytes(&read_pending_pair_state(&state_path)?)?;
            let mut state = sealed.unseal(master_password.as_bytes())?;
            let sas = state.sas();
            confirm_sas(&sas, *yes)?;
            // Vault creation/install (correct vault key + founder pin)
            // happens inside `pair_finish` before the bootstrap sync runs,
            // and is already durable by the time it returns `Ok` here —
            // pairing has succeeded regardless of whether that bootstrap
            // sync itself succeeded. A bootstrap-sync failure is therefore
            // reported informationally, not as a pairing failure: the vault
            // just created is kept as-is (never deleted/undone), and a
            // plain `rvault sync` will fetch whatever this attempt missed.
            let (_vault, bootstrap_sync) =
                Vault::pair_finish(path, master_password.as_bytes(), &mut state)?;
            restrict_file_perms(path);
            match bootstrap_sync {
                Ok(pulled) => println!("Paired. Pulled {pulled} records."),
                Err(e) => println!(
                    "Paired. (Initial sync failed: {e}; run 'rvault sync' to fetch your items.)"
                ),
            }
        }
    }
    Ok(())
}

fn run_device(cli: &Cli, path: &std::path::Path, what: &DeviceCmd) -> rvault_core::Result<()> {
    match what {
        DeviceCmd::List => {
            let vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let self_pub = vault.device_pub()?;
            for pubkey in vault.list_devices()? {
                let marker = if pubkey == self_pub {
                    "  (this device)"
                } else {
                    ""
                };
                println!("{}{marker}", hex::encode(pubkey));
            }
        }
        DeviceCmd::Revoke {
            pubkey,
            rotate,
            server,
        } => {
            // `--rotate` needs `&mut` (rotate_key + sync); a plain revoke does
            // not, but binding `mut` unconditionally is harmless and keeps one
            // code path.
            let mut vault = Vault::open(path, read_master_password(cli, false)?.as_bytes())?;
            let bytes = hex::decode(pubkey)
                .map_err(|_| rvault_core::Error::Storage("invalid pubkey: expected hex".into()))?;
            let target: [u8; 32] = bytes.try_into().map_err(|_| {
                rvault_core::Error::Storage("invalid pubkey: expected 32 bytes".into())
            })?;
            // Revoke FIRST. This writes the tombstone AND deletes this device's
            // ratchet session with the target, so when `--rotate` distributes
            // the new key below, the just-revoked device is NOT among the
            // envelope recipients — it can never receive the post-rotation key.
            vault.revoke_device(&target)?;
            println!(
                "Revoked device {pubkey}.\n\
                 A signed revocation tombstone was written to the sync bucket: every other \
                 device will drop this one on its next sync, independently of the server."
            );

            if *rotate {
                vault.rotate_key()?;
                println!(
                    "Rotated the vault key. Every item was re-sealed under a new key the \
                     revoked device never held."
                );
                // Mirror `Cmd::Sync`'s URL resolution to distribute the new key
                // immediately. The key itself never crosses the server — sync
                // deposits it only into remaining devices' ratchet queues
                // (the revoked device's session is already gone).
                let server_url = match server {
                    Some(s) => Some(s.clone()),
                    None => vault.sync_server_url()?,
                };
                match server_url {
                    Some(url) => {
                        let report = vault.sync(&url)?;
                        println!("Pushed {}, pulled {} records", report.pushed, report.pulled);
                        println!(
                            "New key distributed to the devices that had an active session and \
                             synced; re-pair any device that didn't (it will receive the current \
                             key on pairing)."
                        );
                    }
                    None => println!(
                        "No sync server configured: run `rvault sync` to distribute the new key \
                         to your remaining devices; re-pair any device that can't sync."
                    ),
                }
                // Forward-only honesty: rotation protects data written AFTER
                // it, not what the revoked device already saw.
                println!(
                    "Note: rotation is forward-only. The revoked device keeps whatever it already \
                     synced under the old key — also change the actual account secrets it could see."
                );
            }
        }
    }
    Ok(())
}
