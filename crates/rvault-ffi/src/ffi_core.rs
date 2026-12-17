// SPDX-License-Identifier: AGPL-3.0-or-later
//! The safe, panic-free-if-inputs-are-valid core wrapped by the C ABI. Every
//! function here returns a `rvault_core::Result<T>`; the `c_api` layer maps that
//! to an FFI code. Keeping the logic here (rather than in the `unsafe extern`
//! functions) means it is ordinary safe Rust that can be unit-tested directly.
//!
//! JSON contract:
//! - `add_login` input:  `{title,username,password,url?,notes?,totp?}`
//! - `get` output:       full item incl. secrets (password/notes/totp)
//! - `list` output:      array of summaries with **no** secret fields

use rvault_core::item::{Item, ItemBody, Login};
use rvault_core::pair::{PairingInviteState, PairingJoin, PairingJoinState};
use rvault_core::{Error, Result, Vault};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Open an existing vault. Boxed so the pointer handed to C is stable.
pub fn open(path: &str, pw: &[u8]) -> Result<Box<Vault>> {
    Ok(Box::new(Vault::open(Path::new(path), pw)?))
}

/// Create a new vault at `path`.
pub fn create(path: &str, pw: &[u8]) -> Result<Box<Vault>> {
    Ok(Box::new(Vault::create(Path::new(path), pw)?))
}

#[derive(Deserialize)]
struct AddLoginReq {
    title: String,
    username: String,
    password: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

/// Parse an add-login request, normalize any TOTP input (raw base32 secret or
/// `otpauth://` URI), and store it. Returns the new item id.
pub fn add_login_json(v: &Vault, json: &str) -> Result<String> {
    let r: AddLoginReq = serde_json::from_str(json)?;
    let totp = match r.totp.as_deref().filter(|s| !s.is_empty()) {
        Some(t) => Some(rvault_core::totp::normalize_secret_or_uri(t, &r.title)?),
        None => None,
    };
    v.add_login(Login {
        title: r.title,
        username: r.username,
        password: r.password,
        url: r.url,
        notes: r.notes,
        totp,
        conflict_of: None,
        conflicted_at: None,
    })
}

/// Update a login in place (same id, version + 1). Every field is
/// replaced: a missing/null `totp`/`url`/`notes` CLEARS the field, so
/// Edit can empty a box. Concurrent edits on two devices surface as a
/// conflict copy (kept, never dropped) on the next sync.
pub fn update_login_json(v: &Vault, id: &str, json: &str) -> Result<()> {
    let r: AddLoginReq = serde_json::from_str(json)?;
    let totp = match r.totp.as_deref().filter(|s| !s.is_empty()) {
        Some(t) => Some(rvault_core::totp::normalize_secret_or_uri(t, &r.title)?),
        None => None,
    };
    v.update_login(
        id,
        Login {
            title: r.title,
            username: r.username,
            password: r.password,
            url: r.url,
            notes: r.notes,
            totp,
            // A user edit is never itself a conflict copy.
            conflict_of: None,
            conflicted_at: None,
        },
    )?;
    Ok(())
}

/// Delete an item (sealed delete marker, synced like any record).
pub fn delete_item(v: &Vault, id: &str) -> Result<()> {
    v.delete_item(id)
}

/// Non-secret summary of an item, for listings. Deliberately omits
/// password/notes/totp; exposes only whether a TOTP secret is present.
#[derive(Serialize)]
struct ItemSummary<'a> {
    id: &'a str,
    item_type: &'a rvault_core::ItemType,
    version: u64,
    title: &'a str,
    username: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: &'a Option<String>,
    has_totp: bool,
    /// Set when this item is a recoverable conflict copy (decrypted from
    /// the sealed body — never plaintext record metadata, so the server
    /// can't learn which items conflicted).
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict_of: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflicted_at: Option<i64>,
}

/// Full item detail incl. secret fields, for `get`.
#[derive(Serialize)]
struct ItemDetail<'a> {
    id: &'a str,
    item_type: &'a rvault_core::ItemType,
    version: u64,
    title: &'a str,
    username: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: &'a Option<String>,
    notes: &'a Option<String>,
    totp: &'a Option<String>,
    has_totp: bool,
    /// Set when this item is a recoverable conflict copy (decrypted from
    /// the sealed body — never plaintext record metadata, so the server
    /// can't learn which items conflicted).
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict_of: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflicted_at: Option<i64>,
}

fn summary(item: &Item) -> Result<ItemSummary<'_>> {
    // Core's `list` filters delete markers, so this can't fire in
    // practice — but a panic across the FFI is never the answer: report
    // it as the deleted-item error code.
    let ItemBody::Login(l) = &item.body else {
        return Err(Error::Deleted(item.id.clone()));
    };
    Ok(ItemSummary {
        id: &item.id,
        item_type: &item.item_type,
        version: item.version,
        title: &l.title,
        username: &l.username,
        url: &l.url,
        has_totp: l.totp.is_some(),
        conflict_of: l.conflict_of.as_deref(),
        conflicted_at: l.conflicted_at,
    })
}

fn detail(item: &Item) -> Result<ItemDetail<'_>> {
    let ItemBody::Login(l) = &item.body else {
        return Err(Error::Deleted(item.id.clone()));
    };
    Ok(ItemDetail {
        id: &item.id,
        item_type: &item.item_type,
        version: item.version,
        title: &l.title,
        username: &l.username,
        password: &l.password,
        url: &l.url,
        notes: &l.notes,
        totp: &l.totp,
        has_totp: l.totp.is_some(),
        conflict_of: l.conflict_of.as_deref(),
        conflicted_at: l.conflicted_at,
    })
}

/// List all items as a JSON array of secret-free summaries. Items sealed under
/// an unheld key are skipped by the core `list` (non-fatal).
pub fn list_json(v: &Vault) -> Result<String> {
    let items = v.list()?;
    let out: Vec<ItemSummary> = items.iter().map(summary).collect::<Result<Vec<_>>>()?;
    Ok(serde_json::to_string(&out)?)
}

/// Fetch one item by id as a full JSON object incl. secrets.
pub fn get_json(v: &Vault, id: &str) -> Result<String> {
    let item = v.get(id)?;
    Ok(serde_json::to_string(&detail(&item)?)?)
}

/// Generate a random password of `len` characters. Does not require a vault.
pub fn generate(len: usize) -> String {
    rvault_core::generate_password(len)
}

/// Compute the current TOTP code for item `id`, as a JSON object:
/// `{"present":false}` when the item has no TOTP configured,
/// `{"present":true,"code":..,"seconds_remaining":..}` when it does — so the
/// caller can tell "no TOTP" apart from a code. The `code` field is a secret
/// and must be treated like one by the caller.
pub fn totp_json(v: &Vault, id: &str) -> Result<String> {
    let json = match v.totp_code(id)? {
        Some(c) => serde_json::json!({
            "present": true,
            "code": c.code,
            "seconds_remaining": c.seconds_remaining,
        }),
        None => serde_json::json!({ "present": false }),
    };
    Ok(serde_json::to_string(&json)?)
}

/// Mirrors `rvault_core::sync::SyncReport` for serialization (the core type
/// does not derive `Serialize`).
#[derive(Serialize)]
struct SyncReportJson {
    pushed: usize,
    pulled: usize,
    deltas_pushed: usize,
    deltas_applied: usize,
    keys_installed: usize,
}

impl From<rvault_core::SyncReport> for SyncReportJson {
    fn from(r: rvault_core::SyncReport) -> Self {
        SyncReportJson {
            pushed: r.pushed,
            pulled: r.pulled,
            deltas_pushed: r.deltas_pushed,
            deltas_applied: r.deltas_applied,
            keys_installed: r.keys_installed,
        }
    }
}

/// Run one sync against `server_url`, returning the report as JSON with the
/// five counts (`pushed`, `pulled`, `deltas_pushed`, `deltas_applied`,
/// `keys_installed`).
pub fn sync_json(v: &mut Vault, server_url: &str) -> Result<String> {
    let report: SyncReportJson = v.sync(server_url)?.into();
    Ok(serde_json::to_string(&report)?)
}

/// The sync server URL persisted from this vault's most recent successful
/// sync, or an empty string if it has never synced.
pub fn sync_url(v: &Vault) -> Result<String> {
    Ok(v.sync_server_url()?.unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Pairing (X3DH device onboarding) — the FFI only MARSHALS the ceremony; the
// SAS comparison and the blind vault-key transfer stay entirely inside core.
// R6 (spec §6.5): only code1 is carried out-of-band (scanned, never typed);
// the join, reveal, match confirmation and deposit all travel through the
// token-keyed pairbox. The vault key never crosses the boundary — only the
// pairing code and the four SAS words do.
// ---------------------------------------------------------------------------

/// Device A: begin a pairing ceremony. Returns `(code1, invite_state)` where
/// `code1` is the base32 invite string to hand out-of-band to device B and the
/// state must be resumed with [`pair_sas`]/[`pair_approve`]. Requires the vault
/// to have synced at least once (else core returns [`Error::Sync`]).
pub fn pair_invite(v: &Vault) -> Result<(String, PairingInviteState)> {
    let (invite, state) = v.pair_invite()?;
    let code1 = invite.encode()?;
    Ok((code1, state))
}

/// Device A: poll ONCE for B's join in the pairbox. `Ok(None)` while B
/// hasn't joined yet (the app polls on a timer); when the join is present
/// A's reveal is published and this returns `(join_handle, words)` — the
/// four SAS words for A's screen.
pub fn pair_poll_join(
    v: &Vault,
    state: &mut PairingInviteState,
) -> Result<Option<(PairingJoin, String)>> {
    v.pair_poll_join(state)
}

/// Device A: commit the pairing — requires B's signed match confirmation
/// (returns [`Error::PairingWaiting`] until B taps Match), then authorizes
/// B (a device-chain op pre-genesis, an epoch post-genesis) and deposits
/// the X3DH-encrypted vault key + capability into the pairbox. Callers
/// must only reach here after the user has confirmed the words match.
pub fn pair_approve(v: &Vault, state: &mut PairingInviteState, join: &PairingJoin) -> Result<()> {
    v.pair_approve(state, join)
}

/// Device B: join a pairing invite (`code1`). Posts B's join to the
/// pairbox, waits for A's reveal, verifies the commitment, and returns
/// `(join_state, words)` — the four SAS words B displays. `join_state`
/// must be resumed with [`pair_confirm_match`] (the Match tap) and then
/// [`pair_finish`] (which consumes it by value). No vault exists yet.
pub fn pair_join(code1: &str) -> Result<(PairingJoinState, String)> {
    let (state, words) = Vault::pair_join(code1)?;
    Ok((state, words))
}

/// Device B: the Match tap — signs and posts the match confirmation. A
/// refuses to deposit until it verifies.
pub fn pair_confirm_match(state: &PairingJoinState) -> Result<()> {
    Vault::pair_confirm_match(state)
}

/// Device B: re-display the word SAS from an existing join state
/// (recomputed from the state, not stored) — same value [`pair_join`]
/// returned.
pub fn pair_join_sas(state: &PairingJoinState) -> String {
    state.sas()
}

/// Device A: burn the ceremony — Don't match, a closed sheet, or the app
/// backgrounded mid-ceremony (R6 review, Victoria's screen rules). The
/// delete tombstones the code server-side; a no-op once the deposit was
/// committed. Best effort and idempotent.
pub fn pair_cancel_invite(v: &Vault, state: &mut PairingInviteState) -> Result<()> {
    v.pair_cancel_invite(state)
}

/// Device B: burn the ceremony — Don't match, a closed sheet, or
/// backgrounding mid-ceremony. Same tombstone semantics; a no-op once the
/// deposit has been fetched. Best effort and idempotent.
pub fn pair_cancel_join(state: &mut PairingJoinState) -> Result<()> {
    Vault::pair_cancel_join(state)
}

/// Device B: finish the pairing — creates the vault at `path` under
/// `master_password` and bootstrap-syncs. Returns `(vault, sync_note)`:
/// `sync_note` is `""` when the bootstrap sync succeeded, or the
/// (non-fatal) sync error string when it did not — pairing itself still
/// succeeded in that case. R6 (Victoria's WAITING semantics): returns
/// [`Error::PairingWaiting`] while A has not deposited yet — the app
/// re-calls this on a timer; the state is NOT consumed, so retrying is
/// safe, and on success the state is marked so a later cancel is a no-op.
pub fn pair_finish(
    path: &str,
    master_password: &[u8],
    state: &mut PairingJoinState,
) -> Result<(Box<Vault>, String)> {
    let (vault, bootstrap_sync) = Vault::pair_finish(Path::new(path), master_password, state)?;
    let sync_note = match bootstrap_sync {
        Ok(_pulled) => String::new(),
        Err(e) => e.to_string(),
    };
    Ok((Box::new(vault), sync_note))
}

// ---------------------------------------------------------------------------
// Device management + key rotation
// ---------------------------------------------------------------------------

/// One entry in the [`device_list_json`] output.
#[derive(Serialize)]
struct DeviceJson {
    pubkey_hex: String,
    is_self: bool,
}

/// Lower-hex-encode raw bytes (no separators). Used for device pubkeys.
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // `from_digit` with radix 16 always yields a lowercase hex digit for a
        // nibble (0..=15), so the unwraps are infallible.
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0x0f) as u32, 16).unwrap());
    }
    s
}

/// Decode exactly 32 bytes from a 64-char hex string (case-insensitive). A
/// malformed input surfaces as [`Error::Storage`] — matching core's own
/// convention for malformed encoded input (e.g. `PairingInvite::decode`).
fn hex_decode_32(s: &str) -> Result<[u8; 32]> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let t = s.trim().as_bytes();
    if t.len() != 64 {
        return Err(Error::Storage(
            "invalid device pubkey hex (expected 64 hex characters)".into(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = nibble(t[2 * i]).ok_or_else(|| {
            Error::Storage("invalid device pubkey hex (non-hex character)".into())
        })?;
        let lo = nibble(t[2 * i + 1]).ok_or_else(|| {
            Error::Storage("invalid device pubkey hex (non-hex character)".into())
        })?;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

/// List the devices this vault can independently verify are authorized on its
/// bucket, as JSON `[{"pubkey_hex":..,"is_self":bool}]`. `is_self` marks this
/// device's own entry (pubkey == `device_pub()`).
pub fn device_list_json(v: &Vault) -> Result<String> {
    let self_pub = v.device_pub()?;
    let devices = v.list_devices()?;
    let out: Vec<DeviceJson> = devices
        .iter()
        .map(|d| DeviceJson {
            pubkey_hex: hex_encode(d),
            is_self: *d == self_pub,
        })
        .collect();
    Ok(serde_json::to_string(&out)?)
}

/// This device's own Ed25519 verifying-key bytes, lower-hex encoded.
pub fn device_self_hex(v: &Vault) -> Result<String> {
    Ok(hex_encode(&v.device_pub()?))
}

// ---------- R1+R2 E3: epoch ceremony FFI ----------

/// One row of [`epoch_genesis_candidates_json`]'s output.
#[derive(Serialize)]
struct GenesisCandidateJson {
    device_pub_hex: String,
    /// The device that authorized this one into the walk — the
    /// "authorized by …" line on the ceremony screen.
    authorized_by_hex: String,
    is_founder: bool,
    is_self: bool,
    /// Best-effort "last seen" (unix seconds) from the server's record
    /// list; null when the device has never written. Display-only.
    last_seen_unix: Option<i64>,
}

/// The genesis ceremony's confirmation list (§5.8): every walk-derived
/// device with provenance, founder/self marked, best-effort last-seen.
/// Output JSON: `[{device_pub_hex,authorized_by_hex,is_founder,is_self,last_seen_unix}]`.
pub fn epoch_genesis_candidates_json(v: &Vault, server_url: &str) -> Result<String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Sync(format!("failed to start runtime: {e}")))?;
    let cands = rt.block_on(v.epoch_genesis_candidates(server_url))?;
    let out: Vec<GenesisCandidateJson> = cands
        .iter()
        .map(|c| GenesisCandidateJson {
            device_pub_hex: hex_encode(&c.device_pub),
            authorized_by_hex: hex_encode(&c.authorized_by),
            is_founder: c.is_founder,
            is_self: c.is_self,
            last_seen_unix: c.last_seen_unix,
        })
        .collect();
    Ok(serde_json::to_string(&out)?)
}

#[derive(Deserialize)]
struct GenesisConfirmedDevice {
    pubkey_hex: String,
    label: String,
}

#[derive(Serialize)]
struct GenesisCommitOutcome {
    status: String,
    epoch_id: u64,
}

/// One call for the ceremony's confirm button: build the genesis epoch
/// from the user's choices, pin it locally (commit-then-upload, §5.7),
/// and attempt the upload.
/// Input: `confirmed_json` = `[{pubkey_hex,label}]`, `admins_json` =
/// `["<hex>", …]` (exactly the ticked admins; the migrating device is
/// pre-ticked and must be among them).
/// Output: `{"status":"confirmed"|"retry","epoch_id":1}` — `retry`
/// means pinned locally, upload still pending (every sync retries it).
pub fn epoch_genesis_commit_json(
    v: &Vault,
    confirmed_json: &str,
    admins_json: &str,
) -> Result<String> {
    let confirmed_req: Vec<GenesisConfirmedDevice> = serde_json::from_str(confirmed_json)?;
    let admins_req: Vec<String> = serde_json::from_str(admins_json)?;
    let confirmed: Vec<([u8; 32], String)> = confirmed_req
        .iter()
        .map(|d| Ok((hex_decode_32(&d.pubkey_hex)?, d.label.clone())))
        .collect::<Result<_>>()?;
    let admins: Vec<[u8; 32]> = admins_req
        .iter()
        .map(|h| hex_decode_32(h))
        .collect::<Result<_>>()?;
    let epoch = v.epoch_genesis_build(confirmed, admins)?;
    let epoch_id = epoch.epoch_id;
    // The pin derives the walk trust set itself (§5.8 trust anchor).
    v.pin_pending_epoch(&epoch)?;
    let outcome = v.flush_pending_epoch_upload()?;
    let status = match outcome {
        rvault_core::epoch_flow::EpochFlush::Confirmed => "confirmed".to_string(),
        _ => "retry".to_string(),
    };
    Ok(serde_json::to_string(&GenesisCommitOutcome {
        status,
        epoch_id,
    })?)
}

#[derive(Serialize)]
struct EpochStateJson {
    current_epoch_id: u64,
    flags: u64,
    fork: bool,
    pending: bool,
    removed: bool,
}

/// The epoch state for the pending/fork screens:
/// `{current_epoch_id,flags,fork,pending,removed}` (0/false pre-genesis).
pub fn epoch_state_json(v: &Vault) -> Result<String> {
    let state = v.epoch_state()?;
    let (current_epoch_id, flags) = match &state.current {
        Some(e) => (e.epoch_id, e.flags),
        None => (0, 0),
    };
    let pending = v.epoch_pending_upload()?.is_some();
    Ok(serde_json::to_string(&EpochStateJson {
        current_epoch_id,
        flags,
        fork: state.fork.is_some(),
        pending,
        removed: state.removed,
    })?)
}

/// Revoke `pubkey_hex`'s authorization, then optionally rotate the vault key,
/// then (whenever a `server_url` is given) sync. Ordering is deliberate and
/// load-bearing: revoke FIRST, then rotate, then sync — so a rotated key's
/// envelope is never re-encrypted to the just-revoked device. The `sync` runs
/// whenever `server_url` is `Some`, independently of `rotate`: a revoke-only
/// call with a server URL still pushes immediately, distributing the revocation
/// TOMBSTONE to the other devices right away rather than leaving it for some
/// later sync. There is no combined revoke+rotate in core; this is the
/// CLI-style orchestration.
pub fn device_revoke(
    v: &mut Vault,
    pubkey_hex: &str,
    rotate: bool,
    server_url: Option<&str>,
) -> Result<()> {
    let target = hex_decode_32(pubkey_hex)?;
    v.revoke_device(&target)?;
    if rotate {
        v.rotate_key()?;
    }
    if let Some(url) = server_url {
        v.sync(url)?;
    }
    Ok(())
}

/// Rotate the vault key (mint a fresh key + re-seal every item). The returned
/// key-id is not surfaced across the boundary.
pub fn key_rotate(v: &mut Vault) -> Result<()> {
    v.rotate_key()?;
    Ok(())
}

/// Export every openable login to a KDBX4 file at `out_path`, KDBX-encrypted
/// under `passphrase` (the typed export passphrase, UTF-8 validated at the
/// boundary). `cur_pw` is the CURRENT master password: it is re-verified
/// inside the call — even on an open handle — before anything is written, so
/// an unlocked handle alone never authorizes an export (Thomas's must-fix).
/// The passphrase policy runs in core before any file exists; the write
/// itself is atomic (create_new random-suffix temp, fsync, rename). Borrows
/// the vault; never logs item content.
pub fn export_kdbx(
    v: &Vault,
    cur_pw: &[u8],
    out_path: &str,
    passphrase: &str,
    force: bool,
) -> Result<rvault_import::ExportStats> {
    v.verify_password(cur_pw)?;
    rvault_import::export_kdbx(v, std::path::Path::new(out_path), force, passphrase)
}

/// Change the master password of an already-open vault to `new_pw`.
/// `cur_pw` is the CURRENT master password, re-verified inside the call even
/// on an open handle. Rotates the KWK (re-wraps every vault key), wraps it
/// under the new password, deletes the legacy `wrapped_key` blob and any
/// stale biometric wrap, bumps the wrap version — ALL in ONE transaction —
/// then purges freed pages (secure_delete + VACUUM, best-effort). Local-only:
/// nothing is synced. `replace_keychain_secret` declares the caller's
/// obligation (Victoria's rule, finding R11): in the same user action,
/// replace the Keychain entry with a FRESH random secret + a fresh wrap of
/// the new KWK (via `enable_biometric`), or turn biometric unlock off. Core
/// never touches platform keychains. Borrows the vault mutably.
pub fn change_password(
    v: &mut Vault,
    cur_pw: &[u8],
    new_pw: &[u8],
    _replace_keychain_secret: bool,
) -> Result<()> {
    v.change_password(cur_pw, new_pw)?;
    Ok(())
}

/// Finding R11: seal the vault's KWK under `secret` — a random, Keychain-held
/// 32-byte secret, NEVER the master password — and write it to the VAULT FILE
/// (`META_KWK_BIOMETRIC_WRAP`). The Keychain holds only the secret; neither
/// alone opens anything. `cur_pw` is the CURRENT master password,
/// re-verified in-call (Thomas's must-fix): enabling biometrics adds a
/// LASTING way in, so — like export and the password change — an unlocked
/// handle alone must not authorize it. The blob goes stale (and is deleted)
/// on any password change (KWK rotation) until re-created. Borrows the handle.
pub fn enable_biometric(v: &mut Vault, cur_pw: &[u8], secret: &[u8]) -> Result<()> {
    v.export_kwk_wrapped_for_keychain(cur_pw, secret)
}

/// Finding R11: turn biometric unlock OFF — delete the KWK wrap from the
/// vault file. Deliberately requires NO master password (Thomas's asymmetry:
/// authority gates operations that ADD access or read secrets out, never ones
/// that reduce access; someone who forgot their password must always be able
/// to strip an unlock path).
pub fn disable_biometric(v: &mut Vault) -> Result<()> {
    v.clear_biometric_wrap()
}

/// Finding R11: open a vault at `path` from a Keychain-held `secret` alone —
/// unwrap the vault-file blob, load the keyring from the KWK (no password, no
/// Argon2). Wrong secret, or a stale/absent wrap -> `RVAULT_ERR_BAD_PASSWORD`.
/// Mints a handle like `open`.
pub fn open_biometric(path: &str, secret: &[u8]) -> Result<Box<Vault>> {
    Ok(Box::new(Vault::open_biometric(
        std::path::Path::new(path),
        secret,
    )?))
}
