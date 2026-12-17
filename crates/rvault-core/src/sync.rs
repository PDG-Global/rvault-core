// SPDX-License-Identifier: AGPL-3.0-or-later
//! `SyncClient` and `Vault::sync`: encrypted backup/restore against the
//! blind rvault sync server.
//!
//! Every `Record` this module sends is a client-sealed, opaque
//! `SealedItem` — the server never sees plaintext. Every `Record` this
//! module *receives* is independently re-verified here (signature +
//! authorization) before it is ever written to the local store: this
//! client never trusts the server's word that a record is legitimate,
//! even though the server also enforces its own checks on write (defense
//! in depth across the trust boundary in both directions).
//!
//! As of C2, "authorization" on pull means: the record's `device_pub` must
//! belong to the set of devices this client can *independently verify*
//! chain back to the bucket's founding device — a local trust anchor
//! pinned at bucket-create time (or during pairing, C2 Task 3), never
//! taken from the server. See [`Vault::pull_records`] and
//! [`verified_authorized_devices`] for the full chain-verification
//! algorithm; this deliberately still never trusts the server's `GET
//! /devices` list on its own say-so (a malicious server fabricating a
//! self-signed `DeviceEntry` for a key it controls cannot get that key
//! into the trusted set, because its `authorized_by` can never be shown to
//! chain back to the pinned founder).

use crate::item::{item_type_from_tag, item_type_tag, SealedItem, SEAL_V3};
use crate::keyring::MAX_ROTATION_COUNTER;
use crate::ratchet_session::{delete_session, list_session_peers, load_session, save_session};
use crate::tombstone;
use crate::vault::Vault;
use crate::vault_key::VaultKey;
use crate::{Error, Result};
use ratchet_crypto::{RatchetMessage, Signature, Verifier, VerifyingKey};
use reqwest::Url;
use rvault_proto::{
    authorize_device_bytes, bucket_create_bytes, queue_deposit_bytes, queue_fetch_bytes,
    record_signing_bytes, revoke_device_bytes, BucketCreate, DeviceEntry, DeviceEpoch, QueueDelta,
    Record, RevokeDevice,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Domain-separation prefix for [`key_envelope_signing_bytes`]. A fresh domain
/// (distinct from every `rvault-*` signing domain in `rvault-proto`) so a
/// signature minted to authorize *installing a rotated vault key* can never be
/// confused with, or replayed from, a record / device-auth / queue-deposit
/// signature.
const KEY_ENVELOPE_PREFIX: &[u8] = b"rvault-key-envelope-v1";

/// Meta-key prefix for the per-peer key-rotation-envelope *send* watermark. The
/// full key is `rot_env_sent:<peer-hex>`, storing the 16-byte `key_id` of the
/// most recent rotation envelope already deposited to that peer. A pending
/// rotation is (re-)enqueued to a peer only when its `key_id` differs from this
/// watermark, so an envelope is deposited at most once per peer per rotation
/// (never re-filling the recipient's bounded relay queue round after round),
/// while a peer that has not yet been sent *this* rotation (no watermark, or a
/// watermark naming an older rotation) always is.
const ROT_ENV_SENT_PREFIX: &str = "rot_env_sent:";

/// A single delta relayed over the E ratchet-session queue. Historically the
/// ratchet plaintext was a bare `bincode(Record)`; F3 wraps it in this enum so
/// the *same* forward-secret channel can also carry a rotated-vault-key
/// envelope. The wire (ratchet-plaintext) format therefore changed with F3: a
/// pre-F3 bare-`Record` delta no longer deserializes as a `DeltaPayload` and is
/// simply dropped (non-fatal — the durable record store re-delivers its
/// content). This is acceptable because E only just shipped and no persisted
/// deltas cross the change in practice (see the F3 brief's wire-compat note).
#[derive(Serialize, Deserialize)]
enum DeltaPayload {
    /// A signed [`Record`] — the E delta payload, re-verified identically to a
    /// directly-pulled record on receipt.
    Record(Record),
    /// A rotated vault key distributed to a paired device (F3).
    KeyRotation(KeyEnvelope),
}

/// A rotated vault key, distributed to a paired device over the ratchet queue
/// so that device can decrypt items re-sealed under the new key. The raw
/// `vault_key` rides ONLY inside the ratchet AEAD (`ct` in the enclosing
/// [`QueueDelta`]) — it is never placed on the server in the clear, never
/// logged, and never folded into `sig`'s signed bytes.
///
/// `sig` is an Ed25519 signature by `rotated_by` over
/// [`key_envelope_signing_bytes`]`(cap, key_id, counter, rotated_by)` — the
/// installing device requires this to verify under an *authorized* `rotated_by`
/// before it will install `vault_key`, so neither a malicious server injecting
/// queue ciphertext nor a since-revoked peer can plant a vault key.
#[derive(Serialize, Deserialize)]
struct KeyEnvelope {
    key_id: [u8; 16],
    vault_key: [u8; 32],
    counter: u64,
    rotated_by: [u8; 32],
    sig: Vec<u8>,
}

/// SHA-256 commitment to a rotated vault key's raw bytes, bound into
/// [`key_envelope_signing_bytes`] so the rotator's signature covers *which key*
/// is being installed — without ever putting the raw key into the (potentially
/// loggable) signing buffer. A pre-image of this hash reveals nothing about the
/// key, and swapping the key changes the hash, so a captured legitimate
/// `(sig, key_id, counter, rotated_by)` can no longer be replayed with an
/// attacker-chosen `vault_key` (the signature no longer verifies).
fn vault_key_commitment(vault_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(vault_key);
    hasher.finalize().into()
}

/// Canonical byte encoding signed by the rotating device (`rotated_by`) to
/// authorize installing a rotated vault key. Binds `cap` (length-prefixed,
/// first — the same cross-bucket-anti-replay reasoning as every
/// `rvault-proto` signing-bytes builder), then the fixed-width `key_id`,
/// `counter`, `rotated_by`, and `vault_key_hash` (a SHA-256 commitment to the
/// key bytes — see [`vault_key_commitment`]). Every field after `cap` is
/// fixed-width, so the encoding is injective.
///
/// The raw `vault_key` is DELIBERATELY excluded (only its hash is bound): its
/// confidentiality is covered by the ratchet AEAD, and keeping the raw key out
/// of any signing-byte buffer means it can never leak through a buffer that is
/// (or might later be) logged — while the hash still cryptographically ties the
/// signature to the exact key bytes, closing the key-substitution replay.
fn key_envelope_signing_bytes(
    cap: &str,
    key_id: &[u8; 16],
    counter: u64,
    rotated_by: &[u8; 32],
    vault_key_hash: &[u8; 32],
) -> Vec<u8> {
    let cap_bytes = cap.as_bytes();
    let mut out =
        Vec::with_capacity(KEY_ENVELOPE_PREFIX.len() + 8 + cap_bytes.len() + 16 + 8 + 32 + 32);
    out.extend_from_slice(KEY_ENVELOPE_PREFIX);
    out.extend_from_slice(&(cap_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(cap_bytes);
    out.extend_from_slice(key_id);
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(rotated_by);
    out.extend_from_slice(vault_key_hash);
    out
}

/// Vault meta key the bucket capability is stored under, once a bucket has
/// been created (or restored) for this vault. Present in cleartext meta —
/// it is a bearer credential, not vault-content key material, and is never
/// logged (see [`SyncClient`]'s method docs).
pub const META_SYNC_CAPABILITY: &str = "sync_capability";
/// Vault meta key the last-used sync server URL is stored under (not
/// secret; recorded so a caller — e.g. the CLI — can default to "the
/// server this vault already syncs with" on a later run).
pub const META_SYNC_SERVER_URL: &str = "sync_server_url";
/// Vault meta key the local pull cursor is stored under, as 8
/// little-endian bytes: the highest server-assigned, per-bucket [`Record::seq`]
/// this vault has verified and merged so far.
///
/// This is deliberately the server-assigned `seq`, not any record's own
/// `version`: `version` is per-item (every brand-new item starts at
/// `version == 1`), so a cursor built from `version` cannot tell "the
/// first item ever written to this bucket" apart from "some other,
/// unrelated item that also happens to be new" — a second device that
/// already pulled the former would incorrectly filter out the latter on
/// its next `since=<cursor>` pull, even though it had never seen it. `seq`
/// is a single counter shared by every record in the bucket regardless of
/// item, so it doesn't have this ambiguity. See [`Vault::pull_records`]'s
/// docs for the full picture (including why the cursor still only ever
/// advances from *verified* records).
pub const META_SYNC_CURSOR: &str = "sync_cursor";
/// Whether the server speaks the E4 epochs API: "1" after `GET /epochs`
/// answered, "0" after it 404'd (old server only, never anything else).
/// Absent means unknown — try once. The flush and the gap-heal both
/// consult it so fallback happens once, not per operation.
pub(crate) const META_EPOCH_ENDPOINT: &str = "rvault.sync.epoch_endpoint";

/// Vault meta key the pinned FOUNDING device's Ed25519 verifying-key bytes
/// are stored under: the local, server-independent trust anchor every
/// device-authorization chain must be verified against on pull (see
/// [`Vault::pull_records`] and [`verified_authorized_devices`]).
///
/// For the device that *creates* a bucket, the founder is itself — set
/// once, at bucket-create time, in [`Vault::ensure_bucket`]. For a device
/// that later joins via pairing (C2 Task 3), this is instead set to the
/// inviting device's key, learned out-of-band during the pairing handshake
/// (never fetched from the server's device list). Whichever way it was
/// set, this value is never overwritten by anything the server returns —
/// that is the entire point: a compromised or malicious server can list
/// whatever devices it likes via `GET /devices`, but it cannot move this
/// client's locally-pinned root of trust.
pub const META_SYNC_FOUNDER_PUB: &str = "sync_founder_pub";

/// Vault meta key the forward-secret delta *pull* cursor is stored under, as
/// 8 little-endian bytes: the highest server-assigned per-`(cap,
/// self_pub)` [`QueueDelta::seq`] this vault has already *processed* off its
/// own recipient queue — whether the delta was applied, found superseded, or
/// dropped as undecryptable.
///
/// Unlike the record cursor ([`META_SYNC_CURSOR`]), this cursor advances past
/// EVERY delta the server hands back, even one that fails to ratchet-decrypt
/// or fails record re-verification. That is deliberate and safe: the durable,
/// independently-verified record store is the source of truth and re-delivers
/// anything a dropped delta would have carried, so refusing to advance past a
/// poison delta would only let a single malicious/garbled queue entry wedge
/// the queue forever (every future `since=<cursor>` fetch returning it again).
/// The delta channel is a best-effort optimization layered on top of records;
/// a delta it cannot use is simply skipped, never retried indefinitely.
pub const META_QUEUE_CURSOR: &str = "queue_cursor";

/// Meta-key prefix for the per-peer, per-item delta *send* watermark. The
/// full key is `delta_sent:<peer-hex>:<item_id>`, storing (8 little-endian
/// bytes) the highest local `Record::version` of that item already enqueued
/// as a delta to that peer. A local item is (re-)enqueued to a peer only when
/// its current version exceeds this watermark, so an unchanged item is never
/// re-deposited round after round (which would otherwise pointlessly fill the
/// recipient's bounded relay queue), while a brand-new item (no watermark
/// yet, read as 0) or an edited one (bumped version) always is.
const DELTA_SENT_PREFIX: &str = "delta_sent:";

/// The result of one `Vault::sync` call: how many local records were
/// actually written to the server, and how many remote records were
/// actually merged into the local store. Records the server rejected as
/// stale (409, already up to date) and records this client rejected on
/// pull (bad signature / unauthorized device / a locally-newer version)
/// are *not* counted in either total.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyncReport {
    pub pushed: usize,
    pub pulled: usize,
    /// How many locally-changed records were successfully encrypted to a
    /// session peer and deposited into that peer's relay queue this sync
    /// (the forward-secret delta *push* path). Purely observational — the
    /// durable record push above is the source of truth; a delta that could
    /// not be enqueued (no session, encrypt/deposit failure) is silently
    /// skipped and simply relies on record sync, so this can be `0` even when
    /// records were pushed.
    pub deltas_pushed: usize,
    /// How many pulled deltas ratchet-decrypted, re-verified as a signed
    /// record, and were applied (LWW) to the local store this sync (the delta
    /// *pull* path). Also purely observational: a delta whose record the
    /// record-pull path already applied first is counted as superseded, not
    /// applied, so this is `0` in the common case where records and deltas
    /// race and records win — it is non-zero only when a delta genuinely
    /// delivered data the record cursor had not.
    pub deltas_applied: usize,
    /// How many rotated vault keys were installed off the delta channel this
    /// sync (F3): a `DeltaPayload::KeyRotation` envelope that decrypted, whose
    /// signature verified under an *authorized* rotating device, and whose key
    /// was adopted into the local keyring (LWW). Also purely observational; a
    /// rejected envelope (unauthorized/revoked rotator, bad signature,
    /// undecryptable) is dropped and never counted.
    pub keys_installed: usize,
}

/// The outcome of running one inbound `Record` through
/// [`Vault::verify_and_apply_record`].
enum RecordVerdict {
    /// Failed authorization or signature verification: not applied, and the
    /// record-pull cursor must NOT advance past its `seq` (it is unauthentic,
    /// so its server-assigned `seq` is not trustworthy).
    Rejected,
    /// Verified-authentic but not applied — an unrecognized item type, or a
    /// version not strictly newer than the local one (LWW). Its `seq` is
    /// trustworthy, so the record-pull cursor may advance past it.
    Superseded,
    /// Verified-authentic and applied (LWW upsert) to the local store.
    Applied,
}

/// What one inbound [`QueueDelta`] resulted in, as decided by
/// [`Vault::apply_one_delta`]. Drives the two independent counters in the
/// [`SyncReport`] (`deltas_applied` vs `keys_installed`); every non-success
/// path (undecryptable, unauthorized, bad signature, superseded) collapses to
/// [`DeltaOutcome::Dropped`], which advances the queue cursor but counts
/// toward neither.
enum DeltaOutcome {
    /// A `DeltaPayload::Record` whose inner record was applied (LWW upsert).
    RecordApplied,
    /// A `DeltaPayload::KeyRotation` whose envelope was authorized, signature-
    /// verified, and installed into the keyring.
    KeyInstalled,
    /// Processed but not applied/installed (dropped): decrypt/verify failure,
    /// unauthorized or since-revoked rotator, or an LWW-superseded record.
    Dropped,
    /// A key-rotation install REFUSED with "vault changed, reopen" (another
    /// handle changed the vault after this one loaded it). The delta is NOT
    /// consumed: the pull loop stops and the queue cursor does NOT advance
    /// past it, so the rotation is re-fetched after the user reopens
    /// (Thomas's condition — nothing is lost).
    Deferred,
}

/// A thin HTTP client for the blind rvault sync server's `/v1/bucket*` API
/// (see `rvault_server::app`). Holds no vault key or plaintext — it only
/// ever moves already-sealed [`Record`]s and public identifiers.
/// A pairbox slot as read back from the server (R6): the writer's public
/// key, the opaque body, and the writer's signature. Verification of the
/// body against `writer_pub` is the CALLER's job (the ceremony layer —
/// `crate::pair` — knows each slot's expected signer and content).
pub struct PairboxSlotView {
    pub writer_pub: [u8; 32],
    pub body: Vec<u8>,
    pub sig: Vec<u8>,
}

pub struct SyncClient {
    base_url: String,
    http: reqwest::Client,
}

/// The result of an E4 epoch write ([`SyncClient::put_epoch`]).
#[derive(Debug)]
pub enum EpochPutReply {
    /// The epoch validated and is the new head (idempotent retry maps
    /// here too).
    Applied,
    /// The route is missing — an old server; never anything else.
    Unsupported,
    /// A different epoch claims the head's own id; carries the server's
    /// current head for the rebase flow.
    Conflict(DeviceEpoch),
}

/// The wire shape of one row from `GET /epochs` (E4).
#[derive(serde::Deserialize)]
struct EpochRowJson {
    #[allow(dead_code)]
    epoch_id: u64,
    blob_hex: String,
}

impl SyncClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        SyncClient {
            base_url: base_url.into(),
            http: reqwest::Client::new(),
        }
    }

    /// Builds `{base_url}/v1/bucket/{cap}/{extra segments...}`, percent-
    /// encoding every dynamic segment (`cap`, and whatever `segments`
    /// contains — e.g. an `item_id`) via `Url::path_segments_mut`, which
    /// escapes path-unsafe bytes (including `/`, `%`, `?`, `#`) per
    /// segment. `cap` and `item_id` are effectively fixed-format values
    /// today (base32 capability, UUID item id), but nothing here should
    /// rely on that: an unescaped path segment built by `format!` would
    /// let a value containing `/` splice in extra path segments (or a `?`
    /// start a bogus query string) if either format ever changes.
    fn bucket_path_url(&self, cap: &str, segments: &[&str]) -> Result<Url> {
        let mut url =
            Url::parse(&self.base_url).map_err(|_| Error::Sync("invalid server url".into()))?;
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| Error::Sync("invalid server url".into()))?;
            path.push("v1").push("bucket").push(cap);
            for &segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    /// Send one request through the server rate limiter: on HTTP 429,
    /// wait out `Retry-After` (bounded) and retry exactly once; a second
    /// 429 surfaces as the distinct, recoverable [`Error::RateLimited`]
    /// (the failed attempt changed no local state — the next sync simply
    /// tries again). Every other status passes through for the caller's
    /// own handling. (Thomas's gate: a burst of syncs must never
    /// surface a bare "server returned 429" as a generic failure that
    /// strands the user's confidence in their edit markers.)
    async fn send_with_limited_retry(
        &self,
        build: impl Fn() -> reqwest::RequestBuilder,
        what: &str,
    ) -> Result<reqwest::Response> {
        /// Longest `Retry-After` this client will actually wait: a
        /// misbehaving or malicious server must not park a sync for hours.
        const MAX_RETRY_AFTER_SECS: u64 = 30;
        for attempt in 0..2 {
            let resp = build()
                .send()
                .await
                .map_err(|_| Error::Sync(format!("{what}: request failed")))?;
            if resp.status() != reqwest::StatusCode::TOO_MANY_REQUESTS {
                return Ok(resp);
            }
            if attempt == 1 {
                return Err(Error::RateLimited);
            }
            let wait = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(1)
                .min(MAX_RETRY_AFTER_SECS);
            tracing::info!("sync: {what} rate-limited; retrying after {wait}s");
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        }
        unreachable!("the loop returns on every path")
    }

    /// `POST /v1/bucket` — create a bucket, returning its capability.
    pub async fn create_bucket(&self, req: &BucketCreate) -> Result<String> {
        #[derive(serde::Deserialize)]
        struct Created {
            cap: String,
        }
        let mut url =
            Url::parse(&self.base_url).map_err(|_| Error::Sync("invalid server url".into()))?;
        url.path_segments_mut()
            .map_err(|_| Error::Sync("invalid server url".into()))?
            .push("v1")
            .push("bucket");
        let resp = self
            .send_with_limited_retry(|| self.http.post(url.clone()).json(req), "create_bucket")
            .await?;
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "create_bucket: server returned {}",
                resp.status()
            )));
        }
        let created: Created = resp
            .json()
            .await
            .map_err(|_| Error::Sync("create_bucket: malformed response".into()))?;
        Ok(created.cap)
    }

    /// `GET /v1/bucket/{cap}/records?since=<since>`.
    pub async fn list_records(&self, cap: &str, since: u64) -> Result<Vec<Record>> {
        let mut url = self.bucket_path_url(cap, &["records"])?;
        url.query_pairs_mut()
            .append_pair("since", &since.to_string());
        let resp = self
            .send_with_limited_retry(|| self.http.get(url.clone()), "list_records")
            .await?;
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "list_records: server returned {}",
                resp.status()
            )));
        }
        resp.json()
            .await
            .map_err(|_| Error::Sync("list_records: malformed response".into()))
    }

    /// `PUT /v1/bucket/{cap}/records/{item_id}`. Returns `Ok(true)` if the
    /// write was applied, `Ok(false)` if the server rejected it as a
    /// stale/already-synced version (HTTP 409) — that is *not* an error,
    /// just "nothing to do".
    pub async fn put_record(&self, cap: &str, rec: &Record) -> Result<bool> {
        let url = self.bucket_path_url(cap, &["records", &rec.item_id])?;
        let resp = self
            .send_with_limited_retry(|| self.http.put(url.clone()).json(rec), "put_record")
            .await?;
        if resp.status() == reqwest::StatusCode::CONFLICT {
            return Ok(false);
        }
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "put_record: server returned {}",
                resp.status()
            )));
        }
        Ok(true)
    }

    /// `PUT /v1/bucket/{cap}/epoch` — the E4 validated epoch write.
    /// `Unsupported` means the route is missing (404) — an old server,
    /// and nothing else; the caller then uses the legacy record path.
    /// `Conflict` carries the server's CURRENT head epoch, the input the
    /// stale-upload rebase needs, in one round trip.
    pub async fn put_epoch(&self, cap: &str, epoch: &DeviceEpoch) -> Result<EpochPutReply> {
        let url = self.bucket_path_url(cap, &["epoch"])?;
        let resp = self
            .send_with_limited_retry(|| self.http.put(url.clone()).json(epoch), "put_epoch")
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(EpochPutReply::Unsupported);
        }
        if resp.status() == reqwest::StatusCode::CONFLICT {
            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|_| Error::Sync("put_epoch: malformed conflict body".into()))?;
            let hex_blob = body
                .get("current_epoch_hex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| Error::Sync("put_epoch: conflict without a head".into()))?;
            let raw = hex::decode(hex_blob)
                .map_err(|_| Error::Sync("put_epoch: malformed conflict head".into()))?;
            let current: DeviceEpoch = bincode::deserialize(&raw)
                .map_err(|_| Error::Sync("put_epoch: malformed conflict head".into()))?;
            return Ok(EpochPutReply::Conflict(current));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Sync(format!(
                "put_epoch: server returned {status}: {body}"
            )));
        }
        Ok(EpochPutReply::Applied)
    }

    /// The server's epochs page size (it caps a page at 100 rows).
    const EPOCHS_PAGE_SIZE: usize = 100;
    /// Safety bound so a misbehaving server cannot page forever.
    const EPOCHS_MAX_ROWS: usize = 10_000;

    /// `GET /v1/bucket/{cap}/epochs?after=N` — the E4 gap-healing read.
    /// `Ok(None)` is the old-server answer (404): the caller heals via
    /// the legacy record row instead, and remembers not to ask again.
    pub async fn epochs_after(&self, cap: &str, after: u64) -> Result<Option<Vec<DeviceEpoch>>> {
        let url = self.bucket_path_url(cap, &["epochs"])?;
        let resp = self
            .send_with_limited_retry(
                || {
                    self.http
                        .get(url.clone())
                        .query(&[("after", after.to_string())])
                },
                "epochs_after",
            )
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "epochs_after: server returned {}",
                resp.status()
            )));
        }
        let rows: Vec<EpochRowJson> = resp
            .json()
            .await
            .map_err(|_| Error::Sync("epochs_after: malformed body".into()))?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let raw = hex::decode(row.blob_hex)
                .map_err(|_| Error::Sync("epochs_after: malformed blob".into()))?;
            out.push(
                bincode::deserialize(&raw)
                    .map_err(|_| Error::Sync("epochs_after: malformed epoch".into()))?,
            );
        }
        Ok(Some(out))
    }

    /// Fetches EVERY epoch row after `after`, paging until a short page
    /// comes back. A single `epochs_after` call only sees the first
    /// page (100 rows), so `rows.last()` is not the server's true head
    /// once a bucket holds more than a page of history — the backfill's
    /// fork check must run against the true head, and gap-healing must
    /// not stop mid-gap. `Ok(None)` means the endpoint does not exist
    /// (old server), same as `epochs_after`. A 404 on a LATER page is
    /// refused with an error ("endpoint vanished mid-fetch") — the
    /// endpoint answered the first page, so it exists; a vanishing act
    /// mid-fetch means the answer set is untrusted, not complete.
    pub async fn epochs_all(&self, cap: &str, after: u64) -> Result<Option<Vec<DeviceEpoch>>> {
        let mut out = Vec::new();
        let mut cursor = after;
        let mut first_page = true;
        loop {
            match self.epochs_after(cap, cursor).await? {
                None if first_page => return Ok(None),
                // A 404 on a LATER page is not end-of-data: it means the
                // server cut us off mid-chain. Refuse rather than feed
                // the fork check a head the server made up.
                None => {
                    return Err(Error::Sync(
                        "epochs_all: endpoint vanished mid-fetch".into(),
                    ));
                }
                Some(page) => {
                    first_page = false;
                    let full = page.len() >= Self::EPOCHS_PAGE_SIZE;
                    // The server is untrusted: every row's id must be
                    // strictly greater than the previous one and greater
                    // than the cursor we asked after. Out-of-order or
                    // repeating ids are refused (and repeating ids would
                    // otherwise loop until the row cap).
                    let mut prev = cursor;
                    for row in &page {
                        if row.epoch_id <= prev {
                            return Err(Error::Sync(format!(
                                "epochs_all: server returned non-increasing id {} after {prev}",
                                row.epoch_id
                            )));
                        }
                        prev = row.epoch_id;
                    }
                    if let Some(last) = page.last() {
                        cursor = last.epoch_id;
                    }
                    out.extend(page);
                    if out.len() >= Self::EPOCHS_MAX_ROWS {
                        return Err(Error::Sync(
                            "epochs_all: server never stops paging (row cap)".into(),
                        ));
                    }
                    if !full {
                        break;
                    }
                }
            }
        }
        Ok(Some(out))
    }

    /// `GET /v1/bucket/{cap}/devices` — every device the server currently
    /// *claims* is authorized to write to this bucket.
    ///
    /// This raw list is never trusted on its own say-so for pull-side
    /// authorization decisions: a malicious/compromised server could
    /// fabricate a self-signed `DeviceEntry` for a key it controls and
    /// have this client apply forged records "from" it. Instead,
    /// [`Vault::pull_records`] feeds this list through
    /// [`verified_authorized_devices`], which independently re-verifies
    /// every entry's `auth_sig` and only admits devices whose
    /// authorization chains all the way back to this vault's *locally
    /// pinned* founding device ([`META_SYNC_FOUNDER_PUB`]) — never simply
    /// whatever the server hands back.
    pub async fn list_devices(&self, cap: &str) -> Result<Vec<DeviceEntry>> {
        let url = self.bucket_path_url(cap, &["devices"])?;
        let resp = self
            .send_with_limited_retry(|| self.http.get(url.clone()), "list_devices")
            .await?;
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "list_devices: server returned {}",
                resp.status()
            )));
        }
        resp.json()
            .await
            .map_err(|_| Error::Sync("list_devices: malformed response".into()))
    }

    /// `POST /v1/bucket/{cap}/devices` — authorize a new device, attested
    /// by an already-authorized one (`entry.authorized_by`). The caller is
    /// responsible for having produced `entry.auth_sig` correctly (over
    /// [`authorize_device_bytes`]`(cap, entry.device_pub,
    /// entry.op_counter)`) and for choosing a fresh `entry.op_counter` —
    /// this method is a thin HTTP wrapper, it performs no signing or
    /// counter bookkeeping of its own. Returns `Ok(false)` (not an error)
    /// if the server rejects the request as a stale/replayed `op_counter`
    /// (HTTP 409).
    pub async fn add_device(&self, cap: &str, entry: &DeviceEntry) -> Result<bool> {
        let url = self.bucket_path_url(cap, &["devices"])?;
        let resp = self
            .send_with_limited_retry(|| self.http.post(url.clone()).json(entry), "add_device")
            .await?;
        if resp.status() == reqwest::StatusCode::CONFLICT {
            return Ok(false);
        }
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "add_device: server returned {}",
                resp.status()
            )));
        }
        Ok(true)
    }

    /// `DELETE /v1/bucket/{cap}/devices/{pubkey}` — revoke a device,
    /// attested by a *different*, already-authorized device (see
    /// `rvault_server::app::remove_device`'s docs for the full set of
    /// server-side checks: signature over [`revoke_device_bytes`], the
    /// signer must not equal the target, and a strict-successor
    /// `op_counter`). The caller is responsible for producing `req` — this
    /// is a thin HTTP wrapper, same as [`SyncClient::add_device`]. Returns
    /// `Ok(false)` (not an error) if the server rejects the request as a
    /// stale/replayed `op_counter` (HTTP 409); any other non-success (e.g.
    /// a 403 self-revoke or an unauthorized signer) is an `Err`.
    pub async fn revoke_device(
        &self,
        cap: &str,
        target: &[u8; 32],
        req: &RevokeDevice,
    ) -> Result<bool> {
        let url = self.bucket_path_url(cap, &["devices", &hex::encode(target)])?;
        let resp = self
            .send_with_limited_retry(|| self.http.delete(url.clone()).json(req), "revoke_device")
            .await?;
        if resp.status() == reqwest::StatusCode::CONFLICT {
            return Ok(false);
        }
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "revoke_device: server returned {}",
                resp.status()
            )));
        }
        Ok(true)
    }

    /// `PUT /v1/pairbox/{slot_hash}/{slot}` — write a pairbox slot (R6,
    /// spec §6.5). `slot_hash` is H(token) hex — the raw token never
    /// crosses the wire. Returns `Ok(false)` on a one-write conflict
    /// (409: different content already present); an idempotent replay of
    /// the same write is `Ok(true)`.
    pub async fn pairbox_put(
        &self,
        slot_hash: &[u8; 32],
        slot: &str,
        writer_pub: &[u8; 32],
        body: &[u8],
        sig: &[u8],
        bucket: Option<&str>,
    ) -> Result<()> {
        let url = format!(
            "{}/v1/pairbox/{}/{}",
            self.base_url.trim_end_matches('/'),
            hex::encode(slot_hash),
            slot
        );
        let mut req = serde_json::json!({
            "writer_pub": hex::encode(writer_pub),
            "body": hex::encode(body),
            "sig": hex::encode(sig),
        });
        if let Some(cap) = bucket {
            req["bucket"] = serde_json::Value::String(cap.to_string());
        }
        let resp = self
            .send_with_limited_retry(|| self.http.put(url.clone()).json(&req), "pairbox_put")
            .await?;
        // R6 (Thomas's review): a conflict is not a boolean to ignore —
        // it is the clearest sign of interception (or a reused code), and
        // a burn is final. Both are typed errors so the ceremony aborts.
        if resp.status() == reqwest::StatusCode::CONFLICT {
            return Err(Error::PairingConflict);
        }
        if resp.status() == reqwest::StatusCode::GONE {
            return Err(Error::PairingBurned);
        }
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "pairbox_put: server returned {}",
                resp.status()
            )));
        }
        Ok(())
    }

    /// `GET /v1/pairbox/{slot_hash}/{slot}` — read a slot, `Ok(None)` when
    /// absent or expired. For the `deposit` slot, `fetcher` must be
    /// `Some((b_identity_pub, sig over pairbox_fetch_bytes))` — the server
    /// gates the deposit on the join writer's key.
    pub async fn pairbox_get(
        &self,
        slot_hash: &[u8; 32],
        slot: &str,
        fetcher: Option<(&[u8; 32], &[u8])>,
    ) -> Result<Option<PairboxSlotView>> {
        let mut url = format!(
            "{}/v1/pairbox/{}/{}",
            self.base_url.trim_end_matches('/'),
            hex::encode(slot_hash),
            slot
        );
        if let Some((pub_key, sig)) = fetcher {
            url = format!(
                "{url}?pub={}&sig={}",
                hex::encode(pub_key),
                hex::encode(sig)
            );
        }
        let resp = self
            .send_with_limited_retry(|| self.http.get(url.clone()), "pairbox_get")
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "pairbox_get: server returned {}",
                resp.status()
            )));
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|_| Error::Sync("pairbox_get: malformed response".into()))?;
        let hex_field = |name: &str| -> Result<Vec<u8>> {
            hex::decode(
                v[name]
                    .as_str()
                    .ok_or_else(|| Error::Sync("pairbox_get: malformed response".into()))?,
            )
            .map_err(|_| Error::Sync("pairbox_get: malformed response".into()))
        };
        let writer_vec = hex_field("writer_pub")?;
        let writer_pub: [u8; 32] = writer_vec
            .try_into()
            .map_err(|_| Error::Sync("pairbox_get: malformed writer".into()))?;
        Ok(Some(PairboxSlotView {
            writer_pub,
            body: hex_field("body")?,
            sig: hex_field("sig")?,
        }))
    }

    /// `DELETE /v1/pairbox/{slot_hash}/{slot}` — delete a slot as its
    /// writer (signature over `pairbox_delete_bytes`).
    pub async fn pairbox_delete(
        &self,
        slot_hash: &[u8; 32],
        slot: &str,
        writer_pub: &[u8; 32],
        sig: &[u8],
    ) -> Result<()> {
        let url = format!(
            "{}/v1/pairbox/{}/{}",
            self.base_url.trim_end_matches('/'),
            hex::encode(slot_hash),
            slot
        );
        let req = serde_json::json!({
            "writer_pub": hex::encode(writer_pub),
            "sig": hex::encode(sig),
        });
        let resp = self
            .send_with_limited_retry(
                || self.http.delete(url.clone()).json(&req),
                "pairbox_delete",
            )
            .await?;
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "pairbox_delete: server returned {}",
                resp.status()
            )));
        }
        Ok(())
    }

    /// `POST /v1/bucket/{cap}/queue/{recipient_pub}` — deposit one opaque,
    /// ratchet-encrypted delta into a recipient device's relay queue (E2/E3;
    /// see `rvault_server::app::queue_deposit`). The server only ever sees
    /// `delta.ct` as opaque bytes: it holds no ratchet state and cannot
    /// decrypt it, the same blind-relay boundary as
    /// [`SyncClient::put_record`]. The caller is responsible for having
    /// produced `delta.sig` (an Ed25519 signature by `delta.sender_pub` over
    /// [`queue_deposit_bytes`]) and for setting `delta.seq = 0` — this method
    /// is a thin HTTP wrapper that performs no signing. Returns the
    /// server-assigned delivery `seq` on success.
    pub async fn queue_deposit(&self, cap: &str, delta: &QueueDelta) -> Result<u64> {
        #[derive(serde::Deserialize)]
        struct Deposited {
            seq: u64,
        }
        let url = self.bucket_path_url(cap, &["queue", &hex::encode(delta.recipient_pub)])?;
        let resp = self
            .send_with_limited_retry(|| self.http.post(url.clone()).json(delta), "queue_deposit")
            .await?;
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "queue_deposit: server returned {}",
                resp.status()
            )));
        }
        let deposited: Deposited = resp
            .json()
            .await
            .map_err(|_| Error::Sync("queue_deposit: malformed response".into()))?;
        Ok(deposited.seq)
    }

    /// `GET /v1/bucket/{cap}/queue/{self_pub}?sig=<hex>&since=<u64>` — list
    /// every non-expired delta queued for `self_pub` with `seq > since`. `sig`
    /// must be a valid Ed25519 signature by `self_pub` over
    /// [`queue_fetch_bytes`]`(cap, self_pub)` (proof of key possession, not
    /// merely holding the capability); the caller produces it. Unlike
    /// [`SyncClient::pair_fetch`] this never consumes — deltas stay listable
    /// (subject to server-side TTL) across repeated fetches, so the caller's
    /// own `since` cursor drives incremental pull.
    pub async fn list_queue(
        &self,
        cap: &str,
        self_pub: &[u8; 32],
        since: u64,
        sig: &[u8],
    ) -> Result<Vec<QueueDelta>> {
        let mut url = self.bucket_path_url(cap, &["queue", &hex::encode(self_pub)])?;
        url.query_pairs_mut()
            .append_pair("sig", &hex::encode(sig))
            .append_pair("since", &since.to_string());
        let resp = self
            .send_with_limited_retry(|| self.http.get(url.clone()), "list_queue")
            .await?;
        if !resp.status().is_success() {
            return Err(Error::Sync(format!(
                "list_queue: server returned {}",
                resp.status()
            )));
        }
        resp.json()
            .await
            .map_err(|_| Error::Sync("list_queue: malformed response".into()))
    }
}

/// Verifies the founding-device-anchored authorization chain over `devices`
/// (as fetched from `GET /v1/bucket/{cap}/devices`) and returns the set of
/// device public keys this client can independently confirm are legitimate
/// — i.e. that `founder` itself, plus every device transitively authorized
/// by an already-trusted device, with a correctly-verifying `auth_sig` over
/// [`authorize_device_bytes`]`(cap, device_pub, op_counter)`.
///
/// `founder` is always trusted outright (it's this client's own local
/// anchor — see [`META_SYNC_FOUNDER_PUB`]'s docs); it needs no entry in
/// `devices` at all, though in practice it always has one (the
/// self-attested entry `BlobStore::create_bucket` stores, signed over
/// `bucket_create_bytes` rather than `authorize_device_bytes` — a
/// different domain this function never checks the founder's entry
/// against, precisely because the founder doesn't need to prove anything
/// to itself).
///
/// The closure runs to a fixed point (repeated passes over the remaining
/// unverified entries until a pass admits nothing new), so a chain of any
/// depth — founder → device B → device C → ... — is fully resolved
/// regardless of what order `devices` lists them in. This is a simple
/// O(n²) worst case over the (small, human-scale) number of devices in a
/// bucket, which is more than fast enough here.
///
/// Devices that never end up chaining to `founder` — including a
/// self-signed `DeviceEntry` a malicious/compromised server fabricates for
/// a key it controls, whose `authorized_by` is never anything this
/// function already trusts — are silently excluded, not treated as an
/// error: an untrusted device is exactly as if it were absent from the
/// bucket, from this client's perspective.
pub(crate) fn verified_authorized_devices(
    cap: &str,
    founder: &[u8; 32],
    devices: &[DeviceEntry],
) -> HashSet<[u8; 32]> {
    let mut trusted: HashSet<[u8; 32]> = HashSet::new();
    trusted.insert(*founder);

    let mut remaining: Vec<&DeviceEntry> = devices.iter().collect();
    loop {
        let mut admitted_this_pass = false;
        remaining.retain(|entry| {
            if trusted.contains(&entry.device_pub) {
                // Already trusted (e.g. the founder's own entry, or
                // admitted in an earlier pass) — nothing left to do with
                // this entry.
                return false;
            }
            if !trusted.contains(&entry.authorized_by) {
                // The authorizing device isn't (yet) known-trusted; keep
                // this entry around in case a later pass trusts it.
                return true;
            }
            let signing_bytes = authorize_device_bytes(cap, &entry.device_pub, entry.op_counter);
            if device_auth_sig_is_valid(&entry.authorized_by, &signing_bytes, &entry.auth_sig) {
                trusted.insert(entry.device_pub);
                admitted_this_pass = true;
            }
            // Whether verified or not, this entry has been fully evaluated
            // against its (now-trusted) authorizer and never needs
            // reconsidering: an invalid signature won't become valid on a
            // later pass.
            false
        });
        if !admitted_this_pass {
            break;
        }
    }
    trusted
}

/// Verifies `sig` is a valid Ed25519 signature by `pubkey` over `message`.
/// Never panics on malformed key/signature bytes — both are
/// server-supplied, attacker-controlled wire input.
fn device_auth_sig_is_valid(pubkey: &[u8; 32], message: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(sig) else {
        return false;
    };
    vk.verify(message, &signature).is_ok()
}

/// Computes the `op_counter` to use when building a *fresh*
/// `authorize_device_bytes`/`revoke_device_bytes` attestation: one greater
/// than the highest `op_counter` currently observed across `devices` (as
/// returned by `GET /devices`).
///
/// The server enforces this as an exact-successor check, not merely `>`
/// (see `rvault_server`'s `BlobStore::add_device_checked`/
/// `remove_device_checked` docs for why: a bare `>` check would let a
/// single authorized device submit `op_counter = u64::MAX` once and
/// permanently brick every future device mutation on the bucket). The
/// founding device's own entry establishes the baseline at `0`
/// (`BlobStore::create_bucket`'s docs), so a bucket with only the founder
/// authorized yields `1` here — exactly the value the server expects for
/// its first real device mutation.
///
/// `devices` should always include at least the founder's own entry in
/// practice, but this degrades safely (returns `1`) even if it were
/// somehow empty. Uses `saturating_add` rather than plain `+` purely as a
/// defensive belt-and-braces measure: reaching `u64::MAX` here would
/// require that many real, one-at-a-time accepted device mutations first,
/// which is not a realistic concern, but a saturating add can never panic
/// even in that pathological case (the resulting `op_counter` would then
/// simply be rejected by the server as a non-successor, same as any other
/// invalid value, rather than this client crashing while computing it).
pub fn next_device_op_counter(devices: &[DeviceEntry]) -> u64 {
    devices
        .iter()
        .map(|d| d.op_counter)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Verifies `rec.sig` is a valid Ed25519 signature by `rec.device_pub` over
/// `signing_bytes`. Never panics on malformed key/signature bytes — both
/// are attacker-controlled wire input.
fn signature_is_valid(rec: &Record, signing_bytes: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(&rec.device_pub) else {
        return false;
    };
    let Ok(sig) = Signature::try_from(rec.sig.as_slice()) else {
        return false;
    };
    vk.verify(signing_bytes, &sig).is_ok()
}

impl Vault {
    /// Ensures a bucket exists on `server_url` (self-signed, creating one
    /// on first sync), pushes every local record, pulls and independently
    /// re-verifies remote records newer than the local cursor, and merges
    /// them into the local store by last-writer-wins (a remote record is
    /// only ever applied if its `version` is strictly greater than the
    /// local one — a higher or equal local version is never overwritten).
    /// Advances the local cursor to the highest *verified-authentic*
    /// remote [`Record::seq`] observed (see [`Vault::pull_records`]'s
    /// docs). Returns how many records were actually written in each
    /// direction.
    pub fn sync(&mut self, server_url: &str) -> Result<SyncReport> {
        // Control operation: fails closed on a tampered control blob (R5,
        // spec §4.3) — a tampered vault must not sync.
        self.require_control_ok()?;
        // §5.3 rule 6: the held epoch removed this device — sync identity
        // use is dropped (the vault stays readable and exportable).
        if crate::epoch::removed_by_epoch(self.store())? {
            return Err(Error::Sync(
                "this device was removed from the vault's device set by an epoch".into(),
            ));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start sync runtime: {e}")))?;
        rt.block_on(self.sync_async(server_url))
    }

    async fn sync_async(&mut self, server_url: &str) -> Result<SyncReport> {
        let client = SyncClient::new(server_url);
        let cap = self.ensure_bucket(&client, server_url).await?;

        // E3 commit-then-upload (spec §5.7): a locally pinned epoch
        // upload pending from an earlier flow — or from a crash between
        // pin and upload — completes here, before the pull, so the pull
        // then sees the freshest server state. A failed flush leaves the
        // pending record standing; the next sync retries.
        if let Err(e) = self.flush_pending_epoch_upload_async(server_url).await {
            tracing::warn!("sync: pending epoch upload flush failed: {e}");
        }

        // Signed-record sync is the durable source of truth and always runs
        // first (and can still return an error that aborts sync — e.g. the
        // server is unreachable). The two ratchet-delta phases are layered on
        // top as a best-effort optimization: they return plain counts, never a
        // `Result`, so no ratchet path (no session, encrypt/decrypt failure,
        // bincode failure, verify failure, deposit/fetch failure) can ever
        // abort a sync — carry-forward #5, "non-blocking is absolute".
        let pushed = self.push_records(&client, &cap).await?;
        let deltas_pushed = self.push_deltas(&client, &cap).await;
        // The authorized-device set is fetched ONCE per sync and shared by
        // the record pull, the epoch gap-heal and the delta pull (Thomas,
        // gate: two `list_devices` per sync was half the chatter that
        // tripped the server's burst limit in a pairing round trip). The
        // delta push keeps its own lazy fetch: it only runs while a key
        // envelope is pending, and fails closed on its own.
        let authorized = self.authorized_devices(&client, &cap).await?;
        let pulled = self.pull_records(&client, &cap, &authorized).await?;
        let (deltas_applied, keys_installed) = self.pull_deltas(&client, &cap, &authorized).await;

        Ok(SyncReport {
            pushed,
            pulled,
            deltas_pushed,
            deltas_applied,
            keys_installed,
        })
    }

    /// Returns the bucket capability, creating (and persisting) a new
    /// bucket self-signed by this device if none is stored yet.
    async fn ensure_bucket(
        &self,
        client: &SyncClient,
        server_url: &str,
    ) -> Result<Zeroizing<String>> {
        // The writes below are blob-governed: verify the stored blob matches
        // the live fields BEFORE changing them, so the closing re-seal never
        // blesses unverified values.
        self.verify_control_current()?;
        let cap = match self.store().get_meta(META_SYNC_CAPABILITY)? {
            Some(blob) => {
                let cap = Zeroizing::new(
                    String::from_utf8(blob)
                        .map_err(|_| Error::Storage("corrupt sync capability".into()))?,
                );
                // Upgrade backfill: a vault that already had a bucket
                // capability before founder-pinning existed (i.e. it last
                // synced under a pre-C2 build) has no `sync_founder_pub`
                // meta yet. Left unset, `pull_records` would trust nobody
                // and silently stop pulling even this vault's own
                // previously-pushed records. The only device such a vault
                // could ever have been trusting is itself (pre-C2 sync was
                // single-device-only), so backfilling the founder to
                // `self.device_pub()` here is exactly the retroactively
                // correct value, not a guess — and it only ever fires once,
                // since every vault that goes through the `None` branch
                // below (or a future pairing flow) already has this meta
                // set from the moment a bucket capability first appears.
                if self.store().get_meta(META_SYNC_FOUNDER_PUB)?.is_none() {
                    let device_pub = self.device_pub()?;
                    self.store().put_meta(META_SYNC_FOUNDER_PUB, &device_pub)?;
                }
                cap
            }
            None => {
                let device_pub = self.device_pub()?;
                let self_sig = self.sign_canonical(&bucket_create_bytes(&device_pub))?;
                let cap = client
                    .create_bucket(&BucketCreate {
                        device_pub,
                        self_sig,
                    })
                    .await?;
                self.store()
                    .put_meta(META_SYNC_CAPABILITY, cap.as_bytes())?;
                // Pin the founding device: for the device that CREATES the
                // bucket, the founder is itself. This is the local,
                // server-independent trust anchor `pull_records` verifies
                // every other device's authorization chain against — see
                // `META_SYNC_FOUNDER_PUB`'s docs. A device that instead
                // *joins* an existing bucket via pairing (C2 Task 3) sets
                // this to the inviting device's key instead, learned during
                // the pairing handshake, not here.
                self.store().put_meta(META_SYNC_FOUNDER_PUB, &device_pub)?;
                Zeroizing::new(cap)
            }
        };
        self.store()
            .put_meta(META_SYNC_SERVER_URL, server_url.as_bytes())?;
        // The founder pin / capability / server URL are blob-governed:
        // re-MAC the control blob, the commit marker for the repoint.
        self.rewrite_control_blob()?;
        Ok(cap)
    }

    /// Pushes every locally-sealed record, signed fresh each call. Records
    /// the server accepts as a strictly newer version count toward
    /// `pushed`; records it rejects as stale/already-synced (409) do not
    /// (that is expected steady-state behavior on a repeat sync, not an
    /// error).
    ///
    /// The device identity is decrypted from meta exactly once (via
    /// `self.device_identity()`) and reused to sign every record in the
    /// loop, instead of going through `self.sign_canonical` (which
    /// re-decrypts the identity from meta on every call) once per record —
    /// on a vault with many items that's one Argon2-free-but-still-real
    /// decrypt-and-parse per item instead of one for the whole push. The
    /// identity is scoped to this function and zeroized on drop
    /// (`IdentityKey: ZeroizeOnDrop`), same as before. The bytes signed —
    /// `record_signing_bytes(cap, &rec)` — and the signing key are
    /// unchanged, so signatures are byte-identical to the old per-call path.
    async fn push_records(&self, client: &SyncClient, cap: &str) -> Result<usize> {
        let id = self.device_identity()?;
        let device_pub = id.verifying_key.to_bytes();
        let mut pushed = 0usize;
        for sealed in self.store().list()? {
            let mut rec = Record {
                item_id: sealed.id,
                item_type_tag: item_type_tag(sealed.item_type),
                version: sealed.version,
                // Descriptive metadata ONLY: newly-added items seal under the
                // v3 AAD, so label it v3. `seal_format` MUST NOT be used to pick
                // the AAD on decrypt — `open_with_format` trials v3→v2→v1 and is
                // the sole authority on which AAD authenticated the ciphertext.
                seal_format: SEAL_V3,
                key_id: sealed.key_id,
                nonce: sealed.nonce,
                ct: sealed.ct,
                updated_at: now_millis(),
                device_pub,
                sig: Vec::new(),
                // Server-authoritative (see `Record::seq`'s doc comment):
                // this client never assigns its own seq, the server does
                // on write and returns the real value on the next pull.
                seq: 0,
            };
            let signing_bytes = record_signing_bytes(cap, &rec);
            rec.sig = id.sign(&signing_bytes).to_vec();
            if client.put_record(cap, &rec).await? {
                pushed += 1;
                // The edit is confirmed on the server: the concurrent-edit
                // marker for this id is done.
                self.edit_base_clear(&rec.item_id)?;
            }
            // A rejected push of a marked edit is the 409 case (the
            // server holds a version at or above ours — the other
            // device's edit won the race): the marker stays, and this
            // same sync's pull applies the conflict rule (adopt theirs,
            // keep ours as a conflict copy).
        }
        Ok(pushed)
    }

    /// Pulls every record newer than the local cursor and merges by LWW.
    ///
    /// Two independent client-side trust decisions gate every pulled
    /// record, and **neither trusts the server**:
    ///
    /// 1. **Authorization**: `rec.device_pub` must belong to the set of
    ///    devices this client can independently verify chain back to the
    ///    bucket's founding device — this vault's locally-pinned trust
    ///    anchor (see [`META_SYNC_FOUNDER_PUB`]'s docs), computed by
    ///    [`verified_authorized_devices`] from `GET /devices`'s response.
    ///    This deliberately does *not* trust the server's `GET /devices`
    ///    list on its own say-so: that list is server-controlled data, and
    ///    blindly trusting it would let a malicious/compromised server
    ///    fabricate its own keypair, sign a perfectly valid-looking record
    ///    with it, add a matching self-signed `DeviceEntry` to make that
    ///    key look "authorized", and have this client apply the forgery —
    ///    overwriting a real local item with attacker-chosen (and
    ///    undecryptable, since it's not actually sealed under this
    ///    vault's key) ciphertext. Instead, every entry's `auth_sig` is
    ///    independently re-verified and must chain — possibly transitively
    ///    — back to the pinned founder; a fabricated entry's
    ///    `authorized_by` can never be shown to do that, so it is silently
    ///    excluded from the trusted set. If no founder has been pinned yet
    ///    (shouldn't happen once a bucket has ever been created/joined by
    ///    this vault — see [`Vault::ensure_bucket`]), the trusted set is
    ///    empty and nothing is pulled: fail closed, not open.
    /// 2. **Signature**: `rec.sig` must verify against
    ///    `record_signing_bytes(cap, &rec)` under `rec.device_pub` (which,
    ///    by (1), must already belong to the verified-trusted set).
    ///
    /// The local pull cursor (the highest [`Record::seq`] merged so far —
    /// see [`META_SYNC_CURSOR`]'s docs for why `seq`, not `version`) only
    /// advances past a record's `seq` **after** both checks pass. This is
    /// load-bearing, not cosmetic: if an unverified record's `seq` were
    /// folded into the cursor before (or regardless of) these checks, a
    /// single malicious response containing one junk record with a huge
    /// `seq` would permanently wedge this vault — every future
    /// `since=<cursor>` fetch would return nothing, forever, even for
    /// genuinely new legitimate records the client has never actually
    /// seen. Note that `seq` itself is never signed (it's server-assigned
    /// — see [`Record::seq`]'s doc comment): advancing the cursor from it
    /// only ever happens *after* `rec`'s signature has already
    /// authenticated everything else about the record, so a malicious
    /// server can at worst choose to omit/reorder records it returns (a
    /// pre-existing availability limitation), never forge one.
    async fn pull_records(
        &self,
        client: &SyncClient,
        cap: &str,
        authorized: &HashSet<[u8; 32]>,
    ) -> Result<usize> {
        let cursor = self.sync_cursor()?;

        let records = client.list_records(cap, cursor).await?;
        let mut pulled = 0usize;
        let mut max_seq = cursor;

        for rec in records {
            match self.verify_and_apply_record(cap, &rec, &authorized)? {
                // Not a verified-chained device or a bad/forged signature:
                // reject, do not apply, do not advance the cursor.
                RecordVerdict::Rejected => continue,
                // Verified-authentic (self-signed by an authorized device):
                // its server-assigned `seq` is trustworthy information about
                // how far this bucket has progressed, so the cursor advances
                // regardless of whether the record ended up applied.
                RecordVerdict::Superseded => {
                    max_seq = max_seq.max(rec.seq);
                }
                RecordVerdict::Applied => {
                    max_seq = max_seq.max(rec.seq);
                    pulled += 1;
                }
            }
        }

        if max_seq > cursor {
            self.store()
                .put_meta(META_SYNC_CURSOR, &max_seq.to_le_bytes())?;
        }
        self.heal_epoch_gap(client, cap, authorized).await?;
        Ok(pulled)
    }

    /// E4 gap-heal: the legacy 0xFE record row only ever carries the
    /// LATEST epoch, so a client more than one epoch behind cannot chain
    /// from it. When the epochs endpoint answers, fetch what was missed
    /// and apply each in order through the same fully-validated path;
    /// when it 404s (an old server, and nothing else), remember not to
    /// ask again. Failures degrade to the legacy row, never to skipping
    /// validation.
    async fn heal_epoch_gap(
        &self,
        client: &SyncClient,
        cap: &str,
        authorized: &HashSet<[u8; 32]>,
    ) -> Result<()> {
        let known_old_server = self
            .store()
            .get_meta(META_EPOCH_ENDPOINT)?
            .map(|v| v == b"0")
            .unwrap_or(false);
        let after = crate::epoch::load_current(self.store(), cap)?
            .map(|h| h.epoch_id)
            .unwrap_or(0);
        // Even while the endpoint is remembered as unavailable, probe it
        // once per sync: the server may have been upgraded since, and
        // nothing would otherwise send the client back to the endpoint.
        // A 404 stays quiet (still an old server); an answer flips the
        // flag and heals.
        match client.epochs_all(cap, after).await {
            Ok(None) => {
                // Old server: remember, and keep healing via the record row.
                if self.store().put_meta(META_EPOCH_ENDPOINT, b"0").is_err() {
                    tracing::warn!("epoch: failed to persist endpoint-unavailable flag");
                }
                if !known_old_server {
                    tracing::info!("epoch: epochs endpoint unavailable; using the record row");
                }
            }
            Ok(Some(epochs)) => {
                if self.store().put_meta(META_EPOCH_ENDPOINT, b"1").is_err() {
                    tracing::warn!("epoch: failed to persist endpoint-available flag");
                }
                for epoch in epochs {
                    match self.apply_pulled_epoch(cap, &epoch, authorized)? {
                        crate::epoch::EpochApply::Rejected(why) => {
                            tracing::warn!("epoch: gap-heal epoch rejected: {why}")
                        }
                        crate::epoch::EpochApply::IgnoredStale => {}
                        other => {
                            tracing::info!("epoch: gap-heal applied ({other:?})");
                        }
                    }
                }
            }
            Err(e) => {
                // A flaky endpoint degrades to the legacy record row; the
                // flag is left untouched so a later sync tries again.
                tracing::warn!("epoch: gap-heal fetch failed: {e}");
            }
        }
        Ok(())
    }

    /// Computes the founder-anchored trusted-device set for `cap` exactly as
    /// [`Vault::pull_records`] does — used by both the record-pull and the
    /// delta-pull paths so a delta's decrypted record is re-verified against
    /// the identical authorization set a directly-pulled record would be.
    /// With no locally-pinned founder, trusts nobody (fail closed).
    async fn authorized_devices(
        &self,
        client: &SyncClient,
        cap: &str,
    ) -> Result<HashSet<[u8; 32]>> {
        let Some(founder) = self.sync_founder_pub()? else {
            // No locally-pinned founder: trust nobody (fail closed). Nothing to
            // prune either.
            return Ok(HashSet::new());
        };
        // E5 cutover (spec §5.9 step 4, the maintainer's decision): with an
        // epoch held, admission comes from the locally VALIDATED epoch set
        // alone — no walk, no tombstones, no known-set. This is also exactly
        // the set `apply_pulled_epoch`'s two consumers want: challenger
        // validation compares against the HELD epoch's devices, and the
        // genesis-trust check is unreachable while an epoch is held.
        if let Some(current) = crate::epoch::load_current(self.store(), cap)? {
            let trusted: HashSet<[u8; 32]> = current.devices.into_iter().collect();
            // Sessions with peers outside the epoch set must die: `push_deltas`
            // sends record deltas to EVERY session peer, so a lingering
            // session would keep feeding a removed device items the record
            // path already refuses it. (Legitimate sessions only ever exist
            // for in-epoch devices: a device joins the epoch before pairing.)
            if let Ok(peers) = list_session_peers(self.store()) {
                for peer in peers {
                    if !trusted.contains(&peer) && delete_session(self.store(), &peer).is_err() {
                        tracing::warn!("epoch: failed to delete a removed peer's session");
                    }
                }
            }
            return Ok(trusted);
        }
        // Pre-genesis legacy bucket: the walk + tombstone path below still
        // applies (an unmigrated bucket's only revocation mechanism).
        let devices = client.list_devices(cap).await?;
        let mut trusted = verified_authorized_devices(cap, &founder, &devices);

        // Grow the persisted "ever seen founder-authorized" set (E4): union the
        // current founder-verified members in (each was independently
        // chain-verified when admitted, so remembering it is safe). This set is
        // the server-independent basis for admitting a NON-founder revoker whose
        // own `DeviceEntry` a malicious server is withholding this round — see
        // `tombstone`'s module docs ("Why the persisted known set").
        let mut known = tombstone::load_known_devices(self.store());
        let mut known_changed = false;
        for d in &trusted {
            if known.insert(*d) {
                known_changed = true;
            }
        }
        if known_changed && tombstone::save_known_devices(self.store(), &known).is_err() {
            tracing::warn!("tombstone: failed to persist known-device set");
        }

        // Honor revocation tombstones — server-independently. Discover the
        // tombstone records the server relays over `/records`, and honor them
        // against `known` (the ever-seen set, which already ⊇ the current
        // founder-verified set) in a single ASCENDING-op_counter pass so a
        // since-revoked device cannot sign newly-honored tombstones (see
        // `honor_tombstones`). Merge into this vault's locally-persisted
        // revoked-device set, then prune EVERY persisted revoked device out of
        // `trusted` before it admits any record OR delta writer, and delete
        // ratchet sessions with revoked peers. Loading the full persisted
        // revoked set (not only what the server served this round) is what keeps
        // a revocation in force even if a malicious server later stops serving
        // the tombstone or keeps serving the revoked `DeviceEntry`. Best-effort:
        // a failed record fetch degrades to honoring only the already-persisted
        // set, never aborting the caller (records remain the source of truth).
        let mut revoked = tombstone::load_revoked(self.store());
        let records = client.list_records(cap, 0).await.unwrap_or_default();
        if tombstone::honor_tombstones(&records, cap, &founder, &known, &mut revoked)
            && tombstone::save_revoked(self.store(), &revoked).is_err()
        {
            tracing::warn!("tombstone: failed to persist revoked-device set");
        }
        tombstone::apply_tombstones_to_trust_set(&mut trusted, &revoked);
        tombstone::delete_revoked_sessions(self.store(), &revoked);
        Ok(trusted)
    }

    /// The single verify-then-apply decision every inbound record goes
    /// through, whether it arrived directly via `GET /records` or was
    /// decrypted out of a ratchet delta (carry-forward #6: a delta's plaintext
    /// is a full signed `Record`, re-verified identically — a malicious server
    /// tampering queue ciphertext thus achieves nothing beyond what it can do
    /// to records). Applies the record (LWW upsert) only when it is authorized,
    /// correctly signed, of a recognized item type, and strictly newer than
    /// the local version.
    fn verify_and_apply_record(
        &self,
        cap: &str,
        rec: &Record,
        authorized: &HashSet<[u8; 32]>,
    ) -> Result<RecordVerdict> {
        if !authorized.contains(&rec.device_pub) {
            return Ok(RecordVerdict::Rejected); // not a verified-chained device
        }
        let signing_bytes = record_signing_bytes(cap, rec);
        if !signature_is_valid(rec, &signing_bytes) {
            return Ok(RecordVerdict::Rejected); // bad/forged signature
        }
        // Verified-authentic from here on.
        // An epoch record is not an item: route it to the epoch machinery
        // (R1+R2, spec §5.3/§5.4). The record-level checks above (authorized
        // signer + record signature) are the wrapper verification §5.2
        // requires; the epoch's own signature and chain are validated by
        // `apply_pulled_epoch`.
        if rec.item_type_tag == rvault_proto::EPOCH_ITEM_TYPE_TAG
            && rec.item_id == rvault_proto::EPOCH_ITEM_ID
        {
            let Ok(epoch) = bincode::deserialize::<rvault_proto::DeviceEpoch>(&rec.ct) else {
                return Ok(RecordVerdict::Rejected); // malformed epoch payload
            };
            return match self.apply_pulled_epoch(cap, &epoch, authorized)? {
                crate::epoch::EpochApply::Rejected(why) => {
                    tracing::warn!("epoch: pulled epoch rejected: {why}");
                    Ok(RecordVerdict::Rejected)
                }
                crate::epoch::EpochApply::IgnoredStale => {
                    tracing::warn!(
                        "epoch: pulled epoch {} does not extend the held chain; ignored",
                        epoch.epoch_id
                    );
                    Ok(RecordVerdict::Superseded)
                }
                // Applied, parked, already held, or held back by an
                // unresolved fork: the record is authentic and fully
                // handled — the cursor advances past it.
                _ => Ok(RecordVerdict::Superseded),
            };
        }
        let Some(item_type) = item_type_from_tag(rec.item_type_tag) else {
            return Ok(RecordVerdict::Superseded); // unrecognized item type (e.g. a newer client's)
        };
        let local = self.store().get(&rec.item_id)?;
        let local_version = local.as_ref().map(|s| s.version).unwrap_or(0);
        // Concurrent-edit detection (Thomas): a marker `id → base` means
        // an unpushed local edit or delete. An incoming record with
        // `version > base` — INCLUDING the equal-version different-body
        // textbook case (`base + 1` on both sides) — is a conflict:
        // adopt the incoming record, but keep the local version as a
        // recoverable conflict copy (a normal synced item; only the
        // marker map stays local). Identical content is just our own
        // push echoing back: the edit is confirmed, clear the marker.
        if let Some(base) = self.edit_base(&rec.item_id)? {
            if rec.version > base {
                let identical = local
                    .as_ref()
                    .map(|s| s.version == rec.version && s.ct == rec.ct)
                    .unwrap_or(false);
                if identical {
                    // Our own push echoing back: the edit is confirmed.
                    self.edit_base_clear(&rec.item_id)?;
                } else if local.is_some() {
                    // Conflict: keep the local version as a recoverable
                    // conflict copy, then ADOPT the winner — including at
                    // EQUAL version (the textbook case: both sides edited
                    // from the same base to base+1; the version check
                    // below would otherwise swallow the adoption). The
                    // copy, the adoption and the marker clear commit in
                    // ONE transaction (Thomas): a crash between them
                    // would resurrect the silent drop.
                    let copy = self.prepare_conflict_copy(&rec.item_id)?;
                    tracing::info!(
                        "sync: concurrent edit on {}; local version kept as a conflict copy",
                        rec.item_id
                    );
                    let adopt = (rec.version >= local_version).then(|| SealedItem {
                        id: rec.item_id.clone(),
                        item_type,
                        version: rec.version,
                        key_id: rec.key_id,
                        nonce: rec.nonce,
                        ct: rec.ct.clone(),
                    });
                    let item_id = rec.item_id.clone();
                    let adopted = adopt.is_some();
                    self.store().atomic(|conn| {
                        if let Some(c) = &copy {
                            crate::store::upsert_conn(conn, c)?;
                        }
                        if let Some(a) = &adopt {
                            crate::store::upsert_conn(conn, a)?;
                        }
                        // clear the marker inside the same transaction
                        let mut map: std::collections::HashMap<String, u64> =
                            match crate::store::get_meta_conn(conn, Vault::META_EDIT_BASES)? {
                                Some(raw) => serde_json::from_slice(&raw)?,
                                None => Default::default(),
                            };
                        if map.remove(&item_id).is_some() {
                            crate::store::put_meta_conn(
                                conn,
                                Vault::META_EDIT_BASES,
                                &serde_json::to_vec(&map)?,
                            )?;
                        }
                        Ok(())
                    })?;
                    if adopted {
                        return Ok(RecordVerdict::Applied);
                    }
                } else {
                    self.edit_base_clear(&rec.item_id)?;
                }
            }
        }
        if rec.version <= local_version {
            return Ok(RecordVerdict::Superseded); // never downgrade; equal is already applied
        }
        self.store().upsert(&SealedItem {
            id: rec.item_id.clone(),
            item_type,
            version: rec.version,
            key_id: rec.key_id,
            nonce: rec.nonce,
            ct: rec.ct.clone(),
        })?;
        Ok(RecordVerdict::Applied)
    }

    /// Best-effort forward-secret delta *push*: after the durable record push,
    /// encrypt every locally-changed record to each authorized session peer
    /// and deposit it in that peer's server relay queue. Returns how many
    /// deltas were deposited. NEVER returns an error and never propagates one:
    /// any failure for a peer or an item (no session, encrypt failure, bincode
    /// failure, a 403, a full queue, a deposit error) is logged (redacted) and
    /// skipped — record sync remains the source of truth (carry-forward #5).
    async fn push_deltas(&self, client: &SyncClient, cap: &str) -> usize {
        let peers = match list_session_peers(self.store()) {
            Ok(peers) => peers,
            Err(_) => {
                tracing::debug!("delta push: could not list session peers; skipping delta push");
                return 0;
            }
        };
        if peers.is_empty() {
            return 0;
        }
        let id = match self.device_identity() {
            Ok(id) => id,
            Err(_) => {
                tracing::debug!("delta push: device identity unavailable; skipping delta push");
                return 0;
            }
        };
        let self_pub = id.verifying_key.to_bytes();
        let items = match self.store().list() {
            Ok(items) => items,
            Err(_) => {
                tracing::debug!("delta push: could not list local items; skipping delta push");
                return 0;
            }
        };

        // F3: if this device performed a rotation pending distribution, resolve
        // the exact key it minted (by the marker's `key_id`, NOT merely
        // "current" — a concurrently-received peer rotation may have won LWW and
        // moved `current` to a different key, but the envelope must always carry
        // the key THIS device rotated to and signed). The key bytes are copied
        // into a `Zeroizing` buffer so no borrow of the keyring is held across
        // the peer loop and the raw material is wiped on drop.
        //
        // Only the LATEST rotation's key is distributed: `rotate_key` overwrites
        // `META_PENDING_ROTATION_ENVELOPE` each time. That is safe because each
        // rotation re-seals EVERY item under the newest key, so a peer that
        // receives only the latest key can open every record — intermediate keys
        // are never needed to read the current vault.
        let pending_env: Option<([u8; 16], u64, Zeroizing<[u8; 32]>)> =
            match self.pending_rotation_envelope() {
                Ok(Some((rot_key_id, rot_counter))) => match self.key_for(&rot_key_id) {
                    Some(vk) => Some((rot_key_id, rot_counter, Zeroizing::new(*vk.as_bytes()))),
                    None => {
                        // We no longer hold the key we supposedly rotated to
                        // (should not happen — rotation retains it): nothing to
                        // distribute. Record sync still carries the re-sealed
                        // items; peers that lack the key surface UnknownKey.
                        tracing::debug!(
                            "delta push: pending-rotation key not held locally; \
                             skipping envelope distribution"
                        );
                        None
                    }
                },
                _ => None,
            };

        // SECURITY (Fix round 1): the rotated KEY ENVELOPE is the crown jewel —
        // it carries the fresh vault key itself. Its recipients MUST be
        // restricted to the currently-authorized, non-revoked device set (the
        // same founder-anchored set the install/record path uses), NEVER merely
        // the set of peers we happen to hold a live ratchet session with.
        //
        // Why this matters even though `revoke_device` deletes the target's
        // session first: that local `delete_session` is best-effort (a DB
        // lock/IO failure logs a warning and returns Ok). If it failed, the
        // revoked device's session would still be here, and WITHOUT this filter
        // `--rotate` would deposit the freshly-rotated key straight into the
        // revoked device's relay queue — whose install gate
        // (sender==rotated_by==this authorized rotator) would happily accept it,
        // defeating the entire point of rotation (revocation does not rotate the
        // capability, so the revoked device still reads its queue).
        //
        // Resolved lazily (only when there's actually an envelope to distribute)
        // and FAIL-CLOSED: if the authorized set can't be resolved, we skip
        // envelope distribution entirely this sync rather than risk sending the
        // key to an unverified peer (record sync still carries the re-sealed
        // items; a peer lacking the key surfaces `UnknownKey` until it re-pairs).
        // RECORD deltas below are deliberately NOT filtered — a delta's plaintext
        // is a full signed `Record`, re-verified on receipt, so it can never
        // widen trust.
        let key_env_recipients: Option<HashSet<[u8; 32]>> = if pending_env.is_some() {
            match self.authorized_devices(client, cap).await {
                Ok(set) => Some(set),
                Err(_) => {
                    tracing::warn!(
                        "delta push: could not resolve the authorized-device set; \
                         skipping key-envelope distribution this sync (fail-closed)"
                    );
                    None
                }
            }
        } else {
            None
        };

        let mut deposited = 0usize;
        for peer in peers {
            let peer_hex = hex::encode(peer);
            // Load the peer's ratchet session. A missing/corrupt session is
            // not an error: the pair falls back to record sync until it
            // re-establishes one.
            let mut session = match load_session(self.store(), self.vault_key(), &peer) {
                Ok(Some(session)) => session,
                Ok(None) => continue,
                Err(_) => {
                    tracing::debug!("delta push: session load failed for a peer; skipping peer");
                    continue;
                }
            };

            // F3 SEND: distribute a pending rotation envelope to this peer if it
            // has not already been sent this rotation (per-peer watermark). Any
            // failure is non-fatal per peer (log + skip peer); the ratchet AEAD
            // and the authorized-sender install gate protect the key, and record
            // sync still delivers the re-sealed items regardless.
            if let Some((rot_key_id, rot_counter, ref vk_bytes)) = pending_env {
                // Fix round 1: only ever hand the rotated key to a
                // currently-authorized, non-revoked device. `key_env_recipients`
                // is `None` iff the set couldn't be resolved (fail closed — no
                // envelope this sync). A peer with a lingering session but NOT in
                // the authorized set (e.g. a revoked device whose local
                // session-delete failed) is silently skipped here.
                let peer_authorized = key_env_recipients
                    .as_ref()
                    .is_some_and(|set| set.contains(&peer));
                let wm_key = format!("{ROT_ENV_SENT_PREFIX}{peer_hex}");
                let already_sent = self.store().get_meta(&wm_key).ok().flatten();
                if peer_authorized && already_sent.as_deref() != Some(&rot_key_id[..]) {
                    // Sign cap‖key_id‖counter‖rotated_by‖H(vault_key) — the raw
                    // vault_key is NEVER in the signing buffer (only its SHA-256
                    // commitment), so a captured signature can't be replayed with
                    // a swapped key. Confidentiality still rides the ratchet AEAD.
                    let sig = id
                        .sign(&key_envelope_signing_bytes(
                            cap,
                            &rot_key_id,
                            rot_counter,
                            &self_pub,
                            &vault_key_commitment(vk_bytes),
                        ))
                        .to_vec();
                    let mut payload = DeltaPayload::KeyRotation(KeyEnvelope {
                        key_id: rot_key_id,
                        vault_key: **vk_bytes,
                        counter: rot_counter,
                        rotated_by: self_pub,
                        sig,
                    });
                    // Serialize into a `Zeroizing` buffer (it contains the raw
                    // vault_key), then wipe the key copy still living inside the
                    // in-memory `payload` — belt and braces so the only surviving
                    // plaintext copy is the ratchet ciphertext.
                    let plain = match bincode::serialize(&payload) {
                        Ok(bytes) => Zeroizing::new(bytes),
                        Err(_) => {
                            if let DeltaPayload::KeyRotation(ref mut e) = payload {
                                e.vault_key.zeroize();
                            }
                            tracing::debug!(
                                "delta push: envelope serialization failed; skipping peer"
                            );
                            continue;
                        }
                    };
                    if let DeltaPayload::KeyRotation(ref mut e) = payload {
                        e.vault_key.zeroize();
                    }

                    let msg = match session.encrypt(&plain, b"") {
                        Ok(msg) => msg,
                        Err(_) => {
                            tracing::debug!(
                                "delta push: envelope ratchet encrypt failed; skipping peer"
                            );
                            continue;
                        }
                    };
                    if save_session(self.store(), self.vault_key(), &peer, &session).is_err() {
                        tracing::warn!(
                            "delta push: failed to persist advanced ratchet session (envelope)"
                        );
                    }
                    let ct = match msg.to_bytes() {
                        Ok(ct) => ct,
                        Err(_) => {
                            tracing::debug!(
                                "delta push: envelope message encode failed; skipping peer"
                            );
                            continue;
                        }
                    };
                    let mut delta = QueueDelta {
                        recipient_pub: peer,
                        sender_pub: self_pub,
                        ct,
                        sig: Vec::new(),
                        seq: 0,
                    };
                    delta.sig = id.sign(&queue_deposit_bytes(cap, &delta)).to_vec();
                    match client.queue_deposit(cap, &delta).await {
                        Ok(_seq) => {
                            // Advance the per-peer watermark only on confirmed
                            // deposit, so a later paired peer still gets it.
                            if self.store().put_meta(&wm_key, &rot_key_id).is_err() {
                                tracing::warn!(
                                    "delta push: failed to persist envelope send watermark"
                                );
                            }
                        }
                        Err(_) => {
                            tracing::debug!(
                                "delta push: envelope deposit rejected/failed; skipping peer"
                            );
                            continue;
                        }
                    }
                }
            }

            for sealed in &items {
                let cursor_key = format!("{DELTA_SENT_PREFIX}{peer_hex}:{}", sealed.id);
                let already_sent = self.read_u64_meta(&cursor_key).ok().flatten().unwrap_or(0);
                if sealed.version <= already_sent {
                    continue; // this item's current version is already enqueued to this peer
                }

                // Build the *same* signed `Record` the record path would push,
                // so the recipient reconstructs a byte-identical, re-verifiable
                // record (carry-forward #6).
                let mut rec = Record {
                    item_id: sealed.id.clone(),
                    item_type_tag: item_type_tag(sealed.item_type),
                    version: sealed.version,
                    // Descriptive metadata ONLY (see push_records): label v3 to
                    // match the AAD new items seal under; never used to select
                    // the AAD on decrypt (open_with_format trials v3→v2→v1).
                    seal_format: SEAL_V3,
                    key_id: sealed.key_id,
                    nonce: sealed.nonce,
                    ct: sealed.ct.clone(),
                    updated_at: now_millis(),
                    device_pub: self_pub,
                    sig: Vec::new(),
                    seq: 0,
                };
                rec.sig = id.sign(&record_signing_bytes(cap, &rec)).to_vec();
                let plain = match bincode::serialize(&DeltaPayload::Record(rec)) {
                    Ok(plain) => plain,
                    Err(_) => {
                        tracing::debug!("delta push: record serialization failed; skipping item");
                        continue;
                    }
                };

                // Encrypt advances the ratchet; carry-forward #3 requires the
                // advanced state be persisted BEFORE the next use, even if the
                // deposit below fails — so save immediately after a successful
                // encrypt. An encrypt error (e.g. no sending chain yet) means
                // this peer can't be served this round: skip it, record sync
                // covers it.
                let msg = match session.encrypt(&plain, b"") {
                    Ok(msg) => msg,
                    Err(_) => {
                        tracing::debug!("delta push: ratchet encrypt failed; skipping peer");
                        break;
                    }
                };
                if save_session(self.store(), self.vault_key(), &peer, &session).is_err() {
                    tracing::warn!("delta push: failed to persist advanced ratchet session");
                }

                let ct = match msg.to_bytes() {
                    Ok(ct) => ct,
                    Err(_) => {
                        tracing::debug!("delta push: message encode failed; skipping item");
                        continue;
                    }
                };
                let mut delta = QueueDelta {
                    recipient_pub: peer,
                    sender_pub: self_pub,
                    ct,
                    sig: Vec::new(),
                    seq: 0,
                };
                delta.sig = id.sign(&queue_deposit_bytes(cap, &delta)).to_vec();

                match client.queue_deposit(cap, &delta).await {
                    Ok(_seq) => {
                        deposited += 1;
                        // Advance the per-peer/per-item send watermark only on
                        // a confirmed deposit.
                        if self
                            .store()
                            .put_meta(&cursor_key, &sealed.version.to_le_bytes())
                            .is_err()
                        {
                            tracing::warn!("delta push: failed to persist send watermark");
                        }
                    }
                    Err(_) => {
                        // A 403 (recipient not authorized), a full queue, or a
                        // transport error: this peer can't be served further
                        // this round. The ratchet already advanced and was
                        // saved; the record store still carries the change.
                        tracing::debug!("delta push: deposit rejected/failed; skipping peer");
                        break;
                    }
                }
            }
        }
        deposited
    }

    /// Best-effort forward-secret delta *pull*: after the durable record pull,
    /// fetch this device's own recipient queue, ratchet-decrypt each delta,
    /// re-verify its plaintext as a signed record, and apply it (LWW). Returns
    /// how many deltas were applied. NEVER returns an error: any failure
    /// (fetch, decrypt, bincode, verify) is logged (redacted) and skipped, and
    /// the queue cursor advances past EVERY processed delta — applied,
    /// superseded, or dropped-as-undecryptable — so a poison delta cannot
    /// wedge the queue (carry-forward #5; see [`META_QUEUE_CURSOR`]).
    async fn pull_deltas(
        &mut self,
        client: &SyncClient,
        cap: &str,
        authorized: &HashSet<[u8; 32]>,
    ) -> (usize, usize) {
        let id = match self.device_identity() {
            Ok(id) => id,
            Err(_) => {
                tracing::debug!("delta pull: device identity unavailable; skipping delta pull");
                return (0, 0);
            }
        };
        let self_pub = id.verifying_key.to_bytes();
        let cursor = self.queue_cursor().unwrap_or(0);
        let sig = id.sign(&queue_fetch_bytes(cap, &self_pub)).to_vec();

        let mut deltas = match client.list_queue(cap, &self_pub, cursor, &sig).await {
            Ok(deltas) => deltas,
            Err(_) => {
                tracing::debug!("delta pull: queue fetch failed; skipping delta pull");
                return (0, 0);
            }
        };
        // The server already returns deltas in `seq` order, but a ratchet
        // decrypts most cleanly in order; sort defensively before processing.
        deltas.sort_by_key(|delta| delta.seq);

        // Re-verify decrypted records against the same authorized-device
        // set the record path uses — computed once per sync by the caller
        // (a second `list_devices` here was half the chatter that tripped
        // the server's burst limit, gate). Records remain the source
        // of truth.

        let mut applied = 0usize;
        let mut keys_installed = 0usize;
        // Track the highest seq processed this round and only ever persist a
        // cursor that MOVES FORWARD (`max(previous, highest_processed)`). The
        // forward advance is unconditional — a poison/undecryptable delta still
        // advances the cursor past itself so it is never reprocessed — but a
        // malicious server serving a LOWER `seq` on a later pull can never drag
        // the cursor backward to force re-processing of already-handled deltas.
        let mut max_seq = cursor;
        for delta in deltas {
            match self.apply_one_delta(cap, &delta, &authorized) {
                DeltaOutcome::RecordApplied => applied += 1,
                DeltaOutcome::KeyInstalled => keys_installed += 1,
                DeltaOutcome::Dropped => {}
                DeltaOutcome::Deferred => {
                    // Do NOT consume this delta or anything after it: the
                    // cursor stays put so the refused rotation (and the
                    // deltas behind it) are re-fetched after the reopen.
                    break;
                }
            }
            max_seq = max_seq.max(delta.seq);
        }
        if max_seq > cursor
            && self
                .store()
                .put_meta(META_QUEUE_CURSOR, &max_seq.to_le_bytes())
                .is_err()
        {
            tracing::warn!("delta pull: failed to persist queue cursor");
        }
        (applied, keys_installed)
    }

    /// Decrypt one pulled delta and act on its [`DeltaPayload`]: re-verify an
    /// inner record and apply it (LWW), or verify a key-rotation envelope and
    /// install the new vault key. Returns a [`DeltaOutcome`]; every failure path
    /// returns [`DeltaOutcome::Dropped`] without erroring — the caller advances
    /// the queue cursor regardless (a poison delta must never wedge the queue).
    fn apply_one_delta(
        &mut self,
        cap: &str,
        delta: &QueueDelta,
        authorized: &HashSet<[u8; 32]>,
    ) -> DeltaOutcome {
        // Capture the raw sealed session BEFORE decrypting: if the delta is
        // refused with "vault changed, reopen" (Deferred), the ratchet state
        // must roll back so the SAME delta decrypts again after the reopen
        // — the one-directional advance plus the cursor staying put is not
        // enough (the vendored skipped-key recovery has a known bug).
        let raw_session_before = self.store().get_session(&delta.sender_pub).ok().flatten();
        let outcome = self.apply_one_delta_decrypted(cap, delta, authorized);
        if matches!(outcome, DeltaOutcome::Deferred) {
            if let Some((nonce, ct)) = raw_session_before {
                if let Ok(nonce) = nonce.as_slice().try_into() {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    if self
                        .store()
                        .put_session(&delta.sender_pub, &nonce, &ct, now)
                        .is_err()
                    {
                        tracing::warn!(
                            "delta pull: refused delta consumed the ratchet session and the \
                             rollback failed; the rotation is unrecoverable on this device \
                             (re-pair to reset the session)"
                        );
                    }
                }
            }
        }
        outcome
    }

    fn apply_one_delta_decrypted(
        &mut self,
        cap: &str,
        delta: &QueueDelta,
        authorized: &HashSet<[u8; 32]>,
    ) -> DeltaOutcome {
        // Decrypt with the SENDER's session (the delta was encrypted by
        // `delta.sender_pub`'s device to us). No session / corrupt session:
        // drop and rely on record sync.
        let mut session = match load_session(self.store(), self.vault_key(), &delta.sender_pub) {
            Ok(Some(session)) => session,
            Ok(None) => return DeltaOutcome::Dropped,
            Err(_) => {
                tracing::debug!("delta pull: session load failed for a sender; dropping delta");
                return DeltaOutcome::Dropped;
            }
        };
        let msg = match RatchetMessage::from_bytes(&delta.ct) {
            Ok(msg) => msg,
            Err(_) => {
                tracing::debug!("delta pull: malformed ratchet message; dropping delta");
                return DeltaOutcome::Dropped;
            }
        };
        // `Zeroizing`: the decrypted plaintext is a cleartext `bincode(DeltaPayload)`
        // — for a key-rotation envelope this contains the raw vault key, so
        // wiping it on drop matters as much as the E1 ratchet-plaintext handling.
        let plain = match session.decrypt(&msg, b"") {
            Ok(plain) => Zeroizing::new(plain),
            Err(_) => {
                // Forged/garbled ciphertext or an unrecoverable gap: drop. Do
                // NOT persist any partial state advance — reloading the last
                // saved state on the next run is safe, and the record store
                // re-delivers anything this drop skipped.
                tracing::debug!("delta pull: ratchet decrypt failed; dropping delta");
                return DeltaOutcome::Dropped;
            }
        };
        // Successful decrypt advanced the ratchet: persist immediately
        // (carry-forward #3) so the next delta decrypts from the advanced
        // state.
        if save_session(self.store(), self.vault_key(), &delta.sender_pub, &session).is_err() {
            tracing::warn!("delta pull: failed to persist advanced ratchet session");
        }

        let payload: DeltaPayload = match bincode::deserialize(&plain) {
            Ok(payload) => payload,
            Err(_) => {
                // Not a DeltaPayload (e.g. a pre-F3 bare-Record delta, or
                // garbage): drop; record sync re-delivers any content.
                tracing::debug!("delta pull: delta plaintext was not a DeltaPayload; dropping");
                return DeltaOutcome::Dropped;
            }
        };
        match payload {
            DeltaPayload::Record(rec) => {
                match self.verify_and_apply_record(cap, &rec, authorized) {
                    Ok(RecordVerdict::Applied) => DeltaOutcome::RecordApplied,
                    Ok(_) => DeltaOutcome::Dropped,
                    Err(_) => {
                        tracing::debug!("delta pull: record apply failed; dropping delta");
                        DeltaOutcome::Dropped
                    }
                }
            }
            DeltaPayload::KeyRotation(env) => {
                self.install_key_envelope(cap, env, &delta.sender_pub, authorized)
            }
        }
    }

    /// Verify a decrypted [`KeyEnvelope`] and install its vault key. The install
    /// gate is deliberately stricter than ratchet-auth alone (carry-forward:
    /// ratchet-auth is not authorization) and is defense-in-depth against
    /// key-substitution / signature-laundering — the envelope is installed ONLY
    /// if ALL of:
    /// (a) `sender_pub` (the authenticated ratchet/queue sender) equals
    ///     `env.rotated_by` — so a peer X cannot launder another device F's
    ///     envelope over X's own session (an envelope claiming `rotated_by = F`
    ///     must actually arrive over F's session);
    /// (b) `env.rotated_by` is in the founder-anchored, tombstone-pruned
    ///     `authorized` set — so a since-revoked rotator's envelope is ignored;
    /// (c) `env.sig` verifies over [`key_envelope_signing_bytes`] — recomputed
    ///     with the SHA-256 commitment of the *received* `env.vault_key` — under
    ///     `env.rotated_by`, so swapping the key bytes invalidates the signature.
    /// Together these mean neither a malicious server injecting queue ciphertext,
    /// nor a revoked/unauthorized peer, nor a peer replaying a legitimate
    /// rotator's signature with attacker-chosen key bytes, can plant a vault key.
    /// The raw key bytes are zeroized the instant the [`VaultKey`] is built (and
    /// on every early-reject path). Every rejection is non-fatal (log + drop).
    fn install_key_envelope(
        &mut self,
        cap: &str,
        mut env: KeyEnvelope,
        sender_pub: &[u8; 32],
        authorized: &HashSet<[u8; 32]>,
    ) -> DeltaOutcome {
        // (a0) Counter-ceiling gate. Drop any envelope whose `counter` is at or
        // above `MAX_ROTATION_COUNTER` BEFORE it can reach `keyring.adopt`. This
        // is what stops an authorized-but-malicious peer planting a near-`u64::MAX`
        // counter (e.g. `u64::MAX`) that would later make an honest `rotate_key`'s
        // increment wrap to 0 and never win the LWW, wedging `current` on the
        // attacker's key. A legitimate rotator never emits a counter this large
        // (see `MAX_ROTATION_COUNTER`), so this can only ever fire on an attack.
        // Non-fatal, like every other rejection here (log + drop).
        if env.counter >= MAX_ROTATION_COUNTER {
            env.vault_key.zeroize();
            tracing::debug!("delta pull: key envelope counter over ceiling; dropping");
            return DeltaOutcome::Dropped;
        }
        // (a) The authenticated ratchet sender MUST be the claimed rotator: an
        // envelope is only trustworthy delivered over the rotator's OWN session.
        if sender_pub != &env.rotated_by {
            env.vault_key.zeroize();
            tracing::debug!("delta pull: key envelope sender does not match rotated_by; dropping");
            return DeltaOutcome::Dropped;
        }
        // (b) Authorized-rotator gate (founder-anchored, non-revoked).
        if !authorized.contains(&env.rotated_by) {
            env.vault_key.zeroize();
            tracing::debug!("delta pull: key envelope from an unauthorized rotator; dropping");
            return DeltaOutcome::Dropped;
        }
        // (c) Rotator-device signature over the envelope's identity AND a
        // commitment to the received key bytes (see `key_envelope_signing_bytes`).
        // Recomputing the commitment from `env.vault_key` here is what defeats a
        // key-swap replay: a signature minted for key K won't verify for key K'.
        let signing_bytes = key_envelope_signing_bytes(
            cap,
            &env.key_id,
            env.counter,
            &env.rotated_by,
            &vault_key_commitment(&env.vault_key),
        );
        if !device_auth_sig_is_valid(&env.rotated_by, &signing_bytes, &env.sig) {
            env.vault_key.zeroize();
            tracing::debug!("delta pull: key envelope signature invalid; dropping");
            return DeltaOutcome::Dropped;
        }
        // Build the VaultKey (copies the 32 bytes in), then immediately wipe the
        // envelope's own copy so the raw key survives only inside the keyring's
        // KWK-sealed storage.
        let vk = VaultKey::from_bytes(env.vault_key);
        env.vault_key.zeroize();
        match self.install_rotated_key(env.key_id, vk, env.counter, env.rotated_by) {
            Ok(()) => DeltaOutcome::KeyInstalled,
            Err(e) => {
                if crate::store::is_vault_changed(&e) {
                    // Cross-handle refusal: leave the delta unconsumed so it
                    // is retried after the user reopens (cursor stays put).
                    tracing::debug!(
                        "delta pull: key install refused (vault changed, reopen); deferring"
                    );
                    DeltaOutcome::Deferred
                } else {
                    tracing::debug!("delta pull: key install (adopt) failed; dropping");
                    DeltaOutcome::Dropped
                }
            }
        }
    }

    /// Returns the sync server URL persisted from this vault's most recent
    /// successful `sync()` call, if any has ever run. Not secret — callers
    /// (e.g. the CLI) may use it to default to "the server this vault
    /// already syncs with" without having to be told the URL again on
    /// every invocation.
    pub fn sync_server_url(&self) -> Result<Option<String>> {
        match self.store().get_meta(META_SYNC_SERVER_URL)? {
            Some(blob) => {
                Ok(Some(String::from_utf8(blob).map_err(|_| {
                    Error::Storage("corrupt sync server url".into())
                })?))
            }
            None => Ok(None),
        }
    }

    /// Reads this vault's bucket capability from meta, if a bucket has ever
    /// been created (or joined via pairing) for it. `pub(crate)` — used by
    /// `crate::pair::Vault::pair_invite`, which requires an already-synced
    /// vault (pairing invites a NEW device into an EXISTING bucket, so one
    /// must already exist).
    pub(crate) fn sync_capability(&self) -> Result<Option<String>> {
        match self.store().get_meta(META_SYNC_CAPABILITY)? {
            Some(blob) => {
                Ok(Some(String::from_utf8(blob).map_err(|_| {
                    Error::Storage("corrupt sync capability".into())
                })?))
            }
            None => Ok(None),
        }
    }

    fn sync_cursor(&self) -> Result<u64> {
        self.read_u64_meta(META_SYNC_CURSOR)
            .map(|v| v.unwrap_or(0))
            .map_err(|_| Error::Storage("corrupt sync cursor".into()))
    }

    /// The forward-secret delta-pull cursor (highest processed
    /// [`QueueDelta::seq`] off this device's recipient queue); `0` if none has
    /// been stored yet. See [`META_QUEUE_CURSOR`].
    fn queue_cursor(&self) -> Result<u64> {
        self.read_u64_meta(META_QUEUE_CURSOR)
            .map(|v| v.unwrap_or(0))
            .map_err(|_| Error::Storage("corrupt queue cursor".into()))
    }

    /// Read a `u64` little-endian meta value, returning `Ok(None)` if absent
    /// and an error only if the stored blob is not exactly 8 bytes. Shared by
    /// the record cursor, the queue cursor, and the per-peer delta send
    /// watermarks.
    fn read_u64_meta(&self, key: &str) -> Result<Option<u64>> {
        match self.store().get_meta(key)? {
            Some(blob) => {
                let arr: [u8; 8] = blob
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Storage("corrupt u64 meta value".into()))?;
                Ok(Some(u64::from_le_bytes(arr)))
            }
            None => Ok(None),
        }
    }

    /// Reads this vault's locally-pinned founding-device trust anchor (see
    /// [`META_SYNC_FOUNDER_PUB`]'s docs), if one has been set. Never
    /// derived from the server.
    ///
    /// `pub(crate)` (not private) so `crate::pair::Vault::pair_invite` can
    /// read it: an inviting device must propagate the REAL founder (its own
    /// locally-pinned anchor — itself if it IS the founder, or whatever it
    /// learned during its own pairing otherwise) into the invite it hands
    /// out, not its own identity — see [`crate::pair::PairingInvite`]'s
    /// `founder_pub` field docs for why a chained pairing that pinned the
    /// immediate inviter
    /// instead would under-connect the new device's trust.
    pub(crate) fn sync_founder_pub(&self) -> Result<Option<[u8; 32]>> {
        match self.store().get_meta(META_SYNC_FOUNDER_PUB)? {
            Some(blob) => {
                let arr: [u8; 32] = blob
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Storage("corrupt sync founder pub".into()))?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }

    fn require_bucket(&self) -> Result<(Zeroizing<String>, String)> {
        let cap = self.sync_capability()?.map(Zeroizing::new).ok_or_else(|| {
            Error::Sync("vault has never synced: no bucket to manage devices for".into())
        })?;
        let server_url = self.sync_server_url()?.ok_or_else(|| {
            Error::Sync("vault has never synced: no bucket to manage devices for".into())
        })?;
        Ok((cap, server_url))
    }

    /// Lists the devices this client can *independently verify* are
    /// authorized to write to this vault's bucket: exactly the same
    /// founder-anchored chain-verification [`Vault::pull_records`] itself
    /// performs (via [`verified_authorized_devices`]), not the server's raw
    /// `GET /devices` response taken on faith — a malicious server cannot
    /// make a device it doesn't actually control appear in this list.
    /// Returned in an arbitrary but deterministic (sorted) order.
    pub fn list_devices(&self) -> Result<Vec<[u8; 32]>> {
        // Reads the blob-governed sync target and talks to the server:
        // refuse on a Tampered vault rather than query the attacker's.
        self.require_control_ok()?;
        let (cap, server_url) = self.require_bucket()?;
        let founder = self
            .sync_founder_pub()?
            .ok_or_else(|| Error::Sync("vault has no locally-pinned founding device yet".into()))?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start runtime: {e}")))?;
        rt.block_on(async {
            let client = SyncClient::new(server_url);
            let devices = client.list_devices(&cap).await?;
            let mut authorized: Vec<[u8; 32]> =
                verified_authorized_devices(&cap, &founder, &devices)
                    .into_iter()
                    .collect();
            authorized.sort();
            Ok(authorized)
        })
    }

    /// Revokes `target`'s write authorization on this vault's bucket,
    /// signed by *this* device (which must therefore not be `target`
    /// itself — the server enforces the same "a device cannot revoke
    /// itself" rule independently, see `rvault_server::app::remove_device`)
    /// with a strict-successor `op_counter` (the same anti-replay freshness
    /// rule as every other device mutation — see
    /// [`next_device_op_counter`]'s docs).
    pub fn revoke_device(&self, target: &[u8; 32]) -> Result<()> {
        // Signs a device-keyed revocation and sends it to the configured
        // server — on a Tampered vault that is a device-signed request
        // handed to the attacker's server. Fail closed.
        self.require_control_ok()?;
        let (cap, server_url) = self.require_bucket()?;
        let identity = self.device_identity()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start runtime: {e}")))?;
        rt.block_on(async {
            let client = SyncClient::new(server_url);
            let devices = client.list_devices(&cap).await?;
            let op_counter = next_device_op_counter(&devices);
            let auth_sig = identity
                .sign(&revoke_device_bytes(&cap, target, op_counter))
                .to_vec();
            let req = RevokeDevice {
                authorized_by: identity.verifying_key.to_bytes(),
                auth_sig,
                op_counter,
            };
            if !client.revoke_device(&cap, target, &req).await? {
                return Err(Error::Sync(
                    "revoke_device: rejected (stale counter — retry)".into(),
                ));
            }

            // E4: also write a durable, founder-verifiable TOMBSTONE record so
            // every honest device drops `target` on its own, regardless of
            // whether the server keeps serving `target`'s `DeviceEntry`. This
            // is non-fatal: the server-side revoke already succeeded above, and
            // the tombstone rides the same record sync every device re-verifies
            // — a transient put failure here just means it is written on a
            // later sync, not that revocation failed. `version = op_counter`
            // drives the existing LWW upsert so a replayed older tombstone is a
            // server-side no-op.
            match tombstone::build_tombstone_record(&cap, &identity, target, op_counter) {
                Ok(rec) => {
                    if client.put_record(&cap, &rec).await.is_err() {
                        tracing::warn!(
                            "revoke_device: tombstone record write failed; \
                             server-side revoke still applied"
                        );
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        "revoke_device: failed to build tombstone record; \
                         server-side revoke still applied"
                    );
                }
            }
            Ok(())
        })?;

        // Delete any local ratchet session with the now-revoked device (E4:
        // honoring includes tearing down the forward-secret channel with a
        // revoked peer). Idempotent; a failure is logged, never fatal.
        if delete_session(self.store(), target).is_err() {
            tracing::warn!(
                "revoke_device: failed to delete local ratchet session with revoked device"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::SEAL_NONE;
    // SEAL_V2 is used only by these tests' sample `Record`s (production push
    // paths now label outgoing records SEAL_V3); import it here so the
    // module-level imports stay free of test-only names.
    use crate::item::SEAL_V2;
    use crate::Login;
    use rusqlite::OptionalExtension;
    use rvault_proto::Capability;
    use rvault_server::{app as server_app, BlobStore, SqliteStore};
    use std::sync::Arc;

    /// An in-process rvault-server, bound to an ephemeral loopback port,
    /// served on a background multi-thread Tokio runtime. The calling
    /// (test) thread never enters that runtime, so `Vault::sync`'s own
    /// (separate, current-thread) runtime never nests inside it.
    struct TestServer {
        _dir: tempfile::TempDir,
        db_path: std::path::PathBuf,
        url: String,
        store: Arc<SqliteStore>,
        _rt: tokio::runtime::Runtime,
    }

    fn device_entry(op_counter: u64) -> DeviceEntry {
        DeviceEntry {
            device_pub: [op_counter as u8; 32],
            authorized_by: [0u8; 32],
            auth_sig: Vec::new(),
            op_counter,
        }
    }

    #[test]
    fn next_device_op_counter_is_one_past_the_max_seen() {
        assert_eq!(
            next_device_op_counter(&[device_entry(0)]),
            1,
            "only the founder (baseline 0) registered: next is 1"
        );
        assert_eq!(
            next_device_op_counter(&[device_entry(0), device_entry(1), device_entry(4)]),
            5
        );
        assert_eq!(
            next_device_op_counter(&[]),
            1,
            "degrades safely to 1 even with no entries at all"
        );
    }

    #[test]
    fn next_device_op_counter_saturates_instead_of_overflowing() {
        assert_eq!(next_device_op_counter(&[device_entry(u64::MAX)]), u64::MAX);
    }

    fn start_server() -> TestServer {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("server.db");
        let store = Arc::new(SqliteStore::open(&db_path).unwrap());
        let router = server_app(store.clone(), None, false);

        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        TestServer {
            _dir: dir,
            db_path,
            url: format!("http://{addr}"),
            store,
            _rt: rt,
        }
    }

    fn sample_login(title: &str, password: &str) -> Login {
        Login {
            title: title.into(),
            username: "jez".into(),
            password: password.into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        }
    }

    /// Builds a fresh vault database at `dst` that shares `src`'s wrapped
    /// vault key, device identity, and sync capability — simulating
    /// "restore an export of `src` onto a fresh device". Sharing the
    /// device identity is not just convenient for this test, it's what
    /// restore actually *is*: `dst` is the *same logical device* as `src`
    /// (same signing key, same locally-pinned founder — both carried over
    /// below), just re-materialized on different storage; there is no
    /// separate pairing/authorization step to model here (that's what
    /// distinguishes a restore from a genuinely new second device, which
    /// C2 Task 3's pairing flow covers). Deliberately does **not** copy
    /// `src`'s `items` table (a restore starts with zero local items, same
    /// as a real export/import) or its `sync_cursor` meta (a fresh device
    /// has never pulled anything — copying `src`'s cursor, which `src`'s
    /// own prior sync will have already advanced past every record `src`
    /// pushed, would make the destination's very first pull silently skip
    /// those same records via the server's `since` filter, even though it
    /// has never actually seen them).
    fn clone_vault_as_empty_restore(src: &std::path::Path, dst: &std::path::Path, pw: &[u8]) {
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
        // "wrapped_key" mirrors `Vault`'s private `META_WRAPPED_KEY` constant.
        for key in [
            "wrapped_key",
            crate::device::META_DEVICE_IDENTITY,
            META_SYNC_CAPABILITY,
            META_SYNC_FOUNDER_PUB,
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
        // The selective copy skips the control blob: seed it as the create
        // path would, so the restored vault opens Verified (R5: missing
        // blob is tamper).
        let store = crate::store::Store::open(dst).unwrap();
        let kr = crate::keyring::Keyring::load(&store, pw).unwrap();
        crate::control::init_new(&store, kr.kwk()).unwrap();
    }

    #[test]
    fn push_then_restore_pulls_and_decrypts_both_logins() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        let (id1, id2) = {
            let mut a = Vault::create(&path_a, b"pw").unwrap();
            let id1 = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
            let id2 = a.add_login(sample_login("Email", "correct-horse")).unwrap();
            let report = a.sync(&server.url).unwrap();
            assert_eq!(report.pushed, 2, "both new records should be pushed");
            assert_eq!(report.pulled, 0, "nothing to pull yet");
            (id1, id2)
        };

        clone_vault_as_empty_restore(&path_a, &path_b, b"pw");

        let mut b = Vault::open(&path_b, b"pw").unwrap();
        assert_eq!(b.list().unwrap().len(), 0, "restored vault starts empty");

        let report = b.sync(&server.url).unwrap();
        assert_eq!(
            report.pushed, 0,
            "the restored vault has nothing new to push"
        );
        assert_eq!(report.pulled, 2, "both records should be pulled");

        let items = b.list().unwrap();
        assert_eq!(items.len(), 2);
        // key_id round-trips through push → server → pull → store: the pulled
        // records are stored with the EPOCH0 key_id they were pushed under, so
        // `b` can select the right key and decrypt them (which it does below).
        assert_eq!(
            b.store_for_test().get(&id1).unwrap().unwrap().key_id,
            rvault_proto::EPOCH0_KEY_ID
        );
        assert_eq!(b.get(&id1).unwrap().title(), "GitHub");
        assert_eq!(b.get(&id2).unwrap().title(), "Email");
        match &b.get(&id1).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "hunter2"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }
        match &b.get(&id2).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "correct-horse"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }

        // Zero-knowledge assertion: the server's on-disk SQLite database
        // must not contain either cleartext password anywhere in its raw
        // bytes (table data, WAL, or otherwise).
        let raw = std::fs::read(&server.db_path).unwrap();
        assert!(
            !contains_bytes(&raw, b"hunter2"),
            "server DB must never contain a cleartext password"
        );
        assert!(
            !contains_bytes(&raw, b"correct-horse"),
            "server DB must never contain a cleartext password"
        );
    }

    /// Builds a fresh vault database at `dst` that shares `src`'s wrapped
    /// vault key, device identity, and sync capability (like
    /// [`clone_vault_as_empty_restore`]) but ALSO copies `src`'s current
    /// `items` table AND its `sync_cursor` meta — simulating "a second
    /// device that already ran one successful sync and is fully caught up
    /// to `src`'s cursor as of right now", as opposed to a fresh restore
    /// that has never synced at all.
    ///
    /// This models the exact scenario the C1 incremental-pull bug lived
    /// in: C1's cursor was a record's own `version`, and every brand-new
    /// item starts at `version == 1`. A device that had already pulled
    /// item1 (version 1) stored a cursor of `1`; when a completely
    /// unrelated, brand-new item2 (ALSO version 1, since it too is new)
    /// later appeared, that device's next `since=1` (version-based) pull
    /// would filter item2 out — `1 > 1` is false — even though it had
    /// never seen item2. The server-assigned `seq` cursor this module now
    /// uses doesn't have that ambiguity: `seq` is a single counter shared
    /// across every record in the bucket, so item2 always gets a `seq`
    /// strictly greater than item1's, regardless of what either record's
    /// own `version` is.
    fn clone_vault_as_synced_device(src: &std::path::Path, dst: &std::path::Path, pw: &[u8]) {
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
            crate::device::META_DEVICE_IDENTITY,
            META_SYNC_CAPABILITY,
            META_SYNC_CURSOR,
            META_SYNC_FOUNDER_PUB,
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
        let mut stmt = src_conn
            .prepare("SELECT id, item_type, version, nonce, ct FROM items")
            .unwrap();
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })
            .unwrap();
        for row in rows {
            let (id, item_type, version, nonce, ct) = row.unwrap();
            dst_conn
                .execute(
                    "INSERT INTO items (id, item_type, version, nonce, ct) VALUES (?1,?2,?3,?4,?5)",
                    rusqlite::params![id, item_type, version, nonce, ct],
                )
                .unwrap();
        }
        // The selective copy skips the control blob: seed it as the create
        // path would, so the clone opens Verified (R5: missing blob is
        // tamper). It authenticates the copied founder/capability exactly.
        let store = crate::store::Store::open(dst).unwrap();
        let kr = crate::keyring::Keyring::load(&store, pw).unwrap();
        crate::control::init_new(&store, kr.kwk()).unwrap();
    }

    /// The exact C1 incremental-pull bug, now fixed. See
    /// [`clone_vault_as_synced_device`]'s doc comment for the full
    /// mechanics of the scenario this reproduces.
    #[test]
    fn a_second_device_already_synced_still_receives_a_later_new_version_one_item() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        let mut a = Vault::create(&path_a, b"pw").unwrap();
        let id1 = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        assert_eq!(a.store().get(&id1).unwrap().unwrap().version, 1);
        let report1 = a.sync(&server.url).unwrap();
        assert_eq!(report1.pushed, 1, "item1 is pushed");

        // Device B "joins" at exactly this point: it already has item1 and
        // A's cursor as of right now (the seq item1 was assigned).
        clone_vault_as_synced_device(&path_a, &path_b, b"pw");
        let mut b = Vault::open(&path_b, b"pw").unwrap();
        assert_eq!(
            b.list().unwrap().len(),
            1,
            "B starts already caught up with item1"
        );

        // A adds a brand-new SECOND item — also version 1 (every fresh
        // item starts there), the exact ambiguous case a version-based
        // cursor cannot distinguish from item1.
        let id2 = a.add_login(sample_login("Email", "correct-horse")).unwrap();
        assert_eq!(
            a.store().get(&id2).unwrap().unwrap().version,
            1,
            "a fresh item's own version is always 1 — the crux of the C1 bug"
        );
        let report2 = a.sync(&server.url).unwrap();
        assert_eq!(report2.pushed, 1, "item2 is pushed");

        // B syncs again: it must receive item2 even though item2's own
        // `version` is the SAME `1` that B's stored (version-based, under
        // C1) cursor would have filtered out.
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b.pulled, 1,
            "B must receive item2 — the exact C1 incremental-pull bug, fixed by the seq cursor"
        );
        assert_eq!(b.list().unwrap().len(), 2);
        assert_eq!(b.get(&id2).unwrap().title(), "Email");
        match &b.get(&id2).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "correct-horse"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }
    }

    #[test]
    fn resyncing_unchanged_vault_pushes_and_pulls_nothing_new() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");

        let mut a = Vault::create(&path, b"pw").unwrap();
        a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        let first = a.sync(&server.url).unwrap();
        assert_eq!(first.pushed, 1);

        // Same version again: the server has already seen it (409,
        // treated as "already synced", not an error), and there is
        // nothing new to pull either.
        let second = a.sync(&server.url).unwrap();
        assert_eq!(second.pushed, 0);
        assert_eq!(second.pulled, 0);
    }

    #[test]
    fn sync_persists_capability_and_server_url_in_meta() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut a = Vault::create(&path, b"pw").unwrap();
        a.sync(&server.url).unwrap();

        let cap_blob = a.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();
        assert!(!cap_blob.is_empty());
        let url_blob = a.store().get_meta(META_SYNC_SERVER_URL).unwrap().unwrap();
        assert_eq!(url_blob, server.url.as_bytes());
    }

    /// The device that CREATES a bucket pins itself as the founding trust
    /// anchor, locally, at bucket-create time — never derived from
    /// anything the server returns. This is what makes the C1 single-device
    /// case keep working under C2's chain-verification model: with no
    /// other devices ever authorized, the trusted set is exactly
    /// `{founder} == {self.device_pub()}`.
    #[test]
    fn ensure_bucket_pins_the_creating_device_as_its_own_founder() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut a = Vault::create(&path, b"pw").unwrap();
        assert!(
            a.store().get_meta(META_SYNC_FOUNDER_PUB).unwrap().is_none(),
            "no founder is pinned before the first sync"
        );

        a.sync(&server.url).unwrap();

        let founder_blob = a
            .store()
            .get_meta(META_SYNC_FOUNDER_PUB)
            .unwrap()
            .expect("founder must be pinned once a bucket exists");
        assert_eq!(founder_blob, a.device_pub().unwrap());
    }

    /// The upgrade-correctness fix: a vault that already has a bucket
    /// `sync_capability` (i.e. it previously synced under a pre-C2 build,
    /// before founder-pinning existed) but no `sync_founder_pub` meta must
    /// have it backfilled to its own device key — not left unset, which
    /// would otherwise make `pull_records` trust nobody and silently stop
    /// pulling even this same vault's own previously-pushed records.
    ///
    /// Built by hand (rather than reusing the `clone_vault_as_*` restore
    /// helpers below) specifically so the destination vault's on-disk state
    /// has `wrapped_key` + `device_identity` + `sync_capability` but
    /// deliberately *no* `sync_founder_pub` at all — modeling "this exact
    /// database predates founder-pinning," not "this is a fresh restore of
    /// a vault that already has one."
    #[test]
    fn a_pre_c2_vault_with_a_capability_but_no_founder_meta_backfills_itself_and_keeps_pulling() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        let mut a = Vault::create(&path_a, b"pw").unwrap();
        let id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap(); // pushes the item; sets A's own founder pin (irrelevant to B)

        // B: the SAME device (shares wrapped_key + device_identity, like a
        // real restore) and the SAME bucket capability, but WITHOUT
        // sync_founder_pub — simulating on-disk state that predates C2.
        {
            let src_conn = rusqlite::Connection::open(&path_a).unwrap();
            let dst_conn = rusqlite::Connection::open(&path_b).unwrap();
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
                crate::device::META_DEVICE_IDENTITY,
                META_SYNC_CAPABILITY,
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
        // The raw-built "restored" DB has no control blob (R5): seed it as
        // the create path would, so open verifies. The test's subject is the
        // founder backfill, which runs off the blob-authenticated absence.
        {
            let store_b = crate::store::Store::open(&path_b).unwrap();
            let kr = crate::keyring::Keyring::load(&store_b, b"pw").unwrap();
            crate::control::init_new(&store_b, kr.kwk()).unwrap();
        }
        let mut b = Vault::open(&path_b, b"pw").unwrap();
        assert_eq!(
            b.device_pub().unwrap(),
            a.device_pub().unwrap(),
            "B is the same restored device identity as A"
        );
        assert!(
            b.store().get_meta(META_SYNC_FOUNDER_PUB).unwrap().is_none(),
            "starts with no founder pinned, simulating a pre-C2 vault"
        );

        let report = b.sync(&server.url).unwrap();

        let founder = b
            .store()
            .get_meta(META_SYNC_FOUNDER_PUB)
            .unwrap()
            .expect("founder must be backfilled, not left unset");
        assert_eq!(founder, b.device_pub().unwrap());
        assert_eq!(
            report.pulled, 1,
            "must still pull its own previously-pushed record after the backfill"
        );
        assert_eq!(b.get(&id).unwrap().title(), "GitHub");
    }

    #[test]
    fn second_sync_reuses_the_same_bucket_instead_of_creating_a_new_one() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut a = Vault::create(&path, b"pw").unwrap();
        a.add_login(sample_login("GH", "pw1")).unwrap();
        a.sync(&server.url).unwrap();
        let cap_after_first = a.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();

        a.add_login(sample_login("Email", "pw2")).unwrap();
        a.sync(&server.url).unwrap();
        let cap_after_second = a.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();

        assert_eq!(cap_after_first, cap_after_second);
    }

    /// A malicious/compromised server can fabricate its own Ed25519
    /// keypair, sign a perfectly valid record with it, and even lie via
    /// `GET /devices` that the key is an authorized device (self-signed:
    /// `authorized_by == device_pub`, exactly what an attacker who fully
    /// controls the server can produce without ever touching a real
    /// device's private key). None of that should matter under the C2
    /// founding-anchored chain verification: the fabricated entry's
    /// `authorized_by` is the attacker's own key, which never chains back
    /// to this vault's locally-pinned founder (itself, since this vault
    /// created the bucket), so it is excluded from the trusted set
    /// regardless of what the server claims. The forged record must
    /// therefore be rejected outright and must not overwrite the real
    /// local item it targets (same `item_id`, deliberately with a huge
    /// version to try to win LWW).
    #[test]
    fn pull_rejects_a_record_from_a_fabricated_device_even_if_the_server_also_lies_about_authorizing_it(
    ) {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");

        let mut v = Vault::create(&path, b"pw").unwrap();
        let id = v.add_login(sample_login("GitHub", "hunter2")).unwrap();
        v.sync(&server.url).unwrap(); // server now genuinely holds the real item at version 1

        let cap_bytes = v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();
        let cap = Capability(String::from_utf8(cap_bytes).unwrap());

        let attacker = ratchet_crypto::IdentityKey::generate();
        let attacker_pub = attacker.verifying_key.to_bytes();

        // The server (or an attacker who fully controls it) also lies
        // that this fabricated key is an authorized device.
        server
            .store
            .add_device(
                &cap,
                &DeviceEntry {
                    device_pub: attacker_pub,
                    authorized_by: attacker_pub,
                    auth_sig: vec![0u8; 64],
                    op_counter: 1,
                },
            )
            .unwrap();

        // `i64::MAX`, not `u64::MAX`: the server stores `version` in a
        // SQLite `INTEGER` (i64) column, so a literal `u64::MAX` would be
        // stored as `-1` and then get filtered out by the server's own
        // `version > since` query before ever reaching this client — an
        // unrelated storage-layer artifact that would make this test
        // "pass" for the wrong reason (never fetched) rather than the
        // right one (fetched, and rejected on authorization grounds).
        let mut forged = Record {
            item_id: id.clone(), // targets the SAME item, trying to overwrite it
            item_type_tag: item_type_tag(crate::ItemType::Login),
            version: i64::MAX as u64,
            seal_format: SEAL_V2,
            key_id: [0u8; 16],
            nonce: [3u8; 12],
            ct: vec![0xEE; 6],
            updated_at: now_millis(),
            device_pub: attacker_pub,
            sig: Vec::new(),
            seq: 0, // server-authoritative; overwritten by put_record below
        };
        // A REAL, cryptographically valid signature — just not from this
        // vault's own device. Proves the rejection is about *whose* key
        // signed it, not about signature validity.
        forged.sig = attacker
            .sign(&record_signing_bytes(&cap.0, &forged))
            .to_vec();
        server.store.put_record(&cap, &forged).unwrap();

        let report = v.sync(&server.url).unwrap();
        assert_eq!(
            report.pulled, 0,
            "a record from a fabricated device must never be applied, \
             even if the server also lies about authorizing it"
        );

        let after = v.store().get(&id).unwrap().unwrap();
        assert_eq!(
            after.version, 1,
            "the real local item must not be overwritten"
        );
        assert_eq!(v.get(&id).unwrap().title(), "GitHub");
    }

    /// The positive counterpart to the fabricated-device test above: a
    /// SECOND, genuinely different device — authorized by the founder's
    /// real signature, with a fresh `op_counter` — must have its records
    /// accepted, because its `DeviceEntry.authorized_by` (the founder) is
    /// exactly this vault's locally-pinned trust anchor and its `auth_sig`
    /// genuinely verifies. This is the legitimate multi-device case
    /// [`verified_authorized_devices`] must admit, not just the attack it
    /// must reject.
    ///
    /// Device B here is a separate `Vault` (its own device identity, own
    /// local database) that is authorized into A's bucket exactly the way
    /// a real second device would be (signed `DeviceEntry` posted to
    /// `POST /devices`) — the one piece C2 Task 3 (X3DH pairing) will
    /// automate is B independently *learning* the founder's pubkey and the
    /// bucket capability out-of-band; here that hand-off is simulated by
    /// directly writing the same two values into B's meta, standing in for
    /// "the pairing handshake already happened".
    #[test]
    fn pull_accepts_records_from_a_legitimately_chain_authorized_second_device() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        let mut a = Vault::create(&path_a, b"pw").unwrap();
        a.sync(&server.url).unwrap(); // creates the bucket; A pins itself as founder
        let a_pub = a.device_pub().unwrap();

        let cap_bytes = a.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();
        let cap = String::from_utf8(cap_bytes).unwrap();

        // Device B: shares A's vault key (as pairing, C2 Task 3, will
        // eventually transfer X3DH-encrypted) but has its OWN, independently
        // generated device identity — a genuinely different device, not a
        // restore of the same one. Sharing only `wrapped_key` (not
        // `device_identity`) is exactly what makes `Vault::open` below
        // lazily generate a fresh, distinct signing key for B.
        {
            let src_conn = rusqlite::Connection::open(&path_a).unwrap();
            let dst_conn = rusqlite::Connection::open(&path_b).unwrap();
            dst_conn
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
                     CREATE TABLE IF NOT EXISTS items (
                        id TEXT PRIMARY KEY, item_type TEXT NOT NULL, version INTEGER NOT NULL,
                        nonce BLOB NOT NULL, ct BLOB NOT NULL);",
                )
                .unwrap();
            let wrapped_key: Vec<u8> = src_conn
                .query_row("SELECT value FROM meta WHERE key='wrapped_key'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            dst_conn
                .execute(
                    "INSERT INTO meta(key,value) VALUES('wrapped_key',?1)",
                    rusqlite::params![wrapped_key],
                )
                .unwrap();
        }
        // Raw-built restore simulation: seed the control blob as the create
        // path would, so open verifies (R5: missing blob is tamper).
        {
            let store_b = crate::store::Store::open(&path_b).unwrap();
            let kr = crate::keyring::Keyring::load(&store_b, b"pw").unwrap();
            crate::control::init_new(&store_b, kr.kwk()).unwrap();
        }
        let mut b = Vault::open(&path_b, b"pw").unwrap();
        let b_pub = b.device_pub().unwrap();
        assert_ne!(b_pub, a_pub, "B must be a genuinely different device");

        // A (already authorized, and the pinned founder) authorizes B. The
        // fresh op_counter is computed the way a real caller (Task 3's
        // `pair_approve`, or a future `device authorize` CLI command) would:
        // one past the highest counter currently visible via `GET
        // /devices` — here, just the founder's own baseline entry (0), so
        // the computed counter is 1, matching what the server expects for
        // its first real device mutation.
        let admin_client = SyncClient::new(server.url.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let existing_devices = rt.block_on(admin_client.list_devices(&cap)).unwrap();
        let op_counter = next_device_op_counter(&existing_devices);
        assert_eq!(op_counter, 1, "only the founder is registered so far");

        let entry = DeviceEntry {
            device_pub: b_pub,
            authorized_by: a_pub,
            auth_sig: a
                .sign_canonical(&authorize_device_bytes(&cap, &b_pub, op_counter))
                .unwrap(),
            op_counter,
        };
        assert!(rt.block_on(admin_client.add_device(&cap, &entry)).unwrap());

        // Simulate "B already completed pairing with A": it knows the
        // shared bucket capability and has pinned A as its founder.
        b.store()
            .put_meta(META_SYNC_CAPABILITY, cap.as_bytes())
            .unwrap();
        b.store().put_meta(META_SYNC_FOUNDER_PUB, &a_pub).unwrap();
        // The helper writes blob-governed meta directly (production goes
        // through `ensure_bucket`): re-MAC the control blob so the direct
        // writes don't read as tampering at B's next open.
        b.rewrite_control_blob().unwrap();

        // B adds and pushes an item, signed by its own device key.
        let id = b.add_login(sample_login("Vault", "sh4red")).unwrap();
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(report_b.pushed, 1);

        // A pulls: A's founder is itself, and B chains to it (authorized_by
        // == a_pub, a_pub == founder, auth_sig genuinely verifies), so B's
        // record must be accepted.
        let report_a = a.sync(&server.url).unwrap();
        assert_eq!(
            report_a.pulled, 1,
            "a legitimately founder-authorized second device's record must be pulled"
        );
        assert_eq!(a.get(&id).unwrap().title(), "Vault");
        match &a.get(&id).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "sh4red"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }
    }

    /// The cursor-poisoning DoS this guards against: a malicious/
    /// compromised server returns one record it fully made up — random
    /// device key, garbage signature, a huge server-assigned `seq` —
    /// hoping the client folds that `seq` into its persisted `sync_cursor`
    /// even though the record itself is rejected. If it did, every
    /// subsequent `since=<cursor>` fetch would return nothing, forever,
    /// permanently wedging this vault against ever seeing genuinely new
    /// data again.
    ///
    /// Since `seq` is exclusively server-assigned (never client-supplied —
    /// see [`Record::seq`]'s doc comment), this test forces the *real*
    /// per-bucket sequence counter far ahead via a direct SQL write against
    /// the server's own database before inserting the poison record, so
    /// the poison record is given a genuinely huge `seq` by the same
    /// allocator every real write goes through — not a value this test
    /// merely claims in the wire struct (which `put_record` would ignore
    /// and overwrite anyway).
    #[test]
    fn pull_does_not_advance_the_cursor_for_an_unverified_junk_record_with_a_huge_seq() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        v.sync(&server.url).unwrap(); // bucket exists; nothing pushed/pulled yet, cursor stays 0

        let cap_bytes = v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();
        let cap = Capability(String::from_utf8(cap_bytes).unwrap());

        {
            let raw = rusqlite::Connection::open(&server.db_path).unwrap();
            raw.execute(
                "UPDATE buckets SET next_seq = 1000000000 WHERE cap = ?1",
                rusqlite::params![cap.0],
            )
            .unwrap();
        }

        let poison = Record {
            item_id: "poison-item".to_string(),
            item_type_tag: 1,
            version: 1,
            seal_format: SEAL_V2,
            key_id: [0u8; 16],
            nonce: [9u8; 12],
            ct: vec![0xFF; 4],
            updated_at: now_millis(),
            device_pub: [0x41u8; 32], // not this vault's device; no matching private key exists
            sig: vec![0u8; 64],       // garbage, does not verify against anything
            seq: 0,                   // ignored: put_record always assigns a real seq
        };
        server.store.put_record(&cap, &poison).unwrap(); // gets seq = 1_000_000_000

        let report = v.sync(&server.url).unwrap();
        assert_eq!(report.pulled, 0, "the junk record must not be applied");

        let cursor_blob = v.store().get_meta(META_SYNC_CURSOR).unwrap();
        assert!(
            cursor_blob.is_none() || cursor_blob == Some(0u64.to_le_bytes().to_vec()),
            "the cursor must not advance past an unverified record's huge seq"
        );

        // Prove the vault isn't wedged: a genuinely new, legitimately
        // self-signed record placed on the server afterward must still be
        // fetched and applied on the next sync (i.e. `since` is not stuck
        // at a huge seq forever).
        let mut legit = Record {
            item_id: "real-item".to_string(),
            item_type_tag: item_type_tag(crate::ItemType::Login),
            version: 7,
            seal_format: SEAL_V2,
            key_id: [0u8; 16],
            nonce: [5u8; 12],
            ct: vec![1, 2, 3],
            updated_at: now_millis(),
            device_pub: v.device_pub().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        legit.sig = v
            .sign_canonical(&record_signing_bytes(&cap.0, &legit))
            .unwrap();
        server.store.put_record(&cap, &legit).unwrap(); // gets seq = 1_000_000_001

        let report2 = v.sync(&server.url).unwrap();
        assert_eq!(
            report2.pulled, 1,
            "a legitimate record must still be reachable after the poisoning attempt"
        );
        assert!(v.store().get("real-item").unwrap().is_some());
    }

    /// A record with a signature that does not verify (forged / corrupted
    /// in transit) must never be applied locally, even though it came
    /// from the server's own `/records` response — this client
    /// independently re-verifies every pulled record rather than trusting
    /// the server.
    #[test]
    fn pull_rejects_a_record_with_an_invalid_signature() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        // Sync once so a bucket + capability exist to attach the record to.
        v.sync(&server.url).unwrap();

        let cap_bytes = v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();
        let cap = Capability(String::from_utf8(cap_bytes).unwrap());
        let device_pub = v.device_pub().unwrap();

        // Insert a record directly at the storage layer with a garbage
        // signature. `BlobStore::put_record` deliberately performs no
        // signature verification itself (that is the HTTP layer's job;
        // see rvault-server's docs) so this is a faithful stand-in for
        // "a bad record somehow made it into the bucket" without needing
        // to defeat the server's own HTTP-level checks.
        let forged = Record {
            item_id: "forged-item".to_string(),
            item_type_tag: 1,
            version: 1,
            seal_format: SEAL_V2,
            key_id: [0u8; 16],
            nonce: [1u8; 12],
            ct: vec![1, 2, 3, 4],
            updated_at: now_millis(),
            device_pub,
            sig: vec![0u8; 64], // does not verify against anything
            seq: 0,
        };
        server.store.put_record(&cap, &forged).unwrap();

        let report = v.sync(&server.url).unwrap();
        assert_eq!(
            report.pulled, 0,
            "a record with an invalid signature must not be applied"
        );
        assert!(v.store().get("forged-item").unwrap().is_none());
    }

    /// LWW never lets a pulled record downgrade a locally-newer version —
    /// even when that remote record is new enough to pass the `since`
    /// cursor filter (i.e. this is not merely "the record was never
    /// fetched"; it is fetched, verified as authentic, and still
    /// rejected on version grounds alone).
    ///
    /// This calls the private `pull_records` step directly (this test
    /// module is a descendant of `crate::sync` and so can see its private
    /// items, the same way `vault.rs`'s own tests reach in via
    /// `store_for_test`/`vk_for_test`) rather than the combined public
    /// `sync()`: `sync()` always pushes before it pulls, so a record this
    /// vault has already bumped locally would just get re-pushed to the
    /// server first, and the "stale" server copy this test wants to pull
    /// would never actually exist by the time the pull runs. Isolating
    /// `pull_records` is the only way to observe the downgrade guard in
    /// isolation (no edit flow exists yet to make `sync()` itself produce
    /// a case where the server is legitimately ahead in version for one
    /// item but the client already has a newer one for the same id).
    #[test]
    fn pull_never_downgrades_a_higher_local_version() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        let id = v.add_login(sample_login("GitHub", "hunter2")).unwrap();
        // Pushes item1 (server-assigned seq 1) and immediately pulls it
        // straight back, which advances this vault's own cursor to seq 1 —
        // so the crafted record below must land at a seq the `since`
        // filter will still return (i.e. > 1), or this test would
        // trivially "pass" for the wrong reason (never fetched at all,
        // rather than fetched-and-rejected).
        v.sync(&server.url).unwrap();

        // Locally bump the same item straight to version 5 with different
        // content, *without* pushing it — simulating a local edit that
        // raced ahead of the last sync.
        let mut bumped = v.store().get(&id).unwrap().unwrap();
        bumped.version = 5;
        bumped.ct = vec![0xAA; 8];
        v.store().upsert(&bumped).unwrap();

        let cap_bytes = v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap();
        let cap = String::from_utf8(cap_bytes).unwrap();
        let client = SyncClient::new(server.url.clone());

        // Directly seed the server with a legitimately signed version-3
        // record for the same item. `put_record` assigns it the bucket's
        // next seq (2, since item1 already took seq 1) — past the local
        // cursor (1), so it WILL be returned by the next `since` fetch,
        // but its own `version` (3) is still older than the local
        // version-5 edit above.
        let mut stale_but_fetchable = Record {
            item_id: id.clone(),
            item_type_tag: item_type_tag(crate::ItemType::Login),
            version: 3,
            seal_format: SEAL_V2,
            key_id: [0u8; 16],
            nonce: [2u8; 12],
            ct: vec![0xBB; 5],
            updated_at: now_millis(),
            device_pub: v.device_pub().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        let signing_bytes = record_signing_bytes(&cap, &stale_but_fetchable);
        stale_but_fetchable.sig = v.sign_canonical(&signing_bytes).unwrap();
        server
            .store
            .put_record(&Capability(cap.clone()), &stale_but_fetchable)
            .unwrap();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let authorized = rt.block_on(v.authorized_devices(&client, &cap)).unwrap();
        let pulled = rt
            .block_on(v.pull_records(&client, &cap, &authorized))
            .unwrap();

        assert_eq!(
            pulled, 0,
            "a fetched-but-older-than-local record must not be applied"
        );
        let after = v.store().get(&id).unwrap().unwrap();
        assert_eq!(after.version, 5, "local version must not be downgraded");
        assert_eq!(
            after.ct,
            vec![0xAA; 8],
            "local content must not be overwritten by the stale remote record"
        );
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    // ---- E3: forward-secret delta channel -------------------------------

    /// Build two vaults sharing one vault key: `A` (the founder, which creates
    /// the bucket and pins itself) and `B` (a genuinely distinct second device
    /// authorized into A's bucket exactly the way a real pairing would, with
    /// its own device identity and A's cap + founder pinned). Returns
    /// `(a, b, cap)`. No ratchet session exists yet — call
    /// [`establish_bidirectional_sessions`] for that.
    fn two_authorized_devices(
        server: &TestServer,
        dir: &std::path::Path,
    ) -> (Vault, Vault, String) {
        let path_a = dir.join("a.db");
        let path_b = dir.join("b.db");

        let mut a = Vault::create(&path_a, b"pw").unwrap();
        a.sync(&server.url).unwrap(); // create bucket; A pins itself as founder
        let a_pub = a.device_pub().unwrap();
        let cap =
            String::from_utf8(a.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();

        // B shares A's vault key (as pairing transfers it) but has its own
        // device identity — sharing only `wrapped_key` makes `Vault::open`
        // lazily generate a fresh, distinct signing key for B.
        {
            let src = rusqlite::Connection::open(&path_a).unwrap();
            let dst = rusqlite::Connection::open(&path_b).unwrap();
            dst.execute_batch(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
                 CREATE TABLE IF NOT EXISTS items (
                    id TEXT PRIMARY KEY, item_type TEXT NOT NULL, version INTEGER NOT NULL,
                    nonce BLOB NOT NULL, ct BLOB NOT NULL);",
            )
            .unwrap();
            let wrapped: Vec<u8> = src
                .query_row("SELECT value FROM meta WHERE key='wrapped_key'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            dst.execute(
                "INSERT INTO meta(key,value) VALUES('wrapped_key',?1)",
                rusqlite::params![wrapped],
            )
            .unwrap();
        }
        {
            let store_b = crate::store::Store::open(&path_b).unwrap();
            let kr = crate::keyring::Keyring::load(&store_b, b"pw").unwrap();
            crate::control::init_new(&store_b, kr.kwk()).unwrap();
        }
        let b = Vault::open(&path_b, b"pw").unwrap();
        let b_pub = b.device_pub().unwrap();
        assert_ne!(b_pub, a_pub, "B must be a genuinely different device");

        // A (founder) authorizes B with a fresh op_counter.
        let admin = SyncClient::new(server.url.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let devices = rt.block_on(admin.list_devices(&cap)).unwrap();
        let op_counter = next_device_op_counter(&devices);
        let entry = DeviceEntry {
            device_pub: b_pub,
            authorized_by: a_pub,
            auth_sig: a
                .sign_canonical(&authorize_device_bytes(&cap, &b_pub, op_counter))
                .unwrap(),
            op_counter,
        };
        assert!(rt.block_on(admin.add_device(&cap, &entry)).unwrap());

        // B has completed pairing: it knows the cap and pins A as founder.
        b.store()
            .put_meta(META_SYNC_CAPABILITY, cap.as_bytes())
            .unwrap();
        b.store().put_meta(META_SYNC_FOUNDER_PUB, &a_pub).unwrap();
        // The helper writes blob-governed meta directly (production goes
        // through `ensure_bucket`): re-MAC the control blob so the direct
        // writes don't read as tampering at B's next open.
        b.rewrite_control_blob().unwrap();

        (a, b, cap)
    }

    /// Seed a matched pair of ratchet sessions (A↔B) from one shared secret,
    /// exactly as `crate::pair`'s approve/finish do: deterministic opposite
    /// roles via `role_for`, same shared secret, so each side's sending chain
    /// lines up with the other's receiving chain.
    fn establish_bidirectional_sessions(a: &Vault, b: &Vault) {
        use crate::ratchet_session::{role_for, save_session, RatchetRole};
        use ratchet_crypto::DoubleRatchet;
        let a_pub = a.device_pub().unwrap();
        let b_pub = b.device_pub().unwrap();
        let shared: ratchet_crypto::SharedSecret = [42u8; 32];

        let dr_a = match role_for(&a_pub, &b_pub) {
            RatchetRole::Alice => DoubleRatchet::init_alice(shared, [0u8; 32]),
            RatchetRole::Bob => DoubleRatchet::init_bob(shared),
        };
        save_session(a.store(), a.vault_key(), &b_pub, &dr_a).unwrap();

        let dr_b = match role_for(&b_pub, &a_pub) {
            RatchetRole::Alice => DoubleRatchet::init_alice(shared, [0u8; 32]),
            RatchetRole::Bob => DoubleRatchet::init_bob(shared),
        };
        save_session(b.store(), b.vault_key(), &a_pub, &dr_b).unwrap();
    }

    /// (a) The delta path itself delivers a new item. A adds an item and syncs
    /// (depositing a delta to B's queue); B's record cursor is then advanced
    /// past that item so the record-pull path CANNOT re-deliver it — the only
    /// way B can end up with the item is via the ratchet delta. B must both
    /// receive it and report `deltas_applied >= 1`.
    #[test]
    fn delta_path_delivers_a_new_item_when_records_cannot() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);

        let id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        let report_a = a.sync(&server.url).unwrap();
        assert_eq!(report_a.pushed, 1, "A pushes the record");
        assert_eq!(
            report_a.deltas_pushed, 1,
            "A also deposits a delta to its session peer B"
        );

        // Advance B's record cursor past everything so pull_records is a no-op
        // — the delta is now the ONLY possible delivery mechanism.
        b.store()
            .put_meta(META_SYNC_CURSOR, &1_000_000u64.to_le_bytes())
            .unwrap();

        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b.pulled, 0,
            "the record path is cursor-blocked and delivers nothing"
        );
        assert!(
            report_b.deltas_applied >= 1,
            "the delta path must have delivered the item (deltas_applied >= 1)"
        );
        assert_eq!(b.get(&id).unwrap().title(), "GitHub");
        match &b.get(&id).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "hunter2"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }
    }

    /// (b) A garbled delta ciphertext is dropped (never applied, never an
    /// error), and B still converges on the item via the durable record path.
    #[test]
    fn garbled_delta_is_dropped_and_records_still_converge() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);
        let cap = Capability(cap);

        let id = a.add_login(sample_login("Email", "correct-horse")).unwrap();
        a.sync(&server.url).unwrap();

        // Inject a garbled delta addressed to B, signed nominally by A (an
        // authorized sender). Its `ct` is not a valid ratchet message, so B's
        // decrypt must fail and the delta must be dropped.
        let garbled = QueueDelta {
            recipient_pub: b.device_pub().unwrap(),
            sender_pub: a.device_pub().unwrap(),
            ct: vec![0xFFu8; 48],
            sig: Vec::new(),
            seq: 0,
        };
        server.store.queue_deposit(&cap, &garbled).unwrap();

        // B syncs (record cursor at its default, so records deliver the item).
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b.pulled, 1,
            "the record path must still deliver the item"
        );
        assert_eq!(b.get(&id).unwrap().title(), "Email");
        match &b.get(&id).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "correct-horse"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }
    }

    /// (b') Ratchet-auth is NOT authorization. A genuinely authorized session
    /// peer can produce a well-formed ratchet delta that decrypts cleanly to a
    /// valid `bincode(Record)` — but if that inner record is signed by a key
    /// NOT in the founder-anchored authorized set, the record-verify layer of
    /// the delta path must reject it exactly as `pull_records` would. This
    /// exercises the RECORD layer of the delta path (the ct decrypts fine),
    /// complementing the garbled-ct test which fails at the ratchet layer: a
    /// session peer cannot smuggle in an unauthorized record.
    #[test]
    fn delta_with_unauthorized_inner_record_is_rejected_even_from_a_real_peer() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);
        let cap_str = cap.clone();
        let cap = Capability(cap);

        // A has a real, authorized item at version 1.
        let id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap();
        let a_pub = a.device_pub().unwrap();

        // A fabricated signing key that is NOT authorized in the bucket.
        let attacker = ratchet_crypto::IdentityKey::generate();
        let attacker_pub = attacker.verifying_key.to_bytes();

        // Inner record targets A's real item with a huge version (to try to win
        // LWW) and a REAL, cryptographically valid signature — just from an
        // unauthorized key. Proves the rejection is about *whose* key signed
        // it, not signature validity.
        let mut forged = Record {
            item_id: id.clone(),
            item_type_tag: item_type_tag(crate::ItemType::Login),
            version: i64::MAX as u64,
            seal_format: SEAL_V2,
            key_id: [0u8; 16],
            nonce: [7u8; 12],
            ct: vec![0xEEu8; 6],
            updated_at: now_millis(),
            device_pub: attacker_pub,
            sig: Vec::new(),
            seq: 0,
        };
        forged.sig = attacker
            .sign(&record_signing_bytes(&cap_str, &forged))
            .to_vec();
        // Wrap in the F3 DeltaPayload envelope so the delta decrypts to a
        // well-formed payload and the rejection happens at the RECORD-verify
        // layer (unauthorized signer), not merely at bincode deserialization.
        let plain = bincode::serialize(&DeltaPayload::Record(forged)).unwrap();

        // B — a genuinely authorized session peer — ratchet-encrypts that
        // record to A and deposits it. The delta is perfectly valid at the
        // ratchet layer (A holds the matching session and will decrypt it).
        let mut b_session = load_session(b.store(), b.vault_key(), &a_pub)
            .unwrap()
            .unwrap();
        let msg = b_session.encrypt(&plain, b"").unwrap();
        save_session(b.store(), b.vault_key(), &a_pub, &b_session).unwrap();
        let delta = QueueDelta {
            recipient_pub: a_pub,
            sender_pub: b.device_pub().unwrap(),
            ct: msg.to_bytes().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        server.store.queue_deposit(&cap, &delta).unwrap();

        // A syncs: the delta decrypts fine (B is a real session peer), but its
        // inner record's device_pub is unauthorized -> must be rejected.
        let report = a.sync(&server.url).unwrap();
        assert_eq!(
            report.deltas_applied, 0,
            "a ratchet-authentic delta whose inner record is unauthorized must not be applied"
        );
        assert_eq!(a.get(&id).unwrap().title(), "GitHub");
        assert_eq!(
            a.store().get(&id).unwrap().unwrap().version,
            1,
            "the real local item must be untouched (not overwritten by the unauthorized record)"
        );
        match &a.get(&id).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "hunter2"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }
    }

    /// (c) The queue cursor advances past a poison (undecryptable) delta so it
    /// is processed exactly once, never re-fetched forever.
    #[test]
    fn queue_cursor_advances_past_a_poison_delta() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (a, mut b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);
        let cap = Capability(cap);

        // Poison delta straight into B's recipient queue (A has no items, so
        // no genuine deltas compete). It gets the queue's next seq.
        let poison = QueueDelta {
            recipient_pub: b.device_pub().unwrap(),
            sender_pub: a.device_pub().unwrap(),
            ct: vec![0x00u8; 32],
            sig: Vec::new(),
            seq: 0,
        };
        let poison_seq = server.store.queue_deposit(&cap, &poison).unwrap();

        let report_b1 = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b1.deltas_applied, 0,
            "an undecryptable poison delta is dropped, not applied"
        );
        let cursor_after = b.queue_cursor().unwrap();
        assert_eq!(
            cursor_after, poison_seq,
            "the queue cursor must advance past the poison delta"
        );

        // A second sync must not re-process it (nothing new past the cursor).
        let report_b2 = b.sync(&server.url).unwrap();
        assert_eq!(report_b2.deltas_applied, 0);
        assert_eq!(
            b.queue_cursor().unwrap(),
            poison_seq,
            "cursor is stable; the poison delta is never re-fetched"
        );
    }

    /// (d) A peer with no ratchet session degrades cleanly to record sync and
    /// still converges: no delta is pushed or applied, yet B receives the item.
    #[test]
    fn no_session_falls_back_to_record_sync() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        // Deliberately NO establish_bidirectional_sessions.

        let id = a.add_login(sample_login("Bank", "s3cret")).unwrap();
        let report_a = a.sync(&server.url).unwrap();
        assert_eq!(report_a.pushed, 1);
        assert_eq!(
            report_a.deltas_pushed, 0,
            "with no session peers, no delta is deposited"
        );

        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(report_b.deltas_applied, 0, "no deltas to apply");
        assert_eq!(
            report_b.pulled, 1,
            "the record path must deliver the item when there is no session"
        );
        assert_eq!(b.get(&id).unwrap().title(), "Bank");
    }

    /// A `cap` or `item_id` containing path-structural characters (`/`,
    /// `?`, `#`) must be percent-encoded into a single opaque path
    /// segment, never spliced in raw — a raw `/` could otherwise smuggle
    /// in extra path segments, and a raw `?`/`#` could start a bogus
    /// query string or fragment. Neither value is attacker-influenced
    /// input today (base32 capability, UUID item id), but the URL
    /// construction itself must not depend on that.
    #[test]
    fn bucket_path_url_percent_encodes_dynamic_segments() {
        let client = SyncClient::new("http://example.com");
        let url = client
            .bucket_path_url("cap/with/slash", &["item?id#1"])
            .unwrap();
        let s = url.as_str();

        assert!(
            s.starts_with("http://example.com/v1/bucket/"),
            "fixed prefix must be unaffected: {s}"
        );
        assert!(
            !s.contains("cap/with/slash"),
            "the slash-containing capability must be percent-encoded, not spliced in raw: {s}"
        );
        assert!(
            !s.contains("item?id#1"),
            "the ?/# containing item id must be percent-encoded, not spliced in raw: {s}"
        );
        // The path must still resolve to exactly 4 segments after
        // /v1/bucket/: the encoded cap, then the encoded extra segment —
        // i.e. a raw `/` in `cap` did NOT split it into two segments.
        let path_segments: Vec<&str> = url.path_segments().unwrap().collect();
        assert_eq!(
            path_segments,
            vec!["v1", "bucket", "cap%2Fwith%2Fslash", "item%3Fid%231"],
        );
    }

    // ---- E4: server-independent device revocation via tombstones ---------

    /// Materialize a fresh device that shares `founder`'s vault key but has its
    /// own device identity, authorize it into `cap`'s bucket via a real
    /// founder-signed `DeviceEntry`, and leave it with the cap + founder pinned
    /// (exactly the on-disk state a completed pairing produces). Returns the
    /// opened `Vault`.
    fn add_authorized_device(
        server: &TestServer,
        founder: &Vault,
        founder_path: &std::path::Path,
        cap: &str,
        new_path: &std::path::Path,
    ) -> Vault {
        {
            let src = rusqlite::Connection::open(founder_path).unwrap();
            let dst = rusqlite::Connection::open(new_path).unwrap();
            dst.execute_batch(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
                 CREATE TABLE IF NOT EXISTS items (
                    id TEXT PRIMARY KEY, item_type TEXT NOT NULL, version INTEGER NOT NULL,
                    nonce BLOB NOT NULL, ct BLOB NOT NULL);",
            )
            .unwrap();
            let wrapped: Vec<u8> = src
                .query_row("SELECT value FROM meta WHERE key='wrapped_key'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            dst.execute(
                "INSERT INTO meta(key,value) VALUES('wrapped_key',?1)",
                rusqlite::params![wrapped],
            )
            .unwrap();
        }
        // Raw-built restore simulation: seed the control blob as the create
        // path would, so open verifies (R5: missing blob is tamper).
        {
            let store_v = crate::store::Store::open(new_path).unwrap();
            let kr = crate::keyring::Keyring::load(&store_v, b"pw").unwrap();
            crate::control::init_new(&store_v, kr.kwk()).unwrap();
        }
        let v = Vault::open(new_path, b"pw").unwrap();
        let v_pub = v.device_pub().unwrap();
        let founder_pub = founder.device_pub().unwrap();

        let admin = SyncClient::new(server.url.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let devices = rt.block_on(admin.list_devices(cap)).unwrap();
        let op_counter = next_device_op_counter(&devices);
        let entry = DeviceEntry {
            device_pub: v_pub,
            authorized_by: founder_pub,
            auth_sig: founder
                .sign_canonical(&authorize_device_bytes(cap, &v_pub, op_counter))
                .unwrap(),
            op_counter,
        };
        assert!(rt.block_on(admin.add_device(cap, &entry)).unwrap());

        v.store()
            .put_meta(META_SYNC_CAPABILITY, cap.as_bytes())
            .unwrap();
        v.store()
            .put_meta(META_SYNC_FOUNDER_PUB, &founder_pub)
            .unwrap();
        // Same direct-write re-MAC as the other pairing helpers.
        v.rewrite_control_blob().unwrap();
        v
    }

    /// Re-insert `target`'s founder-chained `DeviceEntry` directly at the
    /// server store, simulating a MALICIOUS server that keeps serving a revoked
    /// device's authorization even after an honest revoke removed it. The
    /// re-added entry chains to the founder with a genuinely-verifying
    /// `auth_sig`, so a client's own `verified_authorized_devices` would admit
    /// it — the ONLY thing that must still drop it is the tombstone.
    fn resurrect_device_entry_server_side(
        server: &TestServer,
        founder: &Vault,
        cap: &str,
        target: &[u8; 32],
    ) {
        let entry = DeviceEntry {
            device_pub: *target,
            authorized_by: founder.device_pub().unwrap(),
            auth_sig: founder
                .sign_canonical(&authorize_device_bytes(cap, target, 1))
                .unwrap(),
            op_counter: 1,
        };
        server
            .store
            .add_device(&Capability(cap.to_string()), &entry)
            .unwrap();
    }

    /// (a) The headline property: after the founder F revokes device B, a THIRD
    /// honest device C drops B from its trust set on sync and rejects BOTH B's
    /// record write and B's ratchet-delta write — EVEN THOUGH the (malicious)
    /// server keeps serving B's `DeviceEntry` in `GET /devices`.
    #[test]
    fn a_third_device_honors_revocation_even_when_the_server_still_serves_the_revoked_device() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();

        let mut b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let b_pub = b.device_pub().unwrap();

        // C establishes itself and (currently) trusts B.
        c.sync(&server.url).unwrap();

        // Give B a bidirectional ratchet session with C so B can also try the
        // DELTA channel, and let B push both a record AND a delta while still
        // authorized.
        establish_bidirectional_sessions(&b, &c);
        let id_b = b.add_login(sample_login("Bank", "b-secret")).unwrap();
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(report_b.pushed, 1, "B pushes its record while authorized");
        assert_eq!(
            report_b.deltas_pushed, 1,
            "B also deposits a delta to its session peer C while authorized"
        );

        // F revokes B — writes the durable tombstone (and removes B server-side).
        f.revoke_device(&b_pub).unwrap();

        // Malicious server: keep serving B's DeviceEntry regardless.
        resurrect_device_entry_server_side(&server, &f, &cap, &b_pub);
        // Sanity: the server really does still claim B is authorized.
        let admin = SyncClient::new(server.url.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let served = rt.block_on(admin.list_devices(&cap)).unwrap();
        assert!(
            served.iter().any(|d| d.device_pub == b_pub),
            "precondition: the server still serves B's DeviceEntry"
        );

        // C syncs: it must honor the tombstone locally and reject B entirely.
        let report_c = c.sync(&server.url).unwrap();
        assert_eq!(
            report_c.deltas_applied, 0,
            "B's delta write must be rejected by the honoring device"
        );
        assert!(
            c.store().get(&id_b).unwrap().is_none(),
            "B's record write must be rejected: the revoked device's item must never land on C"
        );

        // C's independently-computed trusted set must now exclude B (and its
        // session with B must be gone).
        let trusted = rt
            .block_on(c.authorized_devices(&SyncClient::new(server.url.clone()), &cap))
            .unwrap();
        assert!(
            !trusted.contains(&b_pub),
            "C must have pruned B from its founder-anchored trusted set"
        );
        assert!(
            !crate::ratchet_session::list_session_peers(c.store())
                .unwrap()
                .contains(&b_pub),
            "C must have deleted its ratchet session with the revoked device"
        );

        // Stays revoked even if the server now WITHHOLDS the tombstone: the
        // revocation is persisted locally. (Nothing new arrives; B remains out.)
        let report_c2 = c.sync(&server.url).unwrap();
        assert_eq!(report_c2.deltas_applied, 0);
        assert!(c.store().get(&id_b).unwrap().is_none());
    }

    /// (b) A tombstone signed by a device that is NOT in the founder-anchored
    /// authorized set is ignored: the "revoked" device stays trusted, and its
    /// records keep being accepted.
    #[test]
    fn a_tombstone_from_an_unauthorized_device_is_ignored() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let mut b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let b_pub = b.device_pub().unwrap();

        // An attacker key (never authorized) forges a tombstone targeting B and
        // gets it into the record store. `put_record` performs no auth check at
        // the store layer (that's the HTTP layer's job), a faithful stand-in
        // for "a forged record somehow reached the bucket".
        let attacker = ratchet_crypto::IdentityKey::generate();
        let forged = tombstone::build_tombstone_record(&cap, &attacker, &b_pub, 9).unwrap();
        server
            .store
            .put_record(&Capability(cap.clone()), &forged)
            .unwrap();

        // B pushes a real record; F syncs. B must still be trusted (the forged
        // tombstone was ignored), so B's record is accepted.
        let id_b = b.add_login(sample_login("Bank", "b-secret")).unwrap();
        b.sync(&server.url).unwrap();
        f.sync(&server.url).unwrap();
        assert_eq!(
            f.get(&id_b).unwrap().title(),
            "Bank",
            "a tombstone from an unauthorized device must be ignored; B stays trusted"
        );
        assert!(
            tombstone::load_revoked(f.store()).is_empty(),
            "no device should be recorded as revoked from a forged tombstone"
        );
    }

    /// (c) A replayed/stale tombstone (op_counter <= the one already honored)
    /// is ignored — the persisted revocation set never regresses, and honoring
    /// is idempotent across repeated syncs.
    #[test]
    fn a_stale_or_replayed_tombstone_is_ignored() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let b_pub = b.device_pub().unwrap();

        f.revoke_device(&b_pub).unwrap();
        c.sync(&server.url).unwrap();
        let revoked_after_first = tombstone::load_revoked(c.store());
        let honored_op = *revoked_after_first.get(&b_pub).unwrap();
        assert!(honored_op >= 1);

        // A stale tombstone for the SAME device at op_counter 1 (<= honored)
        // forged by the founder and inserted directly. Even though F is
        // authorized, the lower op_counter must not disturb the honored set.
        let stale =
            tombstone::build_tombstone_record(&cap, &f.device_identity().unwrap(), &b_pub, 1)
                .unwrap();
        server
            .store
            .put_record(&Capability(cap.clone()), &stale)
            .unwrap();

        c.sync(&server.url).unwrap();
        let revoked_after_second = tombstone::load_revoked(c.store());
        assert_eq!(
            revoked_after_second.get(&b_pub),
            Some(&honored_op),
            "a stale/replayed lower op_counter must not change the honored revocation"
        );
    }

    /// (d) A tombstone targeting the FOUNDER is ignored: the local trust anchor
    /// is un-revocable, so the founder's records keep being accepted.
    #[test]
    fn a_tombstone_targeting_the_founder_is_ignored() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let f_pub = f.device_pub().unwrap();

        // Authorized device B forges a tombstone targeting the founder F.
        let evil =
            tombstone::build_tombstone_record(&cap, &b.device_identity().unwrap(), &f_pub, 5)
                .unwrap();
        server
            .store
            .put_record(&Capability(cap.clone()), &evil)
            .unwrap();

        // F adds an item and pushes it; C syncs. F must remain trusted, so C
        // still accepts F's record.
        let id_f = f.add_login(sample_login("Founder", "f-secret")).unwrap();
        f.sync(&server.url).unwrap();
        let report_c = c.sync(&server.url).unwrap();
        assert!(report_c.pulled >= 1);
        assert_eq!(
            c.get(&id_f).unwrap().title(),
            "Founder",
            "a founder-targeting tombstone must be ignored; the founder stays trusted"
        );
        assert!(
            !tombstone::load_revoked(c.store()).contains_key(&f_pub),
            "the founder must never be recorded as revoked"
        );
    }

    /// (e) Revoking a device tears down the revoker's own local ratchet session
    /// with that device.
    #[test]
    fn revoking_a_device_deletes_the_local_ratchet_session_with_it() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let b_pub = b.device_pub().unwrap();

        // F and B share a ratchet session.
        establish_bidirectional_sessions(&f, &b);
        assert!(
            crate::ratchet_session::list_session_peers(f.store())
                .unwrap()
                .contains(&b_pub),
            "precondition: F has a session with B"
        );

        f.revoke_device(&b_pub).unwrap();

        assert!(
            !crate::ratchet_session::list_session_peers(f.store())
                .unwrap()
                .contains(&b_pub),
            "revoking B must delete F's local ratchet session with B"
        );
    }

    /// Drop `target`'s `DeviceEntry` directly at the server store, simulating a
    /// malicious server that SUPPRESSES a specific device from the list it
    /// serves (here, to hide a non-founder revoker's own authorization from a
    /// peer).
    fn suppress_device_entry_server_side(server: &TestServer, cap: &str, target: &[u8; 32]) {
        server
            .store
            .remove_device(&Capability(cap.to_string()), target)
            .unwrap();
    }

    /// The IMPORTANT fix-round property: a NON-founder revoker's tombstone is
    /// honored server-independently. F, A, B, C are all authorized; C has
    /// synced (so A is in C's persisted known set). A (a non-founder) revokes
    /// B, then the malicious server SUPPRESSES A's own `DeviceEntry` from the
    /// list it serves C while STILL serving A's tombstone record. C must still
    /// honor A's tombstone (A ∈ C's known set) and drop B — rejecting B's
    /// record AND delta and deleting its session with B. This fails pre-fix
    /// (A absent from the current set ⇒ tombstone rejected ⇒ B stays trusted).
    #[test]
    fn a_non_founder_revocation_survives_the_server_suppressing_the_revoker() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();

        let mut a = add_authorized_device(&server, &f, &path_f, &cap, &path_a);
        let mut b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let a_pub = a.device_pub().unwrap();
        let b_pub = b.device_pub().unwrap();

        // C syncs: it independently verifies {F,A,B,C} and persists them into
        // its known set — crucially, it now remembers A as founder-authorized.
        c.sync(&server.url).unwrap();
        assert!(
            tombstone::load_known_devices(c.store()).contains(&a_pub),
            "precondition: C has seen A authorized (A is in C's known set)"
        );
        // A must have synced once so it has a server URL to revoke through.
        a.sync(&server.url).unwrap();

        // B (still authorized) publishes a record AND a delta to C.
        establish_bidirectional_sessions(&b, &c);
        let id_b = b.add_login(sample_login("Bank", "b-secret")).unwrap();
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(report_b.pushed, 1);
        assert_eq!(report_b.deltas_pushed, 1);

        // A — a NON-founder — revokes B (writes A's tombstone; removes B server-side).
        a.revoke_device(&b_pub).unwrap();

        // Malicious server: SUPPRESS A's own DeviceEntry, but KEEP serving B's
        // (so without honoring A's tombstone, C would still admit B).
        suppress_device_entry_server_side(&server, &cap, &a_pub);
        resurrect_device_entry_server_side(&server, &f, &cap, &b_pub);
        let admin = SyncClient::new(server.url.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let served = rt.block_on(admin.list_devices(&cap)).unwrap();
        assert!(
            !served.iter().any(|d| d.device_pub == a_pub),
            "precondition: the server suppresses the revoker A"
        );
        assert!(
            served.iter().any(|d| d.device_pub == b_pub),
            "precondition: the server still serves the revoked device B"
        );

        // C syncs: honors A's tombstone via its known set, drops B everywhere.
        let report_c = c.sync(&server.url).unwrap();
        assert_eq!(
            report_c.deltas_applied, 0,
            "B's delta write must be rejected even though the revoker A was suppressed"
        );
        assert!(
            c.store().get(&id_b).unwrap().is_none(),
            "B's record write must be rejected even though the revoker A was suppressed"
        );
        let trusted = rt
            .block_on(c.authorized_devices(&SyncClient::new(server.url.clone()), &cap))
            .unwrap();
        assert!(!trusted.contains(&b_pub), "C must have pruned B");
        assert!(
            !crate::ratchet_session::list_session_peers(c.store())
                .unwrap()
                .contains(&b_pub),
            "C must have deleted its session with the revoked device"
        );
    }

    /// The companion bootstrap caveat: a revoker the honoring device has NEVER
    /// seen authorized (not in known ∪ current, because the server suppresses
    /// it and this is the device's first sync) is NOT honored. This is the
    /// honest residual — a brand-new device must trust the server for its
    /// initial device snapshot.
    #[test]
    fn a_tombstone_from_a_never_seen_revoker_is_not_honored() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");
        let path_x = dir.path().join("x.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();

        let mut b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let mut x = add_authorized_device(&server, &f, &path_f, &cap, &path_x);
        // C is authorized now (before the revoke, so its device-mutation
        // counter is a valid successor) but deliberately does NOT sync until
        // the very end — so at its FIRST sync it has never seen X, and with the
        // server withholding X, X ∉ known ∪ current.
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let b_pub = b.device_pub().unwrap();
        let x_pub = x.device_pub().unwrap();

        // X must have synced once so it can revoke through a server URL.
        x.sync(&server.url).unwrap();

        // B (still authorized) publishes a record.
        let id_b = b.add_login(sample_login("Bank", "b-secret")).unwrap();
        b.sync(&server.url).unwrap();

        // X revokes B (writes X's tombstone; removes B server-side).
        x.revoke_device(&b_pub).unwrap();
        // Malicious server: suppress X (the revoker) and keep serving B.
        suppress_device_entry_server_side(&server, &cap, &x_pub);
        resurrect_device_entry_server_side(&server, &f, &cap, &b_pub);

        assert!(
            !tombstone::load_known_devices(c.store()).contains(&x_pub),
            "precondition: C has never seen X"
        );
        let report_c = c.sync(&server.url).unwrap();

        // X's tombstone is NOT honored: B stays trusted and its record is
        // accepted (the bootstrap caveat — C must trust the server here).
        assert!(report_c.pulled >= 1);
        assert_eq!(
            c.get(&id_b).unwrap().title(),
            "Bank",
            "a tombstone from a never-seen revoker must not be honored"
        );
        assert!(
            !tombstone::load_revoked(c.store()).contains_key(&b_pub),
            "B must not be recorded as revoked on the strength of a never-seen revoker"
        );
    }

    // ---- F3: rotated-key envelope distribution + install over the queue ----

    /// key_envelope_signing_bytes is deterministic, domain-separated with a
    /// fresh prefix, and injective in each bound field — and, crucially, never
    /// collides with any existing rvault-proto signing domain (so a signature
    /// from another domain can never be replayed as a key-install authorization,
    /// nor vice versa).
    #[test]
    fn key_envelope_signing_bytes_is_domain_separated_and_injective() {
        let cap = "CAPAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let key_id = [7u8; 16];
        let rot = [9u8; 32];
        let h = vault_key_commitment(&[0x11u8; 32]);
        let base = key_envelope_signing_bytes(cap, &key_id, 3, &rot, &h);
        assert_eq!(base, key_envelope_signing_bytes(cap, &key_id, 3, &rot, &h));
        assert!(base.starts_with(b"rvault-key-envelope-v1"));

        // Injective in every field, INCLUDING the vault_key commitment (so a
        // key-swap replay changes the signed bytes -> invalidates the signature).
        let mut kid2 = key_id;
        kid2[0] ^= 0xFF;
        assert_ne!(base, key_envelope_signing_bytes(cap, &kid2, 3, &rot, &h));
        assert_ne!(base, key_envelope_signing_bytes(cap, &key_id, 4, &rot, &h));
        let mut rot2 = rot;
        rot2[0] ^= 0xFF;
        assert_ne!(base, key_envelope_signing_bytes(cap, &key_id, 3, &rot2, &h));
        assert_ne!(
            base,
            key_envelope_signing_bytes("CAPB", &key_id, 3, &rot, &h)
        );
        let h2 = vault_key_commitment(&[0x22u8; 32]);
        assert_ne!(
            base,
            key_envelope_signing_bytes(cap, &key_id, 3, &rot, &h2),
            "a different vault_key (different commitment) must change the signed bytes"
        );
        // The commitment is a hash, never the raw key: distinct keys give
        // distinct commitments, and the raw key bytes never appear in the buffer.
        assert_ne!(
            vault_key_commitment(&[0u8; 32]),
            vault_key_commitment(&[1u8; 32])
        );
        assert!(!base.windows(32).any(|w| w == [0x11u8; 32]));

        // Never collides with the record / device-auth / queue domains for any
        // shared-ish input.
        let rec = Record {
            item_id: "x".into(),
            item_type_tag: 1,
            version: 3,
            seal_format: SEAL_V3,
            key_id,
            nonce: [0u8; 12],
            ct: vec![1, 2, 3],
            updated_at: 0,
            device_pub: rot,
            sig: Vec::new(),
            seq: 0,
        };
        assert_ne!(base, record_signing_bytes(cap, &rec));
        assert_ne!(base, authorize_device_bytes(cap, &rot, 3));
        assert_ne!(base, revoke_device_bytes(cap, &rot, 3));
        assert_ne!(base, queue_fetch_bytes(cap, &rot));
    }

    /// (a) The headline F3 property: founder F rotates its vault key, syncs
    /// (depositing a signed key envelope into paired device B's relay queue),
    /// and B — on its own next sync — installs the key off the delta channel and
    /// can decrypt the new-key_id records F pushed. The raw vault key must never
    /// appear in the server's on-disk bytes (zero-knowledge).
    #[test]
    fn rotated_key_is_distributed_to_a_paired_device_and_installs() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);

        // A creates an item and syncs it (epoch-0), so B has it under epoch-0.
        let id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();
        assert_eq!(b.current_key_id(), rvault_proto::EPOCH0_KEY_ID);
        assert_eq!(b.get(&id).unwrap().title(), "GitHub");

        // A rotates: mints a new key, re-seals the item under it, and stages the
        // pending-distribution marker.
        let new_id = a.rotate_key().unwrap();
        assert_ne!(new_id, rvault_proto::EPOCH0_KEY_ID);
        let new_key_bytes = *a.key_for(&new_id).unwrap().as_bytes();

        // A syncs: pushes the re-sealed (v2) record AND deposits the key
        // envelope into B's queue.
        a.sync(&server.url).unwrap();

        // B syncs: pulls the v2 record (opaque, under new_id) and installs the
        // key off the delta channel.
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b.keys_installed, 1,
            "B must install exactly the one rotated key off the delta channel"
        );
        assert_eq!(
            b.current_key_id(),
            new_id,
            "B's current key must LWW-adopt the rotated key"
        );
        assert!(b.key_for(&new_id).is_some(), "B now holds the rotated key");
        // And B can decrypt the record F re-sealed under the new key.
        assert_eq!(b.store().get(&id).unwrap().unwrap().key_id, new_id);
        assert_eq!(b.get(&id).unwrap().title(), "GitHub");
        match &b.get(&id).unwrap().body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "hunter2"),
            crate::ItemBody::Deleted => panic!("not a delete marker"),
        }

        // Idempotent: a second B sync installs nothing more (per-peer watermark).
        let report_b2 = b.sync(&server.url).unwrap();
        assert_eq!(report_b2.keys_installed, 0);

        // Zero-knowledge: the raw rotated vault key must never appear anywhere in
        // the server's on-disk bytes (it only ever rode inside ratchet ct).
        let raw = std::fs::read(&server.db_path).unwrap();
        assert!(
            !contains_bytes(&raw, &new_key_bytes),
            "the rotated vault key must never touch the server in the clear"
        );
    }

    /// Cross-handle guard: a stale handle (a second handle changed the
    /// password, so this handle's loaded KWK wrap no longer matches disk)
    /// cannot re-verify the control blob — the blob is MAC'd under the new
    /// KWK — and staleness is decided from attacker-writable meta, so sync
    /// refuses outright with "vault changed, reopen" (R5). The delta is NOT
    /// consumed — the queue cursor does not advance past it, nothing is
    /// installed, and after the user reopens the vault the SAME envelope is
    /// re-fetched and installs normally. (B's sessions and items are
    /// unaffected in memory — a password change rotates the KWK, not the
    /// vault keys.)
    #[test]
    fn refused_key_install_defers_the_delta_and_the_queue_cursor_stays() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);

        let id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();
        let cursor_before = b
            .store()
            .get_meta(META_QUEUE_CURSOR)
            .unwrap()
            .map(|v| u64::from_le_bytes(v.try_into().unwrap()));

        // A rotates and deposits the envelope into B's queue.
        let new_id = a.rotate_key().unwrap();
        a.sync(&server.url).unwrap();

        // A second handle on B's vault changes ITS master password: B's open
        // handle is now stale (its loaded KWK wrap no longer matches disk).
        let path_b = dir.path().join("b.db");
        let mut b_admin = Vault::open(&path_b, b"pw").unwrap();
        b_admin.change_password(b"pw", b"new-pw-123456").unwrap();
        drop(b_admin);

        // B (stale) syncs: a stale handle cannot re-verify the control blob
        // (it is MAC'd under the new KWK, which this handle does not hold),
        // and "stale" is decided from attacker-writable meta, so the refusal
        // is total: sync fails with the vault-changed error, nothing is
        // pulled or installed, and the queue cursor does NOT advance past
        // the pending rotation.
        let err = b.sync(&server.url).unwrap_err();
        assert!(
            crate::store::is_vault_changed(&err),
            "a stale handle's sync must refuse with vault-changed, got {err:?}"
        );
        assert!(
            b.key_for(&new_id).is_none(),
            "the refused key must not be held"
        );
        let cursor_after = b
            .store()
            .get_meta(META_QUEUE_CURSOR)
            .unwrap()
            .map(|v| u64::from_le_bytes(v.try_into().unwrap()));
        assert_eq!(
            cursor_before, cursor_after,
            "the queue cursor must not advance past a refused rotation"
        );

        // Reopen with the new password: the SAME envelope is re-fetched
        // (nothing was lost) and installs normally.
        let mut b2 = Vault::open(&path_b, b"new-pw-123456").unwrap();
        assert_eq!(
            b2.control_state(),
            crate::control::ControlState::Verified,
            "reopen after a legitimate password change re-verifies"
        );
        let report2 = b2.sync(&server.url).unwrap();
        assert_eq!(
            report2.keys_installed, 1,
            "after reopen the re-fetched envelope must install"
        );
        assert_eq!(b2.current_key_id(), new_id);
        assert_eq!(b2.get(&id).unwrap().title(), "GitHub");
    }

    /// (b) A revoked device (E4 tombstone + session torn down) never receives
    /// the rotation envelope and cannot open the new-key records. B is revoked
    /// BEFORE F rotates, so F has no session peer to deposit an envelope to; B
    /// still pulls F's re-sealed records (F is its founder) but can't decrypt
    /// them.
    #[test]
    fn a_revoked_device_never_receives_the_envelope_and_cannot_open_new_records() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);
        let b_pub = b.device_pub().unwrap();

        let id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap();

        // F revokes B BEFORE B has pulled anything (so B holds no local items to
        // push — a revoked device's pushes are 403-rejected, which is not what
        // this test is about). Revoke deletes F's local session with B.
        a.revoke_device(&b_pub).unwrap();

        // F rotates and syncs. With B's session gone, F deposits NO envelope to
        // B (F has no remaining session peers here).
        let new_id = a.rotate_key().unwrap();
        a.sync(&server.url).unwrap();

        // B syncs: it still pulls F's re-sealed record (F is B's founder), but
        // never installs the key and cannot decrypt the new-key item.
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b.keys_installed, 0,
            "a revoked device must never install the rotated key"
        );
        assert!(
            b.key_for(&new_id).is_none(),
            "the revoked device must not hold the rotated key"
        );
        assert_eq!(
            b.store().get(&id).unwrap().unwrap().key_id,
            new_id,
            "B did pull the re-sealed record (F is still its founder)"
        );
        assert!(
            matches!(b.get(&id), Err(Error::UnknownKey(_))),
            "the revoked device cannot open the new-key record (key never delivered)"
        );
    }

    /// (c) An envelope whose `rotated_by` is NOT in the founder-anchored
    /// authorized set is rejected — even when it arrives, perfectly
    /// ratchet-authentic, from a genuinely authorized session peer. Proves the
    /// install gate is authorization, not mere ratchet-auth.
    #[test]
    fn key_envelope_from_unauthorized_rotator_is_rejected() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);
        let cap_q = Capability(cap.clone());
        let a_pub = a.device_pub().unwrap();

        // An attacker signing key never authorized in the bucket.
        let attacker = ratchet_crypto::IdentityKey::generate();
        let attacker_pub = attacker.verifying_key.to_bytes();
        let bad_key_id = [0xABu8; 16];
        let bad_key = [0xCDu8; 32];
        let sig = attacker
            .sign(&key_envelope_signing_bytes(
                &cap,
                &bad_key_id,
                9,
                &attacker_pub,
                &vault_key_commitment(&bad_key),
            ))
            .to_vec();
        let env = KeyEnvelope {
            key_id: bad_key_id,
            vault_key: bad_key,
            counter: 9,
            rotated_by: attacker_pub,
            sig,
        };
        let plain = bincode::serialize(&DeltaPayload::KeyRotation(env)).unwrap();

        // B (a real, authorized peer) ratchet-encrypts it to A and deposits it —
        // valid at the ratchet layer, so A will decrypt it.
        let mut b_session = load_session(b.store(), b.vault_key(), &a_pub)
            .unwrap()
            .unwrap();
        let msg = b_session.encrypt(&plain, b"").unwrap();
        save_session(b.store(), b.vault_key(), &a_pub, &b_session).unwrap();
        let delta = QueueDelta {
            recipient_pub: a_pub,
            sender_pub: b.device_pub().unwrap(),
            ct: msg.to_bytes().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        server.store.queue_deposit(&cap_q, &delta).unwrap();

        let report = a.sync(&server.url).unwrap();
        assert_eq!(
            report.keys_installed, 0,
            "an envelope from an unauthorized rotator must not be installed"
        );
        assert!(
            a.key_for(&bad_key_id).is_none(),
            "the unauthorized key must never enter the keyring"
        );
    }

    /// (c') An envelope whose `rotated_by` IS authorized but whose signature is
    /// invalid is rejected — the explicit rotator-device signature is required
    /// on top of ratchet-auth + authorized-sender (the F3 ruling).
    #[test]
    fn key_envelope_with_a_bad_signature_is_rejected() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);
        let cap_q = Capability(cap.clone());
        let a_pub = a.device_pub().unwrap();
        let b_pub = b.device_pub().unwrap();

        // rotated_by = B (authorized), but the signature is garbage.
        let bad_key_id = [0x5Au8; 16];
        let env = KeyEnvelope {
            key_id: bad_key_id,
            vault_key: [0x11u8; 32],
            counter: 5,
            rotated_by: b_pub,
            sig: vec![0u8; 64],
        };
        let plain = bincode::serialize(&DeltaPayload::KeyRotation(env)).unwrap();
        let mut b_session = load_session(b.store(), b.vault_key(), &a_pub)
            .unwrap()
            .unwrap();
        let msg = b_session.encrypt(&plain, b"").unwrap();
        save_session(b.store(), b.vault_key(), &a_pub, &b_session).unwrap();
        let delta = QueueDelta {
            recipient_pub: a_pub,
            sender_pub: b_pub,
            ct: msg.to_bytes().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        server.store.queue_deposit(&cap_q, &delta).unwrap();

        let report = a.sync(&server.url).unwrap();
        assert_eq!(
            report.keys_installed, 0,
            "an envelope with a bad signature must not be installed"
        );
        assert!(a.key_for(&bad_key_id).is_none());
    }

    /// (c'') Fix-1 in isolation: an envelope whose `sender == rotated_by` and
    /// whose rotator IS authorized, but whose signature was computed over a
    /// DIFFERENT key's commitment than the `vault_key` actually carried (a
    /// key-substitution), is rejected — the install recomputes `H(env.vault_key)`
    /// and the signature no longer verifies.
    #[test]
    fn key_envelope_with_swapped_vault_key_fails_the_signature() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);
        let cap_q = Capability(cap.clone());
        let a_pub = a.device_pub().unwrap();
        let b_pub = b.device_pub().unwrap();

        // B (authorized) signs over the commitment of key K2 but ships key K1.
        let carried_key = [0x11u8; 32];
        let signed_over_key = [0x22u8; 32];
        let key_id = [0x5Au8; 16];
        let sig = b
            .device_identity()
            .unwrap()
            .sign(&key_envelope_signing_bytes(
                &cap,
                &key_id,
                7,
                &b_pub,
                &vault_key_commitment(&signed_over_key),
            ))
            .to_vec();
        let env = KeyEnvelope {
            key_id,
            vault_key: carried_key, // does NOT match the signed commitment
            counter: 7,
            rotated_by: b_pub,
            sig,
        };
        let plain = bincode::serialize(&DeltaPayload::KeyRotation(env)).unwrap();
        let mut b_session = load_session(b.store(), b.vault_key(), &a_pub)
            .unwrap()
            .unwrap();
        let msg = b_session.encrypt(&plain, b"").unwrap();
        save_session(b.store(), b.vault_key(), &a_pub, &b_session).unwrap();
        let delta = QueueDelta {
            recipient_pub: a_pub,
            sender_pub: b_pub,
            ct: msg.to_bytes().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        server.store.queue_deposit(&cap_q, &delta).unwrap();

        let report = a.sync(&server.url).unwrap();
        assert_eq!(
            report.keys_installed, 0,
            "a signature over a different key's commitment must not install the carried key"
        );
        assert!(a.key_for(&key_id).is_none());
    }

    /// (c''') THE key-substitution / signature-laundering attack (Fix-2 core): a
    /// peer X replays authorized rotator F's GENUINE envelope
    /// `(key_id, counter, rotated_by=F, sig)` over X's OWN session with a
    /// SWAPPED, attacker-chosen `vault_key`. The victim must reject it (the
    /// ratchet sender X != the claimed rotator F) and, critically, must NOT
    /// overwrite F's real key bytes for that `key_id`. Pre-fix this installed the
    /// attacker's key (future writes sealed under a key the attacker knows,
    /// surviving X's own revocation); post-fix it is rejected.
    #[test]
    fn laundering_a_genuine_envelope_over_a_different_session_is_rejected() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_v = dir.path().join("v.db");
        let path_x = dir.path().join("x.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let mut v = add_authorized_device(&server, &f, &path_f, &cap, &path_v);
        let x = add_authorized_device(&server, &f, &path_f, &cap, &path_x);
        let f_pub = f.device_pub().unwrap();
        let v_pub = v.device_pub().unwrap();
        let x_pub = x.device_pub().unwrap();

        // Sessions: F<->V (legitimate delivery) and X<->V (the laundering channel).
        establish_bidirectional_sessions(&f, &v);
        establish_bidirectional_sessions(&x, &v);

        // F rotates and legitimately distributes its real key to V.
        let item = f.add_login(sample_login("Secret", "real-pw")).unwrap();
        let key_f = f.rotate_key().unwrap();
        let real_key_bytes = *f.key_for(&key_f).unwrap().as_bytes();
        f.sync(&server.url).unwrap();
        let rv = v.sync(&server.url).unwrap();
        assert_eq!(rv.keys_installed, 1, "V installs F's real rotated key");
        assert_eq!(v.key_for(&key_f).unwrap().as_bytes(), &real_key_bytes);
        assert_eq!(v.get(&item).unwrap().title(), "Secret");

        // X captures F's genuine envelope fields (key_id, counter=1,
        // rotated_by=F, and F's real signature over F's real key commitment) and
        // re-sends them over X's OWN session with an attacker-chosen key.
        let attacker_key = [0x66u8; 32];
        assert_ne!(attacker_key, real_key_bytes);
        let f_sig = f
            .device_identity()
            .unwrap()
            .sign(&key_envelope_signing_bytes(
                &cap,
                &key_f,
                1,
                &f_pub,
                &vault_key_commitment(&real_key_bytes),
            ))
            .to_vec();
        let laundered = KeyEnvelope {
            key_id: key_f,
            vault_key: attacker_key, // SWAPPED
            counter: 1,
            rotated_by: f_pub, // claims F
            sig: f_sig,        // F's GENUINE signature (over the real key)
        };
        let plain = bincode::serialize(&DeltaPayload::KeyRotation(laundered)).unwrap();
        let mut x_session = load_session(x.store(), x.vault_key(), &v_pub)
            .unwrap()
            .unwrap();
        let msg = x_session.encrypt(&plain, b"").unwrap();
        save_session(x.store(), x.vault_key(), &v_pub, &x_session).unwrap();
        let delta = QueueDelta {
            recipient_pub: v_pub,
            sender_pub: x_pub, // delivered over X's session, NOT F's
            ct: msg.to_bytes().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        server
            .store
            .queue_deposit(&Capability(cap.clone()), &delta)
            .unwrap();

        // V syncs: the laundered key-substitution envelope MUST be rejected, and
        // V's REAL key bytes for key_f MUST be untouched.
        let rv2 = v.sync(&server.url).unwrap();
        assert_eq!(
            rv2.keys_installed, 0,
            "a laundered key-substitution envelope must be rejected"
        );
        assert_eq!(
            v.key_for(&key_f).unwrap().as_bytes(),
            &real_key_bytes,
            "the real rotated key bytes must NOT be overwritten by the laundered swap"
        );
        assert_eq!(
            v.get(&item).unwrap().title(),
            "Secret",
            "V still opens the item under the untouched real key"
        );
    }

    /// (c'''') A since-revoked rotator's envelope is rejected at the install gate
    /// even when the (malicious) server resurrects its `DeviceEntry`: F revokes
    /// non-founder rotator R (durable tombstone), and R's envelope — legitimately
    /// deposited while R was still authorized — is rejected on the victim's next
    /// sync because the honored tombstone prunes R from the authorized set.
    #[test]
    fn a_revoked_rotators_envelope_is_rejected_at_install() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_r = dir.path().join("r.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let mut r = add_authorized_device(&server, &f, &path_f, &cap, &path_r);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let r_pub = r.device_pub().unwrap();

        // R has a session with C so it can deposit a rotation envelope to it.
        establish_bidirectional_sessions(&r, &c);

        // R rotates and deposits its envelope into C's queue WHILE still
        // authorized (C has not synced yet, so it hasn't processed it).
        let key_r = r.rotate_key().unwrap();
        r.sync(&server.url).unwrap();

        // F revokes R (durable tombstone; server-side removal). Malicious server
        // then resurrects R's DeviceEntry so only the tombstone can keep R out.
        f.revoke_device(&r_pub).unwrap();
        resurrect_device_entry_server_side(&server, &f, &cap, &r_pub);

        // C syncs: honors F's tombstone -> R ∉ authorized -> R's queued envelope
        // is rejected at the install gate.
        let report_c = c.sync(&server.url).unwrap();
        assert_eq!(
            report_c.keys_installed, 0,
            "a since-revoked rotator's envelope must be rejected at install"
        );
        assert!(
            c.key_for(&key_r).is_none(),
            "the revoked rotator's key must never enter the keyring"
        );
    }

    /// (d) Concurrent rotations by two devices converge: F and G each rotate
    /// independently and distribute their key to a third device C. C ends up
    /// holding BOTH keys (opening both devices' re-sealed records), with
    /// `current` deterministically converged to the higher `(counter,
    /// rotated_by)`.
    #[test]
    fn concurrent_rotations_converge_a_third_device_holds_both_keys() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_g = dir.path().join("g.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let mut g = add_authorized_device(&server, &f, &path_f, &cap, &path_g);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let f_pub = f.device_pub().unwrap();
        let g_pub = g.device_pub().unwrap();

        // C has a session with BOTH F and G so it can receive both envelopes.
        establish_bidirectional_sessions(&f, &c);
        establish_bidirectional_sessions(&g, &c);

        // F and G each add a DISTINCT item, then rotate (re-sealing only their
        // own local item — no cross-device record conflict), then sync.
        let id_f = f.add_login(sample_login("FromF", "f-pass")).unwrap();
        let key_f = f.rotate_key().unwrap();
        f.sync(&server.url).unwrap();

        let id_g = g.add_login(sample_login("FromG", "g-pass")).unwrap();
        let key_g = g.rotate_key().unwrap();
        g.sync(&server.url).unwrap();

        // C syncs: pulls both re-sealed records and installs BOTH keys.
        let report_c = c.sync(&server.url).unwrap();
        assert_eq!(
            report_c.keys_installed, 2,
            "C must install both concurrently-rotated keys"
        );
        assert!(c.key_for(&key_f).is_some(), "C holds F's rotated key");
        assert!(c.key_for(&key_g).is_some(), "C holds G's rotated key");

        // C can open BOTH devices' re-sealed items.
        assert_eq!(c.get(&id_f).unwrap().title(), "FromF");
        assert_eq!(c.get(&id_g).unwrap().title(), "FromG");

        // `current` converges to the higher (counter, rotated_by). Both counters
        // are 1 (each device's first rotation), so the Ed25519-pubkey tiebreak
        // decides deterministically.
        let expected = if (1u64, f_pub) > (1u64, g_pub) {
            key_f
        } else {
            key_g
        };
        assert_eq!(
            c.current_key_id(),
            expected,
            "current must converge to the higher (counter, rotated_by)"
        );

        // Convergence is order-independent: a re-sync changes nothing.
        let report_c2 = c.sync(&server.url).unwrap();
        assert_eq!(report_c2.keys_installed, 0);
        assert_eq!(c.current_key_id(), expected);
    }

    /// Deposit an otherwise-fully-valid `KeyEnvelope` from authorized rotator B
    /// to A over B's own session: B signs it correctly (sender==rotated_by==B,
    /// B is authorized, signature over the true key commitment), so ONLY the
    /// `counter` value is in question. Used by the counter-ceiling tests below.
    fn deposit_valid_envelope_from_b(
        server: &TestServer,
        a: &Vault,
        b: &Vault,
        cap: &str,
        key_id: [u8; 16],
        vault_key: [u8; 32],
        counter: u64,
    ) {
        let a_pub = a.device_pub().unwrap();
        let b_pub = b.device_pub().unwrap();
        let sig = b
            .device_identity()
            .unwrap()
            .sign(&key_envelope_signing_bytes(
                cap,
                &key_id,
                counter,
                &b_pub,
                &vault_key_commitment(&vault_key),
            ))
            .to_vec();
        let env = KeyEnvelope {
            key_id,
            vault_key,
            counter,
            rotated_by: b_pub,
            sig,
        };
        let plain = bincode::serialize(&DeltaPayload::KeyRotation(env)).unwrap();
        let mut b_session = load_session(b.store(), b.vault_key(), &a_pub)
            .unwrap()
            .unwrap();
        let msg = b_session.encrypt(&plain, b"").unwrap();
        save_session(b.store(), b.vault_key(), &a_pub, &b_session).unwrap();
        let delta = QueueDelta {
            recipient_pub: a_pub,
            sender_pub: b_pub,
            ct: msg.to_bytes().unwrap(),
            sig: Vec::new(),
            seq: 0,
        };
        server
            .store
            .queue_deposit(&Capability(cap.to_string()), &delta)
            .unwrap();
    }

    /// HIGH (counter-ceiling wedge): an authorized, correctly-signed rotator's
    /// envelope carrying `counter = u64::MAX` MUST be rejected at the install
    /// gate — otherwise honest peers would adopt `counter = u64::MAX`, and every
    /// future honest `rotate_key` would compute a wrapped/saturated counter that
    /// never wins the `(counter, rotated_by)` LWW, permanently wedging `current`
    /// on the attacker's key. After the rejection the keyring is untouched, and a
    /// normal `rotate_key` still increments from 0 and wins.
    #[test]
    fn key_envelope_with_ceiling_counter_is_rejected_and_normal_rotate_still_wins() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);

        let attacker_key_id = [0x7Eu8; 16];
        let attacker_key = [0x99u8; 32];
        // Precondition: A has never rotated, so its LWW counter is 0.
        assert_eq!(a.rotation_counter(), 0);

        // B (authorized) signs a perfectly valid envelope — EXCEPT counter is the
        // ceiling-busting `u64::MAX`. Every other gate (sender==rotated_by,
        // authorized rotator, valid signature over the real key commitment)
        // passes, so pre-fix this WOULD have installed; only the counter-ceiling
        // gate rejects it.
        deposit_valid_envelope_from_b(
            &server,
            &a,
            &b,
            &cap,
            attacker_key_id,
            attacker_key,
            u64::MAX,
        );

        let report = a.sync(&server.url).unwrap();
        assert_eq!(
            report.keys_installed, 0,
            "an envelope with counter == u64::MAX must be rejected (over ceiling)"
        );
        assert!(
            a.key_for(&attacker_key_id).is_none(),
            "the over-ceiling key must never enter the keyring"
        );
        assert_eq!(
            a.rotation_counter(),
            0,
            "the rejected envelope must leave the LWW counter untouched"
        );

        // The wedge is closed: a normal rotate still increments from 0 and wins,
        // flipping current to the honest new key (not the attacker's).
        let honest_id = a.rotate_key().unwrap();
        assert_eq!(
            a.rotation_counter(),
            1,
            "honest rotate advances the counter"
        );
        assert_eq!(
            a.current_key_id(),
            honest_id,
            "current must flip to the honest new key, not stay wedged"
        );
        assert_ne!(honest_id, attacker_key_id);
    }

    /// The positive counterpart: a legitimate, large-but-SANE counter (well below
    /// `MAX_ROTATION_COUNTER`) still installs normally — the ceiling gate rejects
    /// only pathological values, never ordinary rotation heights.
    #[test]
    fn key_envelope_with_a_sane_counter_still_installs() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b, cap) = two_authorized_devices(&server, dir.path());
        establish_bidirectional_sessions(&a, &b);

        let key_id = [0x5Cu8; 16];
        let key = [0x33u8; 32];
        deposit_valid_envelope_from_b(&server, &a, &b, &cap, key_id, key, 5);

        let report = a.sync(&server.url).unwrap();
        assert_eq!(
            report.keys_installed, 1,
            "a sane-counter envelope from an authorized rotator must install"
        );
        assert!(
            a.key_for(&key_id).is_some(),
            "the installed key must be in the keyring"
        );
        assert_eq!(
            a.current_key_id(),
            key_id,
            "counter 5 > 0 wins the LWW and becomes current"
        );
        assert_eq!(a.rotation_counter(), 5);
    }

    /// (F4) `device revoke --rotate` end-to-end. F revokes C and then rotates,
    /// in that order — exactly what the CLI's `--rotate` does. Revoking tears
    /// down F's ratchet session with C FIRST, so when F distributes the rotated
    /// key, C is not among the envelope recipients and can never open the
    /// post-rotation records. A remaining paired device B (session intact)
    /// installs the new key off the delta channel and opens the same records.
    #[test]
    fn revoke_then_rotate_excludes_the_revoked_device_but_a_remaining_device_opens() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let mut b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let c_pub = c.device_pub().unwrap();

        // F holds forward-secret sessions with BOTH B and C.
        establish_bidirectional_sessions(&f, &b);
        establish_bidirectional_sessions(&f, &c);

        // F publishes an item; B (a remaining device) pulls it under epoch-0.
        let id = f.add_login(sample_login("GitHub", "hunter2")).unwrap();
        f.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();
        assert_eq!(b.get(&id).unwrap().title(), "GitHub");

        // --- revoke, THEN rotate (the `--rotate` ordering) ---
        // Revoke C BEFORE it has pulled anything, so it holds no local items to
        // push (a revoked device's pushes are 403-rejected, which would abort
        // its sync for unrelated reasons — not what this test is about).
        f.revoke_device(&c_pub).unwrap(); // also deletes F's session with C
        let new_id = f.rotate_key().unwrap();
        f.sync(&server.url).unwrap(); // deposits the key envelope to B only

        // Remaining device B installs the rotated key and opens the new-key item.
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b.keys_installed, 1,
            "the remaining device B must install the rotated key"
        );
        assert_eq!(b.current_key_id(), new_id);
        assert_eq!(
            b.get(&id).unwrap().title(),
            "GitHub",
            "B opens the post-rotation record"
        );

        // Revoked device C never receives the key and cannot open the item.
        let report_c = c.sync(&server.url).unwrap();
        assert_eq!(
            report_c.keys_installed, 0,
            "the revoked device must install nothing"
        );
        assert!(
            c.key_for(&new_id).is_none(),
            "the revoked device must never hold the rotated key"
        );
        assert_eq!(
            c.store().get(&id).unwrap().unwrap().key_id,
            new_id,
            "C did pull the re-sealed record (F is still its founder)"
        );
        assert!(
            matches!(c.get(&id), Err(Error::UnknownKey(_))),
            "the revoked device cannot open the post-rotation record"
        );
    }

    /// (F4, Fix round 1 — the security backstop) The KEY ENVELOPE is withheld
    /// from a peer that is NOT in the authorized set EVEN IF a live ratchet
    /// session to it lingers — precisely the failed-local-session-delete case.
    ///
    /// F revokes C (tombstone + server-side removal), but we then RE-ESTABLISH
    /// F↔C's session to simulate a best-effort `delete_session` that didn't take,
    /// and a malicious server RESURRECTS C's `DeviceEntry` so the ONLY thing that
    /// can exclude C is the authorized-set filter (tombstone pruning). F rotates
    /// and pushes: the filter must skip C (C never installs the key) while the
    /// genuinely-authorized B installs it. WITHOUT the filter, F would deposit
    /// the crown-jewel key straight into C's queue over the lingering session and
    /// C would install it — so this test fails pre-fix and passes post-fix.
    #[test]
    fn key_envelope_is_withheld_from_a_revoked_peer_with_a_lingering_session() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_b = dir.path().join("b.db");
        let path_c = dir.path().join("c.db");

        let mut f = Vault::create(&path_f, b"pw").unwrap();
        f.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(f.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let mut b = add_authorized_device(&server, &f, &path_f, &cap, &path_b);
        let mut c = add_authorized_device(&server, &f, &path_f, &cap, &path_c);
        let c_pub = c.device_pub().unwrap();

        // Establish F↔B and F↔C sessions and WARM THEM UP with a full
        // bidirectional delta round-trip, so F's ratchet to C has both a
        // receiving AND a sending chain — i.e. F can genuinely SEND the envelope
        // to C. (Without this, if F is the Double-Ratchet "Bob" of the pairing,
        // it could never send the first message to C, and the envelope would be
        // skipped for reasons unrelated to the authorized-set filter, masking the
        // property under test.) Each peer publishes an item and both fully sync
        // twice, exchanging deltas in both directions.
        establish_bidirectional_sessions(&f, &b);
        establish_bidirectional_sessions(&f, &c);
        let id = f.add_login(sample_login("GitHub", "hunter2")).unwrap();
        c.add_login(sample_login("CItem", "c-secret")).unwrap();
        for _ in 0..2 {
            f.sync(&server.url).unwrap();
            b.sync(&server.url).unwrap();
            c.sync(&server.url).unwrap();
        }
        assert_eq!(c.get(&id).unwrap().title(), "GitHub");

        // Snapshot F's WARMED session to C, then revoke C (which writes the
        // tombstone AND deletes F's session with C), then RESTORE the snapshot —
        // simulating a best-effort `delete_session` that failed (DB lock/IO), so
        // F is left holding a live, warmed session to the now-revoked C.
        let warmed = crate::ratchet_session::load_session(f.store(), f.vault_key(), &c_pub)
            .unwrap()
            .expect("F must hold a warmed session to C");
        f.revoke_device(&c_pub).unwrap();
        crate::ratchet_session::save_session(f.store(), f.vault_key(), &c_pub, &warmed).unwrap();
        assert!(
            crate::ratchet_session::list_session_peers(f.store())
                .unwrap()
                .contains(&c_pub),
            "precondition: F has a lingering live session to the revoked C"
        );
        // Malicious server resurrects C's DeviceEntry, so C is back in the raw
        // device list and ONLY the tombstone (via the authorized-set filter) can
        // exclude it from key-envelope distribution.
        resurrect_device_entry_server_side(&server, &f, &cap, &c_pub);

        // F rotates and syncs: the envelope must go to authorized B, never to C.
        let new_id = f.rotate_key().unwrap();
        f.sync(&server.url).unwrap();

        // Most direct discriminator: F records a per-peer send watermark
        // (`rot_env_sent:<peer>`) ONLY after it actually deposits an envelope to
        // that peer. B's must be set; C's must NOT — proving F never even
        // attempted to send C the key, regardless of C's ratchet state. (Without
        // the authorized-set filter, F would deposit to C over the lingering
        // warmed session and this watermark WOULD be set — so this line fails
        // pre-fix and passes post-fix.)
        let wm = |peer: &[u8; 32]| {
            f.store()
                .get_meta(&format!("{ROT_ENV_SENT_PREFIX}{}", hex::encode(peer)))
                .unwrap()
        };
        assert_eq!(
            wm(&b.device_pub().unwrap()).as_deref(),
            Some(&new_id[..]),
            "F must have sent the key envelope to the authorized device B"
        );
        assert!(
            wm(&c_pub).is_none(),
            "F must NEVER deposit the key envelope to the revoked device C, \
             even with a lingering warmed session (authorized-set filter)"
        );

        // Authorized B installs the rotated key off the delta channel.
        let report_b = b.sync(&server.url).unwrap();
        assert_eq!(
            report_b.keys_installed, 1,
            "the authorized device B must receive and install the rotated key"
        );
        assert_eq!(b.current_key_id(), new_id);

        // Revoked C — despite the lingering live session — is never SENT the
        // envelope, so it installs nothing and never holds the key.
        let report_c = c.sync(&server.url).unwrap();
        assert_eq!(
            report_c.keys_installed, 0,
            "a revoked peer with a lingering session must NOT be sent the key envelope"
        );
        assert!(
            c.key_for(&new_id).is_none(),
            "the revoked peer must never hold the rotated key"
        );
        assert!(
            matches!(c.get(&id), Err(Error::UnknownKey(_))),
            "the revoked peer cannot open the post-rotation record"
        );
    }

    // ---------- R1+R2 E2: epoch records on the pull path ----------

    /// A signed epoch record carrying `epoch`, as an epoch-authoring
    /// device would upload it (spec §5.2): the reserved tag + stable
    /// item_id, `version = op_counter`, SEAL_NONE, epoch-0 key id, and the
    /// record-level wrapper signature by `signer`.
    fn epoch_record(
        cap: &str,
        epoch: &rvault_proto::DeviceEpoch,
        signer: &ratchet_crypto::SigningKey,
    ) -> Record {
        let mut rec = Record {
            item_id: rvault_proto::EPOCH_ITEM_ID.to_string(),
            item_type_tag: rvault_proto::EPOCH_ITEM_TYPE_TAG,
            version: epoch.op_counter,
            seal_format: SEAL_NONE,
            key_id: rvault_proto::EPOCH0_KEY_ID,
            nonce: [0u8; 12],
            ct: bincode::serialize(epoch).unwrap(),
            updated_at: now_millis(),
            device_pub: signer.verifying_key().to_bytes(),
            sig: vec![],
            seq: 0, // server-authoritative; overwritten by put_record
        };
        rec.sig = {
            use ratchet_crypto::Signer;
            signer.sign(&record_signing_bytes(cap, &rec)).to_vec()
        };
        rec
    }

    /// A deterministic sealed label for fabricated-epoch tests (opaque
    /// to the wire; stable bytes so rule-4 comparisons work).
    fn sealed_label(pk: [u8; 32], name: &str) -> ([u8; 32], rvault_proto::SealedLabel) {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(format!("{name}|{}", hex::encode(pk)).as_bytes());
        let mut key_tag = [0u8; 4];
        let mut nonce = [0u8; 12];
        let mut ct = [0u8; 80];
        key_tag.copy_from_slice(&h[..4]);
        nonce.copy_from_slice(&h[4..16]);
        ct.copy_from_slice(&h[16..32].repeat(5)[..80]);
        (pk, rvault_proto::SealedLabel { key_tag, nonce, ct })
    }

    /// The genesis epoch a fresh single-device bucket would produce:
    /// the vault's own device as sole member, admin and signer.
    fn own_genesis_epoch(v: &Vault, cap: &str) -> rvault_proto::DeviceEpoch {
        let id = v.device_identity().unwrap();
        let own = id.verifying_key.to_bytes();
        let mut e = rvault_proto::DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: vec![own],
            admins: vec![own],
            labels: vec![sealed_label(own, "this phone")],
            flags: 0,
            op_counter: 1,
            signer_pub: own,
            sig: vec![],
        };
        e.sig = id
            .sign(&rvault_proto::epoch_signing_bytes(cap, &e))
            .to_vec();
        e
    }

    #[test]
    fn pulled_epoch_is_validated_held_and_blob_pinned() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"masterpw").unwrap();
        // First sync: creates the bucket and pins founder + capability.
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();

        let epoch = own_genesis_epoch(&v, &cap);
        let hash = rvault_proto::device_epoch_hash(&cap, &epoch);
        let rec = epoch_record(&cap, &epoch, &v.device_identity().unwrap().signing_key);
        server
            .store
            .put_record(&Capability(cap.clone()), &rec)
            .unwrap();

        // Second sync pulls the epoch record: validated, held, pinned.
        v.sync(&server.url).unwrap();
        let state = v.epoch_state().unwrap();
        assert_eq!(state.current_hash, Some(hash));
        assert!(!state.removed);
        // The R5 control blob pins the accepted epoch pointer.
        let fields = crate::control::read_fields(v.store()).unwrap();
        assert_eq!(fields.latest_epoch_id, 1);
        assert_eq!(fields.latest_epoch_hash, hash);
        assert!(matches!(
            v.epoch_audit().unwrap()[0].kind,
            crate::epoch::AuditKind::AcceptedGenesis { .. }
        ));
        // A third sync is a clean no-op (the epoch is already held).
        v.sync(&server.url).unwrap();
        assert_eq!(v.epoch_audit().unwrap().len(), 1);
    }

    #[test]
    fn epoch_record_from_an_unauthorized_signer_is_rejected() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"masterpw").unwrap();
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();

        // A key the walk has never authorized uploads a perfectly
        // well-formed epoch naming itself admin.
        let attacker = ratchet_crypto::SigningKey::from_bytes(&[0xAA; 32]);
        let own = v.device_identity().unwrap().verifying_key.to_bytes();
        let atk = attacker.verifying_key().to_bytes();
        let mut devices = vec![own, atk];
        devices.sort();
        let mut labels: Vec<([u8; 32], rvault_proto::SealedLabel)> = devices
            .iter()
            .map(|pk| sealed_label(*pk, if *pk == atk { "attacker" } else { "phone" }))
            .collect();
        labels.sort_by_key(|(pk, _)| *pk);
        let mut epoch = rvault_proto::DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices,
            admins: vec![atk],
            labels,
            flags: 0,
            op_counter: 1,
            signer_pub: atk,
            sig: vec![],
        };
        epoch.sig = {
            use ratchet_crypto::Signer;
            attacker
                .sign(&rvault_proto::epoch_signing_bytes(&cap, &epoch))
                .to_vec()
        };
        let rec = epoch_record(&cap, &epoch, &attacker);
        server
            .store
            .put_record(&Capability(cap.clone()), &rec)
            .unwrap();

        // The record wrapper refuses it: the signing device is not in the
        // founder-anchored authorized set, so the epoch is never even
        // evaluated. Held state stays empty; the audit stays clean.
        v.sync(&server.url).unwrap();
        assert!(v.epoch_state().unwrap().current.is_none());
        assert!(v.epoch_audit().unwrap().is_empty());
        // And the blob's epoch pointer never moved.
        let fields = crate::control::read_fields(v.store()).unwrap();
        assert_eq!(fields.latest_epoch_id, 0);
        assert_eq!(fields.latest_epoch_hash, [0u8; 32]);
    }

    // ================= R1+R2 E3: epoch flows (spec §5.5–§5.9) =================

    fn skey(byte: u8) -> ratchet_crypto::SigningKey {
        ratchet_crypto::SigningKey::from_bytes(&[byte; 32])
    }

    /// A walk entry authorizing `device`, signed by `authorizer`.
    fn signed_entry(
        cap: &str,
        device: &ratchet_crypto::SigningKey,
        authorizer: &ratchet_crypto::IdentityKey,
        op: u64,
    ) -> DeviceEntry {
        let device_pub = device.verifying_key().to_bytes();
        let bytes = authorize_device_bytes(cap, &device_pub, op);
        DeviceEntry {
            device_pub,
            authorized_by: authorizer.verifying_key.to_bytes(),
            auth_sig: authorizer.sign(&bytes).to_vec(),
            op_counter: op,
        }
    }

    fn sign_with(k: &ratchet_crypto::SigningKey, msg: &[u8]) -> Vec<u8> {
        use ratchet_crypto::Signer;
        k.sign(msg).to_vec()
    }

    /// A vault with a real synced bucket (the flow builders read the
    /// capability from meta, and meta must move under blob governance —
    /// never write it directly).
    fn synced_vault(dir: &tempfile::TempDir, server: &TestServer) -> (Vault, String) {
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"pw").unwrap();
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        (v, cap)
    }

    fn own_pub(v: &Vault) -> [u8; 32] {
        v.device_identity().unwrap().verifying_key.to_bytes()
    }

    fn sorted(mut xs: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
        xs.sort();
        xs
    }

    /// Genesis `{a, x}` with admins `{a}`, signed by `a`'s identity.
    fn two_device_genesis(v: &Vault, cap: &str, x: [u8; 32]) -> rvault_proto::DeviceEpoch {
        let id = v.device_identity().unwrap();
        let a = id.verifying_key.to_bytes();
        let devices = sorted(vec![a, x]);
        let mut e = rvault_proto::DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: devices.clone(),
            admins: vec![a],
            labels: devices
                .iter()
                .map(|pk| sealed_label(*pk, if *pk == a { "a" } else { "x" }))
                .collect(),
            flags: 0,
            op_counter: 1,
            signer_pub: a,
            sig: vec![],
        };
        e.sig = id
            .sign(&rvault_proto::epoch_signing_bytes(cap, &e))
            .to_vec();
        e
    }

    /// A signed single-device chain of `n` epochs (genesis + successors)
    /// from this vault's own identity — for paging/backfill fixtures.
    fn chain_epochs(v: &Vault, cap: &str, n: u64) -> Vec<rvault_proto::DeviceEpoch> {
        let id = v.device_identity().unwrap();
        let a = id.verifying_key.to_bytes();
        let mut out = Vec::new();
        let mut prev_hash = [0u8; 32];
        for i in 1..=n {
            let mut e = rvault_proto::DeviceEpoch {
                epoch_id: i,
                predecessor_hash: prev_hash,
                devices: vec![a],
                admins: vec![a],
                labels: vec![sealed_label(a, "a")],
                flags: 0,
                op_counter: i,
                signer_pub: a,
                sig: vec![],
            };
            e.sig = id
                .sign(&rvault_proto::epoch_signing_bytes(cap, &e))
                .to_vec();
            prev_hash = rvault_proto::device_epoch_hash(cap, &e);
            out.push(e);
        }
        out
    }

    /// Hold `epoch` locally by applying it through the pull path.
    fn hold(v: &Vault, cap: &str, epoch: &rvault_proto::DeviceEpoch, trusted: &[[u8; 32]]) {
        let set: std::collections::HashSet<[u8; 32]> = trusted.iter().copied().collect();
        let applied = v.apply_pulled_epoch(cap, epoch, &set).unwrap();
        assert!(
            matches!(
                applied,
                crate::epoch::EpochApply::AcceptedGenesis
                    | crate::epoch::EpochApply::AcceptedSuccessor
            ),
            "setup hold failed: {applied:?}"
        );
    }

    #[test]
    fn epoch_flow_builders_enforce_authority_at_build_time() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        let a = own_pub(&v);
        let x = skey(0x58).verifying_key().to_bytes();
        let c = skey(0x59).verifying_key().to_bytes();

        // Admin's builders all produce valid, well-formed epochs.
        hold(&v, cap, &two_device_genesis(&v, cap, x), &[a, x]);
        let removal = v.epoch_build_removal(&[x]).unwrap();
        assert_eq!(removal.devices, vec![a]);
        assert!(v.epoch_build_add(&c, "new phone").is_ok());
        assert!(v.epoch_build_rename(&x, "tablet").is_ok());
        let marker = v.epoch_build_end_dual_write().unwrap();
        assert!(marker.flags & rvault_proto::EPOCH_FLAG_ENDS_DUAL_WRITE != 0);

        // Authority refusals, at build time, before anything is signed:
        // a target outside the set, and a removal that empties the admins.
        assert!(v.epoch_build_removal(&[c]).is_err());
        // Now hold a state where our own device is NOT an admin: the only
        // build left to it is its own removal (§5.5, one wording).
        let dir2 = tempfile::tempdir().unwrap();
        let (v2, cap2) = synced_vault(&dir2, &server);
        let cap2 = cap2.as_str();
        let a2 = own_pub(&v2);
        let b = skey(0x5A).verifying_key().to_bytes();
        let admin_id = skey(0x5A);
        let devices = sorted(vec![a2, b]);
        let mut g = rvault_proto::DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: devices.clone(),
            admins: vec![b],
            labels: devices.iter().map(|pk| sealed_label(*pk, "d")).collect(),
            flags: 0,
            op_counter: 1,
            signer_pub: b,
            sig: vec![],
        };
        g.sig = sign_with(&admin_id, &rvault_proto::epoch_signing_bytes(cap2, &g));
        hold(&v2, cap2, &g, &[a2, b]);
        assert!(
            v2.epoch_build_removal(&[b]).is_err(),
            "a non-admin must not remove another device"
        );
        let self_removal = v2.epoch_build_removal(&[a2]).unwrap();
        assert_eq!(self_removal.devices, vec![b]);
        assert!(
            v2.epoch_build_add(&c, "ally").is_err(),
            "a non-admin must not add"
        );
        assert!(
            v2.epoch_build_rename(&b, "x").is_err(),
            "a non-admin must not rename"
        );
        assert!(
            v2.epoch_build_end_dual_write().is_err(),
            "a non-admin must not set the marker"
        );
        // And the last admin can never be removed by a build.
        assert!(
            v2.epoch_build_removal(&[a2, b]).is_err(),
            "emptying the admin set is refused at build time"
        );
    }

    #[test]
    fn epoch_genesis_build_requires_explicit_ticks() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, _cap) = synced_vault(&dir, &server);
        let a = own_pub(&v);
        let x = skey(0x58).verifying_key().to_bytes();
        let c = skey(0x59).verifying_key().to_bytes();

        // The migrating device is pre-ticked and cannot be unticked.
        assert!(
            v.epoch_genesis_build(vec![(a, "a".into())], vec![])
                .is_err(),
            "no admins at all"
        );
        // An unticked admin — the old "everyone is admin" default, refused.
        assert!(
            v.epoch_genesis_build(vec![(a, "a".into()), (x, "x".into())], vec![a, c])
                .is_err(),
            "an admin that was never confirmed"
        );
        // The migrating device must be in the set.
        assert!(v
            .epoch_genesis_build(vec![(x, "x".into())], vec![x])
            .is_err());
        // Happy path: exactly the confirmed set, exactly the ticks; the
        // result passes the same structural validation the wire would.
        let g = v
            .epoch_genesis_build(vec![(a, "a".into()), (x, "x".into())], vec![a])
            .unwrap();
        assert_eq!(g.admins, vec![a]);
        crate::epoch::validate_structure(&g).unwrap();
    }

    #[test]
    fn epoch_genesis_candidates_are_walk_derived_with_provenance() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"pw").unwrap();
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let id = v.device_identity().unwrap();
        let a = id.verifying_key.to_bytes();
        let client = SyncClient::new(&server.url);

        // b authorized by the founder (legitimate), m self-signed (forged).
        let b_key = skey(0x5B);
        let b = b_key.verifying_key().to_bytes();
        let forged = skey(0x5C).verifying_key().to_bytes();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let op = next_device_op_counter(&client.list_devices(&cap).await.unwrap());
            assert!(client
                .add_device(&cap, &signed_entry(&cap, &b_key, &id, op))
                .await
                .unwrap());
            // A self-signed entry must not make the candidate list.
            let bad = DeviceEntry {
                device_pub: forged,
                authorized_by: forged,
                auth_sig: vec![0u8; 64],
                op_counter: op + 1,
            };
            let _ = client.add_device(&cap, &bad).await;
        });

        let cands = rt
            .block_on(v.epoch_genesis_candidates(&server.url))
            .unwrap();
        let keys: Vec<[u8; 32]> = cands.iter().map(|c| c.device_pub).collect();
        assert!(keys.contains(&a), "the founder is a candidate");
        assert!(keys.contains(&b), "a walk-authorized device is a candidate");
        assert!(
            !keys.contains(&forged),
            "a forged entry never reaches the ceremony"
        );
        let mine = cands.iter().find(|c| c.device_pub == a).unwrap();
        assert!(mine.is_self && mine.is_founder);
        let theirs = cands.iter().find(|c| c.device_pub == b).unwrap();
        assert_eq!(theirs.authorized_by, a, "provenance: who authorized b");
        assert!(!theirs.is_founder && !theirs.is_self);
    }

    #[test]
    fn commit_then_upload_pins_first_and_survives_reopen() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.rvault");
        let mut v = Vault::create(&path, b"pw").unwrap();
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let a = own_pub(&v);

        // Commit: pin the genesis locally FIRST — the held state and the
        // blob pointer move before anything touches the server.
        let g = v
            .epoch_genesis_build(vec![(a, "phone".into())], vec![a])
            .unwrap();
        v.pin_pending_epoch(&g).unwrap();
        assert_eq!(v.epoch_state().unwrap().current.unwrap().epoch_id, 1);
        let fields = crate::control::read_fields(v.store()).unwrap();
        assert_eq!(fields.latest_epoch_id, 1);
        // The server has NO epoch record yet — pinned before upload.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = SyncClient::new(&server.url);
        let before = rt.block_on(client.list_records(&cap, 0)).unwrap();
        assert!(!before
            .iter()
            .any(|r| r.item_type_tag == rvault_proto::EPOCH_ITEM_TYPE_TAG));

        // Crash simulation: drop the vault and reopen. The pending record
        // survives, and the flush completes the upload.
        drop(v);
        let v = Vault::open(&path, b"pw").unwrap();
        let pending = v.epoch_pending_upload().unwrap();
        assert!(pending.is_some(), "the pending upload survives a reopen");
        assert_eq!(
            v.flush_pending_epoch_upload().unwrap(),
            crate::epoch_flow::EpochFlush::Confirmed
        );
        assert!(v.epoch_pending_upload().unwrap().is_none());
        let after = rt.block_on(client.list_records(&cap, 0)).unwrap();
        assert!(after
            .iter()
            .any(|r| r.item_type_tag == rvault_proto::EPOCH_ITEM_TYPE_TAG && r.version == 1));

        // And an ordinary sync completes a pending upload too: rename,
        // pin, sync — the flush rides inside.
        let mut v = v;
        let e2 = v.epoch_build_rename(&a, "main phone").unwrap();
        v.pin_pending_epoch(&e2).unwrap();
        v.sync(&server.url).unwrap();
        assert!(v.epoch_pending_upload().unwrap().is_none());
        let after2 = rt.block_on(client.list_records(&cap, 0)).unwrap();
        assert!(after2
            .iter()
            .any(|r| r.item_type_tag == rvault_proto::EPOCH_ITEM_TYPE_TAG && r.version == 2));
    }

    /// Thomas's design-review rule, as a test: revoking X while another
    /// admin's n+1 (still listing X) lands first — X is never trusted
    /// locally at any point between drop and rebuild.
    #[test]
    fn stale_rejection_rebase_keeps_the_pending_removal_in_force() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"pw").unwrap();
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let id = v.device_identity().unwrap();
        let a = own_pub(&v);
        let b_key = skey(0x5B);
        let b = b_key.verifying_key().to_bytes();
        let x_key = skey(0x58);
        let x = x_key.verifying_key().to_bytes();
        let b_id = skey(0x5B); // same key, separate handle (SigningKey isn't Copy)
        let client = SyncClient::new(&server.url);
        let rt = tokio::runtime::Runtime::new().unwrap();

        // The walk authorizes b and x; genesis {a,b,x}, admins {a,b}.
        rt.block_on(async {
            let op = next_device_op_counter(&client.list_devices(&cap).await.unwrap());
            assert!(client
                .add_device(&cap, &signed_entry(&cap, &b_key, &id, op))
                .await
                .unwrap());
            let op = next_device_op_counter(&client.list_devices(&cap).await.unwrap());
            assert!(client
                .add_device(&cap, &signed_entry(&cap, &x_key, &id, op))
                .await
                .unwrap());
        });
        let devices = sorted(vec![a, b, x]);
        let mut g = rvault_proto::DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: devices.clone(),
            admins: sorted(vec![a, b]),
            labels: devices.iter().map(|pk| sealed_label(*pk, "d")).collect(),
            flags: 0,
            op_counter: 1,
            signer_pub: a,
            sig: vec![],
        };
        g.sig = id
            .sign(&rvault_proto::epoch_signing_bytes(&cap, &g))
            .to_vec();
        // Land genesis on the server, then pull it (held, no pending).
        server
            .store
            .put_record(
                &Capability(cap.clone()),
                &epoch_record(&cap, &g, &id.signing_key),
            )
            .unwrap();
        v.sync(&server.url).unwrap();
        assert_eq!(v.epoch_state().unwrap().current.unwrap().epoch_id, 1);

        // We (admin a) revoke x and pin — the removal is in force
        // locally from this instant.
        let removal = v.epoch_build_removal(&[x]).unwrap();
        v.pin_pending_epoch(&removal).unwrap();
        let effective = v.epoch_effective_trusted().unwrap().unwrap();
        assert!(!effective.contains(&x), "x is out the moment we commit");

        // Meanwhile admin b lands THEIR n+1 first — a rename, still
        // listing x. We sync: their epoch is validated and adopted, and
        // x must STILL not be trusted (the pending removal stays in
        // force the whole time).
        let mut theirs = rvault_proto::DeviceEpoch {
            epoch_id: 2,
            predecessor_hash: rvault_proto::device_epoch_hash(&cap, &g),
            devices: devices.clone(),
            admins: sorted(vec![a, b]),
            labels: devices
                .iter()
                .map(|pk| sealed_label(*pk, if *pk == x { "renamed" } else { "d" }))
                .collect(),
            flags: 0,
            op_counter: 2,
            signer_pub: b,
            sig: vec![],
        };
        theirs.sig = sign_with(&b_id, &rvault_proto::epoch_signing_bytes(&cap, &theirs));
        server
            .store
            .put_record(
                &Capability(cap.clone()),
                &epoch_record(&cap, &theirs, &b_id),
            )
            .unwrap();
        // The pull path adopts their n+1 through the §5.7 override (our
        // held epoch is our own unconfirmed upload — this is not a user
        // fork). Driven directly here so the in-between state is visible.
        let walk = std::collections::HashSet::from([a, b, x]);
        let applied = v.apply_pulled_epoch(&cap, &theirs, &walk).unwrap();
        assert!(
            matches!(applied, crate::epoch::EpochApply::AcceptedSuccessor),
            "their n+1 must be adopted over our unconfirmed one: {applied:?}"
        );
        assert_eq!(
            v.epoch_state().unwrap().current.unwrap().epoch_id,
            2,
            "their n+1 was adopted"
        );
        let effective = v.epoch_effective_trusted().unwrap().unwrap();
        assert!(
            !effective.contains(&x),
            "x is never re-trusted while the rebase is open, even though the adopted n+1 lists it"
        );

        // The flush now: our pending upload (version 2) collides, we
        // rebase onto their n+1, rebuild n+2 without x, and land it.
        assert_eq!(
            v.flush_pending_epoch_upload().unwrap(),
            crate::epoch_flow::EpochFlush::Confirmed
        );
        let final_epoch = v.epoch_state().unwrap().current.unwrap();
        assert_eq!(final_epoch.epoch_id, 3);
        assert_eq!(final_epoch.devices, sorted(vec![a, b]));
        assert!(v.epoch_pending_upload().unwrap().is_none());
        let effective = v.epoch_effective_trusted().unwrap().unwrap();
        assert!(!effective.contains(&x));
        let records = rt.block_on(client.list_records(&cap, 0)).unwrap();
        assert!(records
            .iter()
            .any(|r| r.item_type_tag == rvault_proto::EPOCH_ITEM_TYPE_TAG && r.version == 3));
        // E5 cutover: the removal writes NO tombstone — the epoch is the
        // only device-state mechanism, and the server refuses 0xFF writes
        // post-genesis (the pre-genesis dual-write this asserted is gone).
        assert!(
            !records
                .iter()
                .any(|r| r.item_id == crate::tombstone::tombstone_item_id(&x)),
            "post-cutover removals dual-write nothing"
        );
    }

    #[test]
    fn the_marker_flow_ends_dual_write_and_normal_epochs_never_carry_it() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"pw").unwrap();
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let a = own_pub(&v);
        let x_key = skey(0x58);
        let x = x_key.verifying_key().to_bytes();

        // E4: the server's genesis anchor is its own walk, so x must be
        // authorized there before the genesis can land.
        let rt0 = tokio::runtime::Runtime::new().unwrap();
        let client0 = SyncClient::new(&server.url);
        let id0 = v.device_identity().unwrap();
        rt0.block_on(async {
            let op = next_device_op_counter(&client0.list_devices(&cap).await.unwrap());
            client0
                .add_device(&cap, &signed_entry(&cap, &x_key, &id0, op))
                .await
                .unwrap();
        });
        hold(&v, &cap, &two_device_genesis(&v, &cap, x), &[a, x]);
        let mut v = v;
        // Only the explicit marker flow sets the flag; a freshness epoch
        // must never gain it.
        let marker = v.epoch_build_end_dual_write().unwrap();
        assert!(marker.flags & rvault_proto::EPOCH_FLAG_ENDS_DUAL_WRITE != 0);
        v.pin_pending_epoch(&marker).unwrap();
        assert_eq!(
            v.flush_pending_epoch_upload().unwrap(),
            crate::epoch_flow::EpochFlush::Confirmed
        );

        // A removal after the marker: confirmed, and NO tombstone —
        // the window is closed.
        let removal = v.epoch_build_removal(&[x]).unwrap();
        assert!(
            removal.flags & rvault_proto::EPOCH_FLAG_ENDS_DUAL_WRITE != 0,
            "the flag is carried forward once set"
        );
        v.pin_pending_epoch(&removal).unwrap();
        assert_eq!(
            v.flush_pending_epoch_upload().unwrap(),
            crate::epoch_flow::EpochFlush::Confirmed
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = SyncClient::new(&server.url);
        let records = rt.block_on(client.list_records(&cap, 0)).unwrap();
        assert!(
            !records
                .iter()
                .any(|r| r.item_id == crate::tombstone::tombstone_item_id(&x)),
            "no dual-write once the marker landed"
        );
    }

    #[test]
    fn label_hygiene_rejects_control_and_bidi_characters() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        let a = own_pub(&v);
        let x = skey(0x58).verifying_key().to_bytes();
        hold(&v, cap, &two_device_genesis(&v, cap, x), &[a, x]);

        // Builders refuse them outright (seal-time validation).
        assert!(v.epoch_build_rename(&x, "tablet\u{202E}phone").is_err());
        assert!(v.epoch_build_rename(&x, "tab\u{0007}let").is_err());
        // Sealed labels are opaque on the wire — the seal/open path is
        // the only place plaintext enters, and it re-checks at open
        // (dedicated unit tests in epoch_label).
        // Honest unicode is fine.
        assert!(v.epoch_build_rename(&x, "Jez 的平板").is_ok());
    }

    #[test]
    fn sealed_labels_carry_forward_and_only_changes_reseal() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        let a = own_pub(&v);
        let x = skey(0x58).verifying_key().to_bytes();
        let prev = two_device_genesis(&v, cap, x);
        hold(&v, cap, &prev, &[a, x]);

        // Build a rename: the CHANGED label is a fresh seal, the
        // UNCHANGED label is carried byte-for-byte (rule-4 stays a
        // byte comparison server-side).
        let next = v.epoch_build_rename(&x, "new phone").unwrap();
        let carried = prev.labels.iter().find(|(pk, _)| *pk == a).unwrap().1;
        let kept = next.labels.iter().find(|(pk, _)| *pk == a).unwrap().1;
        assert_eq!(carried, kept, "an unchanged label is never re-encrypted");
        let changed_prev = prev.labels.iter().find(|(pk, _)| *pk == x).unwrap().1;
        let changed = next.labels.iter().find(|(pk, _)| *pk == x).unwrap().1;
        assert_ne!(changed_prev, changed, "a renamed label re-seals");
        // Display opens them (and "Unnamed device" would appear for an
        // unopenable one — the trust screen is never blocked).
        let shown = v.epoch_labels_display(&next).unwrap();
        assert_eq!(
            shown.iter().find(|(pk, _)| *pk == x).unwrap().1,
            "new phone"
        );
        let _ = cap;
    }

    #[test]
    fn backfill_uploads_a_predecessor_replaced_before_it_landed() {
        // The crash case (Thomas's E4 rule 6): pin e1, then pin e2
        // before e1 ever flushes — the pending upload is replaced and e1
        // exists only in our history. The next flush backfills e1, then
        // lands e2.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        let a = own_pub(&v);
        let x_key = skey(0x58);
        let x = x_key.verifying_key().to_bytes();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = SyncClient::new(&server.url);
        let id0 = v.device_identity().unwrap();
        rt.block_on(async {
            let op = next_device_op_counter(&client.list_devices(&cap).await.unwrap());
            client
                .add_device(&cap, &signed_entry(&cap, &x_key, &id0, op))
                .await
                .unwrap();
        });

        // Pin the genesis, never flush; then pin the rename on top —
        // e1 is replaced before it landed.
        let e1 = two_device_genesis(&v, cap, x);
        v.pin_pending_epoch(&e1).unwrap();
        let e2 = v.epoch_build_rename(&x, "their laptop").unwrap();
        v.pin_pending_epoch(&e2).unwrap();

        assert_eq!(
            v.flush_pending_epoch_upload().unwrap(),
            crate::epoch_flow::EpochFlush::Confirmed
        );
        assert!(v.epoch_pending_upload().unwrap().is_none());
        // The server holds the whole chain: e1 (backfilled) and e2.
        let chain = rt
            .block_on(client.epochs_after(cap, 0))
            .unwrap()
            .expect("the new server speaks the epochs API");
        let ids: Vec<u64> = chain.iter().map(|e| e.epoch_id).collect();
        assert_eq!(ids, vec![1, 2], "the backfill uploaded e1, then e2 landed");
    }

    #[test]
    fn a_server_head_we_never_accepted_parks_a_fork_not_a_backfill() {
        // The fork case (Thomas's E4 rule 3): the server holds a
        // DIFFERENT e1 than we ever accepted — nothing backfills over
        // it; the fork is parked.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        let a = own_pub(&v);
        let x_key = skey(0x58);
        let x = x_key.verifying_key().to_bytes();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = SyncClient::new(&server.url);
        let id0 = v.device_identity().unwrap();
        rt.block_on(async {
            let op = next_device_op_counter(&client.list_devices(&cap).await.unwrap());
            client
                .add_device(&cap, &signed_entry(&cap, &x_key, &id0, op))
                .await
                .unwrap();
        });

        // We hold our genesis and pin a rename; the server meanwhile
        // holds a DIFFERENT genesis (same id, other content — here a
        // different label set, signed by x... no: by a stranger admin).
        // Simplest competing e1: same devices, different labels, signed
        // by x (who is in the walk).
        let ours = two_device_genesis(&v, cap, x);
        hold(&v, cap, &ours, &[a, x]);
        let e2 = v.epoch_build_rename(&x, "our rename").unwrap();
        v.pin_pending_epoch(&e2).unwrap();

        let x_id = skey(0x58);
        let mut theirs = two_device_genesis(&v, cap, x);
        theirs.labels = theirs
            .labels
            .iter()
            .map(|(pk, _)| sealed_label(*pk, "their labels"))
            .collect();
        theirs.signer_pub = x;
        theirs.sig = sign_with(&x_id, &rvault_proto::epoch_signing_bytes(cap, &theirs));
        assert_ne!(
            rvault_proto::device_epoch_hash(cap, &ours),
            rvault_proto::device_epoch_hash(cap, &theirs),
            "the two e1s must genuinely compete"
        );
        server
            .store
            .put_record(
                &Capability(cap.to_string()),
                &epoch_record(cap, &theirs, &x_id),
            )
            .unwrap();

        // The flush must NOT backfill over their head: it parks instead.
        let result = v.flush_pending_epoch_upload().unwrap();
        assert!(
            matches!(result, crate::epoch_flow::EpochFlush::RetryLater(_)),
            "a competing head stops the flush: {result:?}"
        );
        assert!(
            crate::epoch::load_fork(v.store()).unwrap().is_some(),
            "the competing genesis is parked as a fork"
        );
        assert!(
            v.epoch_pending_upload().unwrap().is_some(),
            "our pending upload still stands"
        );
        // And nothing of ours landed: the server chain is theirs alone.
        let chain = rt
            .block_on(client.epochs_after(cap, 0))
            .unwrap()
            .expect("epochs API");
        assert_eq!(chain.len(), 1);
        assert_eq!(
            rvault_proto::device_epoch_hash(cap, &chain[0]),
            rvault_proto::device_epoch_hash(cap, &theirs)
        );
    }

    #[test]
    fn a_tampered_history_row_refuses_the_flush_and_nothing_is_sent() {
        // Thomas's E4 rule 2: history is local state that could be
        // altered — the flush re-verifies every row's signature and
        // chain link before sending anything.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        let a = own_pub(&v);
        let x_key = skey(0x58);
        let x = x_key.verifying_key().to_bytes();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = SyncClient::new(&server.url);
        let id0 = v.device_identity().unwrap();
        rt.block_on(async {
            let op = next_device_op_counter(&client.list_devices(&cap).await.unwrap());
            client
                .add_device(&cap, &signed_entry(&cap, &x_key, &id0, op))
                .await
                .unwrap();
        });
        let e1 = two_device_genesis(&v, cap, x);
        v.pin_pending_epoch(&e1).unwrap();
        let e2 = v.epoch_build_rename(&x, "laptop").unwrap();
        v.pin_pending_epoch(&e2).unwrap();

        // Tamper: rewrite the stored history with the chain link broken
        // (e2 pointing at a made-up predecessor hash). A store-level
        // write bypasses the acceptance path, exactly what an attacker
        // with local access would do.
        let mut hist = crate::epoch::load_history(v.store()).unwrap();
        assert!(hist.len() >= 2);
        hist[1].predecessor_hash = [0xEE; 32];
        v.store()
            .put_meta(
                crate::epoch::META_EPOCH_HISTORY,
                &bincode::serialize(&hist).unwrap(),
            )
            .unwrap();

        // Thomas's follow-up: the failure surfaces as the Tampered
        // state (the integrity screen), not a generic sync error.
        assert!(
            matches!(
                v.flush_pending_epoch_upload(),
                Err(crate::Error::ControlTampered)
            ),
            "a tampered history row must refuse the flush as Tampered"
        );
        let chain = rt
            .block_on(client.epochs_after(cap, 0))
            .unwrap()
            .expect("epochs API");
        assert!(chain.is_empty(), "nothing was uploaded");
    }

    #[test]
    fn epochs_all_pages_past_the_first_hundred_and_backfill_sees_the_true_head() {
        // Thomas's follow-up: a single GET /epochs page is capped at 100
        // rows server-side, so `rows.last()` on one page is NOT the head
        // once a bucket holds more. The client pages until a short page
        // and runs the backfill's fork check against the TRUE head.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = SyncClient::new(&server.url);

        // 101 accepted epochs on the server (two pages).
        let chain = chain_epochs(&v, cap, 101);
        rt.block_on(async {
            for e in &chain {
                assert!(matches!(
                    client.put_epoch(cap, e).await.unwrap(),
                    crate::sync::EpochPutReply::Applied
                ));
            }
        });
        // The primitive pin: one paged fetch returns all 101 rows.
        let all = rt
            .block_on(client.epochs_all(cap, 0))
            .unwrap()
            .expect("endpoint exists");
        assert_eq!(all.len(), 101, "paged fetch collects both pages");
        assert_eq!(all.last().unwrap().epoch_id, 101);

        // Local state: the same chain accepted (via the pull path), and a
        // successor pinned for upload.
        let a = own_pub(&v);
        for e in &chain {
            hold(&v, cap, e, &[a]);
        }
        let e102 = {
            let id = v.device_identity().unwrap();
            let mut e = rvault_proto::DeviceEpoch {
                epoch_id: 102,
                predecessor_hash: rvault_proto::device_epoch_hash(cap, chain.last().unwrap()),
                devices: vec![a],
                admins: vec![a],
                labels: vec![sealed_label(a, "a")],
                flags: 0,
                op_counter: 102,
                signer_pub: a,
                sig: vec![],
            };
            e.sig = id
                .sign(&rvault_proto::epoch_signing_bytes(cap, &e))
                .to_vec();
            e
        };
        v.pin_pending_epoch(&e102).unwrap();

        // Flush: the fork check runs against the TRUE head (101, in our
        // history), so the flush proceeds and lands 102 — it must NOT
        // park a fork against a mid-page row.
        let result = v.flush_pending_epoch_upload().unwrap();
        assert!(
            matches!(result, crate::epoch_flow::EpochFlush::Confirmed { .. }),
            "expected Confirmed, got {result:?}"
        );
        assert!(crate::epoch::load_fork(v.store()).unwrap().is_none());
        let all = rt
            .block_on(client.epochs_all(cap, 0))
            .unwrap()
            .expect("endpoint exists");
        assert_eq!(all.len(), 102);
        assert_eq!(all.last().unwrap().epoch_id, 102);
    }

    #[test]
    fn a_remembered_old_server_is_re_probed_once_per_sync() {
        // Thomas's follow-up: once a 404 set META_EPOCH_ENDPOINT to "0",
        // nothing would send the client back to the endpoint after the
        // server is upgraded. The pull probes the endpoint once per sync
        // while the flag says "0" and flips back on an answer.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut v, cap) = synced_vault(&dir, &server);
        let cap = cap.as_str();
        // Simulate the remembered old-server signal.
        v.store()
            .put_meta(crate::sync::META_EPOCH_ENDPOINT, b"0")
            .unwrap();
        // A gap exists server-side (genesis we never pulled).
        let g = chain_epochs(&v, cap, 1).remove(0);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = SyncClient::new(&server.url);
        rt.block_on(async {
            assert!(matches!(
                client.put_epoch(cap, &g).await.unwrap(),
                crate::sync::EpochPutReply::Applied
            ));
        });
        v.sync(&server.url).unwrap();
        assert_eq!(
            v.store()
                .get_meta(crate::sync::META_EPOCH_ENDPOINT)
                .unwrap()
                .as_deref(),
            Some(b"1".as_ref()),
            "the probe flips the flag back once the endpoint answers"
        );
        assert_eq!(
            crate::epoch::load_current(v.store(), cap)
                .unwrap()
                .map(|e| e.epoch_id),
            Some(1),
            "and the gap is healed through the endpoint, not the record row"
        );
    }

    #[test]
    fn epochs_all_refuses_an_untrusted_page() {
        // Thomas's follow-up: the server is untrusted — a page whose ids
        // are out of order or repeat must be refused, not fed to the
        // fork check as a made-up head.
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &start_server());
        let cap = cap.as_str();
        let chain = chain_epochs(&v, cap, 3);
        let row = |e: &rvault_proto::DeviceEpoch| {
            format!(
                r#"{{"epoch_id":{},"blob_hex":"{}"}}"#,
                e.epoch_id,
                hex::encode(bincode::serialize(e).unwrap())
            )
        };
        let serve = |body: String| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || loop {
                let Ok((mut sock, _)) = listener.accept() else {
                    return;
                };
                use std::io::{Read, Write};
                let mut buf = [0u8; 65536];
                let Ok(n) = sock.read(&mut buf) else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status, b) = if req.starts_with("GET /v1/bucket/") && req.contains("/epochs") {
                    ("200 OK", body.clone())
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}
content-type: application/json
content-length: {}
connection: close

{b}",
                    b.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            });
            format!("http://127.0.0.1:{port}")
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Out of order: ids 1,3,2.
        let shuffled = format!("[{},{},{}]", row(&chain[0]), row(&chain[2]), row(&chain[1]));
        let client = SyncClient::new(&serve(shuffled));
        assert!(
            matches!(
                rt.block_on(client.epochs_all(cap, 0)),
                Err(crate::Error::Sync(_))
            ),
            "out-of-order ids are refused"
        );
        // Repeating ids: 1,1,2.
        let repeated = format!("[{},{},{}]", row(&chain[0]), row(&chain[0]), row(&chain[1]));
        let client = SyncClient::new(&serve(repeated));
        assert!(
            matches!(
                rt.block_on(client.epochs_all(cap, 0)),
                Err(crate::Error::Sync(_))
            ),
            "repeating ids are refused"
        );
    }

    #[test]
    fn epochs_all_refuses_a_later_page_that_vanishes() {
        // Thomas's arm: a 404 on a LATER page is not end-of-data — the
        // server cut us off mid-chain, and the old `break` fed the fork
        // check a head the server chose. A full first page followed by
        // 404 must refuse, never return the truncated list.
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &start_server());
        let cap = cap.as_str();
        let chain = chain_epochs(&v, cap, 100);
        let row = |e: &rvault_proto::DeviceEpoch| {
            format!(
                r#"{{"epoch_id":{},"blob_hex":"{}"}}"#,
                e.epoch_id,
                hex::encode(bincode::serialize(e).unwrap())
            )
        };
        let page = format!("[{}]", chain.iter().map(row).collect::<Vec<_>>().join(","));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut epoch_requests = 0usize;
            loop {
                let Ok((mut sock, _)) = listener.accept() else {
                    return;
                };
                use std::io::{Read, Write};
                let mut buf = [0u8; 65536];
                let Ok(n) = sock.read(&mut buf) else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status, b) = if req.starts_with("GET /v1/bucket/") && req.contains("/epochs") {
                    epoch_requests += 1;
                    if epoch_requests == 1 {
                        ("200 OK", page.clone())
                    } else {
                        ("404 Not Found", "{}".to_string())
                    }
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}
content-type: application/json
content-length: {}
connection: close

{b}",
                    b.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        let client = SyncClient::new(&format!("http://127.0.0.1:{port}"));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt.block_on(client.epochs_all(cap, 0)).unwrap_err();
        assert!(
            matches!(&err, crate::Error::Sync(m) if m.contains("vanished mid-fetch")),
            "a later-page 404 must refuse, got {err:?}"
        );
    }

    #[test]
    fn an_equal_version_concurrent_edit_keeps_the_losing_edit_as_a_conflict_copy() {
        // Thomas's fix 1: both devices edit the same login from the same
        // base offline, producing the SAME version with different bodies.
        // The second syncer must adopt the winner AND keep its own edit
        // as a recoverable conflict copy (never silently dropped) — and
        // the copy is a normal synced item, so it reaches the other
        // device too (his fix 5).
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        let id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();

        // Both edit offline from base 1 → both hold version 2.
        a.update_login(&id, sample_login("GitHub", "a-password"))
            .unwrap();
        b.update_login(&id, sample_login("GitHub", "b-password"))
            .unwrap();
        // B wins the push race.
        b.sync(&server.url).unwrap();
        // A: push 409s, the same sync's pull detects base 1 < V_in 2 with
        // a marker, adopts B's body, and keeps A's edit as a copy.
        a.sync(&server.url).unwrap();

        match &a.get(&id).unwrap().body {
            crate::item::ItemBody::Login(l) => {
                assert_eq!(l.password, "b-password", "the winner is adopted");
                assert!(l.conflict_of.is_none(), "the winner is not itself a copy");
            }
            crate::item::ItemBody::Deleted => panic!("unexpected delete marker"),
        }
        let copies: Vec<_> = a
            .list()
            .unwrap()
            .into_iter()
            .filter(|i| i.id != id)
            .collect();
        assert_eq!(copies.len(), 1, "exactly one conflict copy");
        match &copies[0].body {
            crate::item::ItemBody::Login(l) => {
                assert_eq!(l.password, "a-password", "the losing edit survives");
                assert_eq!(l.conflict_of.as_deref(), Some(id.as_str()));
                assert!(l.conflicted_at.is_some());
            }
            crate::item::ItemBody::Deleted => panic!("the copy is not a delete"),
        }
        assert!(
            a.edit_base(&id).unwrap().is_none(),
            "the marker is cleared once the conflict is resolved"
        );
        // The copy syncs like any item: A's next push carries it, and B
        // sees it after another round.
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();
        let b_copies: Vec<_> = b
            .list()
            .unwrap()
            .into_iter()
            .filter(|i| i.id != id)
            .collect();
        assert_eq!(
            b_copies.len(),
            1,
            "the conflict copy syncs to the other device"
        );
    }

    /// A test server whose middleware answers every request with 429 +
    /// `Retry-After: 0` while `limited` is set. The toggle lets a test
    /// lift the limiter without restarting the server.
    fn start_toggle_limited_server(
        limited: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> TestServer {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("server.db");
        let store = std::sync::Arc::new(SqliteStore::open(&db_path).unwrap());
        let router = server_app(store.clone(), None, false).layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let limited = limited.clone();
                async move {
                    if limited.load(Ordering::SeqCst) {
                        return axum::http::Response::builder()
                            .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
                            .header(axum::http::header::RETRY_AFTER, "0")
                            .body(axum::body::Body::empty())
                            .unwrap();
                    }
                    next.run(req).await
                }
            },
        ));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        TestServer {
            _dir: dir,
            db_path,
            url: format!("http://{addr}"),
            store,
            _rt: rt,
        }
    }

    #[test]
    fn the_authorized_device_set_is_fetched_once_per_sync() {
        // gate: pull_records and pull_deltas each fetched the device
        // list (2 GETs per sync, half the chatter that tripped the
        // server's burst limit). Pin: one sync with deltas in flight
        // costs exactly one `GET /devices`.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let device_gets = std::sync::Arc::new(AtomicUsize::new(0));
        let d2 = device_gets.clone();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("server.db");
        let store = std::sync::Arc::new(SqliteStore::open(&db_path).unwrap());
        let router = server_app(store.clone(), None, false).layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let d3 = d2.clone();
                async move {
                    if req.method() == axum::http::Method::GET
                        && req.uri().path().ends_with("/devices")
                    {
                        d3.fetch_add(1, Ordering::SeqCst);
                    }
                    next.run(req).await
                }
            },
        ));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let server = TestServer {
            _dir: dir,
            db_path,
            url: format!("http://{addr}"),
            store,
            _rt: rt,
        };
        let dir2 = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir2.path());
        a.add_login(sample_login("Shop", "pw1")).unwrap();
        a.sync(&server.url).unwrap();
        device_gets.store(0, Ordering::SeqCst);
        b.sync(&server.url).unwrap();
        assert_eq!(
            device_gets.load(Ordering::SeqCst),
            1,
            "one sync fetches the device list exactly once"
        );
    }

    /// Build + sign B's record for `id` exactly as `push_records` would
    /// (test fixture for planting a removed device's write server-side).
    fn build_signed_record(v: &Vault, cap: &str, id: &str) -> rvault_proto::Record {
        let identity = v.device_identity().unwrap();
        let sealed = v.store().get(id).unwrap().unwrap();
        let mut rec = rvault_proto::Record {
            item_id: sealed.id,
            item_type_tag: item_type_tag(sealed.item_type),
            version: sealed.version,
            seal_format: SEAL_V3,
            key_id: sealed.key_id,
            nonce: sealed.nonce,
            ct: sealed.ct,
            updated_at: 1_725_000_000,
            device_pub: identity.verifying_key.to_bytes(),
            sig: Vec::new(),
            seq: 0,
        };
        rec.sig = identity.sign(&record_signing_bytes(cap, &rec)).to_vec();
        rec
    }

    /// A + B paired, genesis [A, B] landed and healed on both sides.
    fn two_devices_post_genesis(
        server: &TestServer,
        dir: &std::path::Path,
    ) -> (Vault, Vault, String) {
        let (mut a, mut b, cap) = two_authorized_devices(server, dir);
        let a_pub = own_pub(&a);
        let b_pub = own_pub(&b);
        let mut devs = vec![a_pub, b_pub];
        devs.sort();
        let g = a
            .epoch_genesis_build(
                devs.iter()
                    .map(|d| (*d, if *d == a_pub { "a".into() } else { "b".into() }))
                    .collect(),
                vec![a_pub],
            )
            .unwrap();
        a.pin_pending_epoch(&g).unwrap();
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();
        assert_eq!(
            crate::epoch::load_current(b.store(), &cap)
                .unwrap()
                .unwrap()
                .epoch_id,
            1,
            "B healed the genesis"
        );
        (a, b, cap)
    }

    #[test]
    fn a_pre_e5_vaults_revoked_set_survives_the_upgrade() {
        // Thomas's blocker: an earlier draft of the cutover renamed
        // META_REVOKED_DEVICES/META_KNOWN_DEVICES on disk, which would
        // silently read as "nothing revoked" on upgrade. Seed the sets
        // under the ORIGINAL string keys exactly as a pre-E5 vault wrote
        // them, then confirm the revoked device's record is still
        // refused (pre-genesis path: the sets are its only revocation
        // memory).
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, cap) = two_authorized_devices(&server, dir.path());
        let a_pub = own_pub(&a);
        let b_pub = own_pub(&b);

        // B writes an item; A pulls it (sanity: B is trusted pre-revoke).
        let id = b.add_login(sample_login("B item", "v1")).unwrap();
        b.sync(&server.url).unwrap();
        a.sync(&server.url).unwrap();
        assert_eq!(a.get(&id).unwrap().title(), "B item");

        // A revoked B pre-upgrade: the persisted sets as a pre-E5 vault
        // stored them, under the ORIGINAL on-disk names.
        {
            let mut known = std::collections::BTreeSet::new();
            known.insert(a_pub);
            known.insert(b_pub);
            a.store()
                .put_meta("known_devices", &bincode::serialize(&known).unwrap())
                .unwrap();
            let mut revoked = std::collections::BTreeMap::new();
            revoked.insert(b_pub, 7u64);
            a.store()
                .put_meta("revoked_devices", &bincode::serialize(&revoked).unwrap())
                .unwrap();
        }

        // After "the upgrade" (this build), a served record from B —
        // validly signed, higher version — is still refused.
        b.update_login(&id, sample_login("B item", "v2-evil"))
            .unwrap();
        let planted = build_signed_record(&b, &cap, &id);
        server
            .store
            .put_record(&Capability(cap.clone()), &planted)
            .unwrap();
        a.sync(&server.url).unwrap();
        match &a.get(&id).unwrap().body {
            crate::item::ItemBody::Login(l) => assert_eq!(
                l.password, "v1",
                "the persisted revoked set survives the upgrade"
            ),
            crate::item::ItemBody::Deleted => panic!("the item was not deleted"),
        }
    }

    #[test]
    fn a_removed_devices_served_record_is_not_applied_post_genesis() {
        // E5 cutover: with an epoch held, admission is the epoch set
        // alone — a malicious server serving a removed device's (validly
        // signed, higher-version) record must get it refused.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, cap) = two_devices_post_genesis(&server, dir.path());
        let b_pub = own_pub(&b);

        let id = b.add_login(sample_login("B secret", "v1")).unwrap();
        b.sync(&server.url).unwrap();
        a.sync(&server.url).unwrap();
        assert_eq!(a.get(&id).unwrap().title(), "B secret");

        // A removes B (epoch 2) and lands it.
        let removal = a.epoch_build_removal(&[b_pub]).unwrap();
        a.pin_pending_epoch(&removal).unwrap();
        a.sync(&server.url).unwrap();

        // B edits locally (pre-heal); a malicious server plants the
        // write through the test backdoor, bypassing the write path's
        // own refusal, to test the CLIENT's admission rule.
        b.update_login(&id, sample_login("B secret", "v2-evil"))
            .unwrap();
        let planted = build_signed_record(&b, &cap, &id);
        server
            .store
            .put_record(&Capability(cap.clone()), &planted)
            .unwrap();

        a.sync(&server.url).unwrap();
        let item = a.get(&id).unwrap();
        match &item.body {
            crate::item::ItemBody::Login(l) => assert_eq!(
                l.password, "v1",
                "the removed device's served record must not be applied"
            ),
            crate::item::ItemBody::Deleted => panic!("the item was not deleted"),
        }
    }

    #[test]
    fn a_removed_peers_ratchet_session_is_pruned_post_genesis() {
        // E5 cutover: `push_deltas` sends record deltas to every session
        // peer, so a removed device with a lingering session would keep
        // receiving items. The session must die with the removal.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_devices_post_genesis(&server, dir.path());
        let b_pub = own_pub(&b);
        establish_bidirectional_sessions(&a, &b);
        assert!(
            list_session_peers(a.store()).unwrap().contains(&b_pub),
            "pairing left a live session"
        );

        let removal = a.epoch_build_removal(&[b_pub]).unwrap();
        a.pin_pending_epoch(&removal).unwrap();
        a.sync(&server.url).unwrap();

        assert!(
            !list_session_peers(a.store()).unwrap().contains(&b_pub),
            "the removed peer's session is pruned with the epoch set"
        );
    }

    #[test]
    fn a_transient_429_is_retried_after_retry_after_and_the_sync_completes() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let limited = std::sync::Arc::new(AtomicBool::new(true));
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h2 = hits.clone();
        // Limiter that switches itself off after the first 429: exactly
        // one request is limited, its bounded retry must succeed.
        let server = {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("server.db");
            let store = std::sync::Arc::new(SqliteStore::open(&db_path).unwrap());
            let router = server_app(store.clone(), None, false).layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let h3 = h2.clone();
                    async move {
                        if h3.fetch_add(1, Ordering::SeqCst) == 0 {
                            return axum::http::Response::builder()
                                .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
                                .header(axum::http::header::RETRY_AFTER, "0")
                                .body(axum::body::Body::empty())
                                .unwrap();
                        }
                        next.run(req).await
                    }
                },
            ));
            let rt = tokio::runtime::Runtime::new().unwrap();
            let listener =
                rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
            let addr = listener.local_addr().unwrap();
            rt.spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            let _ = &limited;
            TestServer {
                _dir: dir,
                db_path,
                url: format!("http://{addr}"),
                store,
                _rt: rt,
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("v.db"), b"pw").unwrap();
        v.add_login(sample_login("Shop", "pw1")).unwrap();
        let report = v.sync(&server.url).unwrap();
        assert_eq!(report.pushed, 1, "the retried sync completes the push");
        assert!(
            hits.load(Ordering::SeqCst) >= 2,
            "the limited request was actually retried"
        );
    }

    #[test]
    fn a_persistent_429_is_recoverable_and_strands_no_edit_marker() {
        use std::sync::atomic::{AtomicBool, Ordering};
        // Thomas's gate: a 429 mid-sync must end as a recoverable
        // "try again" — never a generic failure, and never with the
        // conflict-marker bookkeeping half-applied.
        let limited = std::sync::Arc::new(AtomicBool::new(false));
        let server = start_toggle_limited_server(limited.clone());
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("v.db"), b"pw").unwrap();
        let id = v.add_login(sample_login("Shop", "pw1")).unwrap();
        v.sync(&server.url).unwrap();

        v.update_login(&id, sample_login("Shop", "pw2")).unwrap();
        assert_eq!(v.edit_base(&id).unwrap(), Some(1));

        limited.store(true, Ordering::SeqCst);
        let err = v.sync(&server.url).unwrap_err();
        assert!(
            matches!(err, Error::RateLimited),
            "a persistent 429 is the distinct recoverable error, got: {err}"
        );
        // The failed sync changed no local state: the edit and its
        // marker are exactly as they were.
        assert_eq!(v.edit_base(&id).unwrap(), Some(1));
        assert_eq!(v.get(&id).unwrap().version, 2);

        limited.store(false, Ordering::SeqCst);
        v.sync(&server.url).unwrap();
        assert_eq!(
            v.edit_base(&id).unwrap(),
            None,
            "the next sync pushes the edit and clears the marker"
        );
        assert_eq!(v.list().unwrap().len(), 1);
    }

    #[test]
    fn two_local_edits_before_a_sync_cannot_overwrite_a_peers_edit() {
        // Thomas's blocker: A edits twice offline (v2 then v3), B edits
        // once from the same base and pushes v2. Un-collapsed, A's v3
        // would be ACCEPTED (3 > 2) and B's edit would vanish with no
        // conflict copy anywhere. With collapse, A's edits both land at
        // base+1, B's push wins the server, and A's latest edit survives
        // as the conflict copy.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        let id = a.add_login(sample_login("Shop", "v1")).unwrap();
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();

        a.update_login(&id, sample_login("Shop", "a-first"))
            .unwrap();
        a.update_login(&id, sample_login("Shop", "a-second"))
            .unwrap();
        // The second edit collapsed onto base+1, not base+2.
        assert_eq!(a.get(&id).unwrap().version, 2);
        assert_eq!(a.edit_base(&id).unwrap(), Some(1), "the FIRST base is kept");
        b.update_login(&id, sample_login("Shop", "b-edit")).unwrap();
        b.sync(&server.url).unwrap();
        a.sync(&server.url).unwrap();

        // B's edit won the server and was adopted.
        match &a.get(&id).unwrap().body {
            crate::item::ItemBody::Login(l) => assert_eq!(l.password, "b-edit"),
            crate::item::ItemBody::Deleted => panic!("unexpected delete"),
        }
        // A's latest edit survives as the conflict copy.
        let copies: Vec<_> = a
            .list()
            .unwrap()
            .into_iter()
            .filter(|i| i.id != id)
            .collect();
        assert_eq!(copies.len(), 1);
        match &copies[0].body {
            crate::item::ItemBody::Login(l) => {
                assert_eq!(l.password, "a-second", "the LATEST local edit is kept");
                assert_eq!(l.conflict_of.as_deref(), Some(id.as_str()));
            }
            crate::item::ItemBody::Deleted => panic!("the copy is not a delete"),
        }
        // And B holds no copy — its edit legitimately won.
        assert_eq!(b.list().unwrap().len(), 1);
    }

    #[test]
    fn a_delete_racing_an_edit_keeps_the_edit_as_a_conflict_copy() {
        // Thomas's fix 4: one device deletes while another has an
        // unpushed edit — the edit must not vanish.
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        let id = a.add_login(sample_login("Bank", "hunter2")).unwrap();
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();

        a.update_login(&id, sample_login("Bank", "a-edit")).unwrap();
        b.delete_item(&id).unwrap();
        b.sync(&server.url).unwrap();
        a.sync(&server.url).unwrap();

        // The delete is adopted.
        assert!(
            matches!(a.get(&id), Err(crate::Error::Deleted(_))),
            "the delete wins: get reports Deleted"
        );
        assert!(a.list().unwrap().iter().all(|i| i.id != id));
        // And A's edit survives as a conflict copy.
        let copies: Vec<_> = a
            .list()
            .unwrap()
            .into_iter()
            .filter(|i| i.id != id)
            .collect();
        assert_eq!(copies.len(), 1, "the racing edit is kept as a copy");
        match &copies[0].body {
            crate::item::ItemBody::Login(l) => {
                assert_eq!(l.password, "a-edit");
                assert_eq!(l.conflict_of.as_deref(), Some(id.as_str()));
            }
            crate::item::ItemBody::Deleted => panic!("the copy is not a delete"),
        }
        // Deleting an already-deleted item is the distinct error.
        assert!(matches!(b.delete_item(&id), Err(crate::Error::Deleted(_))));
        // Resurrection resistance: the marker row is kept as version
        // memory, so the item stays gone after another sync.
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();
        assert!(a.list().unwrap().iter().all(|i| i.id != id));
        assert!(b.list().unwrap().iter().all(|i| i.id != id));
    }

    #[test]
    fn a_clean_edit_clears_its_marker_and_propagates() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b, _cap) = two_authorized_devices(&server, dir.path());
        let id = a.add_login(sample_login("Mail", "old")).unwrap();
        a.sync(&server.url).unwrap();
        b.sync(&server.url).unwrap();

        let v2 = a.update_login(&id, sample_login("Mail", "new")).unwrap();
        assert_eq!(v2, 2);
        assert_eq!(a.edit_base(&id).unwrap(), Some(1));
        a.sync(&server.url).unwrap();
        assert!(
            a.edit_base(&id).unwrap().is_none(),
            "a confirmed push clears the marker"
        );
        b.sync(&server.url).unwrap();
        match &b.get(&id).unwrap().body {
            crate::item::ItemBody::Login(l) => assert_eq!(l.password, "new"),
            crate::item::ItemBody::Deleted => panic!("unexpected delete"),
        }
        assert!(
            b.list().unwrap().iter().all(|i| i.id == id),
            "no conflict copy when there is no concurrent edit"
        );
    }

    #[test]
    fn backfill_falls_back_to_records_on_an_old_server() {
        // Thomas's rule 6d: against a server without the epochs API the
        // flush uses the legacy record path and remembers not to ask
        // again. A bare TCP stub answers 404 to everything, the honest
        // old-server signal.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || loop {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            use std::io::{Read, Write};
            let mut buf = [0u8; 65536];
            let Ok(n) = sock.read(&mut buf) else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let (status, body) = if req.starts_with("POST /v1/bucket") {
                (
                    "201 Created",
                    r#"{"cap":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
                )
            } else if req.starts_with("PUT /v1/bucket/") && req.contains("/records/") {
                ("200 OK", "{}")
            } else if req.starts_with("GET /v1/bucket/") && req.contains("/records") {
                ("200 OK", "[]")
            } else if req.starts_with("GET /v1/bucket/") && req.contains("/devices") {
                ("200 OK", "[]")
            } else {
                ("404 Not Found", "{}")
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
        });
        let url = format!("http://127.0.0.1:{port}");

        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"pw").unwrap();
        // A real sync against the stub (pre-E4 API only) writes the
        // governed meta through the control blob.
        v.sync(&url).unwrap();
        let cap = String::from_utf8(
            v.store()
                .get_meta(crate::sync::META_SYNC_CAPABILITY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let cap = cap.as_str();
        let a = own_pub(&v);
        let g = {
            let id = v.device_identity().unwrap();
            let mut e = rvault_proto::DeviceEpoch {
                epoch_id: 1,
                predecessor_hash: [0u8; 32],
                devices: vec![a],
                admins: vec![a],
                labels: vec![sealed_label(a, "phone")],
                flags: 0,
                op_counter: 1,
                signer_pub: a,
                sig: vec![],
            };
            e.sig = id
                .sign(&rvault_proto::epoch_signing_bytes(cap, &e))
                .to_vec();
            e
        };
        v.pin_pending_epoch(&g).unwrap();
        v.store()
            .put_meta(crate::sync::META_SYNC_SERVER_URL, url.as_bytes())
            .unwrap();
        assert_eq!(
            v.flush_pending_epoch_upload().unwrap(),
            crate::epoch_flow::EpochFlush::Confirmed
        );
        assert_eq!(
            v.store()
                .get_meta(crate::sync::META_EPOCH_ENDPOINT)
                .unwrap()
                .as_deref(),
            Some(b"0".as_slice()),
            "the 404 is remembered: no more endpoint attempts"
        );
    }

    #[test]
    fn an_unresolved_fork_blocks_the_pending_upload() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("w.rvault"), b"pw").unwrap();
        v.sync(&server.url).unwrap();
        let cap =
            String::from_utf8(v.store().get_meta(META_SYNC_CAPABILITY).unwrap().unwrap()).unwrap();
        let a = own_pub(&v);
        let x_key = skey(0x58);
        let x = x_key.verifying_key().to_bytes();
        let x_id = skey(0x58); // same key, separate handle (SigningKey isn't Copy)

        // Genesis {a, x} with BOTH as admins, signed by a.
        let id = v.device_identity().unwrap();
        let devices = sorted(vec![a, x]);
        let mut g = rvault_proto::DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: devices.clone(),
            admins: sorted(vec![a, x]),
            labels: devices.iter().map(|pk| sealed_label(*pk, "d")).collect(),
            flags: 0,
            op_counter: 1,
            signer_pub: a,
            sig: vec![],
        };
        g.sig = id
            .sign(&rvault_proto::epoch_signing_bytes(&cap, &g))
            .to_vec();
        // E4: the server's genesis anchor is its own walk, so x must be
        // authorized there before the genesis can land.
        let rt0 = tokio::runtime::Runtime::new().unwrap();
        let client0 = SyncClient::new(&server.url);
        rt0.block_on(async {
            let op = next_device_op_counter(&client0.list_devices(&cap).await.unwrap());
            client0
                .add_device(&cap, &signed_entry(&cap, &x_key, &id, op))
                .await
                .unwrap();
        });
        hold(&v, &cap, &g, &[a, x]);

        // Our id-2 lands and is CONFIRMED (uploaded) — a fork against an
        // unconfirmed epoch is auto-rebased instead (tested above), so
        // the fork case needs the held epoch landed first.
        let rename = v.epoch_build_rename(&a, "renamed").unwrap();
        v.pin_pending_epoch(&rename).unwrap();
        assert_eq!(
            v.flush_pending_epoch_upload().unwrap(),
            crate::epoch_flow::EpochFlush::Confirmed
        );

        // …then x's different id-2 arrives: a genuine same-height fork
        // against the confirmed epoch, parked for the user.
        let mut challenger = g.clone();
        challenger.epoch_id = 2;
        challenger.op_counter = 2;
        challenger.predecessor_hash = rvault_proto::device_epoch_hash(&cap, &g);
        challenger.signer_pub = x;
        challenger.sig = sign_with(&x_id, &rvault_proto::epoch_signing_bytes(&cap, &challenger));
        let applied = v
            .apply_pulled_epoch(&cap, &challenger, &std::collections::HashSet::new())
            .unwrap();
        assert!(
            matches!(
                applied,
                crate::epoch::EpochApply::Parked | crate::epoch::EpochApply::ForkUnresolved
            ),
            "expected the fork to park, got {applied:?}"
        );

        // While the fork stands, a new set-changing flow cannot even be
        // pinned locally (§5.4: a parked fork blocks all set-changing
        // operations) — the accept path refuses it.
        let removal = v.epoch_build_removal(&[x]).unwrap();
        let pinned = v.pin_pending_epoch(&removal);
        assert!(
            matches!(pinned, Err(crate::error::Error::Crypto(ref m)) if m.contains("ForkUnresolved")),
            "pinning must refuse while a fork is unresolved: {pinned:?}"
        );
        // And the fork still stands for the user to resolve — nothing
        // was auto-decided.
        assert!(v.epoch_state().unwrap().fork.is_some());
    }

    /// Review fix (Thomas): the pending removals are derived inside
    /// `pin_pending_epoch` as `held.devices \ epoch.devices` — a caller
    /// cannot weaken point 5 by passing an empty or partial list.
    #[test]
    fn pin_derives_the_pending_removals_itself() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, cap) = synced_vault(&dir, &server);
        let a = own_pub(&v);
        let x = skey(0x58).verifying_key().to_bytes();
        hold(&v, &cap, &two_device_genesis(&v, &cap, x), &[a, x]);

        let removal = v.epoch_build_removal(&[x]).unwrap();
        v.pin_pending_epoch(&removal).unwrap();
        let pending = v.epoch_pending_upload().unwrap().unwrap();
        assert_eq!(
            pending.removals,
            vec![x],
            "the removal list is derived from held \\ built, never caller-supplied"
        );
        let effective = v.epoch_effective_trusted().unwrap().unwrap();
        assert!(!effective.contains(&x));
    }

    /// Review fix (Thomas): the genesis trust check at pin time runs
    /// against the walk-derived set computed inside the flow — a locally
    /// built genesis containing a device outside the walk is refused.
    #[test]
    fn a_genesis_with_a_stranger_is_refused_at_pin_time() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (v, _cap) = synced_vault(&dir, &server);
        let a = own_pub(&v);
        // The stranger is in NO walk entry — the ceremony could never
        // have confirmed it, but the builder only checks shapes; the
        // trust check bites at pin.
        let stranger = skey(0x66).verifying_key().to_bytes();
        let g = v
            .epoch_genesis_build(vec![(a, "a".into()), (stranger, "s".into())], vec![a])
            .unwrap();
        let pinned = v.pin_pending_epoch(&g);
        assert!(
            matches!(pinned, Err(crate::error::Error::Crypto(ref m)) if m.contains("Rejected")),
            "a stranger in the set must fail the walk-derived trust check: {pinned:?}"
        );
        assert!(v.epoch_state().unwrap().current.is_none());
    }
}
