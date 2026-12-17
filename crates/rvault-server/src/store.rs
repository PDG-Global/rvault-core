// SPDX-License-Identifier: AGPL-3.0-or-later
//! [`BlobStore`]: the blind, zero-knowledge persistence boundary of the
//! rvault sync server, plus [`SqliteStore`], its SQLite-backed
//! implementation.
//!
//! Every value that crosses this boundary — ciphertext (`ct`), nonces,
//! signatures, device public keys — is treated as an opaque blob. This
//! module never inspects, decrypts, or derives anything from that data; it
//! only routes it by `(cap, item_id)` / `(cap, device_pub)` so that
//! authorized devices can later fetch it back out and decrypt it
//! themselves.

use data_encoding::BASE32_NOPAD;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use rvault_proto::{Capability, DeviceEntry, QueueDelta, Record};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Errors returned by a [`BlobStore`].
///
/// `Display` (and therefore `Debug`, which thiserror derives from the same
/// `#[error(...)]` text) never includes a capability, ciphertext, nonce, or
/// signature: those are bearer credentials or opaque secrets, and this
/// error type must stay safe to drop into a log line via `{err}` without
/// leaking any of them. `Storage` wraps `rusqlite::Error::to_string()`,
/// which surfaces SQLite's own diagnostic text (table/column names, SQL
/// error codes) but never bound parameter *values* — SQLite does not echo
/// them back in error messages.
#[derive(Debug, Error)]
pub enum ServerError {
    /// The requested bucket, device, or record does not exist.
    #[error("not found")]
    NotFound,
    /// A SQLite / storage-layer failure.
    #[error("storage error: {0}")]
    Storage(String),
    /// The signing device is not authorized to write (E4: post-genesis
    /// the materialized set of the latest epoch decides; pre-genesis the
    /// devices table).
    #[error("not authorized")]
    Forbidden,
    /// An epoch write failed validation with the named rule (E4). Maps
    /// to 422 so the client can tell "your epoch is invalid" from a
    /// storage fault.
    #[error("epoch rejected: {0}")]
    EpochRejected(rvault_proto::EpochReject),
    /// A row was read back with a blob of the wrong length (e.g. a 32-byte
    /// key column holding something other than 32 bytes). This should
    /// never happen if only this crate ever wrote the row, but the reader
    /// must fail closed rather than panic.
    #[error("malformed stored data")]
    Malformed,
    /// [`BlobStore::pair_deposit`] was rejected because `cap`'s bucket
    /// already holds `max_pending_per_bucket` non-expired deposits and this
    /// deposit would add a brand-new recipient (rather than replace an
    /// existing one). Deliberately omits the capability and the pending
    /// count from `Display` — an abuse-control rejection is not a place to
    /// leak either.
    #[error("pairing bucket is full")]
    PairingBucketFull,
    /// [`BlobStore::put_record_checked`] was rejected because storing this
    /// write would push `cap`'s bucket over
    /// [`StoreOptions::max_records_per_bucket`] (a brand-new item_id) or
    /// [`StoreOptions::max_bucket_ct_bytes`] (total stored ciphertext).
    /// Deliberately omits the cap, the current count/byte usage, and the
    /// capability from `Display` — same redaction rule as
    /// `PairingBucketFull`.
    #[error("bucket storage is full")]
    BucketStorageFull,
    /// [`BlobStore::queue_deposit`] was rejected because `recipient_pub`'s
    /// relay queue in `cap`'s bucket already holds
    /// [`StoreOptions::max_queue_per_recipient`] non-expired deltas.
    /// Deliberately omits the capability, recipient key, and current queue
    /// depth from `Display` — same redaction rule as `PairingBucketFull` /
    /// `BucketStorageFull`.
    #[error("recipient queue is full")]
    QueueFull,
}

impl From<rusqlite::Error> for ServerError {
    fn from(e: rusqlite::Error) -> Self {
        ServerError::Storage(e.to_string())
    }
}

/// The zero-knowledge blob store: opaque records, device keys, and
/// signatures, addressed by capability. Implementations MUST NOT attempt
/// to decrypt or interpret `ct` / `nonce` / `sig` contents.
///
/// Every method takes an already-resolved [`Capability`] and, where
/// relevant, an already-verified device key: this trait does not perform
/// signature verification or authorization *decisions* — callers
/// (the HTTP handler layer) are expected to have checked
/// `record_signing_bytes` / `authorize_device_bytes` signatures and
/// consulted [`BlobStore::is_authorized`] before calling a mutating
/// method. The store's job is solely to persist and retrieve bytes
/// correctly.
pub trait BlobStore: Send + Sync {
    /// Creates a new bucket with a freshly generated, high-entropy
    /// [`Capability`], registering `first_device` as authorized (self-
    /// attested by `self_sig`, i.e. `authorized_by == first_device`).
    fn create_bucket(
        &self,
        first_device: [u8; 32],
        self_sig: &[u8],
    ) -> Result<Capability, ServerError>;

    /// Lists all records in `cap`'s bucket with `seq > since_seq`, ordered
    /// by `seq` ascending. `since_seq = 0` returns every record.
    ///
    /// `seq` — not `version` — is the pull cursor: `version` is per-item
    /// (every brand-new item starts at `version == 1`, so it can't
    /// distinguish "the first item ever written" from "the fifth item
    /// ever written, which also happens to be new"), whereas `seq` is a
    /// single strictly-increasing counter shared by every record in the
    /// bucket regardless of which item it belongs to (see
    /// [`BlobStore::put_record_checked`]'s docs). That's what makes
    /// incremental multi-device pull correct.
    fn list_records(&self, cap: &Capability, since_seq: u64) -> Result<Vec<Record>, ServerError>;

    /// Upserts `rec` by `(cap, item_id)`. If a row already exists with a
    /// version greater than or equal to `rec.version`, the existing row is
    /// left untouched (the store never downgrades a record) — the caller
    /// is expected to have already enforced strictly-monotonic version
    /// acceptance; this is a last-resort guard against store corruption,
    /// not the primary enforcement point. On every actual write (insert or
    /// version-upgrade), `rec.seq` is ignored and overwritten with a fresh
    /// value from `cap`'s per-bucket sequence counter — see
    /// [`BlobStore::put_record_checked`]'s docs for why.
    fn put_record(&self, cap: &Capability, rec: &Record) -> Result<(), ServerError>;

    /// Upserts `rec` by `(cap, item_id)` the same way [`BlobStore::put_record`]
    /// does, but atomically (under a single lock acquisition + SQL
    /// transaction, for [`SqliteStore`]) reports whether the write was
    /// actually applied: `Ok(true)` if no row existed yet or the existing
    /// row's version was strictly less than `rec.version`; `Ok(false)` if a
    /// row already existed with `version >= rec.version` (a stale/replayed
    /// write, silently rejected rather than downgrading).
    ///
    /// This is the primary version-monotonicity enforcement point: callers
    /// (the HTTP handler layer) should use this — not a separate
    /// read-then-`put_record` pair — to avoid a check-then-act race
    /// between concurrent writers to the same `(cap, item_id)`.
    ///
    /// **`seq` assignment**: on every write this method actually applies
    /// (i.e. whenever it returns `Ok(true)`), the stored record is given a
    /// fresh, strictly-increasing `seq` from `cap`'s per-bucket counter
    /// (`buckets.next_seq`), read and incremented within the *same*
    /// transaction/lock as the version check and the upsert — so no two
    /// concurrent writers to the same bucket can ever be handed the same
    /// `seq`, and no writer can observe a torn read of the counter. This is
    /// server-authoritative: whatever `rec.seq` the caller passed in is
    /// ignored, not merely validated. A rejected (`Ok(false)`) write does
    /// *not* consume a `seq` value — the counter only advances on writes
    /// that actually change stored state, keeping the sequence
    /// gap-free-enough (no seq is ever skipped except by a mid-transaction
    /// failure, which SQLite rolls back atomically anyway).
    fn put_record_checked(&self, cap: &Capability, rec: &Record) -> Result<bool, ServerError>;

    /// The highest record version stored for `cap`, or `0` if the bucket
    /// has no records (or does not exist).
    fn max_version(&self, cap: &Capability) -> Result<u64, ServerError>;

    /// All devices authorized to write to `cap`'s bucket.
    fn list_devices(&self, cap: &Capability) -> Result<Vec<DeviceEntry>, ServerError>;

    /// Authorizes `entry.device_pub` to write to `cap`'s bucket, unconditionally
    /// (no freshness check against `cap`'s device-mutation counter — see
    /// [`BlobStore::add_device_checked`] for the enforcing entry point used by
    /// the HTTP handler layer). Idempotent: re-adding an already-authorized
    /// device updates its attestation and stored `op_counter`.
    ///
    /// This unchecked form exists for callers that are not going through the
    /// normal signed-mutation path (bucket creation's first-device row is
    /// inserted directly by SQL, not via this method; test code that needs
    /// to seed a device entry without also driving the counter machinery
    /// uses this).
    fn add_device(&self, cap: &Capability, entry: &DeviceEntry) -> Result<(), ServerError>;

    /// Revokes `device_pub`'s authorization on `cap`'s bucket, unconditionally
    /// (see [`BlobStore::remove_device_checked`] for the freshness-enforcing
    /// entry point). A no-op (not an error) if the device was not authorized.
    fn remove_device(&self, cap: &Capability, device_pub: &[u8; 32]) -> Result<(), ServerError>;

    /// The highest device-mutation `op_counter` accepted so far for `cap`
    /// (shared by both add and revoke — see
    /// [`BlobStore::add_device_checked`]'s docs for why the two share one
    /// counter space), or `0` if none has ever been accepted (or the bucket
    /// does not exist). The founding device's own entry is registered at
    /// counter `0` by [`BlobStore::create_bucket`], so the first *real*
    /// device mutation (add or revoke) on a fresh bucket must present
    /// `op_counter == 1`.
    fn device_op_counter(&self, cap: &Capability) -> Result<u64, ServerError>;

    /// Authorizes `entry.device_pub`, but only if `entry.op_counter` is the
    /// *strict successor* of `cap`'s current device-mutation counter
    /// ([`BlobStore::device_op_counter`]) — i.e. `entry.op_counter ==
    /// device_op_counter(cap) + 1`, not merely `>`. Atomically (single lock
    /// acquisition + transaction) bumps the stored counter to
    /// `entry.op_counter` on success. Returns `Ok(false)` — a no-op,
    /// nothing stored, counter unchanged — if the check fails (a replayed,
    /// stale, *or skipped-ahead* attestation), rather than an error: this
    /// mirrors [`BlobStore::put_record_checked`]'s "stale write is a
    /// rejected no-op, not an exception" shape, and the HTTP layer maps
    /// `false` to a 409.
    ///
    /// Requiring an exact successor rather than merely a greater value is
    /// deliberate, not just stricter: with a bare `>` check, any single
    /// authorized (or even briefly-authorized) device could submit
    /// `op_counter = u64::MAX` once and permanently brick every future
    /// device mutation on the bucket — including revoking that very
    /// device, since a revoke would then need an `op_counter` greater than
    /// `u64::MAX`, which does not exist. The strict-successor rule gives
    /// the exact same anti-replay property (a captured, previously-accepted
    /// request's `op_counter` can never again be the *next* expected value
    /// once the counter has moved past it) without that exhaustion
    /// window: reaching `u64::MAX` this way would require that many
    /// genuine, one-at-a-time accepted mutations.
    fn add_device_checked(
        &self,
        cap: &Capability,
        entry: &DeviceEntry,
    ) -> Result<bool, ServerError>;

    /// Revokes `device_pub`, but only if `op_counter` is the strict
    /// successor of `cap`'s current device-mutation counter (see
    /// [`BlobStore::add_device_checked`]'s docs for the exact-successor
    /// rationale, which applies identically here); atomically bumps that
    /// counter on success. Returns `Ok(false)` (no-op) on a
    /// stale/replayed/skipped-ahead `op_counter`.
    fn remove_device_checked(
        &self,
        cap: &Capability,
        device_pub: &[u8; 32],
        op_counter: u64,
    ) -> Result<bool, ServerError>;

    /// Whether `device_pub` is currently authorized to write to `cap`'s
    /// bucket. Post-genesis (E4) the materialized device set of the
    /// LATEST epoch decides — a revoked device is refused immediately;
    /// pre-genesis the devices table, unchanged from before E4.
    fn is_authorized(&self, cap: &Capability, device_pub: &[u8; 32]) -> Result<bool, ServerError>;

    /// The bucket's epoch head `(epoch_id, bincode blob)`, if a genesis
    /// has landed (E4).
    fn epoch_head(&self, cap: &Capability) -> Result<Option<(u64, Vec<u8>)>, ServerError>;

    /// Epochs after `after` (exclusive), ascending, at most `limit` —
    /// the gap-healing read behind `GET /v1/bucket/{cap}/epochs` (E4).
    fn epochs_after(
        &self,
        cap: &Capability,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, ServerError>;

    /// Validate and commit `epoch` for `cap`'s bucket in ONE transaction
    /// (E4): signer authorization, chain validation against the STORED
    /// head, the epoch row, the head pointer move, and the legacy 0xFE
    /// record row land together or not at all. See
    /// [`crate::epoch::put_epoch_tx`] for the full rule set.
    fn put_epoch_checked(
        &self,
        cap: &Capability,
        epoch: &rvault_proto::DeviceEpoch,
    ) -> Result<crate::epoch::PutEpochOutcome, ServerError>;

    /// Deposits (or replaces) the opaque X3DH-pairing payload addressed to
    /// `payload.recipient_pub` in `cap`'s bucket (C2 Task 3 pairing — see
    /// `rvault_proto::PairingPayload`'s docs). Overwrites any existing
    /// undelivered payload for the same `(cap, recipient_pub)`: a re-invite
    /// to the same not-yet-paired device simply supersedes a stale one that
    /// was never fetched, rather than erroring.
    ///
    /// This store never inspects `nonce`/`ct`: both are opaque to it, the
    /// same as every other blob this trait persists.
    ///
    /// Enforces a per-bucket pending-deposit cap
    /// ([`StoreOptions::max_pending_per_bucket`]): if `cap`'s bucket already
    /// holds that many non-expired deposits, depositing for a *new*
    /// recipient is rejected with [`ServerError::PairingBucketFull`].
    /// Replacing an existing `(cap, recipient_pub)` deposit is always
    /// allowed — it's an upsert, not growth, so it can never itself push
    /// the bucket over the cap.
    /// Writes one pairbox slot (R6, spec §6.5). One write per
    /// `(slot_hash, slot)`: an identical rewrite (same writer, body, sig)
    /// is an idempotent [`PairboxPut::Idempotent`]; different content is
    /// [`PairboxPut::Conflict`] — the first writer wins and a later
    /// overwrite attempt must never succeed. Expired rows (older than the
    /// pairing TTL) are invisible here and replaced. The global live-slot
    /// cap rejects growth with [`ServerError::PairingBucketFull`]; an
    /// idempotent rewrite never counts against the cap.
    fn pairbox_put(
        &self,
        slot_hash: &str,
        slot: &str,
        writer_pub: &[u8; 32],
        body: &[u8],
        sig: &[u8],
        bucket: Option<&str>,
    ) -> Result<PairboxPut, ServerError>;

    /// Reads a live (non-expired) pairbox slot, `None` when absent or
    /// expired (the two read identically — never an existence oracle).
    fn pairbox_get(&self, slot_hash: &str, slot: &str) -> Result<Option<PairboxSlot>, ServerError>;

    /// Deletes a pairbox slot, but only if `writer_pub` matches the row's
    /// writer — a code1-holder must not wipe the other side's slots.
    /// Returns whether a row was deleted.
    fn pairbox_delete(
        &self,
        slot_hash: &str,
        slot: &str,
        writer_pub: &[u8; 32],
    ) -> Result<bool, ServerError>;

    /// Deletes every pairing deposit whose `created_at` is at or before
    /// `now_unix() - pairing_ttl_secs` (this store's configured TTL, see
    /// [`StoreOptions`]), and returns how many rows were removed. Intended
    /// to be called periodically by a background sweep (see the server
    /// binary's `main.rs`) so that undelivered, expired deposits don't
    /// accumulate forever and don't count against
    /// [`StoreOptions::max_pending_per_bucket`] once expired.
    fn gc_expired_pairings(&self) -> Result<usize, ServerError>;

    /// Deposits `delta` into `delta.recipient_pub`'s relay queue in `cap`'s
    /// bucket (E2: the blind ratchet-delta relay), assigning it a fresh,
    /// strictly-increasing `seq` scoped to `(cap, recipient_pub)` and
    /// returning that `seq`.
    ///
    /// This store never inspects `ct`/`sig`: both are opaque to it, the same
    /// as every other blob this trait persists. Unlike [`BlobStore::pair_deposit`],
    /// this never overwrites an existing entry — every deposit is a brand-new
    /// row (deltas form an append-only, per-recipient log, not a one-shot
    /// mailbox), so `seq` assignment and the per-recipient cap check below
    /// must happen atomically (single lock acquisition + transaction) to
    /// avoid two concurrent deposits for the same recipient racing each
    /// other into duplicate `seq`s or both slipping past the cap.
    ///
    /// Enforces a per-`(cap, recipient_pub)` cap
    /// ([`StoreOptions::max_queue_per_recipient`]) counted over non-expired
    /// rows only: if the recipient's queue already holds that many, the
    /// deposit is rejected with [`ServerError::QueueFull`] rather than
    /// growing the queue unboundedly when a recipient device is offline for
    /// a long time.
    fn queue_deposit(&self, cap: &Capability, delta: &QueueDelta) -> Result<u64, ServerError>;

    /// Lists every non-expired delta queued for `recipient_pub` in `cap`'s
    /// bucket with `seq > since_seq`, ordered by `seq` ascending.
    /// `since_seq = 0` returns every currently-queued (non-expired) delta.
    ///
    /// Unlike [`BlobStore::pair_fetch_consume`], this never deletes: a
    /// fetch is a read, not a one-time consume — the queue is reclaimed
    /// purely by TTL expiry (see [`BlobStore::gc_expired_queue`]), so a
    /// recipient that re-fetches from an older `since_seq` (e.g. after
    /// re-deriving its ratchet state from an earlier checkpoint) can still
    /// see deltas it already saw before, without any special-casing here.
    fn list_queue(
        &self,
        cap: &Capability,
        recipient_pub: &[u8; 32],
        since_seq: u64,
    ) -> Result<Vec<QueueDelta>, ServerError>;

    /// Deletes every queued delta whose `created_at` is at or before
    /// `now_unix() - queue_ttl_secs` (this store's configured TTL, see
    /// [`StoreOptions`]), and returns how many rows were removed. Intended
    /// to be called periodically by a background sweep (see the server
    /// binary's `main.rs`), the same way [`BlobStore::gc_expired_pairings`]
    /// is, so that a permanently-offline recipient's queue doesn't
    /// accumulate forever and doesn't count against
    /// [`StoreOptions::max_queue_per_recipient`] once expired.
    fn gc_expired_queue(&self) -> Result<usize, ServerError>;
}

/// Server-side lifetime controls for X3DH pairing deposits, threaded
/// through from [`crate::config::PairingConfig`] into the store. Kept as a
/// separate type (rather than depending on `crate::config` directly) so
/// this module's tests can construct arbitrary TTL/cap combinations without
/// going through config-file parsing.
/// One stored pairbox slot (R6). `bucket` is `Some` only for the `deposit`
/// slot — the capability the depositing device proved authorization for;
/// the deposit fetch check re-verifies the fetcher against it. The raw
/// pairing token never appears here: `slot_hash` is `H(token)` and the
/// body is opaque to the server.
pub struct PairboxSlot {
    pub writer_pub: [u8; 32],
    pub body: Vec<u8>,
    pub sig: Vec<u8>,
    pub bucket: Option<String>,
}

/// Outcome of [`BlobStore::pairbox_put`] — the one-write rule needs three
/// distinguishable results: freshly written, idempotent replay of the
/// identical write, or a genuine overwrite attempt (rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairboxPut {
    Created,
    Idempotent,
    Conflict,
    /// The ceremony hash is tombstoned (a burn happened — a Don't match,
    /// a mismatch, a cancel): no writes until the TTL sweeps it.
    Burned,
}

/// The value actually stored for a pairbox slot address:
/// `SHA-256("rvault-pairbox-store-v1" ‖ slot_hash_bytes)`, hex. The raw
/// slot hash is the fetch credential within the ceremony TTL, so the
/// database never holds it directly — a database copy alone cannot be
/// replayed against the live server (Thomas's review).
fn stored_slot_hash(slot_hash: &str) -> Result<String, ServerError> {
    use sha2::Digest;
    let raw = hex::decode(slot_hash)
        .map_err(|_| ServerError::Storage("malformed pairbox slot hash".into()))?;
    let mut h = sha2::Sha256::new();
    h.update(b"rvault-pairbox-store-v1");
    h.update(&raw);
    Ok(hex::encode(h.finalize()))
}

#[derive(Debug, Clone, Copy)]
pub struct StoreOptions {
    /// Seconds a deposited pairing payload remains fetchable before it
    /// reads as expired (and becomes eligible for [`BlobStore::gc_expired_pairings`]).
    pub pairing_ttl_secs: u64,
    /// Maximum simultaneously-pending (non-expired) deposits per bucket;
    /// see [`BlobStore::pair_deposit`]'s docs for exactly what counts
    /// against this cap.
    pub max_pending_per_bucket: u32,
    /// Maximum number of distinct `item_id`s (records) a single bucket may
    /// hold. Enforced only against brand-new items — see
    /// [`BlobStore::put_record_checked`]'s docs.
    pub max_records_per_bucket: u32,
    /// Maximum simultaneously-live (non-expired) pairbox slots GLOBALLY
    /// (R6, spec §6.5). Bounds disk abuse of the unauthenticated
    /// token-keyed mailbox; the ceremony needs at most 4 slots per token.
    pub pairbox_max_slots: u32,
    /// Maximum total ciphertext (`ct`) bytes a single bucket may hold,
    /// summed across every record in it. Enforced on every write that would
    /// actually store (insert or in-place update) — see
    /// [`BlobStore::put_record_checked`]'s docs.
    pub max_bucket_ct_bytes: u64,
    /// Seconds a queued relay delta remains fetchable before it reads as
    /// expired (and becomes eligible for [`BlobStore::gc_expired_queue`]).
    /// Much longer-lived than pairing deposits by default (7 days vs 10
    /// minutes): a recipient device can be offline for a while and must
    /// still be able to catch up on its ratchet delta stream — see this
    /// module's top-level doc comment / the E2 task brief's "the queue can
    /// never block convergence" constraint.
    pub queue_ttl_secs: u64,
    /// Maximum simultaneously-queued (non-expired) deltas per
    /// `(cap, recipient_pub)`; see [`BlobStore::queue_deposit`]'s docs for
    /// exactly what counts against this cap.
    pub max_queue_per_recipient: u32,
}

impl Default for StoreOptions {
    /// Matches `rvault_server::config::PairingConfig`'s defaults (10
    /// minutes, 32 pending deposits per bucket),
    /// `rvault_server::config::LimitsConfig`'s defaults (100,000 records,
    /// 256 MiB total ciphertext per bucket), and
    /// `rvault_server::config::QueueConfig`'s defaults (7 days, 256 queued
    /// deltas per recipient).
    fn default() -> Self {
        StoreOptions {
            pairing_ttl_secs: 600,
            max_pending_per_bucket: 32,
            max_records_per_bucket: 100_000,
            max_bucket_ct_bytes: 268_435_456,
            queue_ttl_secs: 604_800,
            max_queue_per_recipient: 256,
            pairbox_max_slots: 4096,
        }
    }
}

/// SQLite-backed [`BlobStore`].
///
/// The `rusqlite::Connection` is held behind a [`Mutex`] purely for
/// `Sync`: `Connection` is `!Sync`, and this store is shared across
/// request-handling threads/tasks in the server binary (Task 3). SQLite
/// itself serializes writers on a single file regardless, so this is not a
/// throughput bottleneck concern here — it is what makes `&self` safe to
/// call from multiple threads at once.
pub struct SqliteStore {
    conn: Mutex<Connection>,
    opts: StoreOptions,
}

impl SqliteStore {
    /// Opens (creating if absent) a SQLite database at `path` and ensures
    /// the schema exists, using [`StoreOptions::default`] (600s pairing
    /// TTL, 32 max pending deposits per bucket). Delegates to
    /// [`SqliteStore::open_with_options`] so existing callers/tests are
    /// unaffected by the TTL/cap feature.
    /// Test-only: run a closure against the shared connection (the field
    /// itself is private so only store internals and explicit helpers like
    /// this one can touch it).
    #[cfg(test)]
    pub(crate) fn with_conn<R>(&self, f: impl FnOnce(&rusqlite::Connection) -> R) -> R {
        let conn = self.conn.lock().unwrap();
        f(&conn)
    }

    pub fn open(path: &Path) -> Result<Self, ServerError> {
        Self::open_with_options(path, StoreOptions::default())
    }

    /// Opens (creating if absent) a SQLite database at `path`, ensures the
    /// schema exists (running the idempotent `pairing.created_at` migration
    /// if needed — see [`SqliteStore::init_schema`]), and configures the
    /// pairing-deposit TTL and per-bucket cap from `opts`.
    pub fn open_with_options(path: &Path, opts: StoreOptions) -> Result<Self, ServerError> {
        let conn = Connection::open(path)?;
        Self::init_schema(&conn)?;
        Ok(SqliteStore {
            conn: Mutex::new(conn),
            opts,
        })
    }

    fn init_schema(conn: &Connection) -> Result<(), ServerError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS buckets (
                cap TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                next_seq INTEGER NOT NULL DEFAULT 1,
                device_op_counter INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS devices (
                cap TEXT NOT NULL,
                device_pub BLOB NOT NULL,
                authorized_by BLOB NOT NULL,
                auth_sig BLOB NOT NULL,
                op_counter INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (cap, device_pub)
            );
            CREATE TABLE IF NOT EXISTS records (
                cap TEXT NOT NULL,
                item_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                item_type_tag INTEGER NOT NULL,
                seal_format INTEGER NOT NULL,
                key_id BLOB NOT NULL DEFAULT X'00000000000000000000000000000000',
                nonce BLOB NOT NULL,
                ct BLOB NOT NULL,
                updated_at INTEGER NOT NULL,
                device_pub BLOB NOT NULL,
                sig BLOB NOT NULL,
                seq INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (cap, item_id)
            );
            CREATE TABLE IF NOT EXISTS pairing (
                cap TEXT NOT NULL,
                recipient_pub BLOB NOT NULL,
                nonce BLOB NOT NULL,
                ct BLOB NOT NULL,
                depositor_pub BLOB NOT NULL,
                sig BLOB NOT NULL,
                PRIMARY KEY (cap, recipient_pub)
            );
            CREATE TABLE IF NOT EXISTS epochs (
                cap TEXT NOT NULL,
                epoch_id INTEGER NOT NULL,
                blob BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (cap, epoch_id)
            );
            CREATE TABLE IF NOT EXISTS epoch_heads (
                cap TEXT PRIMARY KEY,
                head_epoch_id INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pairbox (
                slot_hash TEXT NOT NULL,
                slot TEXT NOT NULL,
                writer_pub BLOB NOT NULL,
                body BLOB NOT NULL,
                sig BLOB NOT NULL,
                bucket TEXT,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (slot_hash, slot)
            );
            -- R6 (Thomas's review): a deleted slot tombstones its whole
            -- ceremony hash — no slot under a burned hash accepts a write
            -- again until the TTL sweeps the tombstone. This is what makes
            -- a burn stick: the one-guess property the word SAS relies on.
            CREATE TABLE IF NOT EXISTS pairbox_burned (
                slot_hash TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS queue (
                cap TEXT NOT NULL,
                recipient_pub BLOB NOT NULL,
                seq INTEGER NOT NULL,
                ct BLOB NOT NULL,
                sender_pub BLOB NOT NULL,
                sig BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (cap, recipient_pub, seq)
            );
            CREATE INDEX IF NOT EXISTS idx_queue_created_at ON queue(created_at);",
        )?;
        // Idempotent migration: deployed databases may already have the
        // `pairing` table from before this column existed. `PRAGMA
        // table_info` lists every column of the table named in the
        // pragma call (column 1 of each row is the column name); if
        // `created_at` isn't among them, add it. Pre-existing rows get the
        // column's `DEFAULT 0`, i.e. they read as already-expired (ancient)
        // and are removed by the first GC sweep — acceptable, since a
        // pending pre-upgrade deposit was at most `pairing_ttl_secs`
        // useful anyway.
        let has_created_at = conn
            .prepare("PRAGMA table_info(pairing)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|name| name == "created_at");
        if !has_created_at {
            conn.execute(
                "ALTER TABLE pairing ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        // Idempotent migration (same shape as the `pairing.created_at` one
        // above): a server database created before key rotation existed has a
        // `records` table with no `key_id` column. `key_id` is non-secret
        // metadata — it names WHICH vault key sealed the (still-opaque) `ct`,
        // exactly like `seal_format` names the AAD scheme — so persisting it
        // keeps the server blind (no `rvault-core` dependency) while letting a
        // rotated, non-EPOCH0 record round-trip byte-for-byte, so its
        // signature (which binds `key_id` via `record_signing_bytes`) still
        // re-verifies after the round-trip. Pre-existing rows default to the
        // sixteen-zero-byte epoch-0 sentinel (`rvault_proto::EPOCH0_KEY_ID`),
        // which is exactly the id every pre-rotation record already carries.
        let has_key_id = conn
            .prepare("PRAGMA table_info(records)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|name| name == "key_id");
        if !has_key_id {
            conn.execute(
                "ALTER TABLE records ADD COLUMN key_id BLOB NOT NULL DEFAULT X'00000000000000000000000000000000'",
                [],
            )?;
        }
        // Both the GC sweep (`DELETE ... WHERE created_at <= cutoff`) and
        // the per-deposit pending-count for the cap (`COUNT(*) ... WHERE
        // created_at > cutoff`) filter on this column; index it so both
        // stay cheap under the global store Mutex as buckets accumulate.
        // `IF NOT EXISTS` makes this idempotent and safe to run every
        // `open` regardless of whether `created_at` pre-existed or was
        // just added above.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pairing_created_at ON pairing(created_at)",
            [],
        )?;
        Ok(())
    }
}

impl BlobStore for SqliteStore {
    fn create_bucket(
        &self,
        first_device: [u8; 32],
        self_sig: &[u8],
    ) -> Result<Capability, ServerError> {
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        let cap = BASE32_NOPAD.encode(&buf);

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO buckets (cap, created_at) VALUES (?1, ?2)",
            params![cap, now_unix()],
        )?;
        // The founding device's entry is self-attested over
        // `bucket_create_bytes`, not `authorize_device_bytes` — it has no
        // meaningful `op_counter` of its own (there is no "authorizing"
        // device to have signed a counter-bound attestation), so it's
        // stored as `0`. This is fine: the founder is never re-verified via
        // the authorize-device chain (clients pin it directly as their
        // local trust anchor), and `0` is also strictly less than every
        // real `op_counter` (which starts at 1), so it can never be
        // confused with a later, real device-mutation counter value.
        conn.execute(
            "INSERT INTO devices (cap, device_pub, authorized_by, auth_sig, op_counter)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![cap, first_device.to_vec(), first_device.to_vec(), self_sig],
        )?;
        Ok(Capability(cap))
    }

    fn list_records(&self, cap: &Capability, since_seq: u64) -> Result<Vec<Record>, ServerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT item_id, item_type_tag, version, seal_format, nonce, ct, updated_at, device_pub, sig, seq, key_id
             FROM records WHERE cap = ?1 AND seq > ?2 ORDER BY seq",
        )?;
        // Saturating, not wrapping: `since_seq as i64` would wrap negative
        // for `since_seq > i64::MAX`, making `seq > <negative>` match every
        // row instead of none. Clamping to `i64::MAX` keeps the intended
        // "nothing is newer than this" semantics for that (unrealistic but
        // client-controllable) input.
        let since_i64 = since_seq.min(i64::MAX as u64) as i64;
        let rows = stmt.query_map(params![cap.0, since_i64], row_to_record)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn put_record(&self, cap: &Capability, rec: &Record) -> Result<(), ServerError> {
        let mut conn = self.conn.lock().unwrap();
        // See `put_record_checked`'s docs: the seq counter read+increment
        // and the upsert must happen in the same transaction so a fresh
        // `seq` is never handed out twice for this bucket.
        let tx = conn.transaction()?;
        let seq = next_seq_for_bucket(&tx, cap)?;
        let mut rec = rec.clone();
        rec.seq = seq;
        upsert_record(&tx, cap, &rec)?;
        tx.commit()?;
        Ok(())
    }

    fn put_record_checked(&self, cap: &Capability, rec: &Record) -> Result<bool, ServerError> {
        let mut conn = self.conn.lock().unwrap();
        // A single Mutex-held SQL transaction covers the version read, the
        // seq counter read+increment, and the conditional write, so no
        // other request can observe or mutate this bucket's (cap, item_id)
        // row or its `next_seq` counter in between (SqliteStore serializes
        // all access through this Mutex, and the transaction additionally
        // guarantees the whole sequence is all-or-nothing on error).
        let tx = conn.transaction()?;
        // E4: authorization is checked INSIDE the write's transaction —
        // an epoch removing the writer can commit between an outer check
        // and this write, and only the in-transaction check is race-free
        // (Thomas's rule 4). The app layer's pre-check is a fast path.
        if !crate::epoch::is_authorized_tx(&tx, &cap.0, &rec.device_pub)? {
            return Err(ServerError::Forbidden);
        }
        // E5 cutover: post-genesis the epoch log is the ONLY device-state
        // mechanism — a tombstone record (0xFF) is refused outright (the
        // client revoked-path 409s before ever writing one, so this is a
        // defense against a custom/old client). A pre-genesis legacy
        // bucket still accepts them: its tombstones anchor the genesis.
        if rec.item_type_tag == rvault_proto::TOMBSTONE_ITEM_TYPE_TAG
            && crate::epoch::has_epoch_head_tx(&tx, &cap.0)?
        {
            return Err(ServerError::Forbidden);
        }
        let existing: Option<i64> = tx
            .query_row(
                "SELECT version FROM records WHERE cap = ?1 AND item_id = ?2",
                params![cap.0, rec.item_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing_version) = existing {
            if rec.version as i64 <= existing_version {
                // Stale/replayed write: rejected without ever touching
                // `next_seq`, so a flood of rejected writes cannot burn
                // through the bucket's sequence space.
                return Ok(false);
            }
        }
        // Disk-DoS bound: enforce the per-bucket record-count and
        // total-ciphertext-byte caps on this write. Both queries filter on
        // `WHERE cap = ?1`, which the `(cap, item_id)` primary key already
        // indexes as a leading-column prefix, so `COUNT`/`SUM` stay cheap
        // without a dedicated index (unlike the `pairing` table, whose
        // `created_at` filter needed one).
        //
        // This runs AFTER the stale-version check above (a rejected stale
        // write stores nothing and must never be blocked by these caps) and
        // BEFORE the upsert below, all within the same Mutex-held
        // transaction as the rest of this method — so it's TOCTOU-safe the
        // same way the pairing-deposit cap is.
        if existing.is_none() {
            // Only a brand-new item_id can grow the bucket's record count;
            // an in-place update of an existing item never does.
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM records WHERE cap = ?1",
                params![cap.0],
                |r| r.get(0),
            )?;
            if count as u64 >= self.opts.max_records_per_bucket as u64 {
                return Err(ServerError::BucketStorageFull);
            }
        }
        let existing_ct_len: i64 = tx
            .query_row(
                "SELECT length(ct) FROM records WHERE cap = ?1 AND item_id = ?2",
                params![cap.0, rec.item_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let total_ct_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(length(ct)), 0) FROM records WHERE cap = ?1",
            params![cap.0],
            |r| r.get(0),
        )?;
        // Prospective total after this write: subtract this item's current
        // ct length (it's about to be replaced, if it exists) and add the
        // new ct's length. An update that shrinks or holds steady can never
        // trip this even at a full bucket; only genuine growth can.
        let prospective_total = (total_ct_bytes - existing_ct_len) + rec.ct.len() as i64;
        if prospective_total < 0 || prospective_total as u64 > self.opts.max_bucket_ct_bytes {
            return Err(ServerError::BucketStorageFull);
        }
        let seq = next_seq_for_bucket(&tx, cap)?;
        let mut rec = rec.clone();
        rec.seq = seq;
        upsert_record(&tx, cap, &rec)?;
        tx.commit()?;
        Ok(true)
    }

    fn max_version(&self, cap: &Capability) -> Result<u64, ServerError> {
        let conn = self.conn.lock().unwrap();
        let max: Option<i64> = conn.query_row(
            "SELECT MAX(version) FROM records WHERE cap = ?1",
            params![cap.0],
            |r| r.get(0),
        )?;
        Ok(max.unwrap_or(0) as u64)
    }

    fn list_devices(&self, cap: &Capability) -> Result<Vec<DeviceEntry>, ServerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_pub, authorized_by, auth_sig, op_counter FROM devices
             WHERE cap = ?1 ORDER BY device_pub",
        )?;
        let rows = stmt.query_map(params![cap.0], row_to_device)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn add_device(&self, cap: &Capability, entry: &DeviceEntry) -> Result<(), ServerError> {
        let conn = self.conn.lock().unwrap();
        upsert_device(&conn, cap, entry)?;
        Ok(())
    }

    fn remove_device(&self, cap: &Capability, device_pub: &[u8; 32]) -> Result<(), ServerError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM devices WHERE cap = ?1 AND device_pub = ?2",
            params![cap.0, device_pub.to_vec()],
        )?;
        Ok(())
    }

    fn device_op_counter(&self, cap: &Capability) -> Result<u64, ServerError> {
        let conn = self.conn.lock().unwrap();
        read_device_op_counter(&conn, cap)
    }

    fn add_device_checked(
        &self,
        cap: &Capability,
        entry: &DeviceEntry,
    ) -> Result<bool, ServerError> {
        let mut conn = self.conn.lock().unwrap();
        // Single Mutex-held transaction covers the counter read, the
        // freshness check, the device upsert, and the counter bump — no
        // other request can observe or mutate this bucket's device state or
        // `device_op_counter` in between (mirrors `put_record_checked`'s
        // concurrency argument).
        let tx = conn.transaction()?;
        let current = read_device_op_counter(&tx, cap)?;
        // Strict successor, not merely `>` — see this method's doc comment
        // for why a bare `>` check would let a single device permanently
        // exhaust the counter space (`op_counter = u64::MAX`) and brick
        // every future device mutation, including its own revocation.
        // `checked_add` guards the (practically unreachable, since it only
        // advances one step per accepted mutation) case where `current` is
        // already `u64::MAX`: there, no successor exists, so every further
        // mutation is correctly rejected rather than panicking on overflow.
        if Some(entry.op_counter) != current.checked_add(1) {
            // Stale, replayed, or skipped-ahead attestation: rejected
            // without ever touching the stored device row or the counter.
            return Ok(false);
        }
        upsert_device(&tx, cap, entry)?;
        bump_device_op_counter(&tx, cap, entry.op_counter)?;
        tx.commit()?;
        Ok(true)
    }

    fn remove_device_checked(
        &self,
        cap: &Capability,
        device_pub: &[u8; 32],
        op_counter: u64,
    ) -> Result<bool, ServerError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let current = read_device_op_counter(&tx, cap)?;
        if Some(op_counter) != current.checked_add(1) {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM devices WHERE cap = ?1 AND device_pub = ?2",
            params![cap.0, device_pub.to_vec()],
        )?;
        bump_device_op_counter(&tx, cap, op_counter)?;
        tx.commit()?;
        Ok(true)
    }

    fn is_authorized(&self, cap: &Capability, device_pub: &[u8; 32]) -> Result<bool, ServerError> {
        let conn = self.conn.lock().unwrap();
        crate::epoch::is_authorized_tx(&conn, &cap.0, device_pub)
    }

    fn epoch_head(&self, cap: &Capability) -> Result<Option<(u64, Vec<u8>)>, ServerError> {
        let conn = self.conn.lock().unwrap();
        crate::epoch::epoch_head_tx(&conn, &cap.0)
    }

    fn epochs_after(
        &self,
        cap: &Capability,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, ServerError> {
        let conn = self.conn.lock().unwrap();
        crate::epoch::epochs_after_tx(&conn, &cap.0, after, limit)
    }

    fn put_epoch_checked(
        &self,
        cap: &Capability,
        epoch: &rvault_proto::DeviceEpoch,
    ) -> Result<crate::epoch::PutEpochOutcome, ServerError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let outcome = crate::epoch::put_epoch_tx(&tx, &cap.0, epoch)?;
        tx.commit()?;
        Ok(outcome)
    }

    fn pairbox_put(
        &self,
        slot_hash: &str,
        slot: &str,
        writer_pub: &[u8; 32],
        body: &[u8],
        sig: &[u8],
        bucket: Option<&str>,
    ) -> Result<PairboxPut, ServerError> {
        let stored_hash = stored_slot_hash(slot_hash)?;
        let mut conn = self.conn.lock().unwrap();
        // One transaction: expire-this-slot cleanup, the burn check, the
        // existence check, the cap check, and the insert must be atomic,
        // or two concurrent first-writers could both see the slot empty.
        let tx = conn.transaction()?;
        let now = now_unix();
        let cutoff = now - self.opts.pairing_ttl_secs as i64;
        tx.execute(
            "DELETE FROM pairbox WHERE slot_hash = ?1 AND slot = ?2 AND created_at <= ?3",
            params![stored_hash, slot, cutoff],
        )?;
        // R6: a burned ceremony hash refuses every write until the TTL
        // sweeps the tombstone — the burn must stick (Thomas's review).
        let burned: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pairbox_burned WHERE slot_hash = ?1 AND created_at > ?2)",
            params![stored_hash, cutoff],
            |r| r.get(0),
        )?;
        if burned {
            return Ok(PairboxPut::Burned);
        }
        let existing: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT writer_pub, body, sig FROM pairbox WHERE slot_hash = ?1 AND slot = ?2",
                params![stored_hash, slot],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((w, b, sg)) = existing {
            let outcome = if w == writer_pub && b == body && sg == sig {
                PairboxPut::Idempotent
            } else {
                PairboxPut::Conflict
            };
            return Ok(outcome);
        }
        let live: i64 = tx.query_row(
            "SELECT COUNT(*) FROM pairbox WHERE created_at > ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        if live >= self.opts.pairbox_max_slots as i64 {
            return Err(ServerError::PairingBucketFull);
        }
        tx.execute(
            "INSERT INTO pairbox (slot_hash, slot, writer_pub, body, sig, bucket, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                stored_hash,
                slot,
                writer_pub.to_vec(),
                body,
                sig,
                bucket,
                now
            ],
        )?;
        tx.commit()?;
        Ok(PairboxPut::Created)
    }

    fn pairbox_get(&self, slot_hash: &str, slot: &str) -> Result<Option<PairboxSlot>, ServerError> {
        let stored_hash = stored_slot_hash(slot_hash)?;
        let conn = self.conn.lock().unwrap();
        let cutoff = now_unix() - self.opts.pairing_ttl_secs as i64;
        let row = conn
            .query_row(
                "SELECT writer_pub, body, sig, bucket FROM pairbox
                 WHERE slot_hash = ?1 AND slot = ?2 AND created_at > ?3",
                params![stored_hash, slot, cutoff],
                |r| {
                    let w: Vec<u8> = r.get(0)?;
                    let writer_pub: [u8; 32] = w.try_into().map_err(|_| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Blob,
                            "writer_pub wrong length".into(),
                        )
                    })?;
                    Ok(PairboxSlot {
                        writer_pub,
                        body: r.get(1)?,
                        sig: r.get(2)?,
                        bucket: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    fn pairbox_delete(
        &self,
        slot_hash: &str,
        slot: &str,
        writer_pub: &[u8; 32],
    ) -> Result<bool, ServerError> {
        let stored_hash = stored_slot_hash(slot_hash)?;
        let mut conn = self.conn.lock().unwrap();
        // One transaction: the delete AND the tombstone. R6 (Thomas,
        // review): ANY delete burns the whole ceremony hash — a slot's
        // writer deleting it means this ceremony is over (cleanup after a
        // successful pairing included; tokens are single-use, so the
        // tombstone costs nothing) — and a burn must not free the slot
        // for a retry.
        let tx = conn.transaction()?;
        let n = tx.execute(
            "DELETE FROM pairbox WHERE slot_hash = ?1 AND slot = ?2 AND writer_pub = ?3",
            params![stored_hash, slot, writer_pub.to_vec()],
        )?;
        if n > 0 {
            tx.execute(
                "INSERT OR IGNORE INTO pairbox_burned (slot_hash, created_at) VALUES (?1, ?2)",
                params![stored_hash, now_unix()],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    fn gc_expired_pairings(&self) -> Result<usize, ServerError> {
        let conn = self.conn.lock().unwrap();
        let cutoff = now_unix() - self.opts.pairing_ttl_secs as i64;
        let deleted = conn.execute(
            "DELETE FROM pairing WHERE created_at <= ?1",
            params![cutoff],
        )?;
        // R6: pairbox slots (and their burn tombstones) share the pairing
        // TTL (same ceremony lifetime).
        let deleted_pairbox = conn.execute(
            "DELETE FROM pairbox WHERE created_at <= ?1",
            params![cutoff],
        )?;
        conn.execute(
            "DELETE FROM pairbox_burned WHERE created_at <= ?1",
            params![cutoff],
        )?;
        Ok(deleted + deleted_pairbox)
    }

    fn queue_deposit(&self, cap: &Capability, delta: &QueueDelta) -> Result<u64, ServerError> {
        let mut conn = self.conn.lock().unwrap();
        // Single transaction: the per-recipient cap check, the seq
        // assignment, and the insert must all happen atomically, or two
        // concurrent deposits to the same (cap, recipient_pub) could both
        // observe room under the cap (or the same next seq) and both
        // insert, overshooting the cap or colliding on the primary key.
        let tx = conn.transaction()?;
        // E4: sender authorization inside the transaction (see
        // put_record_checked — the outer check is only a fast path).
        if !crate::epoch::is_authorized_tx(&tx, &cap.0, &delta.sender_pub)? {
            return Err(ServerError::Forbidden);
        }
        let now = now_unix();
        let cutoff = now - self.opts.queue_ttl_secs as i64;
        let recipient_vec = delta.recipient_pub.to_vec();

        let pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM queue WHERE cap = ?1 AND recipient_pub = ?2 AND created_at > ?3",
            params![cap.0, recipient_vec, cutoff],
            |r| r.get(0),
        )?;
        if pending >= self.opts.max_queue_per_recipient as i64 {
            return Err(ServerError::QueueFull);
        }

        let next_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM queue WHERE cap = ?1 AND recipient_pub = ?2",
            params![cap.0, recipient_vec],
            |r| r.get(0),
        )?;
        let seq = next_seq + 1;

        tx.execute(
            "INSERT INTO queue (cap, recipient_pub, seq, ct, sender_pub, sig, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                cap.0,
                recipient_vec,
                seq,
                delta.ct,
                delta.sender_pub.to_vec(),
                delta.sig,
                now,
            ],
        )?;
        tx.commit()?;
        Ok(seq as u64)
    }

    fn list_queue(
        &self,
        cap: &Capability,
        recipient_pub: &[u8; 32],
        since_seq: u64,
    ) -> Result<Vec<QueueDelta>, ServerError> {
        let conn = self.conn.lock().unwrap();
        let cutoff = now_unix() - self.opts.queue_ttl_secs as i64;
        // Saturating, not wrapping: see `list_records`'s identical fix for
        // why `since_seq as i64` alone is unsafe for `since_seq > i64::MAX`.
        let since_i64 = since_seq.min(i64::MAX as u64) as i64;
        let mut stmt = conn.prepare(
            "SELECT ct, sender_pub, sig, seq FROM queue
             WHERE cap = ?1 AND recipient_pub = ?2 AND seq > ?3 AND created_at > ?4
             ORDER BY seq",
        )?;
        let rows = stmt.query_map(
            params![cap.0, recipient_pub.to_vec(), since_i64, cutoff],
            |r| row_to_queue_delta(*recipient_pub, r),
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn gc_expired_queue(&self) -> Result<usize, ServerError> {
        let conn = self.conn.lock().unwrap();
        let cutoff = now_unix() - self.opts.queue_ttl_secs as i64;
        let deleted = conn.execute("DELETE FROM queue WHERE created_at <= ?1", params![cutoff])?;
        Ok(deleted)
    }
}

/// Atomically reads `cap`'s per-bucket sequence counter (`buckets.next_seq`)
/// and increments it, returning the value assigned to the write in
/// progress. Callers MUST invoke this within the same transaction as the
/// record upsert it's allocating a `seq` for ([`BlobStore::put_record`] /
/// [`BlobStore::put_record_checked`]) — splitting the read and the
/// increment across separate lock acquisitions would let two concurrent
/// writers observe the same counter value and be handed duplicate `seq`s.
///
/// Takes `&Connection` (rather than `&Transaction`) so it works
/// identically whether called directly or via a `Transaction`'s `Deref`;
/// the caller is responsible for actually wrapping this in a transaction.
fn next_seq_for_bucket(conn: &Connection, cap: &Capability) -> rusqlite::Result<u64> {
    let seq: i64 = conn.query_row(
        "SELECT next_seq FROM buckets WHERE cap = ?1",
        params![cap.0],
        |r| r.get(0),
    )?;
    conn.execute(
        "UPDATE buckets SET next_seq = next_seq + 1 WHERE cap = ?1",
        params![cap.0],
    )?;
    Ok(seq as u64)
}

/// Shared upsert used by both [`BlobStore::put_record`] and
/// [`BlobStore::put_record_checked`]: inserts `rec`, or updates the
/// existing `(cap, item_id)` row in place, but only if `rec.version` is
/// strictly greater than the row's current version (never downgrades).
/// `rec.seq` is stored as-is — callers are expected to have already
/// assigned it via [`next_seq_for_bucket`] within the same transaction.
fn upsert_record(conn: &Connection, cap: &Capability, rec: &Record) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO records
            (cap, item_id, version, item_type_tag, seal_format, key_id, nonce, ct, updated_at, device_pub, sig, seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(cap, item_id) DO UPDATE SET
            version = excluded.version,
            item_type_tag = excluded.item_type_tag,
            seal_format = excluded.seal_format,
            key_id = excluded.key_id,
            nonce = excluded.nonce,
            ct = excluded.ct,
            updated_at = excluded.updated_at,
            device_pub = excluded.device_pub,
            sig = excluded.sig,
            seq = excluded.seq
         WHERE excluded.version > records.version",
        params![
            cap.0,
            rec.item_id,
            rec.version as i64,
            rec.item_type_tag,
            rec.seal_format,
            rec.key_id.to_vec(),
            rec.nonce.to_vec(),
            rec.ct,
            rec.updated_at,
            rec.device_pub.to_vec(),
            rec.sig,
            rec.seq as i64,
        ],
    )?;
    Ok(())
}

/// Reads `cap`'s current device-mutation freshness counter
/// (`buckets.device_op_counter`), or `0` if the bucket row doesn't exist
/// (e.g. an unknown capability — mirrors `max_version`'s "unknown cap reads
/// as zero" behavior rather than erroring, so read paths stay a non-oracle
/// for bucket existence).
fn read_device_op_counter(conn: &Connection, cap: &Capability) -> Result<u64, ServerError> {
    let counter: Option<i64> = conn
        .query_row(
            "SELECT device_op_counter FROM buckets WHERE cap = ?1",
            params![cap.0],
            |r| r.get(0),
        )
        .optional()?;
    Ok(counter.unwrap_or(0) as u64)
}

/// Sets `cap`'s device-mutation counter to `op_counter`. Callers
/// ([`SqliteStore::add_device_checked`], [`SqliteStore::remove_device_checked`])
/// must have already verified `op_counter` is strictly greater than the
/// current value (via [`read_device_op_counter`]) within the same
/// transaction — this function itself performs no check, it just writes.
fn bump_device_op_counter(
    conn: &Connection,
    cap: &Capability,
    op_counter: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE buckets SET device_op_counter = ?2 WHERE cap = ?1",
        params![cap.0, op_counter as i64],
    )?;
    Ok(())
}

/// Shared upsert used by [`BlobStore::add_device`] and
/// [`BlobStore::add_device_checked`]: inserts `entry`, or updates the
/// existing `(cap, device_pub)` row's `authorized_by`/`auth_sig`/`op_counter`
/// in place.
fn upsert_device(conn: &Connection, cap: &Capability, entry: &DeviceEntry) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO devices (cap, device_pub, authorized_by, auth_sig, op_counter)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(cap, device_pub) DO UPDATE SET
            authorized_by = excluded.authorized_by,
            auth_sig = excluded.auth_sig,
            op_counter = excluded.op_counter",
        params![
            cap.0,
            entry.device_pub.to_vec(),
            entry.authorized_by.to_vec(),
            entry.auth_sig,
            entry.op_counter as i64,
        ],
    )?;
    Ok(())
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Reconstructs a fixed-size `[u8; N]` from a `BLOB` column, returning a
/// `rusqlite::Error` (never panicking) if the stored blob is the wrong
/// length. Mirrors the nonce-length guard in `rvault_core::store`.
fn blob_to_array<const N: usize>(col: usize, v: Vec<u8>) -> rusqlite::Result<[u8; N]> {
    let len = v.len();
    v.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            col,
            rusqlite::types::Type::Blob,
            format!("expected {N} bytes, got {len}").into(),
        )
    })
}

pub(crate) fn row_to_record(r: &rusqlite::Row) -> rusqlite::Result<Record> {
    let nonce_vec: Vec<u8> = r.get(4)?;
    let nonce = blob_to_array::<12>(4, nonce_vec)?;
    let device_pub_vec: Vec<u8> = r.get(7)?;
    let device_pub = blob_to_array::<32>(7, device_pub_vec)?;
    // Non-secret metadata naming which vault key sealed `ct` (see the
    // `records.key_id` migration in `init_schema`). Checked conversion — a
    // malformed blob surfaces as an Err, never a panic, same guard as `nonce`
    // / `device_pub` above. Pre-rotation rows carry the sixteen-zero-byte
    // epoch-0 sentinel (the column DEFAULT), so this stays fully backward
    // compatible.
    let key_id_vec: Vec<u8> = r.get(10)?;
    let key_id = blob_to_array::<16>(10, key_id_vec)?;
    Ok(Record {
        item_id: r.get(0)?,
        item_type_tag: r.get(1)?,
        version: r.get::<_, i64>(2)? as u64,
        seal_format: r.get(3)?,
        key_id,
        nonce,
        ct: r.get(5)?,
        updated_at: r.get(6)?,
        device_pub,
        sig: r.get(8)?,
        seq: r.get::<_, i64>(9)? as u64,
    })
}

/// Builds a [`QueueDelta`] from a `SELECT ct, sender_pub, sig, seq FROM
/// queue ...` row; `recipient_pub` is passed in separately since it's
/// already known to the caller (the query's own `WHERE` predicate) rather
/// than re-selected as a column — mirrors [`row_to_pairing_payload`].
fn row_to_queue_delta(recipient_pub: [u8; 32], r: &rusqlite::Row) -> rusqlite::Result<QueueDelta> {
    let sender_pub_vec: Vec<u8> = r.get(1)?;
    let sender_pub = blob_to_array::<32>(1, sender_pub_vec)?;
    Ok(QueueDelta {
        recipient_pub,
        sender_pub,
        ct: r.get(0)?,
        sig: r.get(2)?,
        seq: r.get::<_, i64>(3)? as u64,
    })
}

fn row_to_device(r: &rusqlite::Row) -> rusqlite::Result<DeviceEntry> {
    let device_pub_vec: Vec<u8> = r.get(0)?;
    let device_pub = blob_to_array::<32>(0, device_pub_vec)?;
    let authorized_by_vec: Vec<u8> = r.get(1)?;
    let authorized_by = blob_to_array::<32>(1, authorized_by_vec)?;
    Ok(DeviceEntry {
        device_pub,
        authorized_by,
        auth_sig: r.get(2)?,
        op_counter: r.get::<_, i64>(3)? as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_store() -> (tempfile::TempDir, SqliteStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("server.db")).unwrap();
        (dir, store)
    }

    fn open_store_with_options(opts: StoreOptions) -> (tempfile::TempDir, SqliteStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open_with_options(&dir.path().join("server.db"), opts).unwrap();
        (dir, store)
    }

    /// Creates a fresh bucket for pairing tests, returning the capability
    /// and the founding device's pubkey (unused by most pairing tests, but
    /// kept so callers don't need to invent a throwaway device key).

    /// Test-only backdoor: directly rewrites a deposited pairing row's
    /// `created_at` to simulate age, without waiting real time out. Goes
    /// straight at the connection the same way the existing malformed-blob
    /// tests below do.

    /// E4: the store authorizes every write INSIDE its transaction
    /// (against the devices table pre-genesis, or the latest epoch's
    /// materialized set post-genesis). Tests exercising fixture
    /// records/payloads register the fixture device pubs directly —
    /// they are not testing device authorization.
    fn register_fixture_devices(store: &SqliteStore, cap: &Capability) {
        let conn = store.conn.lock().unwrap();
        for pk in [[9u8; 32], [5u8; 32], [4u8; 32]] {
            conn.execute(
                "INSERT OR IGNORE INTO devices (cap, device_pub, authorized_by, auth_sig, op_counter)
                 VALUES (?1, ?2, ?2, ?3, 1)",
                rusqlite::params![cap.0, &pk[..], &[0u8; 64][..]],
            )
            .unwrap();
        }
    }

    fn sample_record(item_id: &str, version: u64) -> Record {
        Record {
            item_id: item_id.to_string(),
            item_type_tag: 1,
            version,
            seal_format: 2,
            key_id: [0u8; 16],
            nonce: [7u8; 12],
            ct: vec![1, 2, 3, 4, 5, 6],
            updated_at: 1_725_000_000,
            device_pub: [9u8; 32],
            sig: vec![0xAB; 64],
            // Server-authoritative: whatever the caller sets here must be
            // ignored and overwritten by the store on every write.
            seq: 0,
        }
    }

    #[test]
    fn create_bucket_returns_cap_and_authorizes_first_device() {
        let (_dir, store) = open_store();
        let device = [1u8; 32];
        let sig = vec![0x11; 64];

        let cap = store.create_bucket(device, &sig).unwrap();
        assert!(!cap.0.is_empty());

        assert!(store.is_authorized(&cap, &device).unwrap());

        let devices = store.list_devices(&cap).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_pub, device);
        assert_eq!(devices[0].authorized_by, device);
        assert_eq!(devices[0].auth_sig, sig);
    }

    #[test]
    fn create_bucket_generates_distinct_high_entropy_capabilities() {
        let (_dir, store) = open_store();
        let cap_a = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        let cap_b = store.create_bucket([2u8; 32], &[0u8; 64]).unwrap();
        assert_ne!(cap_a.0, cap_b.0);
        // 32 random bytes, base32 (no padding) encoded: ceil(32*8/5) = 52 chars.
        assert_eq!(cap_a.0.len(), 52);
    }

    #[test]
    fn put_record_then_list_records_round_trips_byte_for_byte() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        let rec = sample_record("item-1", 5);

        store.put_record(&cap, &rec).unwrap();
        let listed = store.list_records(&cap, 0).unwrap();

        assert_eq!(listed.len(), 1);
        let got = &listed[0];
        assert_eq!(got.item_id, rec.item_id);
        assert_eq!(got.item_type_tag, rec.item_type_tag);
        assert_eq!(got.version, rec.version);
        assert_eq!(got.seal_format, rec.seal_format);
        assert_eq!(got.nonce, rec.nonce);
        assert_eq!(got.ct, rec.ct);
        assert_eq!(got.updated_at, rec.updated_at);
        assert_eq!(got.device_pub, rec.device_pub);
        assert_eq!(got.sig, rec.sig);
        assert_eq!(
            got.seq, 1,
            "the store must assign the first record in a bucket seq=1"
        );
    }

    /// F2a: a rotated record carries a NON-epoch-0 `key_id`, which is now a
    /// persisted (non-secret) column. It must round-trip through
    /// `put_record` -> `list_records` byte-for-byte AND — crucially, since
    /// F1 bound `key_id` into `record_signing_bytes` — its Ed25519 signature
    /// must still re-verify after the round-trip. Before the `records.key_id`
    /// column existed the server reconstructed `key_id` as EPOCH0, so a
    /// non-EPOCH0 record's signature failed to re-verify (the client signed
    /// over the real id, the server returned zeros). This proves that hole is
    /// closed.
    #[test]
    fn non_epoch0_key_id_record_round_trips_and_signature_reverifies() {
        use ratchet_crypto::{Signer, SigningKey, Verifier};

        let (_dir, store) = open_store();
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let device_pub = signing_key.verifying_key().to_bytes();
        let cap = store.create_bucket(device_pub, &[0u8; 64]).unwrap();

        // A record sealed under a rotated key (non-EPOCH0 id), signed over the
        // real `record_signing_bytes` (which now includes `key_id`).
        let mut rec = sample_record("rotated-item", 5);
        rec.key_id = [7u8; 16];
        rec.device_pub = device_pub;
        rec.sig = signing_key
            .sign(&rvault_proto::record_signing_bytes(&cap.0, &rec))
            .to_vec();

        store.put_record(&cap, &rec).unwrap();
        let listed = store.list_records(&cap, 0).unwrap();
        assert_eq!(listed.len(), 1);
        let got = &listed[0];

        // Byte-for-byte round-trip of every signed field, including key_id.
        assert_eq!(got.key_id, [7u8; 16], "non-EPOCH0 key_id must round-trip");
        assert_eq!(got.item_id, rec.item_id);
        assert_eq!(got.item_type_tag, rec.item_type_tag);
        assert_eq!(got.version, rec.version);
        assert_eq!(got.seal_format, rec.seal_format);
        assert_eq!(got.nonce, rec.nonce);
        assert_eq!(got.ct, rec.ct);
        assert_eq!(got.updated_at, rec.updated_at);
        assert_eq!(got.device_pub, rec.device_pub);
        assert_eq!(got.sig, rec.sig);

        // The signature must re-verify against the stored record's own
        // signing bytes (seq is excluded from those bytes, so the
        // server-assigned seq does not disturb verification).
        let verifying_key = ratchet_crypto::VerifyingKey::from_bytes(&got.device_pub).unwrap();
        let sig = ratchet_crypto::Signature::from_slice(&got.sig).unwrap();
        assert!(
            verifying_key
                .verify(&rvault_proto::record_signing_bytes(&cap.0, got), &sig)
                .is_ok(),
            "signature over record_signing_bytes (incl. key_id) must re-verify after round-trip"
        );

        // Sanity: had the server dropped key_id back to EPOCH0 (the pre-F2a
        // behavior), verification would fail.
        let mut as_epoch0 = got.clone();
        as_epoch0.key_id = rvault_proto::EPOCH0_KEY_ID;
        assert!(
            verifying_key
                .verify(
                    &rvault_proto::record_signing_bytes(&cap.0, &as_epoch0),
                    &sig
                )
                .is_err(),
            "reverting key_id to EPOCH0 must break verification — proving key_id is really bound"
        );
    }

    /// The cursor is `seq` — a single counter shared by every record in the
    /// bucket — NOT `version`, which is per-item and therefore cannot
    /// order distinct items relative to each other. Deliberately inserts
    /// these out of `version` order (a=1, b=3, c=2) to prove `seq` tracks
    /// insertion order regardless of each record's own `version`.
    #[test]
    fn list_records_filters_by_since_seq_cursor_and_orders_by_seq_not_version() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        store.put_record(&cap, &sample_record("a", 1)).unwrap(); // seq 1
        store.put_record(&cap, &sample_record("b", 3)).unwrap(); // seq 2
        store.put_record(&cap, &sample_record("c", 2)).unwrap(); // seq 3

        let all = store.list_records(&cap, 0).unwrap();
        assert_eq!(
            all.iter().map(|r| r.item_id.clone()).collect::<Vec<_>>(),
            vec!["a".to_string(), "b".to_string(), "c".to_string()],
            "order must follow insertion (seq), not each record's own version"
        );
        assert_eq!(all.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![1, 2, 3]);

        let since_1 = store.list_records(&cap, 1).unwrap();
        assert_eq!(
            since_1
                .iter()
                .map(|r| r.item_id.clone())
                .collect::<Vec<_>>(),
            vec!["b".to_string(), "c".to_string()]
        );
    }

    /// The exact C1 bug, reproduced at the store layer: two records for
    /// DIFFERENT items that both happen to have the SAME `version` (e.g.
    /// both are brand-new items, so both start at `version == 1`) must
    /// still get strictly increasing, distinguishable `seq`s — and a
    /// `since=<seq_of_first>` read must return only the second.
    #[test]
    fn put_record_checked_assigns_strictly_increasing_seq_even_for_identical_versions() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);

        assert!(store
            .put_record_checked(&cap, &sample_record("item-1", 1))
            .unwrap());
        assert!(store
            .put_record_checked(&cap, &sample_record("item-2", 1))
            .unwrap());

        let all = store.list_records(&cap, 0).unwrap();
        assert_eq!(all.len(), 2);
        let seq1 = all.iter().find(|r| r.item_id == "item-1").unwrap().seq;
        let seq2 = all.iter().find(|r| r.item_id == "item-2").unwrap().seq;
        assert!(
            seq2 > seq1,
            "seq must strictly increase across records even with identical per-item version"
        );

        let since_first = store.list_records(&cap, seq1).unwrap();
        assert_eq!(
            since_first.len(),
            1,
            "since=<seq_of_first> must return only the second record"
        );
        assert_eq!(since_first[0].item_id, "item-2");
    }

    /// A write `put_record_checked` rejects (stale version) must not
    /// consume a `seq` value — otherwise a flood of replayed/stale writes
    /// could burn through the sequence space and create large gaps.
    #[test]
    fn put_record_checked_does_not_consume_a_seq_on_a_rejected_stale_write() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);

        assert!(store
            .put_record_checked(&cap, &sample_record("item-1", 5))
            .unwrap());
        let seq_after_first = store.list_records(&cap, 0).unwrap()[0].seq;

        // Stale write (version 3 <= 5): rejected.
        assert!(!store
            .put_record_checked(&cap, &sample_record("item-1", 3))
            .unwrap());

        // The next genuinely-accepted write gets seq_after_first + 1, not
        // +2 — proving the rejected write above never advanced the counter.
        assert!(store
            .put_record_checked(&cap, &sample_record("item-2", 1))
            .unwrap());
        let item2_seq = store
            .list_records(&cap, 0)
            .unwrap()
            .into_iter()
            .find(|r| r.item_id == "item-2")
            .unwrap()
            .seq;
        assert_eq!(item2_seq, seq_after_first + 1);
    }

    /// Each bucket's sequence counter is independent: a busy bucket must
    /// not perturb another bucket's `seq` numbering.
    #[test]
    fn seq_counters_are_independent_per_bucket() {
        let (_dir, store) = open_store();
        let cap_a = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap_a);
        let cap_b = store.create_bucket([2u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap_b);

        store
            .put_record_checked(&cap_a, &sample_record("a1", 1))
            .unwrap();
        store
            .put_record_checked(&cap_a, &sample_record("a2", 1))
            .unwrap();
        store
            .put_record_checked(&cap_b, &sample_record("b1", 1))
            .unwrap();

        assert_eq!(store.list_records(&cap_b, 0).unwrap()[0].seq, 1);
        let a_seqs: Vec<u64> = store
            .list_records(&cap_a, 0)
            .unwrap()
            .iter()
            .map(|r| r.seq)
            .collect();
        assert_eq!(a_seqs, vec![1, 2]);
    }

    #[test]
    fn put_record_does_not_downgrade_a_higher_existing_version() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();

        let mut high = sample_record("item-1", 5);
        high.ct = vec![0xFF; 3];
        store.put_record(&cap, &high).unwrap();

        let mut low = sample_record("item-1", 2);
        low.ct = vec![0x00; 3];
        store.put_record(&cap, &low).unwrap();

        assert_eq!(store.max_version(&cap).unwrap(), 5);
        let listed = store.list_records(&cap, 0).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].version, 5);
        assert_eq!(listed[0].ct, vec![0xFF; 3]);
    }

    #[test]
    fn put_record_checked_accepts_new_item_and_higher_version_rejects_stale() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);

        // First write to a brand-new item_id is always accepted.
        assert!(store
            .put_record_checked(&cap, &sample_record("item-1", 5))
            .unwrap());
        assert_eq!(store.max_version(&cap).unwrap(), 5);

        // A strictly higher version is accepted.
        assert!(store
            .put_record_checked(&cap, &sample_record("item-1", 6))
            .unwrap());
        assert_eq!(store.max_version(&cap).unwrap(), 6);

        // An equal or lower version is rejected (false), and does not
        // mutate the stored row.
        assert!(!store
            .put_record_checked(&cap, &sample_record("item-1", 6))
            .unwrap());
        assert!(!store
            .put_record_checked(&cap, &sample_record("item-1", 3))
            .unwrap());
        assert_eq!(store.max_version(&cap).unwrap(), 6);
        assert_eq!(store.list_records(&cap, 0).unwrap().len(), 1);
    }

    #[test]
    fn put_record_upgrades_to_a_higher_version() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();

        store.put_record(&cap, &sample_record("item-1", 2)).unwrap();
        store.put_record(&cap, &sample_record("item-1", 9)).unwrap();

        assert_eq!(store.max_version(&cap).unwrap(), 9);
        assert_eq!(store.list_records(&cap, 0).unwrap().len(), 1);
    }

    #[test]
    fn max_version_is_zero_for_a_bucket_with_no_records() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        assert_eq!(store.max_version(&cap).unwrap(), 0);
    }

    #[test]
    fn add_remove_list_and_is_authorized_devices() {
        let (_dir, store) = open_store();
        let owner = [1u8; 32];
        let cap = store.create_bucket(owner, &[0u8; 64]).unwrap();

        let second = DeviceEntry {
            device_pub: [2u8; 32],
            authorized_by: owner,
            auth_sig: vec![0x22; 64],
            op_counter: 1,
        };
        store.add_device(&cap, &second).unwrap();

        assert!(store.is_authorized(&cap, &owner).unwrap());
        assert!(store.is_authorized(&cap, &[2u8; 32]).unwrap());
        assert!(!store.is_authorized(&cap, &[3u8; 32]).unwrap());
        assert_eq!(store.list_devices(&cap).unwrap().len(), 2);

        store.remove_device(&cap, &owner).unwrap();
        assert!(!store.is_authorized(&cap, &owner).unwrap());
        assert!(store.is_authorized(&cap, &[2u8; 32]).unwrap());
        assert_eq!(store.list_devices(&cap).unwrap().len(), 1);
    }

    #[test]
    fn remove_device_on_unknown_device_is_a_no_op() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        // Removing a device that was never authorized must not error.
        store.remove_device(&cap, &[0xEE; 32]).unwrap();
        assert_eq!(store.list_devices(&cap).unwrap().len(), 1);
    }

    #[test]
    fn device_op_counter_starts_at_zero() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        assert_eq!(store.device_op_counter(&cap).unwrap(), 0);
    }

    #[test]
    fn add_device_checked_accepts_a_fresh_counter_and_bumps_it() {
        let (_dir, store) = open_store();
        let owner = [1u8; 32];
        let cap = store.create_bucket(owner, &[0u8; 64]).unwrap();

        let entry = DeviceEntry {
            device_pub: [2u8; 32],
            authorized_by: owner,
            auth_sig: vec![0x22; 64],
            op_counter: 1,
        };
        assert!(store.add_device_checked(&cap, &entry).unwrap());
        assert_eq!(store.device_op_counter(&cap).unwrap(), 1);
        assert!(store.is_authorized(&cap, &[2u8; 32]).unwrap());
    }

    /// The core anti-replay property: an `add_device` request whose
    /// `op_counter` is not the exact successor of the bucket's current
    /// device-mutation counter is rejected as a no-op — this is what stops
    /// a captured add-device signature from being replayed later (e.g. to
    /// silently re-authorize a device that was since revoked).
    #[test]
    fn add_device_checked_rejects_a_stale_or_replayed_counter() {
        let (_dir, store) = open_store();
        let owner = [1u8; 32];
        let cap = store.create_bucket(owner, &[0u8; 64]).unwrap();

        // First real device mutation on a fresh bucket: current is 0
        // (the founder's baseline), so the expected successor is 1.
        let entry = DeviceEntry {
            device_pub: [2u8; 32],
            authorized_by: owner,
            auth_sig: vec![0x22; 64],
            op_counter: 1,
        };
        assert!(store.add_device_checked(&cap, &entry).unwrap());

        // Replaying the exact same (already-used) counter is rejected.
        let replay = entry.clone();
        assert!(!store.add_device_checked(&cap, &replay).unwrap());

        // A lower counter than the current high-water mark is also rejected.
        let mut stale = entry.clone();
        stale.device_pub = [3u8; 32];
        stale.op_counter = 0;
        assert!(!store.add_device_checked(&cap, &stale).unwrap());
        assert!(
            !store.is_authorized(&cap, &[3u8; 32]).unwrap(),
            "a rejected (stale-counter) add must not authorize the device"
        );

        // The counter is unaffected by the rejected attempts.
        assert_eq!(store.device_op_counter(&cap).unwrap(), 1);
    }

    /// The counter-exhaustion DoS this rule closes: with a bare `>` check
    /// (as opposed to "exact successor"), a single authorized device could
    /// submit `op_counter = u64::MAX` once and permanently brick every
    /// future device mutation on the bucket — including revoking that very
    /// device, since a revoke would then need an `op_counter` strictly
    /// greater than `u64::MAX`, which cannot exist. Requiring the *exact*
    /// successor rejects any counter that skips ahead — including
    /// `u64::MAX` itself — exactly like a stale one, and leaves the bucket
    /// fully usable afterward via the correct next counter.
    #[test]
    fn add_device_checked_rejects_a_skipped_ahead_counter_including_u64_max() {
        let (_dir, store) = open_store();
        let owner = [1u8; 32];
        let cap = store.create_bucket(owner, &[0u8; 64]).unwrap();

        // current = 0, expected successor = 1. A modest skip-ahead...
        let skip_ahead = DeviceEntry {
            device_pub: [2u8; 32],
            authorized_by: owner,
            auth_sig: vec![0x22; 64],
            op_counter: 6,
        };
        assert!(!store.add_device_checked(&cap, &skip_ahead).unwrap());

        // ...and the exhaustion attempt itself, are both rejected the same
        // way.
        let exhaustion_attempt = DeviceEntry {
            op_counter: u64::MAX,
            ..skip_ahead.clone()
        };
        assert!(!store.add_device_checked(&cap, &exhaustion_attempt).unwrap());
        assert_eq!(
            store.device_op_counter(&cap).unwrap(),
            0,
            "a rejected skip-ahead attempt must not move the counter at all"
        );

        // The bucket is not wedged: the correct successor (1) still works.
        let correct = DeviceEntry {
            op_counter: 1,
            ..skip_ahead
        };
        assert!(store.add_device_checked(&cap, &correct).unwrap());
        assert_eq!(store.device_op_counter(&cap).unwrap(), 1);
    }

    #[test]
    fn remove_device_checked_enforces_freshness_the_same_way_as_add() {
        let (_dir, store) = open_store();
        let owner = [1u8; 32];
        let cap = store.create_bucket(owner, &[0u8; 64]).unwrap();
        let entry = DeviceEntry {
            device_pub: [2u8; 32],
            authorized_by: owner,
            auth_sig: vec![0x22; 64],
            op_counter: 1,
        };
        store.add_device_checked(&cap, &entry).unwrap();

        // Stale counter (must be current + 1 == 2, an exact successor, not
        // merely > current): rejected.
        assert!(!store.remove_device_checked(&cap, &[2u8; 32], 1).unwrap());
        assert!(store.is_authorized(&cap, &[2u8; 32]).unwrap());

        // Correct successor: accepted, and bumps the bucket's counter.
        assert!(store.remove_device_checked(&cap, &[2u8; 32], 2).unwrap());
        assert!(!store.is_authorized(&cap, &[2u8; 32]).unwrap());
        assert_eq!(store.device_op_counter(&cap).unwrap(), 2);

        // The exact same revoke `op_counter` cannot be replayed to
        // re-revoke (or, per the shared counter space, to authorize
        // anything else at that same counter value) after the fact.
        assert!(!store.remove_device_checked(&cap, &[2u8; 32], 2).unwrap());
    }

    /// Add and revoke share one counter space per bucket: a revoke's
    /// `op_counter` also blocks a subsequent add from reusing (or going
    /// below) that same value, and vice versa.
    #[test]
    fn add_and_remove_device_checked_share_one_monotonic_counter_space() {
        let (_dir, store) = open_store();
        let owner = [1u8; 32];
        let cap = store.create_bucket(owner, &[0u8; 64]).unwrap();

        let entry = DeviceEntry {
            device_pub: [2u8; 32],
            authorized_by: owner,
            auth_sig: vec![0x22; 64],
            op_counter: 1,
        };
        assert!(store.add_device_checked(&cap, &entry).unwrap());
        assert!(store.remove_device_checked(&cap, &[2u8; 32], 2).unwrap());

        // A fresh add attempting to reuse counter 2 (already consumed by
        // the revoke above) is rejected, even though it's a different
        // device and a different kind of mutation.
        let reuse = DeviceEntry {
            device_pub: [4u8; 32],
            authorized_by: owner,
            auth_sig: vec![0x44; 64],
            op_counter: 2,
        };
        assert!(!store.add_device_checked(&cap, &reuse).unwrap());

        // Counter 3 is fresh and succeeds.
        let mut fresh = reuse;
        fresh.op_counter = 3;
        assert!(store.add_device_checked(&cap, &fresh).unwrap());
    }

    #[test]
    fn is_authorized_is_false_for_an_unknown_capability() {
        let (_dir, store) = open_store();
        let unknown = Capability("DOESNOTEXIST".to_string());
        assert!(!store.is_authorized(&unknown, &[1u8; 32]).unwrap());
        assert_eq!(store.list_records(&unknown, 0).unwrap().len(), 0);
        assert_eq!(store.max_version(&unknown).unwrap(), 0);
    }

    #[test]
    fn malformed_length_nonce_blob_returns_err_not_panic() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();

        // Insert a row directly, bypassing put_record, with a deliberately
        // wrong-length (4-byte) nonce. `seq` is set to a nonzero value
        // explicitly so it is included in a `since=0` listing (a
        // default/omitted `seq` of 0 would otherwise be filtered out by
        // `list_records`'s `seq > since_seq` predicate before it ever gets
        // parsed, which would make this test "pass" for the wrong reason —
        // never read at all, rather than read-and-rejected).
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO records
                    (cap, item_id, version, item_type_tag, seal_format, nonce, ct, updated_at, device_pub, sig, seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    cap.0,
                    "bad-nonce",
                    1i64,
                    1u8,
                    1u8,
                    vec![0u8; 4],
                    vec![0u8; 4],
                    0i64,
                    vec![9u8; 32],
                    vec![0u8; 8],
                    1i64,
                ],
            )
            .unwrap();
        }

        assert!(store.list_records(&cap, 0).is_err());
    }

    // ---- R6 pairbox store tests ----

    /// One write per slot: identical replay is idempotent, different
    /// content conflicts; the writer-scoped delete removes the row.
    #[test]
    fn pairbox_put_get_delete_round_trips_with_the_one_write_rule() {
        let (_dir, store) = open_store();
        let h = "aa".repeat(32);
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"body", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Created
        );
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"body", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Idempotent
        );
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"other", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Conflict
        );
        let slot = store.pairbox_get(&h, "join").unwrap().unwrap();
        assert_eq!(slot.body, b"body");
        // non-writer delete: no-op
        assert!(!store.pairbox_delete(&h, "join", &[2u8; 32]).unwrap());
        assert!(store.pairbox_get(&h, "join").unwrap().is_some());
        // writer delete
        assert!(store.pairbox_delete(&h, "join", &[1u8; 32]).unwrap());
        assert!(store.pairbox_get(&h, "join").unwrap().is_none());
    }

    /// R6 (Thomas's review): a delete TOMBSTONES the whole ceremony
    /// hash — no slot under it accepts a write again until the TTL sweeps
    /// the tombstone. This is what makes a burn stick; the one-guess
    /// property the word SAS relies on.
    #[test]
    fn pairbox_delete_tombstones_the_hash_until_the_ttl_sweeps() {
        let (_dir, store) = open_store();
        let h = "bb".repeat(32);
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"body", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Created
        );
        // The writer deletes it (a burn) — every slot of this hash is now
        // refused, not just the deleted one.
        assert!(store.pairbox_delete(&h, "join", &[1u8; 32]).unwrap());
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"body", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Burned
        );
        assert_eq!(
            store
                .pairbox_put(&h, "reveal", &[2u8; 32], b"body", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Burned
        );
        // The tombstone is swept by the pairing TTL together with slots.
        store.gc_expired_pairings().unwrap();
        // TTL is the default (non-zero) here, so the tombstone is still
        // live — GC with a non-expired cutoff must not clear it.
        assert_eq!(
            store
                .pairbox_put(&h, "match", &[3u8; 32], b"body", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Burned
        );
    }

    /// R6 (Thomas's stored-hash point): the database never holds the raw
    /// slot hash — a database copy alone cannot be replayed against the
    /// live server. The stored value is a keyed derivative.
    #[test]
    fn pairbox_stores_a_hash_of_the_slot_address_not_the_raw_hash() {
        let (dir, store) = open_store();
        let h = "cc".repeat(32);
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"body", b"sig", None)
                .unwrap(),
            crate::store::PairboxPut::Created
        );
        // Reads through the raw hash resolve (the API hashes before the
        // lookup)...
        assert!(store.pairbox_get(&h, "join").unwrap().is_some());
        // ...but the raw hash is not what is stored: a direct lookup keyed
        // by the raw value finds nothing on disk.
        {
            let conn = rusqlite::Connection::open(dir.path().join("server.db")).unwrap();
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pairbox WHERE slot_hash = ?1",
                    [h.clone()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0, "the raw slot hash must not appear on disk");
        }
        // The burn tombstone is likewise stored keyed, not raw.
        assert!(store.pairbox_delete(&h, "join", &[1u8; 32]).unwrap());
        {
            let conn = rusqlite::Connection::open(dir.path().join("server.db")).unwrap();
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pairbox_burned WHERE slot_hash = ?1",
                    [h],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0, "the raw slot hash must not appear in tombstones");
        }
    }

    /// Expired slots are invisible to reads, can be overwritten, and are
    /// swept by GC.
    #[test]
    fn pairbox_slots_expire_with_the_pairing_ttl() {
        let opts = StoreOptions {
            pairing_ttl_secs: 0, // everything is immediately expired
            ..Default::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let h = "bb".repeat(32);
        store
            .pairbox_put(&h, "join", &[1u8; 32], b"body", b"sig", None)
            .unwrap();
        assert!(store.pairbox_get(&h, "join").unwrap().is_none());
        // expired rows don't hold the slot hostage — a fresh write lands
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"new", b"sig2", None)
                .unwrap(),
            crate::store::PairboxPut::Created
        );
    }

    /// The global live-slot cap rejects growth (maps to 429 at the route).
    #[test]
    fn the_global_pairbox_slot_cap_rejects_growth() {
        let opts = StoreOptions {
            pairbox_max_slots: 2,
            ..Default::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let h = "cc".repeat(32);
        store
            .pairbox_put(&h, "join", &[1u8; 32], b"a", b"s", None)
            .unwrap();
        store
            .pairbox_put(&h, "reveal", &[1u8; 32], b"b", b"s", None)
            .unwrap();
        let err = store
            .pairbox_put(&h, "match", &[1u8; 32], b"c", b"s", None)
            .unwrap_err();
        assert!(matches!(err, ServerError::PairingBucketFull));
        // an idempotent replay of an existing slot never counts as growth
        assert_eq!(
            store
                .pairbox_put(&h, "join", &[1u8; 32], b"a", b"s", None)
                .unwrap(),
            crate::store::PairboxPut::Idempotent
        );
    }

    #[test]
    fn malformed_length_device_pub_blob_returns_err_not_panic() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);

        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO devices (cap, device_pub, authorized_by, auth_sig)
                 VALUES (?1, ?2, ?3, ?4)",
                params![cap.0, vec![1u8; 5], vec![1u8; 32], vec![0u8; 8]],
            )
            .unwrap();
        }

        assert!(store.list_devices(&cap).is_err());
    }

    /// A brand-new item pushing the bucket over its record-count cap is
    /// rejected with `BucketStorageFull`, mirroring
    /// `per_bucket_pending_cap_rejects_new_recipients_but_allows_replacement`.
    #[test]
    fn per_bucket_record_count_cap_rejects_a_new_item_over_the_cap() {
        let opts = StoreOptions {
            pairing_ttl_secs: 600,
            max_pending_per_bucket: 32,
            max_records_per_bucket: 2,
            max_bucket_ct_bytes: 268_435_456,
            ..Default::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);

        assert!(store
            .put_record_checked(&cap, &sample_record("item-1", 1))
            .unwrap());
        assert!(store
            .put_record_checked(&cap, &sample_record("item-2", 1))
            .unwrap());

        // 3rd distinct item_id exceeds the cap.
        let err = store
            .put_record_checked(&cap, &sample_record("item-3", 1))
            .unwrap_err();
        assert!(matches!(err, ServerError::BucketStorageFull));

        // An update to an already-existing item is still allowed — the
        // count cap only blocks *new* item_ids.
        assert!(store
            .put_record_checked(&cap, &sample_record("item-1", 2))
            .unwrap());
    }

    /// A write pushing the bucket's total stored ciphertext over the
    /// byte cap is rejected, whether it's a new item or an in-place update
    /// that grows.
    #[test]
    fn per_bucket_ct_byte_cap_rejects_a_write_that_would_exceed_it() {
        let opts = StoreOptions {
            pairing_ttl_secs: 600,
            max_pending_per_bucket: 32,
            max_records_per_bucket: 100_000,
            max_bucket_ct_bytes: 10,
            ..Default::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);

        let mut small = sample_record("item-1", 1);
        small.ct = vec![0u8; 6];
        assert!(store.put_record_checked(&cap, &small).unwrap());

        // A second item whose ct would push the bucket's total past 10
        // bytes (6 + 6 = 12 > 10) is rejected.
        let mut too_big = sample_record("item-2", 1);
        too_big.ct = vec![0u8; 6];
        let err = store.put_record_checked(&cap, &too_big).unwrap_err();
        assert!(matches!(err, ServerError::BucketStorageFull));

        // An in-place update to item-1 that would also grow the bucket's
        // total past the cap is rejected the same way.
        let mut grow = sample_record("item-1", 2);
        grow.ct = vec![0u8; 11];
        let err = store.put_record_checked(&cap, &grow).unwrap_err();
        assert!(matches!(err, ServerError::BucketStorageFull));

        // Nothing was actually stored by either rejected write: item-1 is
        // still at its original 6-byte ct, and item-2 was never created.
        let listed = store.list_records(&cap, 0).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].item_id, "item-1");
        assert_eq!(listed[0].ct, vec![0u8; 6]);
    }

    /// An in-place update to an existing item that stays within the byte
    /// budget (its old bytes are subtracted before the new bytes are
    /// added) is allowed, even when the bucket is otherwise near its cap.
    #[test]
    fn per_bucket_ct_byte_cap_allows_an_in_place_update_within_budget() {
        let opts = StoreOptions {
            pairing_ttl_secs: 600,
            max_pending_per_bucket: 32,
            max_records_per_bucket: 100_000,
            max_bucket_ct_bytes: 10,
            ..Default::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);

        let mut rec = sample_record("item-1", 1);
        rec.ct = vec![0u8; 10]; // exactly at the cap
        assert!(store.put_record_checked(&cap, &rec).unwrap());

        // Replacing it with a same-size (or smaller) ct must still be
        // allowed: the old 10 bytes are subtracted before the new bytes are
        // counted, so the prospective total never actually exceeds the cap.
        let mut same_size = sample_record("item-1", 2);
        same_size.ct = vec![1u8; 10];
        assert!(store.put_record_checked(&cap, &same_size).unwrap());

        let mut shrink = sample_record("item-1", 3);
        shrink.ct = vec![2u8; 3];
        assert!(store.put_record_checked(&cap, &shrink).unwrap());

        let listed = store.list_records(&cap, 0).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].ct, vec![2u8; 3]);
    }

    /// A normal write under the generous default caps (100k records, 256
    /// MiB) is completely unaffected — the existing record round-trip tests
    /// (which use `open_store()`, i.e. `StoreOptions::default()`) already
    /// cover this implicitly; this test just makes the intent explicit.
    #[test]
    fn default_caps_do_not_affect_an_ordinary_write() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);
        assert!(store
            .put_record_checked(&cap, &sample_record("item-1", 1))
            .unwrap());
        assert_eq!(store.list_records(&cap, 0).unwrap().len(), 1);
    }

    fn sample_queue_delta(recipient_pub: [u8; 32]) -> QueueDelta {
        QueueDelta {
            recipient_pub,
            sender_pub: [4u8; 32],
            ct: vec![1, 2, 3, 4, 5],
            sig: vec![0x66; 64],
            seq: 0, // server-authoritative: overwritten on store
        }
    }

    /// Test-only backdoor mirroring [`force_backdate_pairing`]: directly
    /// rewrites a deposited queue row's `created_at` to simulate age.
    fn force_backdate_queue(
        store: &SqliteStore,
        cap: &Capability,
        recipient: &[u8; 32],
        seq: u64,
        secs_ago: i64,
    ) {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "UPDATE queue SET created_at = ?1 WHERE cap = ?2 AND recipient_pub = ?3 AND seq = ?4",
            params![now_unix() - secs_ago, cap.0, recipient.to_vec(), seq as i64],
        )
        .unwrap();
    }

    #[test]
    fn queue_deposit_then_list_queue_round_trips_byte_for_byte() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);
        let recipient = [2u8; 32];
        let delta = sample_queue_delta(recipient);

        let seq = store.queue_deposit(&cap, &delta).unwrap();
        assert_eq!(seq, 1, "the store must assign the first delta seq=1");

        let listed = store.list_queue(&cap, &recipient, 0).unwrap();
        assert_eq!(listed.len(), 1);
        let got = &listed[0];
        assert_eq!(got.recipient_pub, delta.recipient_pub);
        assert_eq!(got.sender_pub, delta.sender_pub);
        assert_eq!(got.ct, delta.ct);
        assert_eq!(got.sig, delta.sig);
        assert_eq!(got.seq, 1);
    }

    /// `seq` is strictly increasing per `(cap, recipient_pub)`, and deposits
    /// are never overwritten — each is a brand-new, append-only entry
    /// (unlike a pairing deposit, which upserts a single mailbox slot).
    #[test]
    fn queue_seq_is_monotonic_per_recipient_and_deposits_never_collide() {
        let (_dir, store) = open_store();
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);
        let recipient = [2u8; 32];

        let seq1 = store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap();
        let seq2 = store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap();
        let seq3 = store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap();
        assert_eq!((seq1, seq2, seq3), (1, 2, 3));

        let all = store.list_queue(&cap, &recipient, 0).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all.iter().map(|d| d.seq).collect::<Vec<_>>(), vec![1, 2, 3]);

        let since_1 = store.list_queue(&cap, &recipient, 1).unwrap();
        assert_eq!(since_1.len(), 2);
        assert_eq!(since_1[0].seq, 2);
    }

    /// Each recipient's sequence space within a bucket is independent: a
    /// busy recipient must not perturb another recipient's `seq` numbering,
    /// nor should one recipient see another's deltas.
    #[test]
    fn queue_is_scoped_per_recipient_and_per_bucket() {
        let (_dir, store) = open_store();
        let cap_a = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap_a);
        let cap_b = store.create_bucket([2u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap_b);
        let recipient_1 = [3u8; 32];
        let recipient_2 = [4u8; 32];

        store
            .queue_deposit(&cap_a, &sample_queue_delta(recipient_1))
            .unwrap();
        store
            .queue_deposit(&cap_a, &sample_queue_delta(recipient_1))
            .unwrap();
        store
            .queue_deposit(&cap_a, &sample_queue_delta(recipient_2))
            .unwrap();

        assert_eq!(store.list_queue(&cap_a, &recipient_1, 0).unwrap().len(), 2);
        assert_eq!(
            store.list_queue(&cap_a, &recipient_2, 0).unwrap()[0].seq,
            1,
            "recipient_2's own sequence space starts at 1, independent of recipient_1's"
        );
        // Same recipient key, different bucket: nothing there.
        assert!(store
            .list_queue(&cap_b, &recipient_1, 0)
            .unwrap()
            .is_empty());
    }

    /// The default 7-day TTL must not hide a freshly-deposited delta:
    /// `created_at = now` on deposit, so `now > now - queue_ttl_secs`
    /// always holds. Mirrors `expired_pairing_is_not_returned_and_gc_deletes_it`.
    #[test]
    fn expired_queue_delta_is_not_returned_and_gc_deletes_it() {
        let opts = StoreOptions {
            queue_ttl_secs: 600,
            ..StoreOptions::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);
        let recipient = [7u8; 32];

        let seq = store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap();
        force_backdate_queue(&store, &cap, &recipient, seq, 601);

        // Expired: list must see nothing, even though the row is still
        // physically present until GC runs.
        assert!(store.list_queue(&cap, &recipient, 0).unwrap().is_empty());
        // GC removes exactly the one expired row.
        assert_eq!(store.gc_expired_queue().unwrap(), 1);
    }

    /// A recipient's queue at its cap rejects a further deposit with
    /// `QueueFull`, mirroring `per_bucket_pending_cap_rejects_new_recipients...`.
    /// Unlike pairing (an upsert mailbox), every queue deposit is a
    /// brand-new row, so there is no "replacement is always allowed"
    /// exception here.
    #[test]
    fn per_recipient_queue_cap_rejects_deposits_over_the_cap() {
        let opts = StoreOptions {
            max_queue_per_recipient: 2,
            ..StoreOptions::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);
        let recipient = [2u8; 32];

        store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap();
        store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap();

        // 3rd deposit for the same recipient exceeds the cap.
        let err = store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap_err();
        assert!(matches!(err, ServerError::QueueFull));

        // A different recipient in the same bucket is unaffected.
        let other_recipient = [3u8; 32];
        assert!(store
            .queue_deposit(&cap, &sample_queue_delta(other_recipient))
            .is_ok());
    }

    /// Expired rows don't count against the per-recipient cap: once GC'd (or
    /// even just aged past the TTL, since the cap-count query itself filters
    /// on `created_at`), a recipient at its cap can receive new deposits
    /// again.
    #[test]
    fn expired_queue_rows_do_not_count_against_the_per_recipient_cap() {
        let opts = StoreOptions {
            queue_ttl_secs: 600,
            max_queue_per_recipient: 1,
            ..StoreOptions::default()
        };
        let (_dir, store) = open_store_with_options(opts);
        let cap = store.create_bucket([1u8; 32], &[0u8; 64]).unwrap();
        register_fixture_devices(&store, &cap);
        let recipient = [2u8; 32];

        let seq = store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .unwrap();
        // At cap: a second deposit is rejected.
        assert!(matches!(
            store
                .queue_deposit(&cap, &sample_queue_delta(recipient))
                .unwrap_err(),
            ServerError::QueueFull
        ));

        // Age the first delta past the TTL.
        force_backdate_queue(&store, &cap, &recipient, seq, 601);

        // Now a new deposit succeeds again: the expired row no longer
        // counts against the cap.
        assert!(store
            .queue_deposit(&cap, &sample_queue_delta(recipient))
            .is_ok());
    }
}
