// SPDX-License-Identifier: AGPL-3.0-only
//! The rvault blind sync HTTP API (axum), per spec §4.
//!
//! This module is the trust boundary of the whole server: every write is
//! rejected unless (1) it carries a valid Ed25519 signature over the
//! *canonical, capability-bound* signing bytes from `rvault_proto`, verified
//! here with `ratchet_crypto`'s Ed25519 `verify`, and (2) the signing device
//! is currently authorized in the target bucket, per [`BlobStore::is_authorized`].
//! Signature verification always runs *before* the authorization check, and
//! authorization is always re-derived from the store — a client-asserted
//! "I'm authorized" claim is never trusted. The server only ever handles
//! opaque ciphertext (`ct`), nonces, and signatures; it has no way to
//! decrypt anything it stores.

use crate::ratelimit::Limiters;
use crate::store::{BlobStore, ServerError};
use axum::extract::{DefaultBodyLimit, MatchedPath, Path, Query, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use ratchet_crypto::{Signature, VerifyingKey};
use rvault_proto::{
    authorize_device_bytes, bucket_create_bytes, pairing_deposit_bytes, pairing_fetch_bytes,
    queue_deposit_bytes, queue_fetch_bytes, record_signing_bytes, revoke_device_bytes,
    BucketCreate, Capability, DeviceEntry, PairingPayload, QueueDelta, Record, RevokeDevice,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Request body size cap. Generous enough for any realistic sealed item
/// (`ct` is a single vault item's ciphertext), small enough that a
/// malicious/buggy client can't force multi-megabyte allocations or bloat
/// the database with a single request.
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

type AppState = Arc<dyn BlobStore>;

/// Builds the full rvault-server axum app over `store`.
///
/// Layers are added so that the *last* `.layer()` call is the outermost
/// (runs first on an inbound request). The resulting request order, from
/// outermost inward, is:
///   1. a per-IP rate-limit layer (only when `limiters` is `Some` — omitted
///      entirely when rate limiting is disabled, which is also what every
///      pre-existing test that doesn't exercise it uses),
///   2. a request body size limit, then
///   3. a redacted access-log middleware (method + *route pattern*, never the
///      literal request path — the path contains the bearer capability).
///
/// Innermost are the `/v1/bucket*` routes from spec §4 (pairing and the WS
/// ratchet stream are out of scope for this phase; see the C1 plan).
///
/// `trust_forwarded_for` is only meaningful when `limiters` is `Some`; see
/// [`crate::ratelimit::client_ip`] for what it controls.
pub fn app(
    store: Arc<dyn BlobStore>,
    limiters: Option<Arc<Limiters>>,
    trust_forwarded_for: bool,
) -> Router {
    let mut router = Router::new()
        .route("/v1/bucket", post(create_bucket))
        .route("/v1/bucket/:cap/records", get(list_records))
        .route("/v1/bucket/:cap/records/:item_id", put(put_record))
        .route(
            "/v1/bucket/:cap/devices",
            get(list_devices).post(add_device),
        )
        .route("/v1/bucket/:cap/devices/:pubkey", delete(remove_device))
        .route(
            "/v1/bucket/:cap/pair/:pubkey",
            post(pair_deposit).get(pair_fetch),
        )
        .route(
            "/v1/bucket/:cap/queue/:pubkey",
            post(queue_deposit).get(queue_fetch),
        )
        .with_state(store);
    router = router
        .layer(middleware::from_fn(redacted_access_log))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
    if let Some(limiters) = limiters {
        router = router.layer(axum::middleware::from_fn_with_state(
            (limiters, trust_forwarded_for),
            crate::ratelimit::rate_limit_mw,
        ));
    }
    router
}

/// Logs `method`, the *matched route pattern* (e.g.
/// `/v1/bucket/:cap/records`, with the placeholder literally unexpanded —
/// never the real capability/item_id/pubkey from the request), and the
/// response status. Never logs the request path, query string, headers, or
/// body, so a capability, ciphertext, or signature can never end up in a
/// log line via this middleware.
async fn redacted_access_log(
    matched_path: Option<MatchedPath>,
    method: Method,
    req: Request,
    next: Next,
) -> Response {
    let route = matched_path
        .as_ref()
        .map(MatchedPath::as_str)
        .unwrap_or("<unmatched>");
    let response = next.run(req).await;
    tracing::info!(%method, route, status = response.status().as_u16(), "request");
    response
}

/// Errors this API can return. `IntoResponse` renders each to a JSON body
/// `{"error": "<generic message>"}` with no capability, ciphertext,
/// signature, or internal storage detail ever included — those are logged
/// server-side (via `tracing`, itself redacted per [`ServerError`]'s
/// `Display`) but never echoed to the client.
#[derive(Debug)]
enum AppError {
    /// Malformed request semantics that isn't already caught by axum's
    /// built-in extractor rejections (e.g. a body `item_id` that doesn't
    /// match the path segment, or an unparseable hex device pubkey).
    BadRequest(&'static str),
    /// The signature failed to parse or did not verify against the
    /// expected canonical bytes.
    InvalidSignature,
    /// The signature verified, but the signing device is not currently
    /// authorized to perform this action in this bucket.
    Forbidden,
    /// A write was rejected because its `version` was not strictly greater
    /// than the existing stored version for that item.
    Conflict,
    /// A write was rejected because its `version` (a `u64` on the wire)
    /// exceeds `i64::MAX`: the `records.version` storage column is `i64`,
    /// so a larger value would silently wrap to negative on store, corrupt
    /// version ordering (and thus LWW / cursor semantics), and could make
    /// the record invisible to `since`-filtered reads. Rejected before any
    /// store call, so it's never persisted.
    VersionOutOfRange,
    /// An opaque storage-layer failure.
    Storage,
    /// The requested pairing payload does not exist: never deposited,
    /// already consumed by an earlier one-time fetch, or an unknown
    /// bucket/recipient.
    NotFound,
    /// The bucket already holds `max_pending_per_bucket` non-expired
    /// pairing deposits and this deposit would add a new recipient. This is
    /// an abuse-control rejection, not a storage failure — rendered as 429
    /// (consistent with the other abuse-control limits in this module) and
    /// never includes the capability or the pending count.
    PairingBucketFull,
    /// A record write was rejected because it would push its bucket over
    /// the configured per-bucket record-count or total-ciphertext-byte cap
    /// (disk-DoS bound). Like `PairingBucketFull`, this is an abuse-control
    /// rejection, not a storage failure — rendered as `507 Insufficient
    /// Storage` and never includes the cap, the capability, or current
    /// usage.
    BucketStorageFull,
    /// A queue deposit was rejected because the recipient's relay queue
    /// already holds `max_queue_per_recipient` non-expired deltas. Same
    /// shape as `BucketStorageFull` — an abuse-control rejection, not a
    /// storage failure — rendered as `507 Insufficient Storage` and never
    /// includes the capability, recipient key, or current queue depth.
    QueueFull,
}

impl From<ServerError> for AppError {
    fn from(e: ServerError) -> Self {
        if matches!(e, ServerError::PairingBucketFull) {
            // Expected, client-triggerable backpressure, not a storage
            // fault — logged at a lower level, and mapped to its own
            // `AppError` variant rather than falling through to the
            // generic `Storage`/500 path below.
            tracing::info!("pairing deposit rejected: bucket at its pending-deposit cap");
            return AppError::PairingBucketFull;
        }
        if matches!(e, ServerError::BucketStorageFull) {
            // Same shape as `PairingBucketFull` above: expected,
            // client-triggerable backpressure, not a storage fault.
            tracing::info!("record write rejected: bucket at its storage cap");
            return AppError::BucketStorageFull;
        }
        if matches!(e, ServerError::QueueFull) {
            // Same shape again: expected, client-triggerable backpressure,
            // not a storage fault.
            tracing::info!("queue deposit rejected: recipient queue at its cap");
            return AppError::QueueFull;
        }
        // ServerError's Display is already safe to log (no secrets), but we
        // still never forward storage internals to the client — only a
        // generic message crosses the trust boundary.
        tracing::warn!(error = %e, "blob store error");
        AppError::Storage
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            AppError::InvalidSignature => (StatusCode::UNAUTHORIZED, "invalid signature"),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "not authorized"),
            AppError::Conflict => (StatusCode::CONFLICT, "version conflict"),
            AppError::VersionOutOfRange => (StatusCode::BAD_REQUEST, "version out of range"),
            AppError::Storage => (StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
            AppError::NotFound => (StatusCode::NOT_FOUND, "not found"),
            AppError::PairingBucketFull => (StatusCode::TOO_MANY_REQUESTS, "pairing bucket full"),
            AppError::BucketStorageFull => {
                (StatusCode::INSUFFICIENT_STORAGE, "bucket storage full")
            }
            AppError::QueueFull => (StatusCode::INSUFFICIENT_STORAGE, "recipient queue full"),
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

/// Verifies that `sig` is a valid Ed25519 signature by `pubkey` over
/// `message`. This is the single choke point every write handler routes
/// through *before* consulting [`BlobStore::is_authorized`] — signature
/// verification always happens first, so an unauthorized (or malformed)
/// signature never gets far enough to leak whether a device is authorized.
fn verify_signature(pubkey: &[u8; 32], message: &[u8], sig: &[u8]) -> Result<(), AppError> {
    use ratchet_crypto::Verifier;
    let verifying_key = VerifyingKey::from_bytes(pubkey).map_err(|_| AppError::InvalidSignature)?;
    let signature = Signature::try_from(sig).map_err(|_| AppError::InvalidSignature)?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| AppError::InvalidSignature)
}

fn decode_pubkey_hex(hex_str: &str) -> Result<[u8; 32], AppError> {
    let bytes =
        hex::decode(hex_str).map_err(|_| AppError::BadRequest("malformed device pubkey"))?;
    bytes
        .try_into()
        .map_err(|_| AppError::BadRequest("malformed device pubkey"))
}

#[derive(Serialize)]
struct BucketCreated {
    cap: String,
}

/// `POST /v1/bucket` — create a bucket, self-signed by its first device.
async fn create_bucket(
    State(store): State<AppState>,
    Json(req): Json<BucketCreate>,
) -> Result<(StatusCode, Json<BucketCreated>), AppError> {
    verify_signature(
        &req.device_pub,
        &bucket_create_bytes(&req.device_pub),
        &req.self_sig,
    )?;
    let cap = store.create_bucket(req.device_pub, &req.self_sig)?;
    Ok((StatusCode::CREATED, Json(BucketCreated { cap: cap.0 })))
}

#[derive(Deserialize, Default)]
struct RecordsQuery {
    #[serde(default)]
    since: u64,
}

/// `GET /v1/bucket/{cap}/records?since=<u64>` — read auth is simply
/// possessing `cap`. `since` must be a valid `u64`; axum's `Query`
/// extractor rejects anything else with 400 before this handler runs. An
/// unknown capability yields an empty list rather than an error (see
/// `BlobStore::list_records`'s docs) — this deliberately avoids giving an
/// attacker an oracle for "does this capability exist".
async fn list_records(
    State(store): State<AppState>,
    Path(cap): Path<String>,
    Query(q): Query<RecordsQuery>,
) -> Result<Json<Vec<Record>>, AppError> {
    let records = store.list_records(&Capability(cap), q.since)?;
    Ok(Json(records))
}

/// `PUT /v1/bucket/{cap}/records/{item_id}` — upsert a signed record.
///
/// Order of checks (each a hard gate on the next): (1) the path
/// `item_id` matches the body's `item_id`; (2) `rec.sig` verifies as an
/// Ed25519 signature by `rec.device_pub` over `record_signing_bytes(cap,
/// rec)` — the capability from the path is folded into the signed bytes,
/// so a record signed for a different bucket fails here even if every
/// other field matches (see the cross-bucket-replay test); (3)
/// `rec.device_pub` is currently authorized in `cap`'s bucket; (4)
/// `rec.version` fits in the storage column's `i64` (else 400 — see
/// `AppError::VersionOutOfRange`); (5) the write is version-monotonic for
/// this `item_id` (enforced atomically by `BlobStore::put_record_checked`),
/// else 409; (6) storing the record would not push the bucket past its
/// per-bucket record-count or total-ciphertext-byte cap (also enforced
/// inside `put_record_checked`'s transaction, after the version check so a
/// stale write is never miscounted), else 507 — see
/// `AppError::BucketStorageFull`.
async fn put_record(
    State(store): State<AppState>,
    Path((cap, item_id)): Path<(String, String)>,
    Json(rec): Json<Record>,
) -> Result<StatusCode, AppError> {
    if rec.item_id != item_id {
        return Err(AppError::BadRequest("item_id mismatch"));
    }
    verify_signature(&rec.device_pub, &record_signing_bytes(&cap, &rec), &rec.sig)?;

    let cap = Capability(cap);
    if !store.is_authorized(&cap, &rec.device_pub)? {
        return Err(AppError::Forbidden);
    }
    // `records.version` is stored as SQLite `i64`; a `u64` above
    // `i64::MAX` would silently reinterpret as negative on store, which
    // corrupts version ordering (LWW, cursor advancement) and can hide the
    // record from `since`-filtered reads. Reject before it ever reaches
    // storage rather than let it round-trip through undefined behavior.
    if rec.version > i64::MAX as u64 {
        return Err(AppError::VersionOutOfRange);
    }
    if !store.put_record_checked(&cap, &rec)? {
        return Err(AppError::Conflict);
    }
    Ok(StatusCode::OK)
}

/// `GET /v1/bucket/{cap}/devices` — list authorized devices (cap bearer).
async fn list_devices(
    State(store): State<AppState>,
    Path(cap): Path<String>,
) -> Result<Json<Vec<DeviceEntry>>, AppError> {
    Ok(Json(store.list_devices(&Capability(cap))?))
}

/// `POST /v1/bucket/{cap}/devices` — authorize a new device, attested by an
/// already-authorized one.
///
/// Order of checks (each a hard gate on the next), mirroring [`put_record`]:
/// (1) `entry.auth_sig` verifies as an Ed25519 signature by
/// `entry.authorized_by` over
/// [`authorize_device_bytes`]`(cap, entry.device_pub, entry.op_counter)` —
/// note `op_counter` is folded into the signed bytes, so a signature minted
/// for one counter value can never be replayed as an attestation for
/// another; (2) `entry.authorized_by` is currently authorized in `cap`'s
/// bucket; (3) `entry.op_counter` is strictly greater than the bucket's
/// current device-mutation counter (else 409 — see
/// [`BlobStore::add_device_checked`]), which is what makes a captured,
/// previously-accepted add-device request non-replayable (e.g. resubmitting
/// it later to silently re-authorize a device that has since been revoked).
async fn add_device(
    State(store): State<AppState>,
    Path(cap): Path<String>,
    Json(entry): Json<DeviceEntry>,
) -> Result<StatusCode, AppError> {
    verify_signature(
        &entry.authorized_by,
        &authorize_device_bytes(&cap, &entry.device_pub, entry.op_counter),
        &entry.auth_sig,
    )?;

    let cap = Capability(cap);
    if !store.is_authorized(&cap, &entry.authorized_by)? {
        return Err(AppError::Forbidden);
    }
    if !store.add_device_checked(&cap, &entry)? {
        return Err(AppError::Conflict);
    }
    Ok(StatusCode::CREATED)
}

/// `DELETE /v1/bucket/{cap}/devices/{pubkey}` — revoke a device, attested
/// by a *different* already-authorized device (a device cannot revoke
/// itself: that would let a compromised device erase its own access
/// record without another device's sign-off).
///
/// Verifies `req.auth_sig` over
/// [`revoke_device_bytes`]`(cap, target, req.op_counter)` — **not**
/// [`authorize_device_bytes`]. This distinct signing domain is
/// load-bearing: `GET /devices` publishes every device's add-time
/// `auth_sig`, so if revoke reused the authorize domain, that
/// publicly-readable signature would itself be a valid revoke
/// attestation, letting anyone who merely holds the capability (no
/// private key at all) evict any device by replaying its own add-sig
/// back at this endpoint. Signature verification runs before the
/// self-revoke shape check below, keeping "verify the signature first"
/// uniform across every write handler in this module.
///
/// `req.op_counter` must also be strictly greater than the bucket's current
/// device-mutation counter (else 409): this is what stops a captured revoke
/// request from being replayed later (and, since add and revoke share one
/// counter space per bucket — see [`BlobStore::add_device_checked`]'s
/// docs — also stops a captured *add* signature from being replayed as if
/// it were a fresher mutation than a revoke that happened after it).
async fn remove_device(
    State(store): State<AppState>,
    Path((cap, pubkey_hex)): Path<(String, String)>,
    Json(req): Json<RevokeDevice>,
) -> Result<StatusCode, AppError> {
    let target = decode_pubkey_hex(&pubkey_hex)?;
    verify_signature(
        &req.authorized_by,
        &revoke_device_bytes(&cap, &target, req.op_counter),
        &req.auth_sig,
    )?;
    if req.authorized_by == target {
        return Err(AppError::Forbidden);
    }

    let cap = Capability(cap);
    if !store.is_authorized(&cap, &req.authorized_by)? {
        return Err(AppError::Forbidden);
    }
    if !store.remove_device_checked(&cap, &target, req.op_counter)? {
        return Err(AppError::Conflict);
    }
    Ok(StatusCode::OK)
}

/// `POST /v1/bucket/{cap}/pair/{recipient_pub}` — deposit an opaque,
/// one-time X3DH-pairing payload for a specific device (C2 Task 3; see
/// `rvault_proto::PairingPayload`'s docs for what's actually inside — never
/// interpretable by this server).
///
/// Order of checks mirrors every other write in this module: (1) the path
/// pubkey matches the body's `recipient_pub`; (2) `payload.sig` verifies as
/// an Ed25519 signature by `payload.depositor_pub` over
/// [`pairing_deposit_bytes`]; (3) `payload.depositor_pub` is currently
/// authorized in `cap`'s bucket — a bare capability holder with no signing
/// key for an authorized device cannot overwrite a pending payload.
async fn pair_deposit(
    State(store): State<AppState>,
    Path((cap, pubkey_hex)): Path<(String, String)>,
    Json(payload): Json<PairingPayload>,
) -> Result<StatusCode, AppError> {
    let recipient = decode_pubkey_hex(&pubkey_hex)?;
    if payload.recipient_pub != recipient {
        return Err(AppError::BadRequest("recipient pubkey mismatch"));
    }
    verify_signature(
        &payload.depositor_pub,
        &pairing_deposit_bytes(&cap, &payload),
        &payload.sig,
    )?;

    let cap = Capability(cap);
    if !store.is_authorized(&cap, &payload.depositor_pub)? {
        return Err(AppError::Forbidden);
    }
    store.pair_deposit(&cap, &payload)?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
struct PairFetchQuery {
    sig: String,
}

/// `GET /v1/bucket/{cap}/pair/{self_pub}?sig=<hex>` — fetch AND CONSUME the
/// one-time pairing payload addressed to `self_pub`.
///
/// Requires a valid Ed25519 signature by `self_pub` over
/// [`pairing_fetch_bytes`] — proof the caller actually holds `self_pub`'s
/// private key, not merely the bucket capability, which closes the race
/// where any capability holder could otherwise fetch (and thereby consume)
/// a payload meant for a different device before its rightful recipient
/// does — AND that `self_pub` is currently authorized in the bucket (it
/// will be: `pair_approve` authorizes the recipient device before
/// depositing, see `rvault_core::pair`). Returns 404 if nothing is pending
/// (never deposited, or already consumed by an earlier fetch).
async fn pair_fetch(
    State(store): State<AppState>,
    Path((cap, pubkey_hex)): Path<(String, String)>,
    Query(q): Query<PairFetchQuery>,
) -> Result<Json<PairingPayload>, AppError> {
    let self_pub = decode_pubkey_hex(&pubkey_hex)?;
    let sig = hex::decode(&q.sig).map_err(|_| AppError::BadRequest("malformed signature"))?;
    verify_signature(&self_pub, &pairing_fetch_bytes(&cap, &self_pub), &sig)?;

    let cap = Capability(cap);
    if !store.is_authorized(&cap, &self_pub)? {
        return Err(AppError::Forbidden);
    }
    match store.pair_fetch_consume(&cap, &self_pub)? {
        Some(payload) => Ok(Json(payload)),
        None => Err(AppError::NotFound),
    }
}

#[derive(Serialize)]
struct QueueDeposited {
    seq: u64,
}

/// `POST /v1/bucket/{cap}/queue/{recipient_pub}` — deposit an opaque
/// ratchet-encrypted delta into a recipient device's relay queue (E2: the
/// blind server relay queue). The server has no ratchet state and never
/// interprets `ct` — it is opaque ciphertext produced entirely client-side.
///
/// Order of checks mirrors [`pair_deposit`] EXACTLY: (1) the path pubkey
/// matches the body's `recipient_pub`; (2) `delta.sig` verifies as an
/// Ed25519 signature by `delta.sender_pub` over [`queue_deposit_bytes`];
/// (3) `delta.sender_pub` is currently authorized in `cap`'s bucket — a bare
/// capability holder with no signing key for an authorized device cannot
/// inject deltas into a recipient's queue. On success, returns the
/// server-assigned `seq` (see [`QueueDelta::seq`]'s doc comment) so the
/// depositing device can correlate acknowledgements if it wants to, though
/// nothing in this protocol requires it to.
async fn queue_deposit(
    State(store): State<AppState>,
    Path((cap, pubkey_hex)): Path<(String, String)>,
    Json(delta): Json<QueueDelta>,
) -> Result<(StatusCode, Json<QueueDeposited>), AppError> {
    let recipient = decode_pubkey_hex(&pubkey_hex)?;
    if delta.recipient_pub != recipient {
        return Err(AppError::BadRequest("recipient pubkey mismatch"));
    }
    verify_signature(
        &delta.sender_pub,
        &queue_deposit_bytes(&cap, &delta),
        &delta.sig,
    )?;

    let cap = Capability(cap);
    if !store.is_authorized(&cap, &delta.sender_pub)? {
        return Err(AppError::Forbidden);
    }
    // `recipient_pub` is an arbitrary, attacker-choosable 32 bytes (it's
    // just a path/body field, not itself authenticated by anything above).
    // Without also requiring it to be a currently-authorized device in this
    // bucket, any authorized sender could deposit to unlimited fabricated
    // recipients, each getting its own `max_queue_per_recipient` slots —
    // making the queue the one storage surface with no per-bucket bound
    // (pairing and records both bound per-bucket). Legitimate recipients
    // are always authorized peer devices by the time a delta is deposited
    // (X3DH onboarding authorizes the peer via `add_device` during pairing,
    // which happens over the separate `/pair` endpoint, before any queue
    // traffic) — so this also means a revoked recipient stops receiving
    // queued deltas, which is desired.
    if !store.is_authorized(&cap, &delta.recipient_pub)? {
        return Err(AppError::Forbidden);
    }
    let seq = store.queue_deposit(&cap, &delta)?;
    Ok((StatusCode::CREATED, Json(QueueDeposited { seq })))
}

#[derive(Deserialize)]
struct QueueFetchQuery {
    sig: String,
    #[serde(default)]
    since: u64,
}

/// `GET /v1/bucket/{cap}/queue/{self_pub}?sig=<hex>&since=<u64>` — list every
/// non-expired delta queued for `self_pub` with `seq > since`.
///
/// Requires a valid Ed25519 signature by `self_pub` over
/// [`queue_fetch_bytes`] — proof the caller actually holds `self_pub`'s
/// private key, not merely the bucket capability, the same "read requires
/// proof-of-key" rule as [`pair_fetch`] — AND that `self_pub` is currently
/// authorized in the bucket. Unlike [`pair_fetch`], this never consumes:
/// deltas remain listable (subject to TTL expiry) across repeated fetches,
/// so the recipient's own `since` cursor — not server-side deletion — is
/// what drives incremental pull. An unknown/empty queue yields an empty
/// list rather than 404, matching [`list_records`]'s "unknown cap reads as
/// absent, not an error" behavior.
async fn queue_fetch(
    State(store): State<AppState>,
    Path((cap, pubkey_hex)): Path<(String, String)>,
    Query(q): Query<QueueFetchQuery>,
) -> Result<Json<Vec<QueueDelta>>, AppError> {
    let self_pub = decode_pubkey_hex(&pubkey_hex)?;
    let sig = hex::decode(&q.sig).map_err(|_| AppError::BadRequest("malformed signature"))?;
    verify_signature(&self_pub, &queue_fetch_bytes(&cap, &self_pub), &sig)?;

    let cap = Capability(cap);
    if !store.is_authorized(&cap, &self_pub)? {
        return Err(AppError::Forbidden);
    }
    let deltas = store.list_queue(&cap, &self_pub, q.since)?;
    Ok(Json(deltas))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RateLimitConfig;
    use crate::store::SqliteStore;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use http_body_util::BodyExt;
    use ratchet_crypto::IdentityKey;
    use tower::ServiceExt;

    fn test_app() -> (tempfile::TempDir, Router) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("test.db")).unwrap();
        (dir, app(Arc::new(store), None, false))
    }

    fn test_app_with_options(opts: crate::store::StoreOptions) -> (tempfile::TempDir, Router) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open_with_options(&dir.path().join("test.db"), opts).unwrap();
        (dir, app(Arc::new(store), None, false))
    }

    fn json_request(method: &str, uri: &str, body: &impl Serialize) -> Request {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap()
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Creates a bucket with a fresh, self-signed device identity, returning
    /// (identity, device_pub, capability string).
    async fn create_test_bucket(router: &Router) -> (IdentityKey, [u8; 32], String) {
        let device = IdentityKey::generate();
        let device_pub = device.verifying_key.to_bytes();
        let self_sig = device.sign(&bucket_create_bytes(&device_pub)).to_vec();

        let req = json_request(
            "POST",
            "/v1/bucket",
            &BucketCreate {
                device_pub,
                self_sig,
            },
        );
        let response = router.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = body_json(response).await;
        let cap = body["cap"].as_str().unwrap().to_string();
        (device, device_pub, cap)
    }

    fn sample_record(item_id: &str, version: u64, device_pub: [u8; 32]) -> Record {
        Record {
            item_id: item_id.to_string(),
            item_type_tag: 1,
            version,
            seal_format: 2,
            key_id: [0u8; 16],
            nonce: [7u8; 12],
            ct: vec![1, 2, 3, 4, 5],
            updated_at: 1_725_000_000,
            device_pub,
            sig: Vec::new(), // filled in by the caller after signing
            seq: 0,          // server-authoritative: overwritten on store
        }
    }

    #[tokio::test]
    async fn create_bucket_with_valid_self_sig_returns_capability() {
        let (_dir, router) = test_app();
        let (_device, _pub, cap) = create_test_bucket(&router).await;
        assert!(!cap.is_empty());
    }

    #[tokio::test]
    async fn create_bucket_with_invalid_self_sig_is_rejected() {
        let (_dir, router) = test_app();
        let device_pub = [9u8; 32];
        let req = json_request(
            "POST",
            "/v1/bucket",
            &BucketCreate {
                device_pub,
                self_sig: vec![0u8; 64], // garbage, does not verify
            },
        );
        let response = router.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn put_record_by_authorized_device_then_get_since_zero_returns_it() {
        let (_dir, router) = test_app();
        let (device, device_pub, cap) = create_test_bucket(&router).await;

        let mut rec = sample_record("item-1", 1, device_pub);
        rec.sig = device.sign(&record_signing_bytes(&cap, &rec)).to_vec();

        let put_req = json_request("PUT", &format!("/v1/bucket/{cap}/records/item-1"), &rec);
        let put_resp = router.clone().oneshot(put_req).await.unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);

        let get_req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/records?since=0"))
            .body(Body::empty())
            .unwrap();
        let get_resp = router.oneshot(get_req).await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let bytes = get_resp.into_body().collect().await.unwrap().to_bytes();
        let records: Vec<Record> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].item_id, "item-1");
        assert_eq!(records[0].ct, rec.ct);
    }

    /// The exact C1 bug, exercised end-to-end over HTTP: two records for
    /// DIFFERENT items that both have `version == 1` (both brand-new
    /// items) must still be distinguishable by the server-assigned `seq`,
    /// and `GET .../records?since=<seq_of_first>` must return only the
    /// second — something a `version`-based cursor could never do here,
    /// since both records share the same version.
    #[tokio::test]
    async fn put_record_assigns_increasing_seq_and_since_seq_returns_only_the_newer_one() {
        let (_dir, router) = test_app();
        let (device, device_pub, cap) = create_test_bucket(&router).await;

        let mut rec1 = sample_record("item-1", 1, device_pub);
        rec1.sig = device.sign(&record_signing_bytes(&cap, &rec1)).to_vec();
        let put1 = router
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/v1/bucket/{cap}/records/item-1"),
                &rec1,
            ))
            .await
            .unwrap();
        assert_eq!(put1.status(), StatusCode::OK);

        let mut rec2 = sample_record("item-2", 1, device_pub); // same version=1
        rec2.sig = device.sign(&record_signing_bytes(&cap, &rec2)).to_vec();
        let put2 = router
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/v1/bucket/{cap}/records/item-2"),
                &rec2,
            ))
            .await
            .unwrap();
        assert_eq!(put2.status(), StatusCode::OK);

        let get_all = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/records?since=0"))
            .body(Body::empty())
            .unwrap();
        let all_resp = router.clone().oneshot(get_all).await.unwrap();
        let bytes = all_resp.into_body().collect().await.unwrap().to_bytes();
        let records: Vec<Record> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(records.len(), 2);
        let seq1 = records.iter().find(|r| r.item_id == "item-1").unwrap().seq;
        let seq2 = records.iter().find(|r| r.item_id == "item-2").unwrap().seq;
        assert!(seq1 > 0, "server must assign a nonzero seq");
        assert!(
            seq2 > seq1,
            "seq must strictly increase even for records with identical version"
        );

        let get_since_first = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/records?since={seq1}"))
            .body(Body::empty())
            .unwrap();
        let since_resp = router.oneshot(get_since_first).await.unwrap();
        let bytes = since_resp.into_body().collect().await.unwrap().to_bytes();
        let records: Vec<Record> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            records.len(),
            1,
            "since=<seq_of_first> must return only the newer record"
        );
        assert_eq!(records[0].item_id, "item-2");
    }

    #[tokio::test]
    async fn put_record_signed_by_unauthorized_device_is_rejected() {
        let (_dir, router) = test_app();
        let (_owner, _owner_pub, cap) = create_test_bucket(&router).await;

        // A device that was never added to this bucket.
        let intruder = IdentityKey::generate();
        let intruder_pub = intruder.verifying_key.to_bytes();
        let mut rec = sample_record("item-1", 1, intruder_pub);
        rec.sig = intruder.sign(&record_signing_bytes(&cap, &rec)).to_vec();

        let req = json_request("PUT", &format!("/v1/bucket/{cap}/records/item-1"), &rec);
        let response = router.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn put_record_with_stale_version_is_conflict() {
        let (_dir, router) = test_app();
        let (device, device_pub, cap) = create_test_bucket(&router).await;

        let mut first = sample_record("item-1", 5, device_pub);
        first.sig = device.sign(&record_signing_bytes(&cap, &first)).to_vec();
        let resp1 = router
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/v1/bucket/{cap}/records/item-1"),
                &first,
            ))
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // Same version again: not a strict increase -> conflict.
        let mut stale = sample_record("item-1", 5, device_pub);
        stale.ct = vec![9, 9, 9];
        stale.sig = device.sign(&record_signing_bytes(&cap, &stale)).to_vec();
        let resp2 = router
            .oneshot(json_request(
                "PUT",
                &format!("/v1/bucket/{cap}/records/item-1"),
                &stale,
            ))
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn put_record_with_version_above_i64_max_is_bad_request_and_not_stored() {
        // `records.version` is stored as SQLite `i64`. A wire `u64` above
        // `i64::MAX` must be rejected with 400 *before* it ever reaches
        // storage — not silently wrapped to negative, and not treated as a
        // version-conflict (409), since there is nothing stored to
        // conflict with yet.
        let (_dir, router) = test_app();
        let (device, device_pub, cap) = create_test_bucket(&router).await;

        let mut rec = sample_record("item-1", u64::MAX, device_pub);
        rec.sig = device.sign(&record_signing_bytes(&cap, &rec)).to_vec();

        let put_resp = router
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/v1/bucket/{cap}/records/item-1"),
                &rec,
            ))
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::BAD_REQUEST);

        // Confirm it was never stored: a normal-versioned write for the
        // same item afterward must succeed as version 1 (not conflict),
        // and listing shows only that one record.
        let mut ok_rec = sample_record("item-1", 1, device_pub);
        ok_rec.sig = device.sign(&record_signing_bytes(&cap, &ok_rec)).to_vec();
        let ok_resp = router
            .clone()
            .oneshot(json_request(
                "PUT",
                &format!("/v1/bucket/{cap}/records/item-1"),
                &ok_rec,
            ))
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        let get_req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/records?since=0"))
            .body(Body::empty())
            .unwrap();
        let get_resp = router.oneshot(get_req).await.unwrap();
        let bytes = get_resp.into_body().collect().await.unwrap().to_bytes();
        let records: Vec<Record> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].version, 1);
    }

    #[tokio::test]
    async fn record_signed_for_a_different_capability_is_rejected() {
        let (_dir, router) = test_app();
        let (device_a, device_a_pub, cap_a) = create_test_bucket(&router).await;
        let (device_b, _device_b_pub, cap_b) = create_test_bucket(&router).await;

        // Authorize device A into bucket B too, so the *only* thing standing
        // between "accepted" and "rejected" is the capability binding in the
        // signature — not authorization.
        let add_entry = DeviceEntry {
            device_pub: device_a_pub,
            authorized_by: device_b.verifying_key.to_bytes(),
            auth_sig: device_b
                .sign(&authorize_device_bytes(&cap_b, &device_a_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let add_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap_b}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(add_resp.status(), StatusCode::CREATED);

        // Sign a record for bucket A...
        let mut rec = sample_record("item-1", 1, device_a_pub);
        rec.sig = device_a.sign(&record_signing_bytes(&cap_a, &rec)).to_vec();

        // ...but replay it against bucket B, where device A IS authorized.
        let replay_resp = router
            .oneshot(json_request(
                "PUT",
                &format!("/v1/bucket/{cap_b}/records/item-1"),
                &rec,
            ))
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn records_since_non_numeric_is_bad_request() {
        let (_dir, router) = test_app();
        let (_device, _pub, cap) = create_test_bucket(&router).await;

        let req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/records?since=notanumber"))
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn oversized_body_is_rejected() {
        let (_dir, router) = test_app();
        let huge = vec![0u8; MAX_BODY_BYTES + 1024];
        let req = Request::builder()
            .method("POST")
            .uri("/v1/bucket")
            .header("content-type", "application/json")
            .body(Body::from(huge))
            .unwrap();
        let response = router.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn devices_can_be_listed_added_and_revoked_by_another_device() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let newcomer = IdentityKey::generate();
        let newcomer_pub = newcomer.verifying_key.to_bytes();
        let add_entry = DeviceEntry {
            device_pub: newcomer_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &newcomer_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let add_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(add_resp.status(), StatusCode::CREATED);

        let list_req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/devices"))
            .body(Body::empty())
            .unwrap();
        let list_resp = router.clone().oneshot(list_req).await.unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let bytes = list_resp.into_body().collect().await.unwrap().to_bytes();
        let devices: Vec<DeviceEntry> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(devices.len(), 2);

        // Owner revokes the newcomer (a device other than the newcomer),
        // signing the dedicated revoke domain (NOT authorize_device_bytes),
        // with a fresh (higher-than-the-add's) op_counter.
        let revoke = RevokeDevice {
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&revoke_device_bytes(&cap, &newcomer_pub, 2))
                .to_vec(),
            op_counter: 2,
        };
        let pubkey_hex = hex::encode(newcomer_pub);
        let revoke_resp = router
            .oneshot(json_request(
                "DELETE",
                &format!("/v1/bucket/{cap}/devices/{pubkey_hex}"),
                &revoke,
            ))
            .await
            .unwrap();
        assert_eq!(revoke_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_device_cannot_revoke_itself() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let revoke = RevokeDevice {
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&revoke_device_bytes(&cap, &owner_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let pubkey_hex = hex::encode(owner_pub);
        let response = router
            .oneshot(json_request(
                "DELETE",
                &format!("/v1/bucket/{cap}/devices/{pubkey_hex}"),
                &revoke,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// The vulnerability this fix closes: `GET /devices` publishes every
    /// device's add-time `auth_sig` to anyone holding the capability. Before
    /// the fix, `DELETE /devices/{pubkey}` verified against
    /// `authorize_device_bytes` — the SAME bytes an add-sig covers — so
    /// replaying a device's own publicly-readable add-sig back as a revoke
    /// attestation would succeed, letting a bare capability-holder (no
    /// private key at all) evict any device. Revoke now verifies against
    /// the distinct `revoke_device_bytes` domain, so that replay must fail.
    #[tokio::test]
    async fn replaying_a_devices_add_sig_as_a_revoke_sig_is_rejected() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let newcomer = IdentityKey::generate();
        let newcomer_pub = newcomer.verifying_key.to_bytes();
        let add_entry = DeviceEntry {
            device_pub: newcomer_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &newcomer_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let add_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(add_resp.status(), StatusCode::CREATED);

        // Fetch the newcomer's entry back out via GET /devices, exactly as
        // an attacker holding only the capability could.
        let list_req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/devices"))
            .body(Body::empty())
            .unwrap();
        let list_resp = router.clone().oneshot(list_req).await.unwrap();
        let bytes = list_resp.into_body().collect().await.unwrap().to_bytes();
        let devices: Vec<DeviceEntry> = serde_json::from_slice(&bytes).unwrap();
        let newcomer_entry = devices
            .iter()
            .find(|d| d.device_pub == newcomer_pub)
            .unwrap();

        // Replay that add-time auth_sig verbatim as a revoke attestation
        // (even carrying forward its own op_counter, which is otherwise a
        // plausible-looking "next" value) — it must still fail purely on
        // signing-domain grounds.
        let replay = RevokeDevice {
            authorized_by: newcomer_entry.authorized_by,
            auth_sig: newcomer_entry.auth_sig.clone(),
            op_counter: newcomer_entry.op_counter,
        };
        let pubkey_hex = hex::encode(newcomer_pub);
        let response = router
            .oneshot(json_request(
                "DELETE",
                &format!("/v1/bucket/{cap}/devices/{pubkey_hex}"),
                &replay,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn add_device_signed_by_an_unauthorized_device_is_rejected() {
        let (_dir, router) = test_app();
        let (_owner, _owner_pub, cap) = create_test_bucket(&router).await;

        let outsider = IdentityKey::generate();
        let outsider_pub = outsider.verifying_key.to_bytes();
        let newcomer_pub = [0xAAu8; 32];

        let add_entry = DeviceEntry {
            device_pub: newcomer_pub,
            authorized_by: outsider_pub,
            auth_sig: outsider
                .sign(&authorize_device_bytes(&cap, &newcomer_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let response = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// The Task 2 anti-replay fix: an attacker who captures a legitimate,
    /// already-accepted `add_device` request (signature + body, verbatim)
    /// must not be able to resubmit it later — e.g. to silently re-authorize
    /// a device that has since been revoked. Replaying the identical
    /// request (same `op_counter`) is rejected with 409, not re-applied.
    #[tokio::test]
    async fn replaying_an_add_device_request_with_a_stale_op_counter_is_conflict() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let newcomer = IdentityKey::generate();
        let newcomer_pub = newcomer.verifying_key.to_bytes();
        let add_entry = DeviceEntry {
            device_pub: newcomer_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &newcomer_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let first = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::CREATED);

        // Revoke the newcomer with a fresh counter (2).
        let revoke = RevokeDevice {
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&revoke_device_bytes(&cap, &newcomer_pub, 2))
                .to_vec(),
            op_counter: 2,
        };
        let pubkey_hex = hex::encode(newcomer_pub);
        let revoke_resp = router
            .clone()
            .oneshot(json_request(
                "DELETE",
                &format!("/v1/bucket/{cap}/devices/{pubkey_hex}"),
                &revoke,
            ))
            .await
            .unwrap();
        assert_eq!(revoke_resp.status(), StatusCode::OK);

        // Replay the ORIGINAL add-device request verbatim (op_counter=1,
        // the same, still cryptographically-valid signature). This must be
        // rejected as stale, not silently re-authorize the revoked device.
        let replay_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::CONFLICT);

        // Confirm the device is still NOT authorized: the replay achieved
        // nothing, in particular no forged write went through.
        let list_req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/devices"))
            .body(Body::empty())
            .unwrap();
        let list_resp = router.oneshot(list_req).await.unwrap();
        let bytes = list_resp.into_body().collect().await.unwrap().to_bytes();
        let devices: Vec<DeviceEntry> = serde_json::from_slice(&bytes).unwrap();
        assert!(
            !devices.iter().any(|d| d.device_pub == newcomer_pub),
            "the revoked device must still be absent after the replay attempt"
        );
    }

    /// Same anti-replay property, for revoke: a captured revoke request
    /// cannot be resubmitted later with its original (now-stale)
    /// `op_counter` — even against a re-added device that happens to share
    /// the same target pubkey.
    #[tokio::test]
    async fn replaying_a_revoke_device_request_with_a_stale_op_counter_is_conflict() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let newcomer = IdentityKey::generate();
        let newcomer_pub = newcomer.verifying_key.to_bytes();
        let add_entry = DeviceEntry {
            device_pub: newcomer_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &newcomer_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();

        let revoke = RevokeDevice {
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&revoke_device_bytes(&cap, &newcomer_pub, 2))
                .to_vec(),
            op_counter: 2,
        };
        let pubkey_hex = hex::encode(newcomer_pub);
        let first_revoke = router
            .clone()
            .oneshot(json_request(
                "DELETE",
                &format!("/v1/bucket/{cap}/devices/{pubkey_hex}"),
                &revoke,
            ))
            .await
            .unwrap();
        assert_eq!(first_revoke.status(), StatusCode::OK);

        // Re-add the same device at a fresh counter (3).
        let re_add = DeviceEntry {
            op_counter: 3,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &newcomer_pub, 3))
                .to_vec(),
            ..add_entry
        };
        let re_add_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &re_add,
            ))
            .await
            .unwrap();
        assert_eq!(re_add_resp.status(), StatusCode::CREATED);

        // Replay the ORIGINAL revoke request (op_counter=2, now stale since
        // the bucket's counter has advanced to 3). Must not evict the
        // freshly re-added device.
        let replay_resp = router
            .clone()
            .oneshot(json_request(
                "DELETE",
                &format!("/v1/bucket/{cap}/devices/{pubkey_hex}"),
                &revoke,
            ))
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::CONFLICT);

        let list_req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/devices"))
            .body(Body::empty())
            .unwrap();
        let list_resp = router.oneshot(list_req).await.unwrap();
        let bytes = list_resp.into_body().collect().await.unwrap().to_bytes();
        let devices: Vec<DeviceEntry> = serde_json::from_slice(&bytes).unwrap();
        assert!(
            devices.iter().any(|d| d.device_pub == newcomer_pub),
            "the replayed stale revoke must not have evicted the re-added device"
        );
    }

    /// The counter-exhaustion DoS fix, exercised end-to-end over HTTP: a
    /// device mutation must present the *exact successor* of the bucket's
    /// current device-mutation counter, not merely a greater value. A
    /// request that skips ahead — including straight to `u64::MAX`, which
    /// under a bare `>` check would have permanently bricked every future
    /// device mutation on the bucket (no signature can ever present a
    /// counter greater than `u64::MAX`) — is rejected with 409, and the
    /// bucket remains fully usable via the correct next counter afterward.
    #[tokio::test]
    async fn add_device_with_a_non_successor_op_counter_is_conflict_and_bucket_stays_usable() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let newcomer = IdentityKey::generate();
        let newcomer_pub = newcomer.verifying_key.to_bytes();

        // current = 0 (only the founder registered so far), so the only
        // valid next counter is 1. Both a modest skip-ahead and the
        // maximal exhaustion attempt must be rejected identically.
        for bad_counter in [5u64, u64::MAX] {
            let add_entry = DeviceEntry {
                device_pub: newcomer_pub,
                authorized_by: owner_pub,
                auth_sig: owner
                    .sign(&authorize_device_bytes(&cap, &newcomer_pub, bad_counter))
                    .to_vec(),
                op_counter: bad_counter,
            };
            let resp = router
                .clone()
                .oneshot(json_request(
                    "POST",
                    &format!("/v1/bucket/{cap}/devices"),
                    &add_entry,
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::CONFLICT,
                "op_counter={bad_counter} must be rejected as a non-successor"
            );
        }

        // The bucket is not wedged: the correct successor (1) still works.
        let good_entry = DeviceEntry {
            device_pub: newcomer_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &newcomer_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let good_resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &good_entry,
            ))
            .await
            .unwrap();
        assert_eq!(good_resp.status(), StatusCode::CREATED);
    }

    fn pairing_payload(recipient_pub: [u8; 32], depositor_pub: [u8; 32]) -> PairingPayload {
        PairingPayload {
            recipient_pub,
            nonce: [3u8; 12],
            ct: vec![9, 9, 9, 9],
            depositor_pub,
            sig: Vec::new(), // filled in by the caller after signing
        }
    }

    #[tokio::test]
    async fn pair_deposit_by_an_authorized_device_then_fetch_by_recipient_round_trips_and_consumes()
    {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        // The recipient device must already be authorized (as it would be,
        // by the time A deposits — A's `pair_approve` authorizes B first).
        let recipient = IdentityKey::generate();
        let recipient_pub = recipient.verifying_key.to_bytes();
        let add_entry = DeviceEntry {
            device_pub: recipient_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &recipient_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        let add_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(add_resp.status(), StatusCode::CREATED);

        let mut payload = pairing_payload(recipient_pub, owner_pub);
        payload.sig = owner.sign(&pairing_deposit_bytes(&cap, &payload)).to_vec();
        let recipient_hex = hex::encode(recipient_pub);
        let deposit_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/pair/{recipient_hex}"),
                &payload,
            ))
            .await
            .unwrap();
        assert_eq!(deposit_resp.status(), StatusCode::CREATED);

        let fetch_sig = hex::encode(recipient.sign(&pairing_fetch_bytes(&cap, &recipient_pub)));
        let fetch_req = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/pair/{recipient_hex}?sig={fetch_sig}"
            ))
            .body(Body::empty())
            .unwrap();
        let fetch_resp = router.clone().oneshot(fetch_req).await.unwrap();
        assert_eq!(fetch_resp.status(), StatusCode::OK);
        let bytes = fetch_resp.into_body().collect().await.unwrap().to_bytes();
        let fetched: PairingPayload = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(fetched.ct, payload.ct);

        // One-time: a second fetch with an equally valid signature finds
        // nothing, because the payload was already consumed.
        let fetch_req2 = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/pair/{recipient_hex}?sig={fetch_sig}"
            ))
            .body(Body::empty())
            .unwrap();
        let fetch_resp2 = router.oneshot(fetch_req2).await.unwrap();
        assert_eq!(fetch_resp2.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn pair_deposit_signed_by_an_unauthorized_device_is_rejected() {
        let (_dir, router) = test_app();
        let (_owner, _owner_pub, cap) = create_test_bucket(&router).await;

        let outsider = IdentityKey::generate();
        let outsider_pub = outsider.verifying_key.to_bytes();
        let recipient_pub = [0xAAu8; 32];

        let mut payload = pairing_payload(recipient_pub, outsider_pub);
        payload.sig = outsider
            .sign(&pairing_deposit_bytes(&cap, &payload))
            .to_vec();
        let recipient_hex = hex::encode(recipient_pub);
        let resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/pair/{recipient_hex}"),
                &payload,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn pair_deposit_with_invalid_signature_is_rejected() {
        let (_dir, router) = test_app();
        let (_owner, owner_pub, cap) = create_test_bucket(&router).await;

        let mut payload = pairing_payload([0xAAu8; 32], owner_pub);
        payload.sig = vec![0u8; 64]; // garbage, does not verify
        let recipient_hex = hex::encode(payload.recipient_pub);
        let resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/pair/{recipient_hex}"),
                &payload,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// A device that is NOT the recipient (no private key for
    /// `recipient_pub`, even holding the capability) cannot fetch a payload
    /// addressed to someone else.
    #[tokio::test]
    async fn pair_fetch_with_wrong_signer_is_rejected() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let recipient = IdentityKey::generate();
        let recipient_pub = recipient.verifying_key.to_bytes();
        let add_entry = DeviceEntry {
            device_pub: recipient_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &recipient_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();

        let mut payload = pairing_payload(recipient_pub, owner_pub);
        payload.sig = owner.sign(&pairing_deposit_bytes(&cap, &payload)).to_vec();
        let recipient_hex = hex::encode(recipient_pub);
        router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/pair/{recipient_hex}"),
                &payload,
            ))
            .await
            .unwrap();

        // An attacker holding only the capability, signing with SOME OTHER
        // key (not recipient's), must not be able to fetch/consume it.
        let attacker = IdentityKey::generate();
        let forged_sig = hex::encode(attacker.sign(&pairing_fetch_bytes(&cap, &recipient_pub)));
        let fetch_req = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/pair/{recipient_hex}?sig={forged_sig}"
            ))
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(fetch_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // The genuine recipient can still fetch it afterward — the failed
        // attempt above didn't consume it.
        let real_sig = hex::encode(recipient.sign(&pairing_fetch_bytes(&cap, &recipient_pub)));
        let fetch_req2 = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/pair/{recipient_hex}?sig={real_sig}"
            ))
            .body(Body::empty())
            .unwrap();
        let resp2 = router.oneshot(fetch_req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn pair_fetch_with_nothing_deposited_is_not_found() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        // Recipient is authorized (as it would be by the time B fetches:
        // `pair_approve` authorizes B before depositing) but A never got
        // around to depositing anything for it.
        let recipient = IdentityKey::generate();
        let recipient_pub = recipient.verifying_key.to_bytes();
        let add_entry = DeviceEntry {
            device_pub: recipient_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(&cap, &recipient_pub, 1))
                .to_vec(),
            op_counter: 1,
        };
        router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();

        let recipient_hex = hex::encode(recipient_pub);
        let sig = hex::encode(recipient.sign(&pairing_fetch_bytes(&cap, &recipient_pub)));
        let req = Request::builder()
            .method("GET")
            .uri(format!("/v1/bucket/{cap}/pair/{recipient_hex}?sig={sig}"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// App-level wiring test for Task 3: with a `bucket_create_burst = 1`
    /// limiter attached, a second `POST /v1/bucket` from the same client IP
    /// within the window is rejected `429` (with a `Retry-After` header),
    /// even though the general per-IP quota is generous — proving the
    /// stricter bucket-create quota is actually enforced end-to-end through
    /// the middleware, not just at the `Limiters` unit level.
    #[tokio::test]
    async fn second_bucket_create_from_same_ip_within_burst_is_rate_limited() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("test.db")).unwrap();
        let cfg = RateLimitConfig {
            enabled: true,
            per_ip_per_minute: 1000,
            per_ip_burst: 1000,
            bucket_create_per_hour: 1000,
            bucket_create_burst: 1,
            trust_forwarded_for: false,
        };
        let limiters = crate::ratelimit::Limiters::from_config(&cfg);
        let router = app(Arc::new(store), Some(limiters), false);

        // `rate_limit_mw` extracts `ConnectInfo<SocketAddr>`; a `oneshot`
        // request has no real TCP peer, so insert it as a request extension
        // exactly as the plain-HTTP and TLS serve paths do (see tls.rs's
        // `with_connect_info`).
        let peer: std::net::SocketAddr = "203.0.113.55:4242".parse().unwrap();
        let mk_request = || {
            let device = IdentityKey::generate();
            let device_pub = device.verifying_key.to_bytes();
            let self_sig = device.sign(&bucket_create_bytes(&device_pub)).to_vec();
            let mut req = json_request(
                "POST",
                "/v1/bucket",
                &BucketCreate {
                    device_pub,
                    self_sig,
                },
            );
            req.extensions_mut().insert(ConnectInfo(peer));
            req
        };

        let first = router.clone().oneshot(mk_request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::CREATED);

        let second = router.oneshot(mk_request()).await.unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(second
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER));
        let body = body_json(second).await;
        assert_eq!(body["error"], "rate limited");
    }

    fn queue_delta(recipient_pub: [u8; 32], sender_pub: [u8; 32]) -> QueueDelta {
        QueueDelta {
            recipient_pub,
            sender_pub,
            ct: vec![9, 9, 9, 9],
            sig: Vec::new(), // filled in by the caller after signing
            seq: 0,          // server-authoritative: overwritten on store
        }
    }

    /// Authorizes `device_pub` in `cap`, signed by `owner`/`owner_pub` with
    /// `op_counter`. Shared setup for the queue tests below, which all need
    /// the recipient (and sometimes the sender) authorized before
    /// depositing/fetching.
    async fn authorize(
        router: &Router,
        cap: &str,
        owner: &IdentityKey,
        owner_pub: [u8; 32],
        device_pub: [u8; 32],
        op_counter: u64,
    ) {
        let add_entry = DeviceEntry {
            device_pub,
            authorized_by: owner_pub,
            auth_sig: owner
                .sign(&authorize_device_bytes(cap, &device_pub, op_counter))
                .to_vec(),
            op_counter,
        };
        let resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/devices"),
                &add_entry,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn queue_deposit_by_an_authorized_device_then_fetch_by_recipient_round_trips() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let recipient = IdentityKey::generate();
        let recipient_pub = recipient.verifying_key.to_bytes();
        authorize(&router, &cap, &owner, owner_pub, recipient_pub, 1).await;

        let mut delta = queue_delta(recipient_pub, owner_pub);
        delta.sig = owner.sign(&queue_deposit_bytes(&cap, &delta)).to_vec();
        let recipient_hex = hex::encode(recipient_pub);
        let deposit_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{recipient_hex}"),
                &delta,
            ))
            .await
            .unwrap();
        assert_eq!(deposit_resp.status(), StatusCode::CREATED);
        let body = body_json(deposit_resp).await;
        assert_eq!(body["seq"], 1);

        let fetch_sig = hex::encode(recipient.sign(&queue_fetch_bytes(&cap, &recipient_pub)));
        let fetch_req = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/queue/{recipient_hex}?sig={fetch_sig}&since=0"
            ))
            .body(Body::empty())
            .unwrap();
        let fetch_resp = router.clone().oneshot(fetch_req).await.unwrap();
        assert_eq!(fetch_resp.status(), StatusCode::OK);
        let bytes = fetch_resp.into_body().collect().await.unwrap().to_bytes();
        let fetched: Vec<QueueDelta> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].ct, delta.ct);
        assert_eq!(fetched[0].seq, 1);

        // Not one-time: a second fetch (even with since=0) sees it again —
        // the queue is a read-many log, not a one-shot mailbox.
        let fetch_req2 = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/queue/{recipient_hex}?sig={fetch_sig}&since=0"
            ))
            .body(Body::empty())
            .unwrap();
        let fetch_resp2 = router.clone().oneshot(fetch_req2).await.unwrap();
        assert_eq!(fetch_resp2.status(), StatusCode::OK);
        let bytes = fetch_resp2.into_body().collect().await.unwrap().to_bytes();
        let fetched2: Vec<QueueDelta> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(fetched2.len(), 1);

        // since=<seq> filters it out.
        let fetch_req3 = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/queue/{recipient_hex}?sig={fetch_sig}&since=1"
            ))
            .body(Body::empty())
            .unwrap();
        let fetch_resp3 = router.oneshot(fetch_req3).await.unwrap();
        let bytes = fetch_resp3.into_body().collect().await.unwrap().to_bytes();
        let fetched3: Vec<QueueDelta> = serde_json::from_slice(&bytes).unwrap();
        assert!(fetched3.is_empty());
    }

    #[tokio::test]
    async fn queue_deposit_signed_by_an_unauthorized_device_is_rejected() {
        let (_dir, router) = test_app();
        let (_owner, _owner_pub, cap) = create_test_bucket(&router).await;

        let outsider = IdentityKey::generate();
        let outsider_pub = outsider.verifying_key.to_bytes();
        let recipient_pub = [0xAAu8; 32];

        let mut delta = queue_delta(recipient_pub, outsider_pub);
        delta.sig = outsider.sign(&queue_deposit_bytes(&cap, &delta)).to_vec();
        let recipient_hex = hex::encode(recipient_pub);
        let resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{recipient_hex}"),
                &delta,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// The DoS-bound fix: even a fully authorized sender cannot deposit to
    /// an arbitrary, fabricated `recipient_pub` that isn't itself a
    /// currently-authorized device in the bucket — otherwise the queue
    /// would be the one storage surface with no per-bucket bound (pairing
    /// and records both bound per-bucket; queue only bounded per-recipient).
    #[tokio::test]
    async fn queue_deposit_to_an_unauthorized_recipient_is_rejected() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        // `owner` is authorized; the recipient below never was.
        let unauthorized_recipient_pub = [0xBBu8; 32];
        let mut delta = queue_delta(unauthorized_recipient_pub, owner_pub);
        delta.sig = owner.sign(&queue_deposit_bytes(&cap, &delta)).to_vec();
        let recipient_hex = hex::encode(unauthorized_recipient_pub);
        let resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{recipient_hex}"),
                &delta,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn queue_deposit_with_invalid_signature_is_rejected() {
        let (_dir, router) = test_app();
        let (_owner, owner_pub, cap) = create_test_bucket(&router).await;

        let mut delta = queue_delta([0xAAu8; 32], owner_pub);
        delta.sig = vec![0u8; 64]; // garbage, does not verify
        let recipient_hex = hex::encode(delta.recipient_pub);
        let resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{recipient_hex}"),
                &delta,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn queue_deposit_with_path_body_recipient_mismatch_is_bad_request() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let mut delta = queue_delta([1u8; 32], owner_pub);
        delta.sig = owner.sign(&queue_deposit_bytes(&cap, &delta)).to_vec();
        // Path pubkey deliberately does not match the body's recipient_pub.
        let wrong_hex = hex::encode([2u8; 32]);
        let resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{wrong_hex}"),
                &delta,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// A device that is NOT the recipient (no private key for
    /// `recipient_pub`, even holding the capability) cannot fetch deltas
    /// addressed to someone else.
    #[tokio::test]
    async fn queue_fetch_with_wrong_signer_is_rejected() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let recipient = IdentityKey::generate();
        let recipient_pub = recipient.verifying_key.to_bytes();
        authorize(&router, &cap, &owner, owner_pub, recipient_pub, 1).await;

        let mut delta = queue_delta(recipient_pub, owner_pub);
        delta.sig = owner.sign(&queue_deposit_bytes(&cap, &delta)).to_vec();
        let recipient_hex = hex::encode(recipient_pub);
        router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{recipient_hex}"),
                &delta,
            ))
            .await
            .unwrap();

        let attacker = IdentityKey::generate();
        let forged_sig = hex::encode(attacker.sign(&queue_fetch_bytes(&cap, &recipient_pub)));
        let fetch_req = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/queue/{recipient_hex}?sig={forged_sig}&since=0"
            ))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(fetch_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn queue_fetch_with_nothing_deposited_is_an_empty_list_not_an_error() {
        let (_dir, router) = test_app();
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let recipient = IdentityKey::generate();
        let recipient_pub = recipient.verifying_key.to_bytes();
        authorize(&router, &cap, &owner, owner_pub, recipient_pub, 1).await;

        let sig = hex::encode(recipient.sign(&queue_fetch_bytes(&cap, &recipient_pub)));
        let recipient_hex = hex::encode(recipient_pub);
        let req = Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/bucket/{cap}/queue/{recipient_hex}?sig={sig}&since=0"
            ))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let deltas: Vec<QueueDelta> = serde_json::from_slice(&bytes).unwrap();
        assert!(deltas.is_empty());
    }

    /// A recipient's queue at its per-recipient cap rejects a further
    /// deposit with `507 Insufficient Storage`, mirroring the pairing
    /// bucket / record-storage caps' HTTP mapping.
    #[tokio::test]
    async fn queue_deposit_over_the_per_recipient_cap_is_insufficient_storage() {
        let opts = crate::store::StoreOptions {
            max_queue_per_recipient: 1,
            ..Default::default()
        };
        let (_dir, router) = test_app_with_options(opts);
        let (owner, owner_pub, cap) = create_test_bucket(&router).await;

        let recipient = IdentityKey::generate();
        let recipient_pub = recipient.verifying_key.to_bytes();
        authorize(&router, &cap, &owner, owner_pub, recipient_pub, 1).await;
        let recipient_hex = hex::encode(recipient_pub);

        let mut first = queue_delta(recipient_pub, owner_pub);
        first.sig = owner.sign(&queue_deposit_bytes(&cap, &first)).to_vec();
        let first_resp = router
            .clone()
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{recipient_hex}"),
                &first,
            ))
            .await
            .unwrap();
        assert_eq!(first_resp.status(), StatusCode::CREATED);

        let mut second = queue_delta(recipient_pub, owner_pub);
        second.ct = vec![1, 1, 1];
        second.sig = owner.sign(&queue_deposit_bytes(&cap, &second)).to_vec();
        let second_resp = router
            .oneshot(json_request(
                "POST",
                &format!("/v1/bucket/{cap}/queue/{recipient_hex}"),
                &second,
            ))
            .await
            .unwrap();
        assert_eq!(second_resp.status(), StatusCode::INSUFFICIENT_STORAGE);
    }
}
