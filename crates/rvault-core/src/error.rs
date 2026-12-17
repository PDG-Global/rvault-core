// SPDX-License-Identifier: AGPL-3.0-or-later
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("wrong master password")]
    BadPassword,
    #[error("item not found: {0}")]
    NotFound(String),
    /// An item is sealed under a `key_id` this device does not hold yet
    /// (typically an item from a newer key rotation that hasn't been received).
    /// The contained string is the non-secret hex `key_id`.
    #[error(
        "item is sealed under key {0} which this device does not hold yet — run sync to receive it"
    )]
    UnknownKey(String),
    #[error("storage: {0}")]
    Storage(String),
    /// The MAC'd control blob failed integrity: tampering, or a downgrade
    /// attempt (spec §4.3). The vault opens for reading and export; every
    /// control operation (sync, pairing, rotation) fails closed with this.
    #[error("vault control data failed integrity check")]
    ControlTampered,
    /// The item is a sealed delete marker (E-update/delete): visible to
    /// the sync machinery as version memory, but not a readable item.
    #[error("item was deleted: {0}")]
    Deleted(String),
    /// The server rate-limited this client: HTTP 429 answered a request
    /// AND its bounded `Retry-After` retry. Fully recoverable — the
    /// attempt changed no local state, so the next sync simply tries
    /// again. Distinct from a generic [`Error::Sync`] so callers can say
    /// "slowing down, will retry" instead of showing a failure (Thomas,
    /// gate).
    #[error("server rate limit reached — the next sync retries")]
    RateLimited,
    /// The other device hasn't posted the awaited pairbox slot yet (R6:
    /// B's match confirmation). Transient — the caller re-polls; distinct
    /// from a failure so UIs don't render it as one.
    #[error("the other device hasn't confirmed yet — waiting")]
    PairingWaiting,
    /// A pairing ceremony aborted with a real failure (commitment
    /// mismatch, malformed slot, ...) — distinct from [`Error::Sync`] so
    /// the UI can show the ceremony-specific guidance.
    #[error("pairing failed: {0}")]
    Pairing(String),
    /// This pairing code is burned — an abort already happened (a Don't
    /// match, a mismatch, a cancel), so the pairbox refuses further
    /// writes until the TTL. Start a new invite.
    #[error("this pairing code was burned — start a new invite")]
    PairingBurned,
    /// The pairbox join slot is already taken by someone else's write —
    /// the clearest sign of interception (or a reused code). Abort; do
    /// not retry the same code.
    #[error("someone else already joined this pairing code — aborting; start a new invite")]
    PairingConflict,
    /// An epoch mutation (or a post-genesis pairing) that only an admin
    /// device may perform. Carries the action ("add a device", "pair new
    /// devices", ...). Typed, never a substring to match.
    #[error("only an admin device may {0}")]
    NotAdmin(String),
    #[error("serialization: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// A sync-server request failed (network error, non-success HTTP
    /// status, or a malformed response).
    ///
    /// Deliberately never built from `reqwest::Error`'s own `Display` (via
    /// a blanket `From` impl): `reqwest::Error::to_string()` includes the
    /// request URL when the error is request-associated, and every sync
    /// endpoint URL embeds the bearer capability
    /// (`/v1/bucket/{cap}/...`). Call sites in `sync` construct this
    /// variant with a hand-written, capability-free message instead.
    #[error("sync: {0}")]
    Sync(String),
    #[error("export failed: {0}")]
    Export(String),
    #[error("password rejected: {0}")]
    WeakPassword(String),
}

impl From<ratchet_crypto::Error> for Error {
    fn from(e: ratchet_crypto::Error) -> Self {
        Error::Crypto(e.to_string())
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Storage(e.to_string())
    }
}
