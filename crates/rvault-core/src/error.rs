// SPDX-License-Identifier: AGPL-3.0-only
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
