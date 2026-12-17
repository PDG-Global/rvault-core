// SPDX-License-Identifier: AGPL-3.0-or-later
//! rvault blind sync server storage.
//!
//! This crate is the zero-knowledge boundary of the rvault sync server: it
//! stores and forwards opaque, already-sealed [`rvault_proto::Record`]s,
//! device public keys, and signatures on behalf of a bucket identified by a
//! high-entropy [`rvault_proto::Capability`]. It never sees plaintext and
//! has no dependency on any decrypt-capable crypto crate (no
//! `rvault-core`) — the SQL layer here treats every ciphertext, nonce, and
//! signature as an opaque blob.
pub mod app;
pub mod config;
pub mod epoch;
pub mod ratelimit;
pub mod store;
pub mod tls;
pub use app::app;
pub use store::{BlobStore, ServerError, SqliteStore, StoreOptions};
