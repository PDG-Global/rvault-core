// SPDX-License-Identifier: AGPL-3.0-or-later
//! rvault core: local zero-knowledge vault.

// The test-only cheap KDF feature must never reach a release build: enabled
// where `debug_assertions` are off, it can only be a mistake (or a future
// dependency-graph change), and a shipped binary would silently wrap new
// vaults ~400x cheaper to brute-force than intended (1 MiB/t=1 vs the
// production 64 MiB/t=6 — 64x memory x 6x passes). Fail the build loudly.
// Accepted consequence, documented: `cargo test --release` is unsupported
// while any dev-dependency enables cheap-test-kdf (release-mode test builds
// have debug_assertions off, so this guard fires); run the suite in the
// default dev profile, which CI does.
#[cfg(all(feature = "cheap-test-kdf", not(debug_assertions)))]
compile_error!(
    "cheap-test-kdf is test-only and requires debug_assertions; \
     release builds must not enable it (cargo test --release is unsupported)"
);

pub mod error;
pub use error::{Error, Result};
pub mod crypto {
    pub use ratchet_crypto::cipher;
    pub use ratchet_crypto::*;
}
pub mod vault_key;
pub use vault_key::{VaultKey, WrappedKey};
pub mod item;
pub use item::{Item, ItemBody, ItemType, Login, SealedItem};
pub mod store;
pub use store::Store;
pub mod keyring;

pub mod control;

pub mod epoch;

pub mod epoch_flow;
pub mod epoch_label;
pub use keyring::Keyring;
mod device;
pub mod vault;
pub use vault::{ExportSelection, Vault};
pub mod password_gen;
pub use password_gen::generate_password;
pub mod password_policy;
pub use password_policy::{check_password_policy, MIN_PASSWORD_LEN};
pub mod totp;
pub use totp::TotpCode;
pub mod sync;
pub use sync::SyncReport;
pub mod pair;
pub mod ratchet_session;
pub mod tombstone;
pub mod wordlist;
pub use pair::{
    PairingInvite, PairingInviteState, PairingJoin, PairingJoinState, SealedPairingInviteState,
    SealedPairingJoinState,
};
