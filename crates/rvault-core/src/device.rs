// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-device Ed25519 identity, used to sign sync writes.
//!
//! The device signing key is generated once per vault (lazily, on first
//! use) and persisted **encrypted under the vault key** in vault meta under
//! [`META_DEVICE_IDENTITY`], so it is stable across `Vault::open`s but never
//! stored in cleartext. Losing the vault (and its key) loses the device
//! identity along with it — that's fine for C1 (device identity is local
//! provenance for sync signatures, not a backup credential).

use crate::vault_key::VaultKey;
use crate::{Error, Result};
use ratchet_crypto::cipher::{generate_nonce, Cipher};
use ratchet_crypto::{IdentityKey, SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Vault meta key the wrapped device identity is stored under.
pub const META_DEVICE_IDENTITY: &str = "device_identity";

/// Domain-separation AAD for wrapping the device signing key. Distinct from
/// every other AEAD use in this crate (vault-key wrap, item seal) so a
/// ciphertext from one context can never be replayed/confused as another.
const WRAP_AAD: &[u8] = b"rvault-device-identity-v1";

/// On-disk (meta) representation of the wrapped device signing key: a fresh
/// nonce plus the AEAD ciphertext (tag included) of the 32-byte Ed25519
/// signing-key seed.
#[derive(Serialize, Deserialize)]
struct WrappedIdentity {
    nonce: [u8; 12],
    ct: Vec<u8>,
}

/// Encrypts `identity`'s signing-key seed under the vault key, ready to be
/// stored in meta. Shared by [`wrap_new_identity`] (fresh identity) and
/// [`install`] (a specific, externally-supplied identity — C2 Task 3
/// pairing).
fn wrap_identity(identity: &IdentityKey, vk: &VaultKey) -> Result<WrappedIdentity> {
    // `SigningKey::to_bytes()` returns the 32-byte seed the key was
    // generated from; wrapped in `Zeroizing` so the plaintext seed is wiped
    // as soon as it goes out of scope, regardless of the error path below.
    let seed = Zeroizing::new(identity.signing_key.to_bytes());
    let nonce = generate_nonce();
    let ct = Cipher::new(vk.as_bytes()).encrypt(&nonce, WRAP_AAD, seed.as_slice())?;
    Ok(WrappedIdentity { nonce, ct })
}

/// Generate a fresh device identity and encrypt its signing-key seed under
/// the vault key, ready to be stored in meta.
fn wrap_new_identity(vk: &VaultKey) -> Result<(IdentityKey, WrappedIdentity)> {
    let identity = IdentityKey::generate();
    let wrapped = wrap_identity(&identity, vk)?;
    Ok((identity, wrapped))
}

/// Decrypt a previously-wrapped device identity and reconstruct the same
/// `IdentityKey` (same signing key, same derived verifying key).
fn unwrap_identity(vk: &VaultKey, wrapped: &WrappedIdentity) -> Result<IdentityKey> {
    let seed = Zeroizing::new(Cipher::new(vk.as_bytes()).decrypt(
        &wrapped.nonce,
        WRAP_AAD,
        &wrapped.ct,
    )?);
    // Zeroizing so this intermediate 32-byte seed copy is wiped on drop,
    // same as the `seed` buffer it was copied from.
    let seed_arr: Zeroizing<[u8; 32]> = Zeroizing::new(
        seed.as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("corrupt device identity".into()))?,
    );
    let signing_key = SigningKey::from_bytes(&seed_arr);
    let verifying_key = signing_key.verifying_key();
    Ok(IdentityKey {
        signing_key,
        verifying_key,
    })
}

/// Load the device identity from meta if present, generating and persisting
/// a new one on first use. Returned `IdentityKey` is stable across calls
/// (this process or a later `Vault::open`) as long as the underlying meta
/// row exists and one of the held vault keys can unseal it.
///
/// The existing blob is decrypted by trying each of `candidate_keys` in turn
/// (a rotating vault retains every past key, so whichever one sealed the
/// identity is among them). This is what makes an *interrupted* rotation
/// recoverable: [`crate::vault::Vault::rotate_key`] re-wraps the identity
/// under the new key (step 4) BEFORE flipping `current` (step 5), and those
/// are separate autocommits — so a crash in that window leaves the identity
/// sealed under the new key while `current` still names the old one. Trying
/// only the current key would then fail ("corrupt device identity"), killing
/// `sync` and blocking a rotate re-run (which calls this before any write).
/// AEAD makes a wrong key fail its tag, so trying every held key is safe:
/// only the key that actually sealed the identity unwraps it.
///
/// On first use (no blob yet) a fresh identity is generated and sealed under
/// `current_vk` (the current key). If a blob exists but NO held key unseals
/// it, that is surfaced as an error — never silently regenerated, since a
/// fresh identity would be unauthorized in the sync bucket.
pub(crate) fn load_or_create(
    store: &crate::store::Store,
    candidate_keys: &[&VaultKey],
    current_vk: &VaultKey,
) -> Result<IdentityKey> {
    if let Some(blob) = store.get_meta(META_DEVICE_IDENTITY)? {
        let wrapped: WrappedIdentity = serde_json::from_slice(&blob)?;
        return candidate_keys
            .iter()
            .find_map(|vk| unwrap_identity(vk, &wrapped).ok())
            .ok_or_else(|| {
                Error::Crypto("device identity: no held vault key can unseal it".into())
            });
    }
    let (identity, wrapped) = wrap_new_identity(current_vk)?;
    store.put_meta(META_DEVICE_IDENTITY, &serde_json::to_vec(&wrapped)?)?;
    Ok(identity)
}

/// Persists a specific, already-generated device identity, rather than
/// generating a fresh one — used when installing a vault key received via
/// X3DH pairing ([`crate::vault::Vault::create_from_pairing`], C2 Task 3):
/// the persisted identity MUST be the exact key the inviting device
/// authorized into the bucket, not a fresh one, or every record this device
/// later signs would be rejected by every peer as unauthorized.
///
/// Errors if a device identity is already installed — this is only ever
/// called once, against a brand-new vault being created by the pairing
/// flow, never against an existing one.
pub(crate) fn install(
    store: &crate::store::Store,
    vk: &VaultKey,
    identity: IdentityKey,
) -> Result<()> {
    if store.get_meta(META_DEVICE_IDENTITY)?.is_some() {
        return Err(Error::Storage("device identity already installed".into()));
    }
    let wrapped = wrap_identity(&identity, vk)?;
    store.put_meta(META_DEVICE_IDENTITY, &serde_json::to_vec(&wrapped)?)?;
    Ok(())
}

/// Re-seal the stored device identity under `new_vk`, for key rotation
/// ([`crate::vault::Vault::rotate_key`]): the identity is sealed under the
/// vault's *current* key, so when rotation mints a new current key the blob
/// must be re-wrapped or every later `load_or_create` (and hence sync
/// signing) would fail to decrypt it.
///
/// A no-op if no identity has been stored yet (nothing to move). The existing
/// blob is decrypted by trying each of `candidate_keys` in turn — a rotating
/// vault retains every past vault key, so whichever key currently seals the
/// identity is among them — and re-encrypted under `new_vk`. This makes the
/// re-wrap robust regardless of which rotation era last touched the identity
/// (and idempotent: if it is already under `new_vk`, that key is one of the
/// candidates and it is simply re-sealed under the same key). Errors only if
/// a stored identity exists but *no* held key can unseal it (a genuinely
/// corrupt/foreign blob) — surfaced, never silently regenerated, since a
/// fresh identity would not be authorized in the sync bucket.
pub(crate) fn reseal_identity(
    store: &crate::store::Store,
    candidate_keys: &[&VaultKey],
    new_vk: &VaultKey,
) -> Result<()> {
    let Some(blob) = store.get_meta(META_DEVICE_IDENTITY)? else {
        return Ok(());
    };
    let wrapped: WrappedIdentity = serde_json::from_slice(&blob)?;
    let identity = candidate_keys
        .iter()
        .find_map(|vk| unwrap_identity(vk, &wrapped).ok())
        .ok_or_else(|| Error::Crypto("device identity: no held vault key can unseal it".into()))?;
    let rewrapped = wrap_identity(&identity, new_vk)?;
    store.put_meta(META_DEVICE_IDENTITY, &serde_json::to_vec(&rewrapped)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    #[test]
    fn stable_across_reloads_with_same_vault_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let vk = VaultKey::generate();

        let id1 = {
            let store = Store::open(&path).unwrap();
            load_or_create(&store, &[&vk], &vk).unwrap()
        };
        let id2 = {
            let store = Store::open(&path).unwrap();
            load_or_create(&store, &[&vk], &vk).unwrap()
        };

        assert_eq!(id1.verifying_key.to_bytes(), id2.verifying_key.to_bytes());
    }

    #[test]
    fn stored_blob_does_not_contain_the_signing_key_in_cleartext() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let vk = VaultKey::generate();

        let store = Store::open(&path).unwrap();
        let identity = load_or_create(&store, &[&vk], &vk).unwrap();
        let seed = identity.signing_key.to_bytes();

        let raw = store.get_meta(META_DEVICE_IDENTITY).unwrap().unwrap();
        // The raw stored meta blob (JSON of nonce+ct) must never contain the
        // cleartext signing-key seed as a contiguous byte run — i.e. the
        // wrap is a real AEAD, not a no-op/passthrough.
        assert!(
            !raw.windows(seed.len()).any(|w| w == seed),
            "raw meta blob must not contain the cleartext signing key"
        );

        // Sanity: a different vault key must not be able to unwrap it.
        let other_vk = VaultKey::generate();
        let wrapped: WrappedIdentity = serde_json::from_slice(&raw).unwrap();
        assert!(unwrap_identity(&other_vk, &wrapped).is_err());
    }

    #[test]
    fn install_persists_the_given_identity_not_a_fresh_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let vk = VaultKey::generate();
        let store = Store::open(&path).unwrap();

        let given = IdentityKey::generate();
        let given_pub = given.verifying_key.to_bytes();
        install(&store, &vk, given).unwrap();

        let loaded = load_or_create(&store, &[&vk], &vk).unwrap();
        assert_eq!(
            loaded.verifying_key.to_bytes(),
            given_pub,
            "install must persist the exact identity given, not generate a new one"
        );
    }

    #[test]
    fn install_refuses_to_clobber_an_already_installed_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let vk = VaultKey::generate();
        let store = Store::open(&path).unwrap();

        install(&store, &vk, IdentityKey::generate()).unwrap();
        assert!(install(&store, &vk, IdentityKey::generate()).is_err());
    }

    #[test]
    fn different_vaults_get_different_identities() {
        let dir = tempfile::tempdir().unwrap();
        let vk_a = VaultKey::generate();
        let vk_b = VaultKey::generate();

        let store_a = Store::open(&dir.path().join("a.db")).unwrap();
        let store_b = Store::open(&dir.path().join("b.db")).unwrap();

        let id_a = load_or_create(&store_a, &[&vk_a], &vk_a).unwrap();
        let id_b = load_or_create(&store_b, &[&vk_b], &vk_b).unwrap();

        assert_ne!(id_a.verifying_key.to_bytes(), id_b.verifying_key.to_bytes());
    }
}
