// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sealed, persistent per-peer Double Ratchet sessions.
//!
//! A ratchet session between two devices is a [`DoubleRatchet`] whose full
//! secret state (DH private key, root/chain keys, cached skipped message keys)
//! must survive process restarts so the forward-secret delta channel can
//! resume. This module seals that state **under the vault key** at rest, keyed
//! by the peer's device public key, and defines the deterministic Alice/Bob
//! role assignment both sides agree on from their two known pubkeys.
//!
//! # Security
//! The sealed blob contains long-lived secret ratchet material. It is only
//! ever written encrypted (ChaCha20-Poly1305 under the vault key, with a
//! domain-separated AAD). A corrupt or undecryptable session row is **dropped**
//! (`Ok(None)`), never fatal: the pair simply falls back to ordinary record
//! sync until it re-establishes a session. Nothing here logs key material.

use crate::store::Store;
use crate::vault_key::VaultKey;
use crate::{Error, Result};
use ratchet_crypto::cipher::{generate_nonce, Cipher};
use ratchet_crypto::{ratchet_state_from_bytes, ratchet_state_to_bytes, DoubleRatchet};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Domain-separation AAD *prefix* for sealing a ratchet session. Distinct from
/// every other AEAD use in this crate so a session ciphertext can never be
/// confused with a wrapped device identity or a sealed item. The peer's
/// 32-byte device pubkey is appended to this prefix to form the actual AAD
/// (see [`session_aad`]), binding each sealed blob to the specific peer row it
/// belongs to — a local attacker without the vault key cannot copy a sealed
/// blob from one peer's row into another's and have it unseal.
const SESSION_WRAP_AAD_PREFIX: &[u8] = b"rvault-ratchet-session-v1";

/// Build the per-peer AEAD associated data: the domain-separation prefix
/// concatenated with the peer's device pubkey.
fn session_aad(peer: &[u8; 32]) -> Vec<u8> {
    let mut aad = SESSION_WRAP_AAD_PREFIX.to_vec();
    aad.extend_from_slice(peer);
    aad
}

/// Which side of the Double Ratchet this device plays for a given peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatchetRole {
    Alice,
    Bob,
}

/// Deterministic, symmetric role assignment: the numerically-smaller device
/// pubkey is Alice. Both devices compute the same assignment from the two
/// known pubkeys, so they always pick opposite (Alice/Bob) roles.
///
/// Note: this vendored `init_bob` seeds a sending chain symmetrically with
/// `init_alice`, so BOTH roles can encrypt immediately from their seeded
/// chains — `role_for` does NOT gate the ability to send. Its only job is to
/// assign the deterministic, opposite roles the two devices must agree on so
/// their chains line up (one side's sending chain = the other's receiving
/// chain).
pub fn role_for(self_pub: &[u8; 32], peer_pub: &[u8; 32]) -> RatchetRole {
    if self_pub < peer_pub {
        RatchetRole::Alice
    } else {
        RatchetRole::Bob
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse a stored nonce blob into the fixed 12-byte array, erroring (never
/// panicking) on a wrong length.
fn nonce_arr(n: &[u8]) -> Result<[u8; 12]> {
    n.try_into()
        .map_err(|_| Error::Crypto("ratchet session nonce must be 12 bytes".into()))
}

/// Seal `dr`'s full state under the vault key and persist it, keyed by the
/// peer's device pubkey. Overwrites any existing session for that peer.
pub fn save_session(
    store: &Store,
    vk: &VaultKey,
    peer: &[u8; 32],
    dr: &DoubleRatchet,
) -> Result<()> {
    // `Zeroizing`: the serialized state is the full ratchet secret (DH private
    // key, root/chain keys, cached message keys) in cleartext — wipe it as
    // soon as it goes out of scope, regardless of the error path below.
    let plain = Zeroizing::new(ratchet_state_to_bytes(&dr.export_state()));
    let nonce = generate_nonce();
    let ct = Cipher::new(vk.as_bytes())
        .encrypt(&nonce, &session_aad(peer), &plain)
        .map_err(|_| Error::Crypto("seal ratchet session".into()))?;
    store.put_session(peer, &nonce, &ct, now_unix())
}

/// Re-seal every stored ratchet session under `new_vk`, for key rotation
/// ([`crate::vault::Vault::rotate_key`]): sessions are sealed under the
/// vault's *current* key, so a new current key must re-wrap them or each
/// would be silently dropped (`load_session` -> `Ok(None)`) and the pair
/// would have to re-establish it. For each peer, the stored blob is decrypted
/// by trying each of `candidate_keys` (the vault retains every past key, so
/// whichever sealed it still works) and re-sealed under `new_vk`. A session
/// no held key can unseal is skipped rather than erroring — it would have
/// been dropped on next use anyway (this module's fail-soft contract), so a
/// single stale row must not abort the whole rotation.
pub fn reseal_all(store: &Store, candidate_keys: &[&VaultKey], new_vk: &VaultKey) -> Result<()> {
    for peer in store.list_session_peers()? {
        for vk in candidate_keys {
            if let Ok(Some(dr)) = load_session(store, vk, &peer) {
                save_session(store, new_vk, &peer, &dr)?;
                break;
            }
        }
    }
    Ok(())
}

/// Load and unseal the session for a peer, if one exists.
///
/// A corrupt / undecryptable / garbled session is **dropped** (`Ok(None)`),
/// never fatal: the pair falls back to record sync until it re-establishes a
/// session. Only a genuine storage error propagates.
pub fn load_session(
    store: &Store,
    vk: &VaultKey,
    peer: &[u8; 32],
) -> Result<Option<DoubleRatchet>> {
    let Some((nonce, ct)) = store.get_session(peer)? else {
        return Ok(None);
    };
    let Ok(nonce) = nonce_arr(&nonce) else {
        return Ok(None);
    };
    let Ok(plain) = Cipher::new(vk.as_bytes()).decrypt(&nonce, &session_aad(peer), &ct) else {
        return Ok(None);
    };
    // `Zeroizing`: the decrypted plaintext is the full ratchet secret — wipe it
    // once we've parsed the state out of it (or on any early return).
    let plain = Zeroizing::new(plain);
    let Ok(state) = ratchet_state_from_bytes(&plain) else {
        return Ok(None);
    };
    match DoubleRatchet::import_state(state) {
        Ok(dr) => Ok(Some(dr)),
        Err(_) => Ok(None),
    }
}

/// Delete the stored session for a peer (idempotent).
pub fn delete_session(store: &Store, peer: &[u8; 32]) -> Result<()> {
    store.delete_session(peer)
}

/// List every peer device pubkey that currently has a stored session.
pub fn list_session_peers(store: &Store) -> Result<Vec<[u8; 32]>> {
    store.list_session_peers()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VaultKey;

    #[test]
    fn session_seals_reloads_and_continues_the_ratchet() {
        // vk + two Stores over the same temp file simulate two CLI processes.
        let vk = VaultKey::generate();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let peer = [9u8; 32];
        let s: ratchet_crypto::SharedSecret = [3u8; 32];
        {
            let store = Store::open(&path).unwrap();
            let dr = ratchet_crypto::DoubleRatchet::init_alice(s, [0u8; 32]);
            save_session(&store, &vk, &peer, &dr).unwrap();
        }
        // Fresh process: reload, use, re-save.
        let store = Store::open(&path).unwrap();
        let mut dr = load_session(&store, &vk, &peer).unwrap().unwrap();
        let mut bob = ratchet_crypto::DoubleRatchet::init_bob(s);
        let m = dr.encrypt(b"x", b"").unwrap();
        assert_eq!(bob.decrypt(&m, b"").unwrap(), b"x");
        save_session(&store, &vk, &peer, &dr).unwrap();
        assert_eq!(list_session_peers(&store).unwrap(), vec![peer]);
    }

    #[test]
    fn role_is_deterministic_and_opposite_on_the_two_sides() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(role_for(&a, &b), RatchetRole::Alice); // smaller pub = Alice
        assert_eq!(role_for(&b, &a), RatchetRole::Bob);
    }

    #[test]
    fn corrupt_session_blob_is_dropped_not_panicked() {
        let vk = VaultKey::generate();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        store
            .put_session(&[5u8; 32], &[0u8; 12], b"garbage", 0)
            .unwrap();
        assert!(load_session(&store, &vk, &[5u8; 32]).unwrap().is_none()); // Ok(None), no panic
    }

    #[test]
    fn wrong_vault_key_drops_session_not_panics() {
        let vk = VaultKey::generate();
        let other = VaultKey::generate();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let peer = [7u8; 32];
        let dr = ratchet_crypto::DoubleRatchet::init_alice([1u8; 32], [0u8; 32]);
        save_session(&store, &vk, &peer, &dr).unwrap();
        // A different vault key can neither unseal nor panic — the session is dropped.
        assert!(load_session(&store, &other, &peer).unwrap().is_none());
    }

    #[test]
    fn cross_peer_copied_session_blob_is_rejected() {
        // Peer binding: a blob sealed for peer A must not unseal under peer B's
        // row, even with the correct vault key — the peer pubkey is bound into
        // the AEAD AAD.
        let vk = VaultKey::generate();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let peer_a = [0xAAu8; 32];
        let peer_b = [0xBBu8; 32];
        let dr = ratchet_crypto::DoubleRatchet::init_alice([9u8; 32], [0u8; 32]);
        save_session(&store, &vk, &peer_a, &dr).unwrap();
        // Copy peer A's sealed (nonce, ct) verbatim into peer B's row.
        let (nonce, ct) = store.get_session(&peer_a).unwrap().unwrap();
        let nonce_arr: [u8; 12] = nonce.as_slice().try_into().unwrap();
        store.put_session(&peer_b, &nonce_arr, &ct, 0).unwrap();
        // Loading under peer B's key fails AEAD verification -> dropped.
        assert!(load_session(&store, &vk, &peer_b).unwrap().is_none());
        // Sanity: the original row still unseals fine under peer A.
        assert!(load_session(&store, &vk, &peer_a).unwrap().is_some());
    }

    #[test]
    fn delete_removes_the_session_row() {
        let vk = VaultKey::generate();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let peer = [4u8; 32];
        let dr = ratchet_crypto::DoubleRatchet::init_bob([2u8; 32]);
        save_session(&store, &vk, &peer, &dr).unwrap();
        assert!(load_session(&store, &vk, &peer).unwrap().is_some());
        delete_session(&store, &peer).unwrap();
        assert!(load_session(&store, &vk, &peer).unwrap().is_none());
        assert!(list_session_peers(&store).unwrap().is_empty());
    }
}
