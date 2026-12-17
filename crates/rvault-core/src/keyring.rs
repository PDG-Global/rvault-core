// SPDX-License-Identifier: AGPL-3.0-or-later
//! The vault's key-wrapping-key (KWK) keyring: the multi-key store that makes
//! key rotation possible while keeping a single master password.
//!
//! ## Model
//! A vault holds potentially many vault keys, each identified by a 16-byte
//! `key_id` (the pre-rotation single key uses [`EPOCH0_KEY_ID`]). Every vault
//! key is sealed under a single **key-wrapping key** (KWK) — a random 32-byte
//! key that is itself wrapped under the master password via the existing
//! Argon2id [`VaultKey::wrap`]. The KWK is unwrapped **once** at open; the
//! master password is then dropped and never retained. Rotation and
//! receive-envelope (F2/F3) therefore need only the KWK the [`Keyring`] holds
//! in memory, never the password — no re-prompt on sync.
//!
//! ## At-rest layout (vault meta)
//! - [`META_WRAPPED_KWK`]: the KWK wrapped under the master password (a
//!   serde_json [`WrappedKey`], Argon2id).
//! - [`META_WRAPPED_KEYS`]: a JSON map `{ hex(key_id): WrappedUnderKwk }` where
//!   each entry is a vault key AEAD-sealed under the KWK with the domain AAD
//!   [`KEY_UNDER_KWK_AAD`] (fast symmetric seal, not Argon2id).
//! - [`META_CURRENT_KEY_ID`]: which `key_id` new items seal under.
//! - [`META_ROTATION_COUNTER`] / [`META_CURRENT_ROTATED_BY`]: the LWW cursor
//!   ([`Keyring::adopt`]) that decides which key wins as "current" when two
//!   devices rotate concurrently.
//!
//! ## Legacy migration (backward compatibility — the #1 requirement)
//! A pre-F vault has only a legacy `wrapped_key` (single key, no KWK). On first
//! [`Keyring::load`] that path is detected: the legacy key is unwrapped with
//! the master password, a fresh KWK is generated and stored, and the legacy key
//! is installed as the [`EPOCH0_KEY_ID`] key sealed under the KWK. The old
//! `wrapped_key` meta is deliberately left in place (harmless safety net / lets
//! a "share only wrapped_key" device bootstrap keep working). Existing items —
//! whose `key_id` column defaults to EPOCH0 and whose `ct` was sealed under the
//! v2/v1 AAD (which does not bind key_id) — still open via the AAD fallback in
//! [`crate::item::SealedItem::open_with_format`].

use crate::store::Store;
use crate::vault_key::{VaultKey, WrappedKey};
use crate::{Error, Result};
use ratchet_crypto::cipher::{generate_nonce, Cipher};
use rvault_proto::EPOCH0_KEY_ID;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// The KWK wrapped under the master password (serde_json [`WrappedKey`]).
pub const META_WRAPPED_KWK: &str = "wrapped_kwk";
/// JSON `{ hex(key_id): WrappedUnderKwk }`: every vault key sealed under the KWK.
pub const META_WRAPPED_KEYS: &str = "wrapped_keys";
/// The `key_id` new items are sealed under (16 raw bytes).
pub const META_CURRENT_KEY_ID: &str = "current_key_id";
/// The rotation LWW counter (u64 little-endian).
pub const META_ROTATION_COUNTER: &str = "rotation_counter";
/// The device pubkey that set the current key (32 raw bytes) — LWW tiebreak.
pub const META_CURRENT_ROTATED_BY: &str = "current_rotated_by";
/// The vault's KWK sealed under the Keychain-held random secret (finding R11,
/// spec §3.7). **Lives in the vault file** — the Keychain holds ONLY the
/// random 32-byte secret, so neither artifact alone opens anything. Deleted
/// by the password change: KWK rotation makes it dead the moment the KWK
/// rotates (the wrap seals the OLD KWK), and deletion also purges the old
/// KWK's last on-disk wrapping.
pub const META_KWK_BIOMETRIC_WRAP: &str = "kwk_biometric_wrap";

/// Hard ceiling on the rotation LWW counter (≈4.29e9). No legitimate vault ever
/// approaches this — rotations are rare, human-driven events — but bounding the
/// counter well below `u64::MAX` (leaving ~2^63 headroom) is what makes a wrap
/// unreachable: `rotate_key` uses `saturating_add(1)` and refuses to rotate at
/// or above this ceiling, and the F3 install path drops any envelope whose
/// `counter` is at/above it, so the stored counter can never be driven near
/// `u64::MAX`. Without this, a single authorized-but-malicious peer could sign
/// ONE `KeyEnvelope` with `counter = u64::MAX`; honest peers would install it,
/// and every subsequent honest `rotate_key` would compute `u64::MAX + 1` → wrap
/// to 0 → never win the `(counter, rotated_by)` LWW, wedging `current` on the
/// attacker's key. This mirrors the device `op_counter` hardening in
/// `crate::sync` (saturating add + a bound), adapted for rotation's
/// catch-up-by-any-amount LWW (not the device path's strict-successor rule).
pub const MAX_ROTATION_COUNTER: u64 = 1 << 32;
/// Pre-F single-key blob; presence (without [`META_WRAPPED_KWK`]) triggers the
/// legacy migration. Mirrors `vault::META_WRAPPED_KEY`.
const META_WRAPPED_KEY: &str = "wrapped_key";

/// Domain-separation AAD binding a vault key's ciphertext to "sealed under the
/// KWK" — distinct from the master-password wrap AAD so the two seals can never
/// be confused.
const KEY_UNDER_KWK_AAD: &[u8] = b"rvault-key-under-kwk-v1";

/// A vault key sealed under the KWK (see [`META_WRAPPED_KEYS`]).
#[derive(Clone, Serialize, Deserialize)]
struct WrappedUnderKwk {
    nonce: [u8; 12],
    ct: Vec<u8>,
}

/// Domain-separation AAD for the biometric KWK wrap — distinct from both the
/// master-password wrap AAD and `KEY_UNDER_KWK_AAD` so the three seals can
/// never be confused.
const KWK_BIOMETRIC_WRAP_AAD: &[u8] = b"rvault-kwk-biometric-wrap-v1";

/// The vault's KWK sealed under the Keychain-held random secret (see
/// [`META_KWK_BIOMETRIC_WRAP`]). The secret is the AEAD key directly (32
/// bytes, validated by the caller), domain-separated by the AAD.
#[derive(Clone, Serialize, Deserialize)]
pub struct BiometricKwkWrap {
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
}

impl BiometricKwkWrap {
    pub fn seal(kwk: &VaultKey, secret: &[u8; 32]) -> Result<Self> {
        let cipher = Cipher::new(secret);
        let nonce = generate_nonce();
        let ct = cipher.encrypt(&nonce, KWK_BIOMETRIC_WRAP_AAD, kwk.as_bytes())?;
        Ok(BiometricKwkWrap { nonce, ct })
    }

    /// Unwrap with the Keychain secret. AEAD failure (wrong secret, or a
    /// wrap whose KWK was rotated away) surfaces as [`Error::BadPassword`] —
    /// deliberately indistinguishable from "no wrap present", so probing the
    /// blob yields no oracle.
    pub fn open(&self, secret: &[u8; 32]) -> Result<VaultKey> {
        let cipher = Cipher::new(secret);
        let pt = Zeroizing::new(
            cipher
                .decrypt(&self.nonce, KWK_BIOMETRIC_WRAP_AAD, &self.ct)
                .map_err(|_| Error::BadPassword)?,
        );
        let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            pt.as_slice()
                .try_into()
                .map_err(|_| Error::Crypto("corrupt biometric KWK wrap".into()))?,
        );
        Ok(VaultKey::from_bytes(*arr))
    }
}

/// The in-memory keyring: the unwrapped KWK, every unwrapped vault key by
/// `key_id`, and which key is current. Holds NO master password.
pub struct Keyring {
    kwk: VaultKey,
    keys: HashMap<[u8; 16], VaultKey>,
    current: [u8; 16],
    counter: u64,
    current_rotated_by: [u8; 32],
}

impl Keyring {
    /// Seal one vault key under the KWK (fast symmetric AEAD, fresh nonce).
    fn seal_key(kwk: &VaultKey, vk: &VaultKey) -> Result<WrappedUnderKwk> {
        let cipher = Cipher::new(kwk.as_bytes());
        let nonce = generate_nonce();
        let ct = cipher.encrypt(&nonce, KEY_UNDER_KWK_AAD, vk.as_bytes())?;
        Ok(WrappedUnderKwk { nonce, ct })
    }

    /// Unseal one vault key from under the KWK. Errors (never panics) on a
    /// corrupt entry or wrong length.
    fn unseal_key(kwk: &VaultKey, w: &WrappedUnderKwk) -> Result<VaultKey> {
        let cipher = Cipher::new(kwk.as_bytes());
        let pt = Zeroizing::new(cipher.decrypt(&w.nonce, KEY_UNDER_KWK_AAD, &w.ct)?);
        let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            pt.as_slice()
                .try_into()
                .map_err(|_| Error::Crypto("corrupt wrapped vault key".into()))?,
        );
        Ok(VaultKey::from_bytes(*arr))
    }

    /// Persist the entire in-memory key map to [`META_WRAPPED_KEYS`], each key
    /// freshly sealed under the KWK (fresh nonces, so no reuse).
    ///
    /// CROSS-HANDLE SAFETY (Thomas + Harry's shared-helper rule): every write
    /// that can race another handle goes through
    /// `Store::write_key_material_guarded` / `Store::update_wrapped_keys_guarded`
    /// (password change, sync rotation install, local rotation, biometric
    /// enable). The DIRECT `persist_keys` callers below are all single-handle
    /// by construction: the legacy→KWK migration inside `Keyring::load`
    /// (open time — no second handle can hold this vault yet) and
    /// `create_from_pairing`'s fresh-vault setup (the file was just created).
    /// `wrap_and_store_key`/`adopt` remain for those paths and tests.
    fn persist_keys(&self, store: &Store) -> Result<()> {
        let blob = self.sealed_keys_blob(&self.kwk)?;
        store.put_meta(META_WRAPPED_KEYS, &blob)?;
        Ok(())
    }

    /// Serialize the key map sealed under an EXPLICIT KWK — the shared body
    /// of `persist_keys` and the password change's KWK rotation, which needs
    /// the map re-sealed under the NEW KWK before its transaction opens (all
    /// crypto happens before the transaction; the transaction only writes
    /// bytes).
    pub(crate) fn sealed_keys_blob(&self, kwk: &VaultKey) -> Result<Vec<u8>> {
        let mut map: HashMap<String, WrappedUnderKwk> = HashMap::with_capacity(self.keys.len());
        for (id, vk) in &self.keys {
            map.insert(hex::encode(id), Self::seal_key(kwk, vk)?);
        }
        Ok(serde_json::to_vec(&map)?)
    }

    /// Pure half of the guarded key-map merge: insert `vk` under `key_id`
    /// into a serialized `META_WRAPPED_KEYS` blob, sealed under `kwk` with a
    /// fresh nonce. Same rules as `wrap_and_store_key`: idempotent when the
    /// same bytes are already stored; refuses a same-`key_id`/different-bytes
    /// overwrite (attack or corruption). Runs INSIDE the caller's guarded
    /// transaction, so the check-and-write is atomic against other writers.
    pub(crate) fn merge_key_into_wrapped_keys_blob(
        blob: &[u8],
        key_id: &[u8; 16],
        vk: &VaultKey,
        kwk: &VaultKey,
    ) -> Result<Vec<u8>> {
        let mut map: HashMap<String, WrappedUnderKwk> = serde_json::from_slice(blob)?;
        let hex_id = hex::encode(key_id);
        if let Some(existing) = map.get(&hex_id) {
            let existing_vk = Self::unseal_key(kwk, existing)?;
            if existing_vk.as_bytes() == vk.as_bytes() {
                return Ok(blob.to_vec());
            }
            return Err(Error::Storage(
                "merge_key: refusing to overwrite an existing key_id with \
                 different key bytes"
                    .into(),
            ));
        }
        map.insert(hex_id, Self::seal_key(kwk, vk)?);
        Ok(serde_json::to_vec(&map)?)
    }

    /// In-memory half of a guarded key install: hold `vk` under `key_id`.
    /// Same overwrite rules as the blob merge, so memory and disk agree.
    pub(crate) fn hold_key(&mut self, key_id: [u8; 16], vk: VaultKey) -> Result<()> {
        if let Some(existing) = self.keys.get(&key_id) {
            if existing.as_bytes() == vk.as_bytes() {
                return Ok(());
            }
            return Err(Error::Storage(
                "hold_key: refusing to overwrite an existing key_id with \
                 different key bytes"
                    .into(),
            ));
        }
        self.keys.insert(key_id, vk);
        Ok(())
    }

    /// Swap the in-memory KWK after a password-change commit, IN MEMORY ONLY:
    /// the vault keys are unchanged (rotation only re-wraps them on disk), so
    /// the map carries over as-is and the old KWK is wiped by `ZeroizeOnDrop`
    /// on drop. INFALLIBLE by construction — nothing between the transaction
    /// commit and the success return may fail (Thomas's must-fix: a
    /// post-commit reload that errors would report failure with the new
    /// password already on disk and the handle still holding the OLD KWK).
    pub(crate) fn rotate_kwk_here(&mut self, new_kwk: VaultKey) {
        let old = std::mem::replace(&mut self.kwk, new_kwk);
        drop(old);
    }

    /// Load the keyring from an already-unwrapped KWK — the biometric-unlock
    /// path (finding R11): the Keychain-held random secret unwraps
    /// [`META_KWK_BIOMETRIC_WRAP`] into the KWK, and this loads the keyring
    /// from it with NO password and NO Argon2 (`Vault::open_biometric`).
    /// Every vault key is still sealed under the KWK on disk, so this is the
    /// ordinary KWK branch of [`Keyring::load`] minus the password unwrap.
    pub fn load_from_kwk(store: &Store, kwk: VaultKey) -> Result<Keyring> {
        let keys_blob = store
            .get_meta(META_WRAPPED_KEYS)?
            .ok_or_else(|| Error::Storage("keyring: missing wrapped_keys".into()))?;
        let map: HashMap<String, WrappedUnderKwk> = serde_json::from_slice(&keys_blob)?;
        let mut keys = HashMap::with_capacity(map.len());
        for (hex_id, w) in &map {
            let key_id = decode_key_id(hex_id)?;
            keys.insert(key_id, Self::unseal_key(&kwk, w)?);
        }
        let current = read_key_id(store, META_CURRENT_KEY_ID)?
            .ok_or_else(|| Error::Storage("keyring: missing current_key_id".into()))?;
        let counter = read_counter(store)?;
        let current_rotated_by = read_rotated_by(store)?;
        if !keys.contains_key(&current) {
            return Err(Error::Storage(
                "keyring: current_key_id names a key not in the keyring".into(),
            ));
        }
        Ok(Keyring {
            kwk,
            keys,
            current,
            counter,
            current_rotated_by,
        })
    }

    /// Load the keyring for an existing vault, or migrate a pre-F single-key
    /// vault into the KWK model on first open. Returns an error if the vault is
    /// uninitialized (neither a KWK nor a legacy `wrapped_key` is present) or
    /// the master password is wrong.
    pub fn load(store: &Store, master_password: &[u8]) -> Result<Keyring> {
        if let Some(blob) = store.get_meta(META_WRAPPED_KWK)? {
            let wrapped: WrappedKey = serde_json::from_slice(&blob)?;
            let kwk = VaultKey::unwrap(&wrapped, master_password)?;
            // Belt-and-suspenders self-heal: `META_WRAPPED_KWK` is written LAST
            // as the migration commit marker (see the legacy branch below), so
            // its presence normally implies the other blobs are present too. If
            // it is somehow present WITHOUT `wrapped_keys`/`current_key_id`
            // (e.g. a partially-rolled-back DB) but the legacy `wrapped_key` is
            // still intact, prefer re-running the legacy migration over
            // hard-erroring into an unopenable vault.
            let keys_present = store.get_meta(META_WRAPPED_KEYS)?.is_some()
                && store.get_meta(META_CURRENT_KEY_ID)?.is_some();
            if !keys_present && store.get_meta(META_WRAPPED_KEY)?.is_some() {
                return Self::migrate_legacy(store, master_password);
            }
            let keys_blob = store
                .get_meta(META_WRAPPED_KEYS)?
                .ok_or_else(|| Error::Storage("keyring: missing wrapped_keys".into()))?;
            let map: HashMap<String, WrappedUnderKwk> = serde_json::from_slice(&keys_blob)?;
            let mut keys = HashMap::with_capacity(map.len());
            for (hex_id, w) in &map {
                let key_id = decode_key_id(hex_id)?;
                keys.insert(key_id, Self::unseal_key(&kwk, w)?);
            }
            let current = read_key_id(store, META_CURRENT_KEY_ID)?
                .ok_or_else(|| Error::Storage("keyring: missing current_key_id".into()))?;
            let counter = read_counter(store)?;
            let current_rotated_by = read_rotated_by(store)?;
            if !keys.contains_key(&current) {
                return Err(Error::Storage(
                    "keyring: current_key_id names a key not in the keyring".into(),
                ));
            }
            Ok(Keyring {
                kwk,
                keys,
                current,
                counter,
                current_rotated_by,
            })
        } else if store.get_meta(META_WRAPPED_KEY)?.is_some() {
            Self::migrate_legacy(store, master_password)
        } else {
            Err(Error::Storage("vault not initialized".into()))
        }
    }

    /// Migrate a pre-F single-key vault (`wrapped_key`, no KWK) into the KWK
    /// model. Idempotent and **crash-safe**: `META_WRAPPED_KWK` is written LAST
    /// as a commit marker. If the process dies partway through, the next open
    /// finds no `META_WRAPPED_KWK`, re-enters this migration (the legacy
    /// `wrapped_key` is never deleted), generates a fresh KWK, and the
    /// `put_meta`s upsert-overwrite any orphaned pre-marker blobs — so the
    /// vault self-heals instead of bricking. The old `wrapped_key` is left in
    /// place on purpose (harmless; also enables share-only-wrapped_key
    /// bootstrap and acts as a one-release safety net).
    fn migrate_legacy(store: &Store, master_password: &[u8]) -> Result<Keyring> {
        let legacy_blob = store
            .get_meta(META_WRAPPED_KEY)?
            .ok_or_else(|| Error::Storage("vault not initialized".into()))?;
        let wrapped: WrappedKey = serde_json::from_slice(&legacy_blob)?;
        // Unwrap FIRST (validates the master password) before writing any new
        // state, so a wrong password can't leave a half-migrated vault.
        let legacy_vk = VaultKey::unwrap(&wrapped, master_password)?;
        let kwk = VaultKey::generate();
        let mut keys = HashMap::with_capacity(1);
        keys.insert(EPOCH0_KEY_ID, legacy_vk);
        let keyring = Keyring {
            kwk,
            keys,
            current: EPOCH0_KEY_ID,
            counter: 0,
            current_rotated_by: [0u8; 32],
        };
        // Write every dependent blob FIRST, then `META_WRAPPED_KWK` LAST as the
        // commit marker. A crash before the marker leaves no `WRAPPED_KWK`, so
        // the next open re-runs this migration (self-heal) rather than taking
        // the KWK branch and hard-erroring on the missing blobs.
        keyring.persist_keys(store)?;
        store.put_meta(META_CURRENT_KEY_ID, &EPOCH0_KEY_ID)?;
        store.put_meta(META_ROTATION_COUNTER, &0u64.to_le_bytes())?;
        store.put_meta(META_CURRENT_ROTATED_BY, &[0u8; 32])?;
        // Commit marker — MUST be last.
        store.put_meta(
            META_WRAPPED_KWK,
            &serde_json::to_vec(&keyring.kwk.wrap_new_vault(master_password)?)?,
        )?;
        Ok(keyring)
    }

    /// The current key and its id (what new items seal under).
    pub fn current_key(&self) -> (&[u8; 16], &VaultKey) {
        // Invariant upheld by `load`/`adopt`: `current` is always in `keys`.
        (
            &self.current,
            self.keys
                .get(&self.current)
                .expect("invariant: current key_id is always present in keys"),
        )
    }

    /// The current key's id, by value.
    /// Held vault keys whose id starts with `tag` (the 4-byte label key
    /// tag): epoch labels seal under the current key and stay openable
    /// after rotation, like envelopes; rotated key ids are random, so
    /// lookup is by tag prefix and the AEAD decides.
    pub(crate) fn get_by_tag<'a>(&'a self, tag: &'a [u8; 4]) -> impl Iterator<Item = &'a VaultKey> {
        self.keys
            .iter()
            .filter(move |(id, _)| id[..4] == tag[..])
            .map(|(_, k)| k)
    }

    pub fn current_key_id(&self) -> [u8; 16] {
        self.current
    }

    /// The current rotation counter (the LWW cursor's height). Rotation
    /// ([`crate::vault::Vault::rotate_key`]) mints the next key at
    /// `counter() + 1`.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Every vault key this device currently holds (current + all retained
    /// past keys), in unspecified order. Used by [`crate::vault::Vault::rotate_key`]
    /// to re-seal at-rest artifacts (the device identity, ratchet sessions)
    /// that were sealed under a now-superseded key: whichever held key sealed
    /// them still decrypts, so trying all of them is robust regardless of
    /// which rotation era they date from.
    pub(crate) fn all_keys(&self) -> Vec<&VaultKey> {
        self.keys.values().collect()
    }

    /// The vault key for `key_id`, if this device holds it. `None` means the
    /// item was sealed under a key from a newer rotation this device hasn't
    /// received yet — callers surface that, they must not guess a key.
    pub fn key_for(&self, key_id: &[u8; 16]) -> Option<&VaultKey> {
        self.keys.get(key_id)
    }

    /// The unwrapped KWK (crate-internal; used by password-change rotation and
    /// the R11 biometric wrap).
    pub(crate) fn kwk(&self) -> &VaultKey {
        &self.kwk
    }

    /// Seal `vk` under the KWK and persist it under `key_id` (does not change
    /// which key is current).
    ///
    /// **Write-once per `key_id`.** Re-storing the SAME bytes under a `key_id`
    /// already held is an idempotent no-op, but attempting to overwrite an
    /// existing `key_id` with *different* key bytes is refused with an error.
    /// `key_id`s are random 16-byte values (F2 rotation) or the epoch-0
    /// sentinel, so a legitimate same-`key_id`/different-bytes case is
    /// astronomically unlikely — a differing-bytes collision is therefore always
    /// attack or corruption (e.g. an F3 install trying to plant an
    /// attacker-chosen key under a legitimate rotator's `key_id`), and must not
    /// silently clobber the real key material (which would also skip the
    /// current-key-move-triggered session re-seal in
    /// [`crate::vault::Vault::install_rotated_key`], since the `current` pointer
    /// wouldn't move).
    #[allow(dead_code)]
    pub fn wrap_and_store_key(
        &mut self,
        store: &Store,
        key_id: [u8; 16],
        vk: VaultKey,
    ) -> Result<()> {
        if let Some(existing) = self.keys.get(&key_id) {
            if existing.as_bytes() == vk.as_bytes() {
                return Ok(()); // idempotent: same key already stored
            }
            return Err(Error::Storage(
                "wrap_and_store_key: refusing to overwrite an existing key_id with \
                 different key bytes"
                    .into(),
            ));
        }
        self.keys.insert(key_id, vk);
        self.persist_keys(store)
    }

    /// Remove a **non-current** held key from the keyring and re-persist.
    ///
    /// The sole caller is [`crate::vault::Vault::create_from_pairing`], which
    /// bootstraps the KWK model via the legacy→KWK migration (that always seats
    /// the received key under the epoch-0 sentinel), then — when the inviter had
    /// already rotated — re-seats the SAME key bytes under their real `key_id`
    /// and adopts that as current. The epoch-0 entry left behind is then a pure
    /// duplicate (identical bytes, never current, no epoch-0 records exist to
    /// need it), so this drops it to keep the keyring tidy.
    ///
    /// Refuses to remove the CURRENT key (that would leave `current` naming a
    /// key not in `keys`, violating the keyring invariant) and is a no-op if the
    /// key isn't held.
    pub fn forget_key(&mut self, store: &Store, key_id: &[u8; 16]) -> Result<()> {
        if *key_id == self.current {
            return Err(Error::Storage(
                "forget_key: refusing to remove the current key".into(),
            ));
        }
        if self.keys.remove(key_id).is_some() {
            self.persist_keys(store)?;
        }
        Ok(())
    }

    /// Adopt a (possibly new) key and apply the rotation LWW: store the key,
    /// then make it current iff `(counter, rotated_by)` is strictly greater
    /// than the current `(self.counter, self.current_rotated_by)`. Deterministic
    /// convergence across devices; both keys are retained regardless. The F3
    /// delta-install path is the first real caller (via
    /// [`crate::vault::Vault::install_rotated_key`]).
    pub fn adopt(
        &mut self,
        store: &Store,
        key_id: [u8; 16],
        vk: VaultKey,
        counter: u64,
        rotated_by: [u8; 32],
    ) -> Result<()> {
        self.wrap_and_store_key(store, key_id, vk)?;
        self.adopt_current(store, key_id, counter, rotated_by)
    }

    /// The LWW half of [`Keyring::adopt`], for a key that is **already**
    /// stored in the keyring (via a prior [`Keyring::wrap_and_store_key`]):
    /// make `key_id` current iff `(counter, rotated_by)` strictly beats the
    /// current `(self.counter, self.current_rotated_by)`. Takes no [`VaultKey`]
    /// argument — [`crate::vault::Vault::rotate_key`] persists the new key
    /// (so it can re-seal items under it) before committing the flip, and a
    /// `VaultKey` is not `Clone`, so re-passing it here would force a
    /// needless reconstruct-and-re-wrap. Errors (rather than silently flipping
    /// `current` to an unloadable key) if `key_id` is not in the keyring.
    ///
    /// The three meta writes below are separate autocommits, not one
    /// transaction: a crash between them leaves at worst a stale LWW cursor
    /// (`current_key_id` updated but `rotation_counter`/`current_rotated_by`
    /// not, or vice versa) — never an unopenable vault, since every key is
    /// retained and `current` still names a held key either way, and a re-run
    /// of rotation re-converges the cursor. Fully-atomic cross-artifact
    /// rotation (one transaction spanning the keyring meta + the re-sealed
    /// items + the re-wrapped device identity/sessions) is a documented
    /// follow-up, out of F2's scope.
    pub fn adopt_current(
        &mut self,
        store: &Store,
        key_id: [u8; 16],
        counter: u64,
        rotated_by: [u8; 32],
    ) -> Result<()> {
        if !self.keys.contains_key(&key_id) {
            return Err(Error::Storage(
                "adopt_current: key_id is not in the keyring".into(),
            ));
        }
        if (counter, rotated_by) > (self.counter, self.current_rotated_by) {
            // Verify the stored blob matches the live fields BEFORE the
            // governed write: the re-seal below must never bless unverified
            // values (R5 review hardening).
            crate::control::verify_current(store, &self.kwk)?;
            self.current = key_id;
            self.counter = counter;
            self.current_rotated_by = rotated_by;
            store.put_meta(META_CURRENT_KEY_ID, &key_id)?;
            store.put_meta(META_ROTATION_COUNTER, &counter.to_le_bytes())?;
            store.put_meta(META_CURRENT_ROTATED_BY, &rotated_by)?;
            // The rotation cursor is blob-governed (R5): re-MAC the control
            // blob, the commit marker for the cursor flip.
            crate::control::rewrite_if_protected(store, &self.kwk)?;
        }
        Ok(())
    }
}

/// Decode a lowercase-hex `key_id` into 16 bytes; error (never panic) on a
/// malformed entry.
fn decode_key_id(hex_id: &str) -> Result<[u8; 16]> {
    let bytes =
        hex::decode(hex_id).map_err(|_| Error::Storage("keyring: bad key_id hex".into()))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Storage("keyring: key_id must be 16 bytes".into()))
}

/// Read a raw 16-byte `key_id` meta value.
fn read_key_id(store: &Store, key: &str) -> Result<Option<[u8; 16]>> {
    match store.get_meta(key)? {
        None => Ok(None),
        Some(v) => Ok(Some(v.as_slice().try_into().map_err(|_| {
            Error::Storage(format!("keyring: {key} must be 16 bytes"))
        })?)),
    }
}

/// Read the rotation counter meta (defaults to 0 if absent/short).
fn read_counter(store: &Store) -> Result<u64> {
    match store.get_meta(META_ROTATION_COUNTER)? {
        Some(v) if v.len() == 8 => {
            let arr: [u8; 8] = v.as_slice().try_into().expect("checked len == 8");
            Ok(u64::from_le_bytes(arr))
        }
        _ => Ok(0),
    }
}

/// Read the current-rotated-by meta (defaults to zeros if absent).
fn read_rotated_by(store: &Store) -> Result<[u8; 32]> {
    match store.get_meta(META_CURRENT_ROTATED_BY)? {
        Some(v) => v
            .as_slice()
            .try_into()
            .map_err(|_| Error::Storage("keyring: current_rotated_by must be 32 bytes".into())),
        None => Ok([0u8; 32]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_legacy_vault(store: &Store, pw: &[u8]) -> VaultKey {
        let vk = VaultKey::generate();
        store
            .put_meta(
                META_WRAPPED_KEY,
                &serde_json::to_vec(&vk.wrap_new_vault(pw).unwrap()).unwrap(),
            )
            .unwrap();
        vk
    }

    #[test]
    fn legacy_vault_migrates_to_kwk_and_preserves_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let original = seed_legacy_vault(&store, b"pw");

        let kr = Keyring::load(&store, b"pw").unwrap();
        // The epoch-0 key must be byte-identical to the migrated legacy key.
        assert_eq!(kr.current_key_id(), EPOCH0_KEY_ID);
        assert_eq!(
            kr.key_for(&EPOCH0_KEY_ID).unwrap().as_bytes(),
            original.as_bytes()
        );
        // Migration must have persisted the KWK model AND kept wrapped_key.
        assert!(store.get_meta(META_WRAPPED_KWK).unwrap().is_some());
        assert!(store.get_meta(META_WRAPPED_KEYS).unwrap().is_some());
        assert!(store.get_meta(META_WRAPPED_KEY).unwrap().is_some());
    }

    /// Write the state a crash *mid-migration* leaves behind: the legacy
    /// `wrapped_key` (never deleted) plus orphaned pre-marker blobs sealed
    /// under a DIFFERENT (now-lost) KWK, but NO `META_WRAPPED_KWK` commit
    /// marker. This is exactly the partial state that used to brick the vault.
    fn seed_interrupted_migration(store: &Store, pw: &[u8]) -> VaultKey {
        let legacy = seed_legacy_vault(store, pw);
        // Orphaned pre-marker blobs from an aborted attempt: they seal a random
        // key under a random KWK that was never committed as the marker.
        let orphan_kwk = VaultKey::generate();
        let orphan_vk = VaultKey::generate();
        let mut map: HashMap<String, WrappedUnderKwk> = HashMap::new();
        map.insert(
            hex::encode(EPOCH0_KEY_ID),
            Keyring::seal_key(&orphan_kwk, &orphan_vk).unwrap(),
        );
        store
            .put_meta(META_WRAPPED_KEYS, &serde_json::to_vec(&map).unwrap())
            .unwrap();
        store.put_meta(META_CURRENT_KEY_ID, &EPOCH0_KEY_ID).unwrap();
        store
            .put_meta(META_ROTATION_COUNTER, &0u64.to_le_bytes())
            .unwrap();
        store.put_meta(META_CURRENT_ROTATED_BY, &[0u8; 32]).unwrap();
        // Deliberately NO META_WRAPPED_KWK — the marker never committed.
        legacy
    }

    #[test]
    fn interrupted_migration_self_heals_and_recovers_the_legacy_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let original = seed_interrupted_migration(&store, b"pw");
        assert!(
            store.get_meta(META_WRAPPED_KWK).unwrap().is_none(),
            "precondition: no commit marker (a crash before it committed)"
        );

        // load must re-enter the legacy branch (no marker) and re-migrate,
        // overwriting the orphaned blobs with a fresh KWK — NOT hard-error.
        let kr = Keyring::load(&store, b"pw").unwrap();
        // The recovered epoch-0 key must be the ORIGINAL legacy key (from the
        // intact wrapped_key), not the discarded orphan key.
        assert_eq!(kr.current_key_id(), EPOCH0_KEY_ID);
        assert_eq!(
            kr.key_for(&EPOCH0_KEY_ID).unwrap().as_bytes(),
            original.as_bytes()
        );
        // The marker is now present, and a subsequent open takes the KWK path
        // and yields the same key.
        assert!(store.get_meta(META_WRAPPED_KWK).unwrap().is_some());
        let kr2 = Keyring::load(&store, b"pw").unwrap();
        assert_eq!(
            kr2.key_for(&EPOCH0_KEY_ID).unwrap().as_bytes(),
            original.as_bytes()
        );
    }

    #[test]
    fn reopen_uses_kwk_path_and_yields_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        let original = seed_legacy_vault(&store, b"pw");
        let kr1 = Keyring::load(&store, b"pw").unwrap();
        let k1 = *kr1.key_for(&EPOCH0_KEY_ID).unwrap().as_bytes();
        drop(kr1);
        // Second load must take the KWK branch (KWK now present) and recover
        // the identical key.
        let kr2 = Keyring::load(&store, b"pw").unwrap();
        assert_eq!(kr2.key_for(&EPOCH0_KEY_ID).unwrap().as_bytes(), &k1);
        assert_eq!(&k1, original.as_bytes());
    }

    #[test]
    fn wrong_password_fails_and_does_not_migrate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        seed_legacy_vault(&store, b"pw");
        assert!(matches!(
            Keyring::load(&store, b"wrong"),
            Err(Error::BadPassword)
        ));
        // No KWK should have been written on a failed unwrap.
        assert!(store.get_meta(META_WRAPPED_KWK).unwrap().is_none());
    }

    #[test]
    fn uninitialized_vault_errors() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        assert!(matches!(
            Keyring::load(&store, b"pw"),
            Err(Error::Storage(_))
        ));
    }

    #[test]
    fn key_for_unknown_id_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        seed_legacy_vault(&store, b"pw");
        let kr = Keyring::load(&store, b"pw").unwrap();
        assert!(kr.key_for(&[9u8; 16]).is_none());
    }

    #[test]
    fn wrap_and_store_then_reload_recovers_a_second_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        seed_legacy_vault(&store, b"pw");
        let mut kr = Keyring::load(&store, b"pw").unwrap();
        let new_key = VaultKey::generate();
        let new_bytes = *new_key.as_bytes();
        let new_id = [3u8; 16];
        kr.wrap_and_store_key(&store, new_id, new_key).unwrap();
        // Storing a non-current key must NOT change which key is current.
        assert_eq!(kr.current_key_id(), EPOCH0_KEY_ID);
        drop(kr);
        let kr2 = Keyring::load(&store, b"pw").unwrap();
        assert_eq!(kr2.key_for(&new_id).unwrap().as_bytes(), &new_bytes);
    }

    #[test]
    fn adopt_applies_lww_and_switches_current() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("v.db")).unwrap();
        seed_legacy_vault(&store, b"pw");
        let mut kr = Keyring::load(&store, b"pw").unwrap();
        // The unit-level store has no control blob; production always opens
        // through Vault (which writes it at create). Seed it here so the
        // adopt path's verify-then-re-seal has something to verify.
        crate::control::init_new(&store, kr.kwk()).unwrap();

        // A higher counter wins → current switches.
        let k1 = VaultKey::generate();
        kr.adopt(&store, [1u8; 16], k1, 1, [1u8; 32]).unwrap();
        assert_eq!(kr.current_key_id(), [1u8; 16]);

        // A lower counter is stored but does NOT win.
        let k0 = VaultKey::generate();
        kr.adopt(&store, [2u8; 16], k0, 0, [9u8; 32]).unwrap();
        assert_eq!(kr.current_key_id(), [1u8; 16]);
        assert!(kr.key_for(&[2u8; 16]).is_some());

        // Persisted across reload.
        drop(kr);
        let kr2 = Keyring::load(&store, b"pw").unwrap();
        assert_eq!(kr2.current_key_id(), [1u8; 16]);
    }
}
