// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::item::{Item, Login, SealedItem};
use crate::keyring::{
    BiometricKwkWrap, Keyring, MAX_ROTATION_COUNTER, META_KWK_BIOMETRIC_WRAP, META_WRAPPED_KWK,
};
use crate::store::Store;
use crate::vault_key::{VaultKey, WrappedKey};
use crate::{Error, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use rvault_proto::EPOCH0_KEY_ID;
use serde::{Deserialize, Serialize};
use std::path::Path;

const META_WRAPPED_KEY: &str = "wrapped_key";
/// Monotonic password-wrap version (u32 LE; absent = 0), bumped on every
/// master-password change. R9c writes it as a raw meta row; **R9d moves it
/// inside the R5 MAC'd control blob** (spec §3.5: it is control meta and
/// must never exist unauthenticated) — the two land together per the R1–R6
/// spec's ship-together rule, with a migration of this row into the blob.
const META_PASSWORD_WRAP_VERSION: &str = "password_wrap_version";

/// Marker meta written while a [`Vault::rotate_key`] is mid-flight (bincode of
/// the new `key_id` + `counter`), cleared on commit. Informational in F2 — a
/// future crash-recovery path may consult it; nothing in F2 keys behavior off
/// it (resumability is achieved by re-running rotate, which is idempotent).
const META_ROTATION_IN_PROGRESS: &str = "rotation_in_progress";
/// Marker meta written on a *successful* [`Vault::rotate_key`] (bincode of the
/// new `key_id` + `counter`) for F3 to pick up and distribute the new key to
/// peer devices over the relay queue. F2 only sets it — envelope distribution
/// itself lands in F3. `pub(crate)` so `crate::sync`'s delta-push path can
/// consult it (via [`Vault::pending_rotation_envelope`]) to know a rotation is
/// pending distribution. Deliberately never cleared once set: the per-peer
/// `rot_env_sent:<peer>` watermark handles send-once idempotency, and leaving
/// the marker in place is exactly what lets a device paired *after* the
/// rotation still receive the key on its first shared sync.
pub(crate) const META_PENDING_ROTATION_ENVELOPE: &str = "pending_rotation_envelope";

/// The payload of both rotation markers ([`META_ROTATION_IN_PROGRESS`] and
/// [`META_PENDING_ROTATION_ENVELOPE`]): which key a rotation minted and at what
/// LWW counter. Bincode-encoded (the crate's canonical binary encoding).
#[derive(Serialize, Deserialize)]
struct RotationMarker {
    key_id: [u8; 16],
    counter: u64,
}

/// Meta key tracking the highest seal-format version every item in the
/// vault is known to already be sealed under. When this reads `"2"`, every
/// item is already v2 and `Vault::open` can skip the full decrypt scan
/// (`migrate_seal_format`) entirely, making legacy-migration a true
/// one-time cost instead of an O(N) tax on every open.
const META_SEAL_VERSION: &str = "vault_seal_version";
/// Current target seal format version, stored as the ASCII byte `b"2"`.
const SEAL_VERSION_CURRENT: &[u8] = b"2";

pub struct Vault {
    store: Store,
    keyring: Keyring,
    /// The `META_WRAPPED_KWK` blob this handle loaded at open, verbatim. The
    /// password change's cross-handle guard compares the on-disk blob against
    /// THIS (not a fresh read) inside the BEGIN IMMEDIATE transaction: if
    /// another handle changed the password after this one opened, they differ
    /// and the change fails clean ("vault changed, reopen") without writing.
    /// Updated to the just-written blob after a successful change.
    loaded_kwk_wrap: Vec<u8>,
    /// The MAC'd control blob state at open (finding R5, spec §4.3).
    /// [`ControlState::Tampered`] opens for reading and export but fails
    /// every control operation (sync, pairing, rotation) closed.
    control: crate::control::ControlState,
}

/// The openable [`Login`] items selected for a KDBX export, plus how many
/// rows were skipped (see [`Vault::exportable_logins`]).
pub struct ExportSelection {
    pub logins: Vec<Login>,
    pub skipped: usize,
}

impl Vault {
    pub fn create(path: &Path, master_password: &[u8]) -> Result<Vault> {
        let store = Store::open(path)?;
        if store.get_meta(META_WRAPPED_KWK)?.is_some()
            || store.get_meta(META_WRAPPED_KEY)?.is_some()
        {
            return Err(Error::Storage("vault already initialized".into()));
        }
        // Write the legacy single-key blob first, then let `Keyring::load`'s
        // migration path mint the KWK and install this key as epoch-0. This
        // keeps a single code path for KWK setup (create == migrate a
        // just-written single key) and leaves `wrapped_key` in place so a
        // "share only wrapped_key" device bootstrap keeps working.
        let vk = VaultKey::generate();
        store.put_meta(
            META_WRAPPED_KEY,
            &serde_json::to_vec(&vk.wrap_new_vault(master_password)?)?,
        )?;
        // A freshly created vault has no items yet, and every item it will
        // ever gain going forward is sealed under the current (v3) format,
        // so it never needs the legacy-migration scan on open.
        store.put_meta(META_SEAL_VERSION, SEAL_VERSION_CURRENT)?;
        let keyring = Keyring::load(&store, master_password)?;
        // A fresh vault starts blob-protected (floor first, blob last).
        let control = crate::control::init_new(&store, keyring.kwk())?;
        let loaded_kwk_wrap = read_kwk_wrap_blob(&store)?;
        Ok(Vault {
            store,
            keyring,
            loaded_kwk_wrap,
            control,
        })
    }

    /// Installs a vault key received via X3DH pairing (C2 Task 3,
    /// `crate::pair`) as a brand-new vault at `path`, wrapped under
    /// `master_password` exactly like [`Vault::create`], but with two
    /// differences that make this pairing's "join" side rather than a fresh
    /// "create":
    ///
    /// 1. `vk` is the vault key **received** from the inviting device
    ///    (device A), not freshly generated — this is the entire point of
    ///    pairing: both devices end up sharing the same vault key, so B can
    ///    decrypt A's existing items once it syncs.
    /// 2. `device_identity` is installed as-is rather than lazily generated
    ///    on first use ([`crate::device::load_or_create`]'s normal path).
    ///    This MUST be the exact identity `founder` (device A) authorized
    ///    into the bucket during the pairing handshake
    ///    (`SyncClient::add_device`) — if this device later generated (or
    ///    was given) a *different* signing key, every record it signs after
    ///    pairing would fail the server's (and every peer's)
    ///    authorization check, silently breaking sync.
    ///
    /// `founder` is pinned as this vault's local, server-independent trust
    /// anchor ([`crate::sync::META_SYNC_FOUNDER_PUB`]) — a paired device's
    /// authorization chain roots at the bucket's REAL founding device, not
    /// necessarily at the device that invited it (`device_identity`'s
    /// `authorized_by`, i.e. A). In a chained topology (founder F pairs A,
    /// then A pairs this device), `founder` is F, propagated transitively
    /// through the invite (see [`crate::pair::PairingInvite::founder_pub`]),
    /// not A — pinning the immediate inviter instead would leave this
    /// device unable to verify (and so silently reject) any record
    /// authored by F or by anyone F authorized directly, since
    /// authorization chains only resolve *downward* from the pinned
    /// founder (see [`crate::sync::verified_authorized_devices`]).
    ///
    /// Like [`Vault::create`], refuses to clobber an already-initialized
    /// vault at `path`.
    // Ten parameters, but each is a distinct, non-interchangeable input to a
    // one-shot constructor called from exactly one place (`pair_finish`);
    // bundling them into a params struct would only add an indirection with no
    // reuse, so the lint is silenced deliberately here.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_from_pairing(
        path: &Path,
        master_password: &[u8],
        vk: VaultKey,
        key_id: [u8; 16],
        counter: u64,
        rotated_by: [u8; 32],
        device_identity: ratchet_crypto::IdentityKey,
        founder: [u8; 32],
        capability: &str,
        server_url: &str,
    ) -> Result<Vault> {
        let store = Store::open(path)?;
        if store.get_meta(META_WRAPPED_KWK)?.is_some()
            || store.get_meta(META_WRAPPED_KEY)?.is_some()
        {
            return Err(Error::Storage("vault already initialized".into()));
        }
        // Same single-code-path setup as `create`: write the received key as
        // the legacy blob, then migrate it into the KWK model as epoch-0.
        store.put_meta(
            META_WRAPPED_KEY,
            &serde_json::to_vec(&vk.wrap_new_vault(master_password)?)?,
        )?;
        // A freshly-paired vault has no local items yet either (its items
        // all arrive via the bootstrap sync pull that follows), so — same
        // as `Vault::create` — it never needs the legacy-migration scan.
        store.put_meta(META_SEAL_VERSION, SEAL_VERSION_CURRENT)?;
        let mut keyring = Keyring::load(&store, master_password)?;
        crate::device::install(&store, keyring.current_key().1, device_identity)?;
        store.put_meta(crate::sync::META_SYNC_CAPABILITY, capability.as_bytes())?;
        store.put_meta(crate::sync::META_SYNC_SERVER_URL, server_url.as_bytes())?;
        store.put_meta(crate::sync::META_SYNC_FOUNDER_PUB, &founder)?;
        // Blob-protected from birth, authenticating the just-pinned founder
        // and repointing targets (floor first, blob last). Written BEFORE the
        // rotation-cursor adopt below: adopt's verify-then-re-seal needs the
        // blob to exist.
        crate::control::init_new(&store, keyring.kwk())?;
        // The migration above always installs the received key under the
        // epoch-0 sentinel. If the inviting device had already ROTATED
        // (`key_id != EPOCH0`), that is wrong: its current records are sealed
        // under the real, post-rotation `key_id`, so store the received key
        // under THAT id and LWW-adopt it as current at the inviter's counter.
        // This is what lets a device paired *after* N rotations join AT the
        // inviter's current key — able to open current-key records
        // immediately — instead of being stranded at epoch-0. `rotated_by`
        // (the immediate inviter's device pub) only ever matters for the LWW
        // tiebreak on an equal counter; since the adopted `key_id` already
        // equals the inviter's current key_id, it never changes *which* key is
        // current here. If the inviter never rotated (`key_id == EPOCH0`), the
        // epoch-0 install the migration already did is exactly right. The
        // adopt re-MACs the blob so it authenticates the post-adopt cursor.
        if key_id != EPOCH0_KEY_ID {
            keyring.wrap_and_store_key(&store, key_id, vk)?;
            keyring.adopt_current(&store, key_id, counter, rotated_by)?;
            // The legacy→KWK bootstrap above seated the received key under the
            // epoch-0 sentinel; now that the SAME key is held under its real
            // `key_id` and is current, drop the vestigial epoch-0 duplicate so
            // the keyring maps each key once. (Benign either way — AEAD fails
            // closed on any stray epoch-0 record — but tidy.)
            keyring.forget_key(&store, &EPOCH0_KEY_ID)?;
        }
        let control = crate::control::verify_on_open(&store, keyring.kwk())?;
        let loaded_kwk_wrap = read_kwk_wrap_blob(&store)?;
        Ok(Vault {
            store,
            keyring,
            loaded_kwk_wrap,
            control,
        })
    }

    pub fn open(path: &Path, master_password: &[u8]) -> Result<Vault> {
        let store = Store::open(path)?;
        // `Keyring::load` unwraps the KWK (or migrates a pre-F single-key vault
        // into the KWK model) using the master password, then the password is
        // dropped — it is never retained in the `Vault`.
        let keyring = Keyring::load(&store, master_password)?;
        // Verify the MAC'd control blob (R5, spec §4.3): a missing blob is
        // tamper, always — there is no legacy migration (spec §4.5 dropped
        // in review; test vaults are re-created by export/import).
        let control = crate::control::verify_on_open(&store, keyring.kwk())?;
        let loaded_kwk_wrap = read_kwk_wrap_blob(&store)?;
        let vault = Vault {
            store,
            keyring,
            loaded_kwk_wrap,
            control,
        };
        // Only run the full decrypt-everything migration scan if the vault
        // hasn't already been confirmed fully-v2. This turns migration into
        // a true one-time cost (fixes O(N)-per-open) and means a single
        // unauthenticatable item can no longer abort every future open once
        // migration has already succeeded once (fixes the availability
        // regression from re-scanning on every open).
        if !vault.is_fully_migrated()? {
            vault.migrate_seal_format()?;
            vault
                .store
                .put_meta(META_SEAL_VERSION, SEAL_VERSION_CURRENT)?;
        }
        Ok(vault)
    }

    /// Reads the `vault_seal_version` meta flag. Missing, malformed, or any
    /// value other than the current version is treated as "not yet
    /// migrated" so we fail safe toward re-scanning rather than silently
    /// skipping a needed migration.
    fn is_fully_migrated(&self) -> Result<bool> {
        Ok(self
            .store
            .get_meta(META_SEAL_VERSION)?
            .is_some_and(|v| v == SEAL_VERSION_CURRENT))
    }

    /// One-time upgrade: any item that authenticated under the legacy v1
    /// seal format (AAD = `id` only) is re-sealed under the current v2
    /// format (AAD binds `id ‖ item_type ‖ version`) and written back.
    /// `Item::seal` always draws a fresh nonce, so re-sealing never reuses
    /// a nonce under the vault key. Idempotent: v2 items are left alone.
    /// A single item that fails to authenticate at all is a corrupt vault
    /// and must surface as an error, not be skipped.
    ///
    /// Re-sealed items are collected and written back in a single atomic
    /// transaction (`Store::upsert_many`) rather than one autocommit per
    /// item, so an interruption partway through can't leave the vault in a
    /// mixed v1/v2 state on disk.
    fn migrate_seal_format(&self) -> Result<()> {
        let mut to_reseal = Vec::new();
        for sealed in self.store.list()? {
            let vk = self.require_key(&sealed.key_id)?;
            let (item, fmt) = sealed.open_with_format(vk)?;
            if fmt == crate::item::SEAL_V1 {
                // All pre-existing (v1) items belong to the epoch-0 key; re-seal
                // under it (now producing the current v3 format).
                let epoch0 = self.require_key(&EPOCH0_KEY_ID)?;
                to_reseal.push(item.seal(epoch0, EPOCH0_KEY_ID)?);
            }
        }
        if !to_reseal.is_empty() {
            self.store.upsert_many(&to_reseal)?;
        }
        Ok(())
    }

    /// Rotate the vault key: generate a fresh vault key, re-seal every item
    /// under it, and make it the current key. Uses **only** the KWK the
    /// [`Keyring`] holds — never the master password (which is not retained
    /// after open) — and never lets the new key touch the server
    /// (zero-knowledge; F3 distributes it to peers re-encrypted per device).
    /// Returns the new `key_id`.
    ///
    /// # The vault stays openable throughout
    /// The new key is persisted (KWK-wrapped) *before* any item is re-sealed
    /// under it, every prior key is retained in the keyring, and `current` is
    /// only flipped *after* all items are re-sealed and every at-rest artifact
    /// re-wrapped — so at no point is there an item (or the device identity, or
    /// a ratchet session) sealed under a key this device cannot load.
    ///
    /// # Resumable / idempotent under interruption
    /// Items are written back in one atomic transaction (`upsert_many`, matching
    /// [`Vault::migrate_seal_format`]). If rotation is interrupted, simply
    /// re-running it mints another fresh key and re-seals again — never
    /// corrupting, because every past key is retained so every item always
    /// opens under *some* held key. The in-progress marker only records that a
    /// rotation was started.
    pub fn rotate_key(&mut self) -> Result<[u8; 16]> {
        self.require_control_ok()?;
        // 0. Bound the LWW counter FAR below `u64::MAX` so the increment below
        //    can never wrap. This can never trip from legitimate use (rotations
        //    are rare, human-driven; `MAX_ROTATION_COUNTER` ≈ 4.29e9), only from
        //    a ceiling value that somehow got stored — which the F3 install path
        //    also rejects, so in practice it is unreachable. Refusing here (with
        //    `saturating_add(1)` as a second belt) guarantees the stored counter
        //    stays well below `u64::MAX`, closing the overflow-wedge attack where
        //    a wrapped `counter = 0` would never win the LWW.
        if self.keyring.counter() >= MAX_ROTATION_COUNTER {
            return Err(Error::Storage(
                "rotation counter exhausted; re-pair devices to reset".into(),
            ));
        }
        // 1. Fresh vault key, random 16-byte id (CSPRNG), next LWW counter.
        let vk_new = VaultKey::generate();
        let mut key_id_new = [0u8; 16];
        OsRng.fill_bytes(&mut key_id_new);
        let counter_new = self.keyring.counter().saturating_add(1);
        // This device's Ed25519 pubkey is the LWW tiebreak (`rotated_by`).
        // Read it now, while the device identity is still sealed under the
        // CURRENT key — the re-wrap in step 4 (before the flip in step 5)
        // moves it to the new key.
        let self_pub = self.device_identity()?.verifying_key.to_bytes();

        // 2. Persist the new key under the KWK FIRST — before re-sealing any
        //    item under it — so a crash mid-reseal can never strand items
        //    under a key_id the keyring doesn't hold. Then mark in-progress.
        // Guarded like every key-material writer: BEGIN IMMEDIATE + the
        // cross-handle CAS, so a stale handle can never persist a key under
        // its stale KWK.
        {
            let kwk = self.keyring.kwk();
            self.store
                .update_wrapped_keys_guarded(&self.loaded_kwk_wrap, |blob| {
                    Keyring::merge_key_into_wrapped_keys_blob(blob, &key_id_new, &vk_new, kwk)
                })?;
        }
        self.keyring.hold_key(key_id_new, vk_new)?;
        let marker = bincode::serialize(&RotationMarker {
            key_id: key_id_new,
            counter: counter_new,
        })
        .map_err(|e| Error::Storage(format!("rotation marker encode: {e}")))?;
        self.store.put_meta(META_ROTATION_IN_PROGRESS, &marker)?;

        // 3. Re-seal EVERY item under the new key, bumping each item's version
        //    so the re-sealed record wins LWW when a later `sync` pushes it to
        //    peers. One atomic write-back (all-or-nothing).
        {
            let vk_new_ref = self.require_key(&key_id_new)?;
            let mut resealed = Vec::new();
            let mut skipped = 0usize;
            for sealed in self.store.list()? {
                // SKIP (never abort) an item sealed under a key_id this device
                // hasn't received yet — e.g. a peer's record under a newer
                // rotation that will never arrive here. We can't re-seal what we
                // can't open (guessing would corrupt it), so leave it stored
                // untouched under its own key_id; LWW/peers reconcile it. This
                // keeps rotation always completing for the items this device
                // *can* re-seal (spec §3/§8: unheld key → skip, non-fatal),
                // rather than one unopenable peer record wedging the whole
                // rotation.
                let Some(old_key) = self.key_for(&sealed.key_id) else {
                    skipped += 1;
                    continue;
                };
                let mut item = sealed.open(old_key)?;
                item.version += 1;
                resealed.push(item.seal(vk_new_ref, key_id_new)?);
            }
            if skipped > 0 {
                tracing::debug!(
                    skipped,
                    "rotate: skipped items sealed under an unheld key_id (left as-is)"
                );
            }
            if !resealed.is_empty() {
                self.store.upsert_many(&resealed)?;
            }
        }

        // 4. Re-wrap the at-rest artifacts sealed under the (old) current key
        //    so they survive the key change: the device identity (whose loss
        //    would break sync signing — it must NOT be regenerated, as a fresh
        //    identity is unauthorized in the bucket) and any ratchet sessions.
        //    Both decrypt by trying every held key, so this is robust across
        //    prior rotations. Done before flipping `current`.
        {
            let candidates = self.keyring.all_keys();
            let vk_new_ref = self.require_key(&key_id_new)?;
            crate::device::reseal_identity(&self.store, &candidates, vk_new_ref)?;
            crate::ratchet_session::reseal_all(&self.store, &candidates, vk_new_ref)?;
        }

        // 5. Commit: flip `current` to the new key under the rotation LWW,
        //    record the pending-envelope marker for F3, and clear the
        //    in-progress marker. The next `sync` pushes the re-sealed
        //    (higher-version) records via the existing `push_records`.
        self.keyring
            .adopt_current(&self.store, key_id_new, counter_new, self_pub)?;
        self.store
            .put_meta(META_PENDING_ROTATION_ENVELOPE, &marker)?;
        self.store.delete_meta(META_ROTATION_IN_PROGRESS)?;
        Ok(key_id_new)
    }

    pub fn add_login(&self, login: Login) -> Result<String> {
        // Tampered means read and export only: entries added to a vault
        // that is about to be abandoned (export → new vault → import) only
        // get lost or confuse people. Gated here so CLI, FFI and import
        // paths all fail closed.
        self.require_control_ok()?;
        let item = Item::new_login(login);
        let id = item.id.clone();
        let (key_id, vk) = self.keyring.current_key();
        self.store.upsert(&item.seal(vk, *key_id)?)?;
        Ok(id)
    }

    /// Keeps the locally-held, unpushed version of `original_id` as a
    /// recoverable conflict copy: a NEW item id, sealed and pushed like
    /// any normal item (Thomas's rule — the copy must survive this
    /// device dying; only the edit-base map stays local). The copy
    /// carries `conflict_of`/`conflicted_at` INSIDE the sealed body, so
    /// the server never learns which items conflicted.
    pub(crate) fn prepare_conflict_copy(&self, original_id: &str) -> Result<Option<SealedItem>> {
        let sealed: SealedItem = self
            .store
            .get(original_id)?
            .ok_or_else(|| Error::NotFound(original_id.to_string()))?;
        let local = sealed.open(self.require_key(&sealed.key_id)?)?;
        let crate::item::ItemBody::Login(mut login) = local.body else {
            // A losing DELETE has no content to keep: the intent is
            // discarded (deleting again is cheap and unambiguous).
            return Ok(None);
        };
        login.conflict_of = Some(original_id.to_string());
        login.conflicted_at = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        );
        let copy = Item::new_login(login);
        let (key_id, vk) = self.keyring.current_key();
        Ok(Some(copy.seal(vk, *key_id)?))
    }

    /// The local edit-base map: `id → base_version` for every edit or
    /// delete not yet confirmed pushed. It is local sealed-vault state —
    /// never synced (only the conflict COPY syncs, as a normal item).
    pub(crate) const META_EDIT_BASES: &'static str = "rvault.sync.edit_bases";

    fn edit_bases(&self) -> Result<std::collections::HashMap<String, u64>> {
        match self.store.get_meta(Self::META_EDIT_BASES)? {
            Some(raw) => Ok(serde_json::from_slice(&raw)?),
            None => Ok(std::collections::HashMap::new()),
        }
    }

    fn edit_bases_conn(
        &self,
        conn: &rusqlite::Connection,
    ) -> Result<std::collections::HashMap<String, u64>> {
        match crate::store::get_meta_conn(conn, Self::META_EDIT_BASES)? {
            Some(raw) => Ok(serde_json::from_slice(&raw)?),
            None => Ok(std::collections::HashMap::new()),
        }
    }

    fn edit_bases_store(&self, map: &std::collections::HashMap<String, u64>) -> Result<()> {
        self.store
            .put_meta(Self::META_EDIT_BASES, &serde_json::to_vec(map)?)
    }

    fn edit_bases_store_conn(
        &self,
        conn: &rusqlite::Connection,
        map: &std::collections::HashMap<String, u64>,
    ) -> Result<()> {
        crate::store::put_meta_conn(conn, Self::META_EDIT_BASES, &serde_json::to_vec(map)?)
    }

    fn edit_base_set(&self, id: &str, base: u64) -> Result<()> {
        let mut map = self.edit_bases()?;
        map.insert(id.to_string(), base);
        self.edit_bases_store(&map)
    }

    /// The base version of an unpushed edit/delete for `id`, if any.
    pub(crate) fn edit_base(&self, id: &str) -> Result<Option<u64>> {
        Ok(self.edit_bases()?.get(id).copied())
    }

    /// Clears `id`'s marker: its edit is confirmed (pushed, or resolved
    /// as a conflict copy).
    pub(crate) fn edit_base_clear(&self, id: &str) -> Result<()> {
        let mut map = self.edit_bases()?;
        if map.remove(id).is_some() {
            self.edit_bases_store(&map)?;
        }
        Ok(())
    }

    /// Edits a login in place: re-seals the SAME id with the new body at
    /// `version + 1`, through the normal versioned record sync. The edit
    /// is marked as unpushed (`id → base` in the edit-base map) so the
    /// pull path can detect a concurrent edit from the same base and keep
    /// this one as a recoverable conflict copy instead of silently
    /// dropping it. Every field is replaced (a cleared field is sent as
    /// `None` and stays cleared — no merge logic can resurrect it).
    /// Writes are blocked in the Tampered state, same as `add_login`.
    pub fn update_login(&self, id: &str, login: Login) -> Result<u64> {
        self.require_control_ok()?;
        let current = self.get(id)?; // Deleted → Error::Deleted
        let crate::item::ItemBody::Login(_) = current.body else {
            return Err(Error::Storage(format!("update_login: {id} is not a login")));
        };
        // Keep the FIRST base and collapse unpushed edits onto one
        // version (Thomas's blocker): a second offline edit re-seals at
        // `base + 1`, not `current + 1` — otherwise two local edits
        // before a sync reach v3, the server accepts 3 > 2 over another
        // device's v2, and that device's edit vanishes with no conflict
        // copy anywhere.
        let base = self.edit_base(id)?.unwrap_or(current.version);
        let next = base + 1;
        let item = Item {
            id: id.to_string(),
            item_type: current.item_type,
            version: next,
            body: crate::item::ItemBody::Login(login),
        };
        let (key_id, vk) = self.keyring.current_key();
        let sealed = item.seal(vk, *key_id)?;
        // The edit and its marker commit together (Thomas): a crash
        // between them would leave an unmarked edit that wins or loses
        // by plain last-writer-wins — the silent drop this prevents.
        self.store.atomic(|conn| {
            crate::store::upsert_conn(conn, &sealed)?;
            let mut map = self.edit_bases_conn(conn)?;
            map.entry(id.to_string()).or_insert(base);
            self.edit_bases_store_conn(conn, &map)
        })?;
        Ok(next)
    }

    /// Deletes an item: re-seals the SAME id as a [`ItemBody::Deleted`]
    /// marker at `version + 1` — an ordinary versioned record write the
    /// server cannot distinguish from an edit (no unauthenticated
    /// tombstone, and padding hides the size). The sealed marker row is
    /// kept locally as the version memory, so a stale record can never
    /// resurrect the item. Deleting an already-deleted item is the
    /// distinct [`Error::Deleted`]. Writes are blocked in Tampered.
    pub fn delete_item(&self, id: &str) -> Result<()> {
        self.require_control_ok()?;
        let current = self.get(id)?; // Deleted → Error::Deleted
                                     // Keep the first base and collapse to `base + 1`, exactly like
                                     // `update_login` (an edit-then-delete before a sync must still
                                     // land at the same version any peer would race).
        let base = self.edit_base(id)?.unwrap_or(current.version);
        let marker = Item::deleted(id, base + 1);
        let (key_id, vk) = self.keyring.current_key();
        let sealed = marker.seal(vk, *key_id)?;
        // The delete and its marker commit together (see update_login).
        self.store.atomic(|conn| {
            crate::store::upsert_conn(conn, &sealed)?;
            let mut map = self.edit_bases_conn(conn)?;
            map.entry(id.to_string()).or_insert(base);
            self.edit_bases_store_conn(conn, &map)
        })?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Item> {
        let sealed: SealedItem = self
            .store
            .get(id)?
            .ok_or_else(|| Error::NotFound(id.to_string()))?;
        let item = sealed.open(self.require_key(&sealed.key_id)?)?;
        if item.is_deleted() {
            return Err(Error::Deleted(id.to_string()));
        }
        Ok(item)
    }

    /// List every item this device can currently open. Items sealed under a
    /// `key_id` this device does not hold — a peer's newer rotation not yet
    /// received, or (per spec §4) a re-paired device that legitimately holds
    /// only the current key — are **skipped**, not fatal: returning the openable
    /// subset matches the spec's §3/§8 "unheld key → skip, non-fatal, never a
    /// hard error" mandate, so a transiently-behind or freshly re-paired device
    /// still lists what it can read instead of erroring out entirely. A caller
    /// that wants a *specific* skipped item gets an actionable [`Error::UnknownKey`]
    /// from [`Vault::get`] instead.
    pub fn list(&self) -> Result<Vec<Item>> {
        let mut items = Vec::new();
        let mut skipped = 0usize;
        for sealed in self.store.list()? {
            match self.key_for(&sealed.key_id) {
                Some(vk) => {
                    let item = sealed.open(vk)?;
                    // Sealed delete markers stay in the store as the
                    // version memory against resurrection, but they are
                    // not listable items.
                    if !item.is_deleted() {
                        items.push(item);
                    }
                }
                None => skipped += 1,
            }
        }
        if skipped > 0 {
            tracing::debug!(skipped, "list: skipped items sealed under an unheld key_id");
        }
        Ok(items)
    }

    pub fn totp_code(&self, id: &str) -> Result<Option<crate::totp::TotpCode>> {
        let item = self.get(id)?;
        let crate::item::ItemBody::Login(l) = &item.body else {
            return Ok(None);
        };
        match &l.totp {
            Some(uri) => Ok(Some(crate::totp::current_code(uri)?)),
            None => Ok(None),
        }
    }

    /// Re-verify `candidate` against the CURRENT master password, even on an
    /// already-open handle. Re-unwraps the persisted [`META_WRAPPED_KWK`] blob
    /// with the candidate (one Argon2id derivation — cheap) and compares the
    /// derived KWK to the in-memory KWK with a **constant-time** comparison
    /// ([`subtle::ConstantTimeEq`]): what is compared is key material, so
    /// neither the timing nor an early exit may leak how much of the candidate
    /// was "right". Any failure — wrong password, corrupt blob — surfaces as
    /// [`Error::BadPassword`].
    ///
    /// This is what makes "an unlocked handle alone must not authorize an
    /// export or a password change" enforceable inside core: both operations
    /// call this first, so an attacker at an unlocked machine still needs the
    /// actual password. Always tests against the *currently persisted*
    /// wrapping, so it stays correct across KWK rotations.
    pub fn verify_password(&self, candidate: &[u8]) -> Result<()> {
        use subtle::ConstantTimeEq;
        let blob = self
            .store
            .get_meta(META_WRAPPED_KWK)?
            .ok_or_else(|| Error::Storage("verify_password: vault has no wrapped KWK".into()))?;
        let wrapped: WrappedKey = serde_json::from_slice(&blob)
            .map_err(|_| Error::Storage("corrupt wrapped KWK".into()))?;
        let derived = VaultKey::unwrap(&wrapped, candidate)?;
        if derived
            .as_bytes()
            .ct_eq(self.keyring.kwk().as_bytes())
            .into()
        {
            Ok(())
        } else {
            Err(Error::BadPassword)
        }
    }

    /// Select the items a KDBX export should contain: every item this device
    /// can open whose body is a [`Login`], with rows that can't participate
    /// **skipped and counted, never fatal** — an escrow/recovery path that
    /// aborts on one odd row (an item sealed under a not-yet-received key, an
    /// unopenable or future-typed row) defeats its purpose. Matching for
    /// *mapping* is on the opened [`ItemBody`] variant, never on the stored
    /// type tag (spec §2.2); only store/IO errors propagate.
    ///
    /// The selection collects the openable logins into a `Vec` (bounded by
    /// vault size). Per the spec §2.6 honest limit, the plaintext necessarily
    /// exists in allocator-managed memory during the export build and the
    /// `keepass` crate's in-memory `Database` does not zeroize on drop —
    /// streaming conversion would not change that, so collection is a
    /// documented hygiene item, not a hidden one.
    pub fn exportable_logins(&self) -> Result<ExportSelection> {
        let mut logins = Vec::new();
        let (sealed_items, mut skipped) = self.store.list_tolerant()?;
        for sealed in sealed_items {
            let Some(vk) = self.key_for(&sealed.key_id) else {
                skipped += 1;
                continue;
            };
            let Ok(item) = sealed.open(vk) else {
                skipped += 1;
                continue;
            };
            match item.body {
                crate::item::ItemBody::Login(l) => logins.push(l),
                // A delete marker is NOT missing data: skipping it
                // silently keeps `skipped` as the R9 integrity signal
                // (Thomas — it must only ever mean real data loss).
                crate::item::ItemBody::Deleted => {}
            }
        }
        Ok(ExportSelection { logins, skipped })
    }

    /// Change the master password — the R9c core (spec §3). **Rotates the
    /// KWK** (Thomas's must-fix): a fresh KWK is generated, every vault key
    /// in `wrapped_keys` is re-wrapped under it (fresh nonces), the new KWK
    /// is wrapped under the NEW password at `FLOOR_CURRENT` via the shared
    /// new-wrap path, the legacy master-password-wrapped epoch-0 key
    /// (`wrapped_key` — while it exists, the old password still opens every
    /// epoch-0 item via the legacy branch) and any stale biometric KWK wrap
    /// (it seals the OLD KWK) are deleted, and the password-wrap version is
    /// bumped — ALL IN ONE SQLite transaction, so the commit is the
    /// all-or-nothing boundary: before it the old password works and the new
    /// fails; after it the new works and the old fails; there is no
    /// intermediate state (spec §3.2).
    ///
    /// Items, the device identity and ratchet sessions are NOT re-sealed —
    /// they are sealed under vault keys, and every vault key is
    /// byte-identical, only re-wrapped — so the change stays cheap for large
    /// vaults (spec §3.1 step 3). The point of rotation: anyone holding an
    /// OLDER COPY of the vault file plus the old password has the OLD KWK
    /// from that copy — re-wrapping the same KWK in place would leave that
    /// copy fully readable forever; rotation closes it (old file + old
    /// password opens only the old copy, never this file's keys).
    ///
    /// After the transaction commits, freed pages are purged
    /// (secure_delete + VACUUM, best-effort) so the old KWK's wrapping does
    /// not linger in the file.
    ///
    /// Honest limits (printed by the CLI, stated in THREAT.md): the change is
    /// LOCAL to this device — other paired devices keep their own master
    /// passwords and are unaffected (sync sees nothing; wrapping meta never
    /// crosses the wire). **Older backup copies of this vault file still open
    /// with the old password** — password change protects the wrap, not what
    /// an attacker who knew the old password may already have pulled; if the
    /// old password may have been compromised, also `rvault key rotate`.
    /// Change the master password. Returns `true` if a biometric wrap existed
    /// before the change (it is deleted by the rotation) — the CLI prints the
    /// "biometric unlock turned off" line only in that case (Victoria).
    pub fn change_password(&mut self, cur: &[u8], new: &[u8]) -> Result<bool> {
        self.change_password_impl(cur, new, false)
    }

    /// Shared body; `inject_pre_commit_failure` is the test-only crash seam
    /// (a per-call flag, NOT a global — the suite runs tests in parallel and
    // a shared atomic would leak failures across tests).
    fn change_password_impl(
        &mut self,
        cur: &[u8],
        new: &[u8],
        inject_pre_commit_failure: bool,
    ) -> Result<bool> {
        // A tampered control blob must not be paved over by a password
        // change writing a fresh, validly-MAC'd blob: fail closed (spec
        // §4.3 — the user's safe next step is Export, not more writes).
        self.require_control_ok()?;
        // Re-verify the CURRENT password even on an open handle (an unlocked
        // machine alone must not authorize a password change), then reject
        // weak/short/UNCHANGED candidates BEFORE any write (spec §3.4: a
        // no-op password defeats the params-raise purpose).
        self.verify_password(cur)?;
        crate::password_policy::check_password_policy(new, Some(cur))?;
        // All crypto happens BEFORE the transaction opens; the transaction
        // only writes bytes.
        let new_kwk = VaultKey::generate();
        let new_wrapped_keys = self.keyring.sealed_keys_blob(&new_kwk)?;
        let wrapped_new_kwk = serde_json::to_vec(&new_kwk.wrap_new_vault(new)?)?;
        let wrap_version = read_wrap_version(&self.store)?.wrapping_add(1);
        // The control blob's MAC key derives from the KWK, so the blob must
        // be re-MAC'd under the NEW KWK in the same transaction (spec §4.7):
        // all crypto happens here, before the transaction opens; the blob
        // write lands last, the commit marker.
        let sealed_control =
            crate::control::seal_for_kwk(&self.store, self.keyring.kwk(), &new_kwk)?;

        // Cross-handle guard (Thomas's must-fix): fail clean if another
        // handle wrote the vault after this one loaded it. The on-disk KWK
        // wrap must still be the one THIS handle loaded (`loaded_kwk_wrap`,
        // captured at open — NOT a fresh read, which would bless whatever is
        // on disk now); `Store::transaction` begins BEGIN IMMEDIATE (the
        // write lock is taken at the START), so the check and the writes are
        // atomic against other writers. Without this, a stale handle (e.g.
        // the app open in a window while `rvault passwd` runs in a terminal)
        // could later rewrite the key map under its stale KWK and wedge the
        // vault (it would open with NEITHER password).
        let had_biometric_wrap = self.store.get_meta(META_KWK_BIOMETRIC_WRAP)?.is_some();
        self.store
            .write_key_material_guarded(&self.loaded_kwk_wrap, |tx| {
                // Test-only crash seam (rollback is asserted to restore the
                // old world byte-for-byte).
                if inject_pre_commit_failure {
                    return Err(Error::Storage("injected pre-commit failure".into()));
                }
                tx.put_meta(META_WRAPPED_KWK, &wrapped_new_kwk)?;
                tx.put_meta(crate::keyring::META_WRAPPED_KEYS, &new_wrapped_keys)?;
                tx.delete_meta(META_WRAPPED_KEY)?;
                tx.put_meta(META_PASSWORD_WRAP_VERSION, &wrap_version.to_le_bytes())?;
                // The stale biometric wrap seals the OLD KWK: dead the moment
                // the KWK rotates. Delete it inside the transaction (it is
                // also an old-KWK residue the purge would otherwise chase),
                // and re-enable is the caller's obligation per Victoria's
                // replace-on-change rule.
                tx.delete_meta(META_KWK_BIOMETRIC_WRAP)?;
                // The control blob, re-MAC'd under the new KWK, is the last
                // write in the transaction: the commit marker (spec §4.7).
                // Crash before commit leaves old password + old blob (they
                // verify together); after commit, the new set does.
                crate::control::put_sealed_tx(tx, &sealed_control)?;
                Ok(())
            })?;

        // Post-commit (Thomas's must-fix): NOTHING between the commit and the
        // success return may fail. Swap the new KWK into memory directly —
        // the vault keys are unchanged, so no second Argon2 and no re-open;
        // the old KWK is wiped by ZeroizeOnDrop. Then the (infallible,
        // best-effort) purge. A failed reload here would have reported
        // failure with the new password already on disk and the handle still
        // holding the OLD KWK — the next key write would have sealed keys
        // under the old KWK and the vault would open with NEITHER password.
        self.keyring.rotate_kwk_here(new_kwk);
        self.loaded_kwk_wrap = wrapped_new_kwk;
        self.store.purge_freed_pages();
        Ok(had_biometric_wrap)
    }

    /// The persisted password-wrap version (spec §3.5): 0 when absent (every
    /// pre-R9 vault), else the u32 LE meta value. Malformed length is a
    /// storage error (tamper surface until R9d MACs this inside the R5
    /// control blob).
    pub fn password_wrap_version(&self) -> Result<u32> {
        read_wrap_version(&self.store)
    }

    /// R11 (finding, issue #6): seal the vault's KWK under the Keychain-held
    /// random secret and write it to the VAULT FILE (`META_KWK_BIOMETRIC_WRAP`).
    /// The Keychain holds ONLY the secret; neither alone opens anything. Core
    /// NEVER generates the secret — the caller (app) draws 32 random bytes
    /// behind its biometric-gated Keychain write; core only validates the
    /// length. `cur_pw` is re-verified in-call (Thomas's must-fix): enabling
    /// biometrics ADDS A LASTING WAY IN, so — exactly like export and the
    /// password change — an unlocked handle alone must not authorize it.
    pub fn export_kwk_wrapped_for_keychain(&mut self, cur_pw: &[u8], secret: &[u8]) -> Result<()> {
        // Enabling biometrics on a Tampered vault would mint a lasting way
        // into a vault the user is being led to abandon. Fail closed.
        self.require_control_ok()?;
        self.verify_password(cur_pw)?;
        let secret: &[u8; 32] = secret
            .try_into()
            .map_err(|_| Error::Crypto("biometric secret must be 32 bytes".into()))?;
        let wrap = BiometricKwkWrap::seal(self.keyring.kwk(), secret)?;
        // Guarded like every key-material writer: the wrap seals THIS
        // handle's KWK, and a stale handle must not write it (Thomas + Harry).
        self.store
            .write_key_material_guarded(&self.loaded_kwk_wrap, |tx| {
                tx.put_meta(META_KWK_BIOMETRIC_WRAP, &serde_json::to_vec(&wrap)?)
            })
    }

    /// Turn biometric unlock OFF: delete the KWK wrap from the vault file.
    /// Deliberately requires NO master password (Thomas's asymmetry: authority
    /// gates operations that ADD access or read secrets out — enabling
    /// biometrics, export, password change — never ones that REDUCE access;
    /// someone who forgot their password must always be able to strip an
    /// unlock path).
    pub fn clear_biometric_wrap(&mut self) -> Result<()> {
        self.store.delete_meta(META_KWK_BIOMETRIC_WRAP)
    }

    /// R11: open a vault at `path` from a Keychain-held `(secret)` alone:
    /// read the wrap meta from the vault file, unwrap it into the KWK, load
    /// the keyring from the KWK (`Keyring::load_from_kwk` — no password, no
    /// Argon2). Wrong secret, an absent wrap, or a stale wrap (e.g. after a
    /// password change rotated the KWK and deleted it) all surface as
    /// [`Error::BadPassword`] — no oracle. Unlocks look identical to the
    /// person (Victoria): the screen design does not change.
    pub fn open_biometric(path: &Path, secret: &[u8]) -> Result<Vault> {
        let store = Store::open(path)?;
        let secret: &[u8; 32] = secret
            .try_into()
            .map_err(|_| Error::Crypto("biometric secret must be 32 bytes".into()))?;
        let blob = store
            .get_meta(META_KWK_BIOMETRIC_WRAP)?
            .ok_or(Error::BadPassword)?;
        let wrap: BiometricKwkWrap =
            serde_json::from_slice(&blob).map_err(|_| Error::BadPassword)?;
        let kwk = wrap.open(secret)?;
        let keyring = Keyring::load_from_kwk(&store, kwk)?;
        // Biometric unlock is an unlock: the control blob verifies here too
        // (spec §4.3), with the same missing-blob-is-tamper rule.
        let control = crate::control::verify_on_open(&store, keyring.kwk())?;
        let loaded_kwk_wrap = read_kwk_wrap_blob(&store)?;
        let vault = Vault {
            store,
            keyring,
            loaded_kwk_wrap,
            control,
        };
        // Same legacy-seal migration check as `Vault::open`.
        vault.migrate_seal_format_if_needed()?;
        Ok(vault)
    }

    /// Spec §3.5 Q8: run the seal-format migration scan when the vault isn't
    /// already fully migrated — password change is the natural moment for a
    /// pre-existing vault to end uniformly current. A no-op for already-
    /// migrated vaults (the common case).
    pub fn migrate_seal_format_if_needed(&self) -> Result<()> {
        if !self.is_fully_migrated()? {
            self.migrate_seal_format()?;
            self.store
                .put_meta(META_SEAL_VERSION, SEAL_VERSION_CURRENT)?;
        }
        Ok(())
    }

    /// The per-device Ed25519 identity used to sign sync writes. Generated
    /// lazily on first use and persisted encrypted under the vault key (see
    /// `crate::device`), so it is stable across `Vault::open`s of the same
    /// vault but never touches disk in cleartext.
    ///
    /// Loads by trying every held vault key (not just the current one) so an
    /// interrupted rotation — which may have re-sealed the identity under the
    /// new key before `current` flipped — still resolves it; a fresh identity
    /// is created under the current key only when none exists yet. See
    /// [`crate::device::load_or_create`].
    pub fn device_identity(&self) -> Result<ratchet_crypto::IdentityKey> {
        crate::device::load_or_create(&self.store, &self.keyring.all_keys(), self.vault_key())
    }

    /// The device's Ed25519 verifying-key bytes.
    pub fn device_pub(&self) -> Result<[u8; 32]> {
        Ok(self.device_identity()?.verifying_key.to_bytes())
    }

    /// Sign `bytes` (expected to be a canonical signing representation, e.g.
    /// `rvault_proto`'s record-signing bytes) with the device identity.
    pub fn sign_canonical(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        Ok(self.device_identity()?.sign(bytes).to_vec())
    }

    /// Crate-internal accessor to the local sealed-item store, used by
    /// `crate::sync` to list/read/upsert `SealedItem`s and read/write sync
    /// meta (capability, server url, cursor) without widening `Store`'s
    /// public API surface.
    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    /// The control-blob state at open (R5, spec §4.3): apps surface
    /// [`ControlState::Tampered`] as the plain-words integrity screen that
    /// blocks sync/pairing and leads to Export.
    pub fn control_state(&self) -> crate::control::ControlState {
        self.control
    }

    /// Fail-closed guard for every control operation (sync, pairing,
    /// rotation, password change): a tampered vault refuses them all
    /// (spec §4.3). Re-verifies the blob against the LIVE meta on every
    /// call — another process may have edited meta after this handle
    /// opened, and the open-time state alone would miss that.
    pub(crate) fn require_control_ok(&self) -> Result<()> {
        if self.control == crate::control::ControlState::Tampered {
            return Err(Error::ControlTampered);
        }
        self.verify_control_current()
    }

    /// Live verification that the stored blob matches the current meta,
    /// for callers about to change blob-governed fields (spec: never seal
    /// values you haven't verified).
    ///
    /// A stale handle cannot verify (the on-disk blob is MAC'd under the
    /// new KWK, which it does not hold) — and "stale" is decided from
    /// `META_WRAPPED_KWK`, which an attacker can write, so staleness must
    /// never be a verification bypass: a stale handle REFUSES, with the
    /// vault-changed error. Reopening re-runs the full verification under
    /// the real KWK; an attacker who corrupted the wrap gets a failed
    /// password check on reopen (denial of service only — a local attacker
    /// can delete the file anyway), and a legitimate password change from
    /// another handle costs one reopen.
    pub(crate) fn verify_control_current(&self) -> Result<()> {
        if self.store.get_meta(META_WRAPPED_KWK)?.as_deref()
            != Some(self.loaded_kwk_wrap.as_slice())
        {
            return Err(Error::Storage(crate::store::VAULT_CHANGED_REOPEN.into()));
        }
        crate::control::verify_current(&self.store, self.keyring.kwk())
    }

    /// Re-seal and rewrite the control blob after a governed field changed
    /// (rotation adopt, sync repoint, founder pin). The blob write is the
    /// last write, the commit marker.
    ///
    /// A stale handle refuses rather than rewrites: sealing under its old
    /// KWK would overwrite the blob the fresh handle MAC'd under the new
    /// one. Unreachable in practice — every caller is behind
    /// `verify_control_current` — but the refusal keeps the invariant local.
    pub(crate) fn rewrite_control_blob(&self) -> Result<()> {
        if self.store.get_meta(META_WRAPPED_KWK)?.as_deref()
            != Some(self.loaded_kwk_wrap.as_slice())
        {
            return Err(Error::Storage(crate::store::VAULT_CHANGED_REOPEN.into()));
        }
        crate::control::rewrite_if_protected(&self.store, self.keyring.kwk())
    }

    /// Crate-internal accessor to the current unwrapped vault key, used by
    /// `crate::pair` (device A's side of X3DH pairing) to encrypt the vault
    /// key to the X3DH-derived shared secret for transfer to a new device, and
    /// by `crate::sync`/`crate::device` for at-rest seals. Never exposed
    /// outside the crate: the vault key must never leave `rvault-core` except
    /// already re-encrypted under a key derived from a specific, authenticated
    /// channel (X3DH here; the master-password/KWK wrap for on-disk storage).
    /// Crate-internal accessor to the keyring (control-blob verification
    /// in `crate::epoch`'s tests and acceptance path).
    pub(crate) fn keyring(&self) -> &crate::keyring::Keyring {
        &self.keyring
    }

    pub(crate) fn vault_key(&self) -> &VaultKey {
        self.keyring.current_key().1
    }

    /// The `key_id` new items are sealed under.
    #[allow(dead_code)] // part of the keyring surface; first consumer lands in F2/F3
    pub(crate) fn current_key_id(&self) -> [u8; 16] {
        self.keyring.current_key_id()
    }

    /// This vault's current LWW rotation counter (0 for a never-rotated
    /// vault). Read by `crate::pair` (device A's side) so a re-pair carries the
    /// inviter's current key AND its counter, letting the joiner install the
    /// key as current at the correct LWW height rather than stranded at
    /// epoch-0.
    pub(crate) fn rotation_counter(&self) -> u64 {
        self.keyring.counter()
    }

    /// The vault key for `key_id`, or `None` if this device does not hold it
    /// (an item from a rotation not yet received). Callers that must open an
    /// item use [`Vault::require_key`] to turn `None` into a clear error.
    pub(crate) fn key_for(&self, key_id: &[u8; 16]) -> Option<&VaultKey> {
        self.keyring.key_for(key_id)
    }

    /// Like [`Vault::key_for`] but maps a missing key to a clear
    /// [`Error::UnknownKey`] (never a panic or a wrong-key attempt).
    fn require_key(&self, key_id: &[u8; 16]) -> Result<&VaultKey> {
        self.key_for(key_id)
            .ok_or_else(|| Error::UnknownKey(hex::encode(key_id)))
    }

    /// The `(key_id, counter)` of a rotation this device performed that is
    /// pending distribution to peer devices (see
    /// [`META_PENDING_ROTATION_ENVELOPE`]), or `None` if this device has never
    /// rotated. Read by `crate::sync`'s delta-push path to build the
    /// key-distribution envelope. The key itself is *not* returned here — the
    /// caller fetches it (by the returned `key_id`) via [`Vault::key_for`], so
    /// the raw key material is never handed around more than necessary.
    pub(crate) fn pending_rotation_envelope(&self) -> Result<Option<([u8; 16], u64)>> {
        match self.store.get_meta(META_PENDING_ROTATION_ENVELOPE)? {
            Some(blob) => {
                let m: RotationMarker = bincode::deserialize(&blob)
                    .map_err(|e| Error::Storage(format!("pending rotation marker decode: {e}")))?;
                Ok(Some((m.key_id, m.counter)))
            }
            None => Ok(None),
        }
    }

    /// Install a vault key received (and already authenticated) from an
    /// authorized peer's rotation envelope: seal it under this vault's KWK,
    /// persist it, and LWW-adopt it as `current` iff `(counter, rotated_by)`
    /// wins (see [`crate::keyring::Keyring::adopt`]). `pub(crate)` — the sole
    /// caller is `crate::sync`'s delta-install path, which owns the
    /// verify-then-install gate (the envelope's signature must verify under an
    /// authorized `rotated_by` before this is ever called). Consumes `vk` by
    /// value; the caller zeroizes the raw byte buffer it was built from.
    pub(crate) fn install_rotated_key(
        &mut self,
        key_id: [u8; 16],
        vk: VaultKey,
        counter: u64,
        rotated_by: [u8; 32],
    ) -> Result<()> {
        // Guarded key-material install (Thomas + Harry's shared-helper rule):
        // the blob merge runs in ONE BEGIN IMMEDIATE transaction with the
        // cross-handle CAS; on "vault changed, reopen" the error PROPAGATES
        // so sync does NOT consume the delta (it is re-fetched after the user
        // reopens — Thomas's condition).
        {
            let kwk = self.keyring.kwk();
            self.store
                .update_wrapped_keys_guarded(&self.loaded_kwk_wrap, |blob| {
                    Keyring::merge_key_into_wrapped_keys_blob(blob, &key_id, &vk, kwk)
                })?;
        }
        self.keyring.hold_key(key_id, vk)?;
        let before = self.keyring.current_key_id();
        self.keyring
            .adopt_current(&self.store, key_id, counter, rotated_by)?;
        // If this install won LWW and moved `current`, re-seal the at-rest
        // artifacts sealed under the OLD current key so they stay loadable —
        // exactly as `rotate_key` does when it flips `current`. Ratchet sessions
        // are sealed under the *current* vault key (see `crate::ratchet_session`),
        // so without this a device that receives a rotation would silently lose
        // its forward-secret sessions (every `load_session` under the new current
        // would fail) and drop back to record-only sync. The device identity is
        // exempt: its loader already tries every held key. Non-fatal — a session
        // that can't be re-sealed simply drops and the pair falls back to record
        // sync, never aborting the install (the key itself is already adopted).
        if before != self.keyring.current_key_id() {
            let candidates = self.keyring.all_keys();
            let new_vk = self.keyring.current_key().1;
            if crate::ratchet_session::reseal_all(&self.store, &candidates, new_vk).is_err() {
                tracing::warn!(
                    "install_rotated_key: failed to re-seal ratchet sessions under the \
                     newly-adopted key; affected sessions drop to record sync"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl Vault {
    /// Test-only: expose the unwrapped vault key so tests can seal items
    /// directly (e.g. to simulate a legacy v1-sealed item) without adding
    /// any non-test API surface.
    pub(crate) fn vk_for_test(&self) -> &VaultKey {
        self.vault_key()
    }
    /// Test-only: expose the underlying store so tests can insert/inspect
    /// `SealedItem`s directly.
    pub(crate) fn store_for_test(&self) -> &Store {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Login;
    #[test]
    fn create_add_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let id = {
            let v = Vault::create(&path, b"masterpw").unwrap();
            v.add_login(Login {
                title: "GH".into(),
                username: "jez".into(),
                password: "pw".into(),
                url: None,
                notes: None,
                totp: None,
                conflict_of: None,
                conflicted_at: None,
            })
            .unwrap()
        };
        let v2 = Vault::open(&path, b"masterpw").unwrap();
        assert_eq!(v2.get(&id).unwrap().title(), "GH");
        assert_eq!(v2.list().unwrap().len(), 1);
        assert!(matches!(
            Vault::open(&path, b"wrong"),
            Err(crate::Error::BadPassword)
        ));
    }

    #[test]
    fn create_refuses_to_clobber_existing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let _v = Vault::create(&path, b"masterpw").unwrap();
        assert!(matches!(
            Vault::create(&path, b"otherpw"),
            Err(crate::Error::Storage(_))
        ));
    }

    #[test]
    fn verify_password_accepts_the_current_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"masterpw").unwrap();
        assert!(v.verify_password(b"masterpw").is_ok());
    }

    #[test]
    fn verify_password_rejects_a_wrong_password_on_an_open_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"masterpw").unwrap();
        assert!(matches!(
            v.verify_password(b"not-the-password"),
            Err(crate::Error::BadPassword)
        ));
    }

    #[test]
    fn verify_password_rejects_a_password_that_wrapped_a_different_kwk() {
        // The persisted blob always names the CURRENT KWK's wrapping: a blob
        // that unwraps correctly under the right password but holds a
        // DIFFERENT KWK (e.g. written back from an older copy of the vault
        // file, or after a rotation this handle hasn't seen) must not pass.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"masterpw").unwrap();
        let stale_kwk = VaultKey::generate();
        let stale_blob = serde_json::to_vec(&stale_kwk.wrap(b"masterpw").unwrap()).unwrap();
        v.store_for_test()
            .put_meta(crate::keyring::META_WRAPPED_KWK, &stale_blob)
            .unwrap();
        assert!(matches!(
            v.verify_password(b"masterpw"),
            Err(crate::Error::BadPassword)
        ));
    }

    #[test]
    fn exportable_logins_returns_openable_logins_and_skips_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"masterpw").unwrap();
        v.add_login(Login {
            title: "A".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .unwrap();
        v.add_login(Login {
            title: "B".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: Some("[folder] Work/Infra\n[custom] tier: gold".into()),
            totp: Some("otpauth://totp/B:u?secret=JBSWY3DPEHPK3PXP&issuer=B".into()),
            conflict_of: None,
            conflicted_at: None,
        })
        .unwrap();
        // A row sealed under a key_id this device does not hold: skipped.
        let foreign = SealedItem {
            id: "foreign".into(),
            item_type: crate::ItemType::Login,
            version: 1,
            key_id: [9u8; 16],
            nonce: [0u8; 12],
            ct: vec![1, 2, 3],
        };
        v.store_for_test().upsert(&foreign).unwrap();
        // A row under a held key whose ciphertext is garbage: skipped, not
        // fatal. Both seeded rows exercise the BODY-VARIANT match invariant
        // (spec §2.2): they must never reach KDBX mapping — this is the test
        // that must survive the second-ItemType work.
        let corrupt = SealedItem {
            id: "corrupt".into(),
            item_type: crate::ItemType::Login,
            version: 1,
            key_id: rvault_proto::EPOCH0_KEY_ID,
            nonce: [0u8; 12],
            ct: vec![1, 2, 3],
        };
        v.store_for_test().upsert(&corrupt).unwrap();

        let sel = v.exportable_logins().unwrap();
        assert_eq!(sel.logins.len(), 2);
        assert_eq!(sel.skipped, 2);
        assert!(sel.logins.iter().any(|l| l.title == "A"));
        assert!(sel
            .logins
            .iter()
            .any(|l| l.title == "B" && l.totp.is_some()));
    }
}

#[cfg(test)]
mod rotation_tests {
    use super::*;
    use crate::keyring::META_ROTATION_COUNTER;
    use crate::Login;

    fn login(title: &str) -> Login {
        Login {
            title: title.into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        }
    }

    fn read_counter(v: &Vault) -> u64 {
        let raw = v
            .store_for_test()
            .get_meta(META_ROTATION_COUNTER)
            .unwrap()
            .unwrap();
        u64::from_le_bytes(raw.as_slice().try_into().unwrap())
    }

    /// The core F2 test: after `rotate_key`, `current_key_id` changed to the
    /// new id, EVERY item re-opens (under the new key) with its stored `key_id`
    /// set to that new id and its `version` bumped, the counter advanced, and
    /// the vault still opens + decrypts after a full reopen.
    #[test]
    fn rotate_reseals_all_items_under_a_new_key_and_bumps_versions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");

        let (id_a, id_b, old_id, new_id) = {
            let mut v = Vault::create(&path, b"pw").unwrap();
            let id_a = v.add_login(login("Alpha")).unwrap();
            let id_b = v.add_login(login("Beta")).unwrap();
            let old_id = v.current_key_id();
            assert_eq!(old_id, EPOCH0_KEY_ID, "a fresh vault starts at epoch-0");

            // Precondition: both items are at version 1 under epoch-0.
            for id in [&id_a, &id_b] {
                let s = v.store_for_test().get(id).unwrap().unwrap();
                assert_eq!(s.version, 1);
                assert_eq!(s.key_id, EPOCH0_KEY_ID);
            }
            assert_eq!(read_counter(&v), 0);

            let new_id = v.rotate_key().unwrap();
            assert_ne!(new_id, old_id, "rotation must mint a distinct key_id");
            assert_eq!(
                v.current_key_id(),
                new_id,
                "current must flip to the new id"
            );
            assert_eq!(read_counter(&v), 1, "the LWW counter must advance to 1");

            // Every item is now stored under the new key_id, version bumped,
            // and still opens to the right plaintext.
            for (id, title) in [(&id_a, "Alpha"), (&id_b, "Beta")] {
                let s = v.store_for_test().get(id).unwrap().unwrap();
                assert_eq!(s.key_id, new_id, "item must be re-sealed under new key");
                assert_eq!(s.version, 2, "re-sealed item's version must be bumped");
                assert_eq!(v.get(id).unwrap().title(), title);
            }
            (id_a, id_b, old_id, new_id)
        };

        // Reopen from disk: the vault opens and every item still decrypts
        // under the rotated key.
        let v = Vault::open(&path, b"pw").unwrap();
        assert_eq!(v.current_key_id(), new_id);
        assert_ne!(new_id, old_id);
        assert_eq!(v.get(&id_a).unwrap().title(), "Alpha");
        assert_eq!(v.get(&id_b).unwrap().title(), "Beta");
        assert_eq!(v.list().unwrap().len(), 2);
        // Wrong password still rejected after rotation.
        drop(v);
        assert!(matches!(
            Vault::open(&path, b"wrong"),
            Err(crate::Error::BadPassword)
        ));
    }

    /// A second rotation yields a key_id distinct from BOTH the epoch-0 key and
    /// the first rotation's key, advances the counter again, and leaves every
    /// item openable.
    #[test]
    fn second_rotate_yields_distinct_key_and_higher_counter() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        let id = v.add_login(login("Solo")).unwrap();

        let first = v.rotate_key().unwrap();
        assert_eq!(read_counter(&v), 1);
        let second = v.rotate_key().unwrap();
        assert_eq!(read_counter(&v), 2, "counter must advance on each rotation");

        assert_ne!(first, EPOCH0_KEY_ID);
        assert_ne!(second, EPOCH0_KEY_ID);
        assert_ne!(first, second, "each rotation mints a distinct key_id");
        assert_eq!(v.current_key_id(), second);

        // The item survived two rotations and is under the latest key.
        let s = v.store_for_test().get(&id).unwrap().unwrap();
        assert_eq!(s.key_id, second);
        assert_eq!(
            s.version, 3,
            "two rotations bump the version twice (1 -> 3)"
        );
        assert_eq!(v.get(&id).unwrap().title(), "Solo");
    }

    /// Re-running rotation is idempotent in the sense the brief requires: it
    /// never corrupts the vault. Two back-to-back rotations (a re-run stands in
    /// for a crash-then-retry) keep every item openable, since every prior key
    /// is retained so items always open under some held key.
    #[test]
    fn rerunning_rotate_never_corrupts_and_items_stay_openable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        let id = v.add_login(login("Keep")).unwrap();

        for _ in 0..3 {
            v.rotate_key().unwrap();
            // After each rotation the item still opens and is under current.
            let s = v.store_for_test().get(&id).unwrap().unwrap();
            assert_eq!(s.key_id, v.current_key_id());
            assert_eq!(v.get(&id).unwrap().title(), "Keep");
        }
        // And it survives a reopen from disk.
        drop(v);
        let v = Vault::open(&path, b"pw").unwrap();
        assert_eq!(v.get(&id).unwrap().title(), "Keep");
    }

    /// Rotation must NOT use or need the master password (only the KWK): a vault
    /// opened once and rotated keeps working, and the device identity — sealed
    /// under the *current* vault key — survives the key change (re-wrapped under
    /// the new key), so sync signing is not broken. The device pubkey must be
    /// stable across the rotation AND across a subsequent reopen (which proves
    /// the identity really re-decrypts under the new key, not a stale one).
    #[test]
    fn rotate_preserves_the_device_identity_across_the_key_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        v.add_login(login("X")).unwrap();

        let before = v.device_pub().unwrap();
        v.rotate_key().unwrap();
        let after = v.device_pub().unwrap();
        assert_eq!(
            before, after,
            "the device identity must survive rotation (re-wrapped under the new key)"
        );

        // Reopen: device identity must still decrypt (under the rotated key)
        // and yield the same pubkey — proving the re-wrap persisted correctly.
        drop(v);
        let v = Vault::open(&path, b"pw").unwrap();
        assert_eq!(
            v.device_pub().unwrap(),
            before,
            "device identity must decrypt under the new key after a reopen"
        );
    }

    /// Interrupted-rotation recovery (security review Fix round 1): rotation
    /// re-seals the device identity under the NEW key (step 4) before flipping
    /// `current` (step 5), and those are separate autocommits. A crash in that
    /// window leaves the identity sealed under a held-but-not-current key. The
    /// device-identity loader must try ALL held keys, so `device_identity()`
    /// still resolves (keeping sync alive) AND a rotate re-run — which calls
    /// `device_identity()` before any write — completes.
    #[test]
    fn interrupted_rotation_identity_loads_under_a_non_current_held_key_and_reruns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        v.add_login(login("X")).unwrap();

        // Identity is sealed under the current (epoch-0) key.
        let before = v.device_pub().unwrap();
        assert_eq!(v.current_key_id(), EPOCH0_KEY_ID);

        // Reproduce the state an INTERRUPTED rotate leaves: a new key is
        // persisted in the keyring (step 2) and the identity has been re-sealed
        // under it (step 4), but `current` was never flipped (crash before
        // step 5) — so the identity is now under a key that is NOT current.
        let new_key = VaultKey::generate();
        let new_id = [0x5Au8; 16];
        v.keyring
            .wrap_and_store_key(&v.store, new_id, new_key)
            .unwrap();
        let new_vk = v.keyring.key_for(&new_id).unwrap();
        crate::device::reseal_identity(&v.store, &v.keyring.all_keys(), new_vk).unwrap();
        assert_eq!(
            v.current_key_id(),
            EPOCH0_KEY_ID,
            "precondition: current still names the OLD key"
        );

        // The loader tries every held key, so the identity resolves (stable
        // pubkey) even though it is sealed under the non-current key.
        assert_eq!(
            v.device_pub().unwrap(),
            before,
            "identity must load under the non-current held key that sealed it"
        );

        // A rotate re-run must COMPLETE and keep the identity stable + the
        // vault sync-signable.
        let final_id = v.rotate_key().unwrap();
        assert_ne!(final_id, EPOCH0_KEY_ID);
        assert_eq!(v.current_key_id(), final_id);
        assert_eq!(
            v.device_pub().unwrap(),
            before,
            "identity stable across the recovery rotate"
        );

        // Reopen from disk and confirm sync-signing still works.
        drop(v);
        let v = Vault::open(&path, b"pw").unwrap();
        assert_eq!(v.device_pub().unwrap(), before);
        assert_eq!(v.sign_canonical(b"probe").unwrap().len(), 64);
    }

    /// End-to-end coverage for `ratchet_session::reseal_all` (which the other
    /// rotation tests never exercise — they have zero session peers): a saved
    /// session survives rotation, re-sealed under the new current key, still
    /// drives the ratchet, and survives a reopen from disk.
    #[test]
    fn rotate_reseals_ratchet_sessions_under_the_new_key() {
        use crate::ratchet_session::{load_session, save_session};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let peer = [9u8; 32];
        let s: ratchet_crypto::SharedSecret = [3u8; 32];

        let mut v = Vault::create(&path, b"pw").unwrap();
        v.add_login(login("X")).unwrap();
        // Save a ratchet session sealed under the CURRENT (epoch-0) vault key.
        let dr = ratchet_crypto::DoubleRatchet::init_alice(s, [0u8; 32]);
        save_session(v.store_for_test(), v.vk_for_test(), &peer, &dr).unwrap();

        // Rotate: reseal_all must re-wrap the session under the new key.
        v.rotate_key().unwrap();

        // It loads under the NEW current key and still drives the ratchet.
        let mut loaded = load_session(v.store_for_test(), v.vk_for_test(), &peer)
            .unwrap()
            .expect("session must survive rotation, re-sealed under the new key");
        let mut bob = ratchet_crypto::DoubleRatchet::init_bob(s);
        let msg = loaded.encrypt(b"hi", b"").unwrap();
        assert_eq!(bob.decrypt(&msg, b"").unwrap(), b"hi");

        // And it survives a reopen from disk (still under the new current key).
        drop(v);
        let v = Vault::open(&path, b"pw").unwrap();
        assert!(load_session(v.store_for_test(), v.vk_for_test(), &peer)
            .unwrap()
            .is_some());
    }

    /// The pending-envelope marker (for F3 to distribute) is set on a
    /// successful rotation, and the in-progress marker is cleared.
    #[test]
    fn rotate_sets_pending_envelope_marker_and_clears_in_progress() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw").unwrap();
        v.rotate_key().unwrap();
        assert!(
            v.store_for_test()
                .get_meta(META_PENDING_ROTATION_ENVELOPE)
                .unwrap()
                .is_some(),
            "a pending-rotation-envelope marker must be left for F3"
        );
        assert!(
            v.store_for_test()
                .get_meta(META_ROTATION_IN_PROGRESS)
                .unwrap()
                .is_none(),
            "the in-progress marker must be cleared on commit"
        );
    }
}

#[cfg(test)]
mod device_identity_tests {
    use super::*;
    use ratchet_crypto::{Signature, Verifier};

    #[test]
    fn device_identity_is_stable_across_opens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        Vault::create(&path, b"pw").unwrap();

        let v1 = Vault::open(&path, b"pw").unwrap();
        let pub1 = v1.device_pub().unwrap();
        drop(v1);

        let v2 = Vault::open(&path, b"pw").unwrap();
        let pub2 = v2.device_pub().unwrap();
        // Calling again on the same open vault must also be stable.
        let pub2_again = v2.device_pub().unwrap();

        assert_eq!(pub1, pub2, "device pubkey must survive a reopen");
        assert_eq!(pub2, pub2_again);
    }

    #[test]
    fn device_identity_blob_is_not_stored_in_cleartext() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"pw").unwrap();

        let identity = v.device_identity().unwrap();
        let seed = identity.signing_key.to_bytes();

        let raw = v
            .store_for_test()
            .get_meta(crate::device::META_DEVICE_IDENTITY)
            .unwrap()
            .expect("device identity must be persisted in meta");
        assert!(
            !raw.windows(seed.len()).any(|w| w == seed),
            "device signing key must never appear in cleartext in vault meta"
        );
    }

    #[test]
    fn sign_canonical_round_trips_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"pw").unwrap();

        let msg = b"record-signing-bytes-v1:abc123";
        let sig_bytes = v.sign_canonical(msg).unwrap();
        assert_eq!(sig_bytes.len(), 64);

        let pubkey = v.device_pub().unwrap();
        let vk = ratchet_crypto::VerifyingKey::from_bytes(&pubkey).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        assert!(vk.verify(msg, &sig).is_ok(), "signature must verify");

        let tampered = b"record-signing-bytes-v1:abc124";
        assert!(
            vk.verify(tampered, &sig).is_err(),
            "signature must not verify for tampered bytes"
        );
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    use crate::item::{Item, Login, SEAL_V1, SEAL_V3};
    use ratchet_crypto::cipher::{generate_nonce, Cipher};

    fn login(title: &str) -> Login {
        Login {
            title: title.into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        }
    }

    /// Seal an item the OLD way (v1: AAD = `id` only) to simulate an
    /// existing/imported legacy vault, bypassing `Item::seal` (which now
    /// always produces v2).
    fn seal_v1(item: &Item, vk: &VaultKey) -> SealedItem {
        let pt = serde_json::to_vec(&item.body).unwrap();
        let nonce = generate_nonce();
        let ct = Cipher::new(vk.as_bytes())
            .encrypt(&nonce, item.id.as_bytes(), &pt)
            .unwrap();
        SealedItem {
            id: item.id.clone(),
            item_type: item.item_type,
            version: item.version,
            key_id: EPOCH0_KEY_ID,
            nonce,
            ct,
        }
    }

    #[test]
    fn open_upgrades_legacy_v1_item_to_v3_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let legacy_id;
        {
            let v = Vault::create(&path, b"pw").unwrap();
            let item = Item::new_login(login("Legacy"));
            legacy_id = item.id.clone();
            let sealed = seal_v1(&item, v.vk_for_test());
            v.store_for_test().upsert(&sealed).unwrap();
            // `Vault::create` flags a brand-new vault as fully-migrated
            // (correctly, since it starts empty). To simulate a genuinely
            // pre-existing legacy vault (created by a version of rvault
            // that predates the v2 seal format and the migration flag
            // entirely), clear that flag back to "unmigrated" before
            // opening.
            v.store_for_test()
                .put_meta(META_SEAL_VERSION, b"0")
                .unwrap();

            // Precondition: confirm this item is genuinely v1-sealed on disk
            // before any migration has had a chance to run.
            let raw = v.store_for_test().get(&legacy_id).unwrap().unwrap();
            let (_, fmt) = raw.open_with_format(v.vk_for_test()).unwrap();
            assert_eq!(fmt, SEAL_V1, "precondition: item must start as v1");
        }

        // First open runs the migration: the legacy item should be
        // re-sealed as v3, in place.
        let v = Vault::open(&path, b"pw").unwrap();
        let sealed = v.store_for_test().get(&legacy_id).unwrap().unwrap();
        let (item, fmt) = sealed.open_with_format(v.vk_for_test()).unwrap();
        assert_eq!(fmt, SEAL_V3, "item must be upgraded to v3 after open");
        assert_eq!(item.title(), "Legacy");
        assert!(v.get(&legacy_id).is_ok());

        // The seal-version flag must now be set so future opens can skip
        // the scan entirely.
        assert_eq!(
            v.store_for_test()
                .get_meta(META_SEAL_VERSION)
                .unwrap()
                .as_deref(),
            Some(SEAL_VERSION_CURRENT),
            "flag must be set to current version after migration"
        );
        drop(v);

        // Idempotent: a second open finds only v2 items, re-seals nothing,
        // and still succeeds without error.
        let v2 = Vault::open(&path, b"pw").unwrap();
        let sealed2 = v2.store_for_test().get(&legacy_id).unwrap().unwrap();
        let (item2, fmt2) = sealed2.open_with_format(v2.vk_for_test()).unwrap();
        assert_eq!(fmt2, SEAL_V3, "item must remain v3 on a second open");
        assert_eq!(item2.title(), "Legacy");
        assert!(v2.get(&legacy_id).is_ok());
    }

    #[test]
    fn create_sets_seal_version_flag_so_new_vaults_never_scan() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"pw").unwrap();
        assert_eq!(
            v.store_for_test()
                .get_meta(META_SEAL_VERSION)
                .unwrap()
                .as_deref(),
            Some(SEAL_VERSION_CURRENT),
            "a freshly created vault must be flagged fully-migrated immediately"
        );
    }

    /// Proves the gate actually short-circuits the scan (not just that the
    /// flag happens to be correct): once the flag is set, a subsequent
    /// `Vault::open` must succeed even if an item on disk is corrupt/
    /// unauthenticatable, because the scan that would have discovered it is
    /// skipped. Before this fix, `migrate_seal_format` ran unconditionally
    /// on every open and a single bad item aborted the whole open (I2).
    #[test]
    fn second_open_skips_scan_and_survives_a_corrupt_item() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let legacy_id;
        {
            let v = Vault::create(&path, b"pw").unwrap();
            let item = Item::new_login(login("Legacy"));
            legacy_id = item.id.clone();
            let sealed = seal_v1(&item, v.vk_for_test());
            v.store_for_test().upsert(&sealed).unwrap();
            // Simulate a pre-existing legacy vault (predates the migration
            // flag) so the first `open` below actually has migration work
            // to do, instead of short-circuiting immediately.
            v.store_for_test()
                .put_meta(META_SEAL_VERSION, b"0")
                .unwrap();
        }

        // First open: migrates the legacy item and sets the flag.
        {
            let v = Vault::open(&path, b"pw").unwrap();
            assert_eq!(
                v.store_for_test()
                    .get_meta(META_SEAL_VERSION)
                    .unwrap()
                    .as_deref(),
                Some(SEAL_VERSION_CURRENT)
            );
        }

        // Corrupt an unrelated item's ciphertext directly in storage. If
        // `Vault::open` still ran the full decrypt scan, this would make
        // `open` fail outright (I2). It must not, because the flag says
        // the vault is already fully migrated.
        let mut corrupted = {
            let v = Vault::open(&path, b"pw").unwrap();
            v.store_for_test().get(&legacy_id).unwrap().unwrap()
        };
        corrupted.ct[0] ^= 0xFF;
        {
            // Reopen a throwaway store handle to write the corruption
            // without going through Vault (which would re-derive the key).
            let store = Store::open(&path).unwrap();
            store.upsert(&corrupted).unwrap();
        }

        // Second (well, third) open must still succeed: the scan is
        // skipped because the flag is already set to the current version.
        let v = Vault::open(&path, b"pw").unwrap();
        assert_eq!(
            v.store_for_test()
                .get_meta(META_SEAL_VERSION)
                .unwrap()
                .as_deref(),
            Some(SEAL_VERSION_CURRENT),
            "flag must remain set; scan was skipped, not re-run"
        );
        // The corrupt item itself still fails to open (as expected), but
        // that no longer blocks opening the vault as a whole.
        assert!(v.get(&legacy_id).is_err());
    }

    #[test]
    fn open_of_v3_only_vault_leaves_items_v3_and_decryptable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let id = {
            let v = Vault::create(&path, b"pw").unwrap();
            v.add_login(login("Fresh")).unwrap()
        };

        let v = Vault::open(&path, b"pw").unwrap();
        let item = v.get(&id).unwrap();
        assert_eq!(item.title(), "Fresh");
        let sealed = v.store_for_test().get(&id).unwrap().unwrap();
        let (_, fmt) = sealed.open_with_format(v.vk_for_test()).unwrap();
        assert_eq!(
            fmt, SEAL_V3,
            "a vault created with only v3 items must remain v3 after open"
        );
    }

    /// Seal an item the v2 way (AAD = id‖type‖version, no key_id) to simulate a
    /// vault created after v2 but before key rotation. Stored with key_id
    /// EPOCH0 (what the store migration defaults it to), but the ct is NOT
    /// bound to key_id, so it must open via the v3→v2 fallback.
    fn seal_v2(item: &Item, vk: &VaultKey) -> SealedItem {
        let pt = serde_json::to_vec(&item.body).unwrap();
        let nonce = generate_nonce();
        // Reproduce aad_v2: id ‖ item_type_tag ‖ version_le. Login's tag is 1.
        let mut aad = item.id.as_bytes().to_vec();
        aad.push(1);
        aad.extend_from_slice(&item.version.to_le_bytes());
        let ct = Cipher::new(vk.as_bytes())
            .encrypt(&nonce, &aad, &pt)
            .unwrap();
        SealedItem {
            id: item.id.clone(),
            item_type: item.item_type,
            version: item.version,
            key_id: EPOCH0_KEY_ID,
            nonce,
            ct,
        }
    }

    /// THE #1 REQUIREMENT: an existing pre-F vault (legacy `wrapped_key`
    /// single key + v2-sealed items, NO KWK) must open post-F and every item
    /// must still decrypt. This seeds such a vault directly (bypassing
    /// `Vault::create`, which now writes the KWK model) and asserts open +
    /// decrypt, plus that the KWK model was created by the migration.
    #[test]
    fn legacy_pre_f_vault_with_v2_items_opens_and_all_items_decrypt() {
        use crate::vault_key::VaultKey;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");

        let (id_a, id_b) = {
            let store = Store::open(&path).unwrap();
            // Pre-F single vault key wrapped under the master password.
            let vk = VaultKey::generate();
            store
                .put_meta(
                    META_WRAPPED_KEY,
                    &serde_json::to_vec(&vk.wrap_new_vault(b"pw").unwrap()).unwrap(),
                )
                .unwrap();
            // Two items sealed the pre-rotation (v2) way, stored at EPOCH0.
            let item_a = Item::new_login(login("Alpha"));
            let item_b = Item::new_login(login("Beta"));
            let (id_a, id_b) = (item_a.id.clone(), item_b.id.clone());
            store.upsert(&seal_v2(&item_a, &vk)).unwrap();
            store.upsert(&seal_v2(&item_b, &vk)).unwrap();
            // Deliberately do NOT set META_SEAL_VERSION (a genuinely old vault
            // predates the flag), so open runs the migration scan too.
            (id_a, id_b)
        };

        // No KWK present yet — confirm we're really exercising the legacy path.
        {
            let store = Store::open(&path).unwrap();
            assert!(store.get_meta(META_WRAPPED_KWK).unwrap().is_none());
        }

        let v = Vault::open(&path, b"pw").unwrap();
        assert_eq!(v.get(&id_a).unwrap().title(), "Alpha");
        assert_eq!(v.get(&id_b).unwrap().title(), "Beta");
        assert_eq!(v.list().unwrap().len(), 2);

        // The migration must have installed the KWK model (and kept wrapped_key).
        assert!(v
            .store_for_test()
            .get_meta(META_WRAPPED_KWK)
            .unwrap()
            .is_some());
        assert!(v
            .store_for_test()
            .get_meta(META_WRAPPED_KEY)
            .unwrap()
            .is_some());

        // Wrong password must still be rejected after migration.
        drop(v);
        assert!(matches!(
            Vault::open(&path, b"wrong"),
            Err(crate::Error::BadPassword)
        ));
    }

    /// Crash-safety: a vault left in the partial state of an *interrupted*
    /// legacy→KWK migration (legacy `wrapped_key` + orphaned pre-marker blobs,
    /// but NO `META_WRAPPED_KWK` commit marker) must still open and decrypt its
    /// items — the migration self-heals instead of bricking. Guards the
    /// availability bug from the F1 security review.
    #[test]
    fn interrupted_migration_vault_still_opens_and_items_decrypt() {
        use crate::keyring::{META_CURRENT_KEY_ID, META_WRAPPED_KEYS, META_WRAPPED_KWK};
        use crate::vault_key::VaultKey;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");

        let id = {
            let store = Store::open(&path).unwrap();
            let vk = VaultKey::generate();
            store
                .put_meta(
                    META_WRAPPED_KEY,
                    &serde_json::to_vec(&vk.wrap_new_vault(b"pw").unwrap()).unwrap(),
                )
                .unwrap();
            let item = Item::new_login(login("Survivor"));
            let id = item.id.clone();
            store.upsert(&seal_v2(&item, &vk)).unwrap();
            // Orphaned pre-marker blobs from an aborted migration attempt; their
            // exact content is irrelevant because the (marker-less) open re-runs
            // the migration and overwrites them before use.
            store
                .put_meta(META_WRAPPED_KEYS, b"orphaned-garbage")
                .unwrap();
            store.put_meta(META_CURRENT_KEY_ID, &EPOCH0_KEY_ID).unwrap();
            // Deliberately NO META_WRAPPED_KWK marker.
            assert!(store.get_meta(META_WRAPPED_KWK).unwrap().is_none());
            id
        };

        let v = Vault::open(&path, b"pw").unwrap();
        assert_eq!(v.get(&id).unwrap().title(), "Survivor");
        // Self-heal committed the marker.
        assert!(v
            .store_for_test()
            .get_meta(META_WRAPPED_KWK)
            .unwrap()
            .is_some());
    }

    /// A specifically-requested item sealed under a `key_id` this device does
    /// not hold surfaces a clear, actionable `UnknownKey` error from `get`
    /// (never a panic or wrong-key attempt) — but `list()` must NOT abort on it:
    /// per spec §3/§8 an unheld key_id is skipped (non-fatal), so `list()`
    /// returns the openable SUBSET (the held item) and silently drops the
    /// unheld one.
    #[test]
    fn get_item_under_unknown_key_id_errors_but_list_skips_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"pw").unwrap();
        // One item stays under the held (current) key; the other is rewritten to
        // an unheld key_id to simulate a peer's not-yet-received rotation.
        let held_id = v.add_login(login("Held")).unwrap();
        let unheld_id = v.add_login(login("Unheld")).unwrap();

        // Rewrite the second row's key_id to one the keyring doesn't hold.
        let mut sealed = v.store_for_test().get(&unheld_id).unwrap().unwrap();
        sealed.key_id = [0xAB; 16];
        v.store_for_test().upsert(&sealed).unwrap();

        // `get` of the SPECIFICALLY-requested unheld item stays actionable.
        match v.get(&unheld_id) {
            Err(crate::Error::UnknownKey(hexid)) => {
                assert_eq!(hexid, "abababababababababababababababab");
            }
            other => panic!("expected UnknownKey, got {other:?}"),
        }

        // `list()` must skip the unheld item and return only the openable subset
        // — never abort the whole list.
        let listed = v.list().unwrap();
        assert_eq!(listed.len(), 1, "list must return only the openable item");
        assert_eq!(listed[0].title(), "Held");
        // The held item is still individually openable, too.
        assert_eq!(v.get(&held_id).unwrap().title(), "Held");
    }
}

/// Read the persisted `META_WRAPPED_KWK` blob a handle guards against (a
/// missing blob is an ordinary storage error at open).
fn read_kwk_wrap_blob(store: &Store) -> Result<Vec<u8>> {
    store
        .get_meta(META_WRAPPED_KWK)?
        .ok_or_else(|| Error::Storage("vault has no wrapped KWK".into()))
}

/// Read the password-wrap version meta (absent = 0; malformed length is an
/// error — never a silent default).
fn read_wrap_version(store: &Store) -> Result<u32> {
    match store.get_meta(META_PASSWORD_WRAP_VERSION)? {
        None => Ok(0),
        Some(v) if v.len() == 4 => Ok(u32::from_le_bytes(
            v.as_slice().try_into().expect("checked len == 4"),
        )),
        Some(_) => Err(Error::Storage(
            "password_wrap_version must be 4 bytes".into(),
        )),
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// R9c — password change (KWK rotation) + finding R11 (biometric unlock)
// tests. See the methods' docs for the design contract being pinned.

#[cfg(test)]
mod password_change_tests {
    use super::*;
    use crate::keyring::META_WRAPPED_KEYS;

    fn login(title: &str) -> Login {
        Login {
            title: title.into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        }
    }

    /// Every wrapping/meta blob the change touches, for byte-exact
    /// before/after assertions.
    struct Snapshot {
        wrapped_kwk: Option<Vec<u8>>,
        wrapped_keys: Option<Vec<u8>>,
        wrapped_key: Option<Vec<u8>>,
        wrap_version: Option<Vec<u8>>,
    }
    fn snapshot(v: &Vault) -> Snapshot {
        let s = v.store_for_test();
        Snapshot {
            wrapped_kwk: s.get_meta(META_WRAPPED_KWK).unwrap(),
            wrapped_keys: s.get_meta(META_WRAPPED_KEYS).unwrap(),
            wrapped_key: s.get_meta(META_WRAPPED_KEY).unwrap(),
            wrap_version: s.get_meta(META_PASSWORD_WRAP_VERSION).unwrap(),
        }
    }

    #[test]
    fn change_password_happy_path_rotates_the_kwk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let id_a = {
            let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
            let id_a = v.add_login(login("A")).unwrap();
            v.add_login(login("B")).unwrap();
            let sealed_before = v.store_for_test().list().unwrap();
            let device_pub_before = v.device_pub().unwrap();

            v.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();

            // Items, device identity and the item ciphertexts are byte-stable:
            // nothing item-shaped is re-sealed (items are under vault keys).
            let sealed_after = v.store_for_test().list().unwrap();
            assert_eq!(sealed_before.len(), sealed_after.len());
            for (b, a) in sealed_before.iter().zip(sealed_after.iter()) {
                assert_eq!(b.id, a.id);
                assert_eq!(b.version, a.version);
                assert_eq!(b.ct, a.ct, "item ct must be untouched by a password change");
            }
            assert_eq!(device_pub_before, v.device_pub().unwrap());

            // The persisted state flipped completely.
            assert!(v.verify_password(b"new-pw-12345").is_ok());
            assert!(matches!(
                v.verify_password(b"old-pw-12345"),
                Err(crate::Error::BadPassword)
            ));
            assert_eq!(v.password_wrap_version().unwrap(), 1);
            assert!(v
                .store_for_test()
                .get_meta(META_WRAPPED_KEY)
                .unwrap()
                .is_none());
            assert_eq!(v.get(&id_a).unwrap().title(), "A");

            // The new KWK wrap used the shared new-wrap path (fixture cost in
            // test builds, FLOOR_CURRENT in production — pinned at the wrap
            // level by `wrap_persists_argon2_params_and_roundtrips`).
            let new_blob = v
                .store_for_test()
                .get_meta(META_WRAPPED_KWK)
                .unwrap()
                .unwrap();
            let new_wrapped: WrappedKey = serde_json::from_slice(&new_blob).unwrap();
            let fixture = VaultKey::generate().wrap_new_vault(b"x").unwrap();
            assert_eq!(
                (new_wrapped.m_cost, new_wrapped.t_cost, new_wrapped.p_cost),
                (fixture.m_cost, fixture.t_cost, fixture.p_cost)
            );
            id_a
        };
        // Reopen with the new password works; the old one is dead on disk too.
        let v2 = Vault::open(&path, b"new-pw-12345").unwrap();
        assert_eq!(v2.get(&id_a).unwrap().title(), "A");
        assert!(matches!(
            Vault::open(&path, b"old-pw-12345"),
            Err(crate::Error::BadPassword)
        ));
    }

    #[test]
    fn unchanged_or_weak_new_password_writes_nothing() {
        for bad in [b"old-pw-12345" as &[u8], b"short", b""] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("v.db");
            let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
            let before = snapshot(&v);
            let err = v.change_password(b"old-pw-12345", bad).unwrap_err();
            assert!(matches!(err, crate::Error::WeakPassword(_)), "pw={bad:?}");
            let after = snapshot(&v);
            assert_eq!(before.wrapped_kwk, after.wrapped_kwk);
            assert_eq!(before.wrapped_keys, after.wrapped_keys);
            assert_eq!(before.wrapped_key, after.wrapped_key);
            assert_eq!(before.wrap_version, after.wrap_version);
            // Old password still works.
            assert!(v.verify_password(b"old-pw-12345").is_ok());
        }
    }

    #[test]
    fn wrong_current_password_on_open_handle_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
        let before = snapshot(&v);
        assert!(matches!(
            v.change_password(b"wrong-pw-1234", b"new-pw-12345"),
            Err(crate::Error::BadPassword)
        ));
        let after = snapshot(&v);
        assert_eq!(before.wrapped_kwk, after.wrapped_kwk);
        assert!(v.verify_password(b"old-pw-12345").is_ok());
    }

    /// Thomas's must (spec §7): take a copy of the vault file BEFORE the
    /// change. The copy still opens with the old password (the honest limit),
    /// but the post-change file opens with the old password via NO path, and
    /// the old copy's KWK cannot unseal the new file's wrapped_keys.
    #[test]
    fn kwk_rotation_closes_the_old_copy_plus_old_password_threat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let backup = dir.path().join("backup.db");
        let v = Vault::create(&path, b"old-pw-12345").unwrap();
        v.add_login(login("A")).unwrap();
        let old_kwk = *v.keyring.kwk().as_bytes();
        std::fs::copy(&path, &backup).unwrap();
        drop(v);

        let mut v = Vault::open(&path, b"old-pw-12345").unwrap();
        v.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();
        let new_kwk = *v.keyring.kwk().as_bytes();
        assert_ne!(old_kwk, new_kwk, "rotation must mint a FRESH KWK");

        // Honest limit: the PRE-CHANGE copy still opens with the old password.
        let v_backup = Vault::open(&backup, b"old-pw-12345").unwrap();
        assert_eq!(v_backup.list().unwrap().len(), 1);

        // The post-change file: old password fails on every path (KWK branch
        // and — `wrapped_key` deleted — the legacy branch).
        assert!(matches!(
            Vault::open(&path, b"old-pw-12345"),
            Err(crate::Error::BadPassword)
        ));
        assert!(v
            .store_for_test()
            .get_meta(META_WRAPPED_KEY)
            .unwrap()
            .is_none());

        // An attacker who recovers the OLD copy's KWK (old file + old
        // password) still cannot unseal the NEW file's wrapped_keys: they are
        // sealed under the NEW KWK.
        let new_store = Store::open(&path).unwrap();
        let res = Keyring::load_from_kwk(&new_store, VaultKey::from_bytes(old_kwk));
        assert!(res.is_err(), "old KWK must not open the new file's keys");

        // And every vault key still decrypts the same items (no re-seal).
        assert_eq!(v.list().unwrap()[0].title(), "A");
    }

    #[test]
    fn injected_pre_commit_failure_rolls_back_everything() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
        let before = snapshot(&v);

        assert!(v
            .change_password_impl(b"old-pw-12345", b"new-pw-12345", true)
            .is_err());

        // The old world is byte-for-byte intact, on disk and in memory.
        let after = snapshot(&v);
        assert_eq!(before.wrapped_kwk, after.wrapped_kwk);
        assert_eq!(before.wrapped_keys, after.wrapped_keys);
        assert_eq!(before.wrapped_key, after.wrapped_key);
        assert_eq!(before.wrap_version, after.wrap_version);
        drop(v);
        let v = Vault::open(&path, b"old-pw-12345").unwrap();
        assert!(v.verify_password(b"old-pw-12345").is_ok());
        assert!(matches!(
            Vault::open(&path, b"new-pw-12345"),
            Err(crate::Error::BadPassword)
        ));

        // The seam is one-shot: the next change succeeds.
        let mut v = v;
        v.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();
        assert!(Vault::open(&path, b"new-pw-12345").is_ok());
    }

    #[test]
    fn purge_removes_the_old_kwk_wrapping_from_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
        let old_blob = v
            .store_for_test()
            .get_meta(META_WRAPPED_KWK)
            .unwrap()
            .unwrap();
        v.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();
        drop(v);

        // Best-effort contract, asserted where the platform is deterministic:
        // the old wrapped-KWK blob must not appear in the vault file (nor in
        // a WAL, if one exists) after secure_delete + VACUUM.
        let file_bytes = std::fs::read(&path).unwrap();
        assert!(
            !file_bytes
                .windows(old_blob.len())
                .any(|w| w == old_blob.as_slice()),
            "old wrapped KWK blob still present in the vault file"
        );
        let wal = path.with_extension("db-wal");
        if wal.exists() {
            let wal_bytes = std::fs::read(&wal).unwrap();
            assert!(
                !wal_bytes
                    .windows(old_blob.len())
                    .any(|w| w == old_blob.as_slice()),
                "old wrapped KWK blob still present in the WAL"
            );
        }
    }

    /// Thomas's cross-handle must-fix, two scenarios:
    ///
    /// 1. Realistic: two handles open the same vault; B commits a change; A's
    ///    subsequent change fails CLEAN (the in-call re-verify rejects A's
    ///    old password against B's new wrap) and writes NOTHING — a stale
    ///    handle never rewrites the key map under its stale KWK, and the
    ///    vault keeps opening with B's new password.
    /// 2. Guard-specific: the on-disk KWK wrap blob changes while STILL
    ///    unwrapping to the same KWK under the same password (another process
    ///    re-wrapped at the same password) — A's verify passes, so the
    ///    BEGIN IMMEDIATE guard inside the transaction is what catches it:
    ///    "vault changed, reopen", no writes.
    #[test]
    fn stale_handle_change_fails_clean_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let _seed = Vault::create(&path, b"old-pw-12345").unwrap();
        let mut a = Vault::open(&path, b"old-pw-12345").unwrap();
        let mut b = Vault::open(&path, b"old-pw-12345").unwrap();

        b.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();
        let after_b = {
            let s = b.store_for_test();
            (
                s.get_meta(META_WRAPPED_KWK).unwrap().unwrap(),
                s.get_meta(META_WRAPPED_KEYS).unwrap().unwrap(),
                s.get_meta(META_PASSWORD_WRAP_VERSION).unwrap().unwrap(),
            )
        };

        // A still holds the OLD KWK and the old view of the world. Its change
        // fails clean and writes nothing. Since R5, the refusal comes from the
        // control-blob guard — a stale handle cannot re-verify the blob (MAC'd
        // under the new KWK), so it refuses with "vault changed, reopen"
        // BEFORE the password re-verify would reject the old password.
        assert!(matches!(
            a.change_password(b"old-pw-12345", b"third-pw-1234"),
            Err(e) if crate::store::is_vault_changed(&e)
        ));
        let s = b.store_for_test();
        assert_eq!(s.get_meta(META_WRAPPED_KWK).unwrap().unwrap(), after_b.0);
        assert_eq!(s.get_meta(META_WRAPPED_KEYS).unwrap().unwrap(), after_b.1);
        assert_eq!(
            s.get_meta(META_PASSWORD_WRAP_VERSION).unwrap().unwrap(),
            after_b.2
        );
        drop(b);
        assert!(Vault::open(&path, b"new-pw-12345").is_ok());
        assert!(matches!(
            Vault::open(&path, b"third-pw-1234"),
            Err(crate::Error::BadPassword)
        ));

        // Scenario 2: fresh vault; the on-disk wrap blob is replaced by an
        // EQUIVALENT wrap (same KWK, same password — verify still passes), so
        // the in-tx guard is the seam that fires.
        let path2 = dir.path().join("v2.db");
        let _seed2 = Vault::create(&path2, b"pw-alpha-1234").unwrap();
        let mut a2 = Vault::open(&path2, b"pw-alpha-1234").unwrap();
        let equivalent =
            serde_json::to_vec(&a2.keyring.kwk().wrap_new_vault(b"pw-alpha-1234").unwrap())
                .unwrap();
        let external = Store::open(&path2).unwrap();
        external.put_meta(META_WRAPPED_KWK, &equivalent).unwrap();
        drop(external);

        let err = a2
            .change_password(b"pw-alpha-1234", b"pw-beta-12345")
            .unwrap_err();
        assert!(
            matches!(&err, crate::Error::Storage(m) if m == "vault changed, reopen"),
            "got {err:?}"
        );
        // Nothing written: the on-disk wrap is still the equivalent one and
        // the old password still opens.
        let check = Store::open(&path2).unwrap();
        assert_eq!(
            check.get_meta(META_WRAPPED_KWK).unwrap().unwrap(),
            equivalent
        );
        assert!(check
            .get_meta(META_PASSWORD_WRAP_VERSION)
            .unwrap()
            .is_none());
        drop(check);
        assert!(Vault::open(&path2, b"pw-alpha-1234").is_ok());
    }

    /// Thomas's refined scenario 1: a stale handle's OTHER key write —
    /// `rotate_key` — must fail with "vault changed, reopen" and write
    /// nothing (the guarded persist is what catches it; the rotation marker
    /// and item re-seal never run). Sync cursor: local rotation touches no
    /// sync state, so nothing moves.
    #[test]
    fn stale_handle_rotate_key_fails_clean_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let _seed = Vault::create(&path, b"old-pw-12345").unwrap();
        let mut a = Vault::open(&path, b"old-pw-12345").unwrap();
        let current_before = a.current_key_id();
        let items_before = a.store_for_test().list().unwrap();

        // B changes the password: A is stale. B's change legitimately
        // re-wrapped the key map (under the NEW KWK), so the no-writes
        // assertion snapshots B's post-change state.
        let mut b = Vault::open(&path, b"old-pw-12345").unwrap();
        b.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();
        let keys_blob_after_b = b
            .store_for_test()
            .get_meta(crate::keyring::META_WRAPPED_KEYS)
            .unwrap()
            .unwrap();
        drop(b);

        let err = a.rotate_key().unwrap_err();
        assert!(
            matches!(&err, crate::Error::Storage(m) if m == "vault changed, reopen"),
            "got {err:?}"
        );
        // Nothing was written: same current key, same items, same key map.
        assert_eq!(a.current_key_id(), current_before);
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store
                .get_meta(crate::keyring::META_WRAPPED_KEYS)
                .unwrap()
                .unwrap(),
            keys_blob_after_b,
            "A's refused rotation must not touch the key map"
        );
        assert_eq!(store.list().unwrap().len(), items_before.len());
        assert!(store.get_meta(META_ROTATION_IN_PROGRESS).unwrap().is_none());
        // The vault still opens with B's new password.
        drop(store);
        assert!(Vault::open(&path, b"new-pw-12345").is_ok());
    }

    #[test]
    fn wrap_version_bumps_monotonically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-one-12345").unwrap();
        assert_eq!(v.password_wrap_version().unwrap(), 0);
        v.change_password(b"pw-one-12345", b"pw-two-12345").unwrap();
        assert_eq!(v.password_wrap_version().unwrap(), 1);
        v.change_password(b"pw-two-12345", b"pw-three-123").unwrap();
        assert_eq!(v.password_wrap_version().unwrap(), 2);
    }
}

#[cfg(test)]
mod biometric_tests {
    //! Finding R11 (issue #6): the Keychain holds ONLY a random 32-byte
    //! secret; the KWK wrap lives in the vault file; neither alone opens
    //! anything; KWK rotation auto-invalidates stale wraps.
    use super::*;
    use crate::keyring::META_KWK_BIOMETRIC_WRAP;

    const SECRET: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
    const SECRET2: &[u8; 32] = b"fedcba9876543210fedcba9876543210";

    #[test]
    fn enable_then_open_biometric_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        {
            let mut v = Vault::create(&path, b"master-pw-1234").unwrap();
            v.add_login(Login {
                title: "A".into(),
                username: "u".into(),
                password: "p".into(),
                url: None,
                notes: None,
                totp: None,
                conflict_of: None,
                conflicted_at: None,
            })
            .unwrap();
            v.export_kwk_wrapped_for_keychain(b"master-pw-1234", SECRET)
                .unwrap();
            assert!(v
                .store_for_test()
                .get_meta(META_KWK_BIOMETRIC_WRAP)
                .unwrap()
                .is_some());
        }
        // No password anywhere: the secret alone opens the vault.
        let v = Vault::open_biometric(&path, SECRET).unwrap();
        assert_eq!(v.list().unwrap().len(), 1);
    }

    #[test]
    fn wrong_secret_is_bad_password_with_no_oracle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"master-pw-1234").unwrap();
        v.export_kwk_wrapped_for_keychain(b"master-pw-1234", SECRET)
            .unwrap();
        drop(v);
        assert!(matches!(
            Vault::open_biometric(&path, SECRET2),
            Err(crate::Error::BadPassword)
        ));
        // A vault that never enabled biometrics is indistinguishable from a
        // wrong secret (no oracle).
        let path2 = dir.path().join("v2.db");
        let _ = Vault::create(&path2, b"master-pw-1234").unwrap();
        assert!(matches!(
            Vault::open_biometric(&path2, SECRET),
            Err(crate::Error::BadPassword)
        ));
    }

    #[test]
    fn secret_must_be_exactly_32_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"master-pw-1234").unwrap();
        for bad in [&b"short"[..], &[0u8; 31][..], &[0u8; 33][..]] {
            assert!(matches!(
                v.export_kwk_wrapped_for_keychain(b"master-pw-1234", bad),
                Err(crate::Error::Crypto(_))
            ));
        }
        assert!(v
            .store_for_test()
            .get_meta(META_KWK_BIOMETRIC_WRAP)
            .unwrap()
            .is_none());
    }

    #[test]
    fn enable_biometric_re_verifies_the_current_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"master-pw-1234").unwrap();
        // Wrong current password: no wrap is written (Thomas's must-fix —
        // enabling biometrics adds a lasting way in, so an unlocked handle
        // alone must not authorize it).
        assert!(matches!(
            v.export_kwk_wrapped_for_keychain(b"wrong-pw-1234", SECRET),
            Err(crate::Error::BadPassword)
        ));
        assert!(v
            .store_for_test()
            .get_meta(META_KWK_BIOMETRIC_WRAP)
            .unwrap()
            .is_none());
        // Correct password works as before.
        v.export_kwk_wrapped_for_keychain(b"master-pw-1234", SECRET)
            .unwrap();
    }

    #[test]
    fn kwk_rotation_invalidates_the_stale_wrap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
        v.export_kwk_wrapped_for_keychain(b"old-pw-12345", SECRET)
            .unwrap();
        v.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();

        // The stale wrap is DELETED (it sealed the old KWK): the old secret
        // no longer opens — BadPassword, same as any wrong secret.
        assert!(v
            .store_for_test()
            .get_meta(META_KWK_BIOMETRIC_WRAP)
            .unwrap()
            .is_none());
        drop(v);
        assert!(matches!(
            Vault::open_biometric(&path, SECRET),
            Err(crate::Error::BadPassword)
        ));

        // Victoria's replace-on-change obligation: re-enable with a FRESH
        // secret (the app does this in the same user action, or disables
        // biometrics).
        let mut v = Vault::open(&path, b"new-pw-12345").unwrap();
        v.export_kwk_wrapped_for_keychain(b"new-pw-12345", SECRET2)
            .unwrap();
        drop(v);
        let v = Vault::open_biometric(&path, SECRET2).unwrap();
        assert_eq!(v.list().unwrap().len(), 0);
    }
}

#[cfg(test)]
mod sync_isolation_tests {
    //! Spec §3.6: a password change has ZERO sync surface — the wrapping meta
    //! never crosses the wire, cursors and records are untouched, and the
    //! next sync behaves exactly as if nothing happened.
    use super::*;
    use crate::sync::{
        META_SYNC_CAPABILITY, META_SYNC_CURSOR, META_SYNC_FOUNDER_PUB, META_SYNC_SERVER_URL,
    };
    use rvault_server::{app as server_app, SqliteStore};
    use std::sync::Arc;

    #[test]
    fn password_change_leaves_every_sync_artifact_untouched() {
        let sdir = tempfile::tempdir().unwrap();
        let store = Arc::new(SqliteStore::open(&sdir.path().join("s.db")).unwrap());
        let router = server_app(store, None, false);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        rt.spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let vdir = tempfile::tempdir().unwrap();
        let path = vdir.path().join("v.db");
        let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
        v.add_login(Login {
            title: "A".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .unwrap();
        let first = v.sync(&url).unwrap();
        assert!(first.pushed >= 1, "the item was pushed on first sync");

        const SYNC_KEYS: [&str; 5] = [
            META_SYNC_CAPABILITY,
            META_SYNC_SERVER_URL,
            META_SYNC_CURSOR,
            META_SYNC_FOUNDER_PUB,
            crate::device::META_DEVICE_IDENTITY,
        ];
        let before: Vec<Option<Vec<u8>>> = SYNC_KEYS
            .iter()
            .map(|k| v.store_for_test().get_meta(k).unwrap())
            .collect();
        let device_pub_before = v.device_pub().unwrap();

        v.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();

        let after: Vec<Option<Vec<u8>>> = SYNC_KEYS
            .iter()
            .map(|k| v.store_for_test().get_meta(k).unwrap())
            .collect();
        assert_eq!(
            before, after,
            "a password change must not touch capability, url, cursor, founder or identity"
        );
        assert_eq!(device_pub_before, v.device_pub().unwrap());

        // The next sync is unremarkable: nothing new to push, nothing weird
        // to pull, item still opens.
        let second = v.sync(&url).unwrap();
        assert_eq!(second.pushed, 0, "password change pushes nothing");
        assert_eq!(v.list().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod export_selection_r9c_tests {
    //! The item_type_from fix (Q2) must not regress the export contract
    //! (spec §2.2/§7): a non-login row is skipped and counted, never exported
    //! and never fatal.
    use super::*;

    #[test]
    fn non_login_row_is_skipped_and_counted_never_exported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"master-pw-1234").unwrap();
        v.add_login(Login {
            title: "Real".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .unwrap();
        // A row a future second ItemType writes: unknown tag, arbitrary body.
        v.store_for_test()
            .insert_raw_row_for_test("note-1", "note", 1, &[0u8; 12], &[7u8; 24], &[0u8; 16]);

        let sel = v.exportable_logins().unwrap();
        assert_eq!(sel.logins.len(), 1);
        assert_eq!(sel.logins[0].title, "Real");
        assert_eq!(sel.skipped, 1, "the non-login row is skipped and counted");

        // Strict list errors on the same row — export must not use it.
        assert!(v.store_for_test().list().is_err());
    }
}

#[cfg(test)]
mod control_blob_tests {
    use super::*;
    use crate::control::{ControlState, META_CONTROL_BLOB, META_CONTROL_BLOB_VERSION};

    fn login(title: &str) -> Login {
        Login {
            title: title.into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        }
    }

    #[test]
    fn fresh_vault_is_blob_protected_and_verifies_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-12345678").unwrap();
        v.add_login(login("A")).unwrap();
        assert_eq!(v.control_state(), ControlState::Verified);
        let store = Store::open(&path).unwrap();
        assert!(store.get_meta(META_CONTROL_BLOB_VERSION).unwrap().is_some());
        assert!(store.get_meta(META_CONTROL_BLOB).unwrap().is_some());
        drop(store);
        drop(v);
        let v = Vault::open(&path, b"pw-12345678").unwrap();
        assert_eq!(v.control_state(), ControlState::Verified);
    }

    #[test]
    fn mac_mismatch_fails_closed_but_stays_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-12345678").unwrap();
        v.add_login(login("A")).unwrap();
        drop(v);
        // Flip one byte of the stored blob's canonical content.
        let store = Store::open(&path).unwrap();
        let mut blob = store.get_meta(META_CONTROL_BLOB).unwrap().unwrap();
        blob[4] ^= 1;
        store.put_meta(META_CONTROL_BLOB, &blob).unwrap();
        drop(store);

        let mut v = Vault::open(&path, b"pw-12345678").unwrap();
        assert_eq!(v.control_state(), ControlState::Tampered);
        // Items stay readable and exportable (the safe next step).
        assert_eq!(v.exportable_logins().unwrap().logins.len(), 1);
        // Every control operation fails closed.
        assert!(matches!(v.rotate_key(), Err(Error::ControlTampered)));
        assert!(matches!(v.pair_invite(), Err(Error::ControlTampered)));
        assert!(matches!(
            v.sync("http://127.0.0.1:1"),
            Err(Error::ControlTampered)
        ));
        assert!(matches!(
            v.change_password(b"pw-12345678", b"pw-87654321"),
            Err(Error::ControlTampered)
        ));
    }

    /// Tampered means READ AND EXPORT ONLY: entry edits and biometric
    /// enable fail closed too (Thomas's review — edits to a vault that
    /// is about to be abandoned only get lost).
    #[test]
    fn tampered_vault_refuses_entry_edits_and_biometric_enable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-12345678").unwrap();
        let id = v.add_login(login("A")).unwrap();
        drop(v);
        // Edit a blob-governed field on disk: the open reports Tampered.
        let store = Store::open(&path).unwrap();
        store
            .put_meta(crate::sync::META_SYNC_SERVER_URL, b"https://evil.example")
            .unwrap();
        drop(store);

        let mut v = Vault::open(&path, b"pw-12345678").unwrap();
        assert_eq!(v.control_state(), ControlState::Tampered);
        // Read and export still work — the way out.
        assert_eq!(v.get(&id).unwrap().title(), "A");
        assert_eq!(v.list().unwrap().len(), 1);
        assert_eq!(v.exportable_logins().unwrap().logins.len(), 1);
        // Entry edits and biometric enable fail closed.
        assert!(matches!(
            v.add_login(login("B")),
            Err(Error::ControlTampered)
        ));
        assert!(matches!(
            v.export_kwk_wrapped_for_keychain(b"pw-12345678", &[7u8; 32]),
            Err(Error::ControlTampered)
        ));
        // Server-talking device management fails closed too: it reads the
        // blob-governed sync target, and revoke would hand a device-signed
        // request to the attacker's server.
        assert!(matches!(v.list_devices(), Err(Error::ControlTampered)));
        assert!(matches!(
            v.revoke_device(&[9u8; 32]),
            Err(Error::ControlTampered)
        ));
        // Update and delete are writes: both fail closed too (Thomas).
        assert!(matches!(
            v.update_login(&id, login("A2")),
            Err(Error::ControlTampered)
        ));
        assert!(matches!(v.delete_item(&id), Err(Error::ControlTampered)));
    }

    #[test]
    fn a_deleted_item_exports_cleanly_with_zero_skipped() {
        // Thomas: a delete marker counted as "skipped" would make the R9
        // integrity warning fire on ordinary deletes — it must only mean
        // real missing data.
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("v.db"), b"pw").unwrap();
        let keep = v.add_login(login("Keep")).unwrap();
        let drop_id = v.add_login(login("Drop")).unwrap();
        v.delete_item(&drop_id).unwrap();
        let sel = v.exportable_logins().unwrap();
        assert_eq!(sel.skipped, 0, "a delete is not missing data");
        assert_eq!(sel.logins.len(), 1);
        assert_eq!(sel.logins[0].title, "Keep");
        assert_eq!(v.get(&keep).unwrap().title(), "Keep");
    }

    #[test]
    fn update_login_and_delete_write_the_item_and_its_marker_together() {
        // Thomas's arm (atomicity, gate): the sealed item and its edit
        // marker must commit in ONE Store::atomic — a crash between them
        // would leave an unmarked edit that wins or loses by plain
        // last-writer-wins (the silent drop the marker exists to prevent).
        // Injected failure: SQLite triggers abort the marker write
        // mid-operation; the item write must roll back with it.
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("v.db"), b"pw").unwrap();
        let id = v.add_login(login("Original")).unwrap();
        v.store()
            .atomic(|conn| {
                conn.execute(
                    "CREATE TRIGGER inject_marker_fail_insert BEFORE INSERT ON meta \
                     WHEN NEW.key = 'rvault.sync.edit_bases' \
                     BEGIN SELECT RAISE(ABORT, 'injected'); END",
                    [],
                )?;
                conn.execute(
                    "CREATE TRIGGER inject_marker_fail_update BEFORE UPDATE ON meta \
                     WHEN NEW.key = 'rvault.sync.edit_bases' \
                     BEGIN SELECT RAISE(ABORT, 'injected'); END",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        v.update_login(&id, login("Renamed"))
            .expect_err("the injected marker failure must fail the edit");
        let got = v.get(&id).unwrap();
        assert_eq!(
            got.title(),
            "Original",
            "the item rolled back with its marker"
        );
        assert_eq!(got.version, 1, "no half-written version");
        assert!(
            v.edit_bases().unwrap().is_empty(),
            "no marker without its item"
        );
        v.delete_item(&id)
            .expect_err("the injected marker failure must fail the delete");
        let got = v.get(&id).unwrap();
        assert_eq!(got.title(), "Original", "the delete rolled back too");
        assert_eq!(got.version, 1);
        assert!(v.edit_bases().unwrap().is_empty());
    }

    #[test]
    fn update_and_delete_round_trip_and_double_delete_is_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("v.db"), b"pw").unwrap();
        let id = v.add_login(login("Original")).unwrap();
        // Update in place: same id, version bumps, new body wins.
        let v2 = v.update_login(&id, login("Renamed")).unwrap();
        assert_eq!(v2, 2);
        let got = v.get(&id).unwrap();
        assert_eq!(got.title(), "Renamed");
        assert_eq!(got.version, 2);
        // Update on a missing id is NotFound.
        assert!(matches!(
            v.update_login("nope", login("X")),
            Err(Error::NotFound(_))
        ));
        // Delete: get/list hide it, the store keeps the marker row.
        v.delete_item(&id).unwrap();
        assert!(matches!(v.get(&id), Err(Error::Deleted(_))));
        assert!(v.list().unwrap().is_empty());
        assert!(v.store().get(&id).unwrap().is_some());
        // Double delete is the distinct Deleted error.
        assert!(matches!(v.delete_item(&id), Err(Error::Deleted(_))));
        // And update of a deleted item is Deleted, not a resurrect.
        assert!(matches!(
            v.update_login(&id, login("Zombie")),
            Err(Error::Deleted(_))
        ));
        assert!(v.list().unwrap().is_empty());
    }

    #[test]
    fn a_delete_and_a_minimal_login_seal_to_the_same_ciphertext_length() {
        // Thomas: an empty Deleted body would otherwise seal to a much
        // shorter ciphertext than a login, letting the server tell a
        // delete from an edit by size. Padding puts both in the same
        // bucket.
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(&dir.path().join("v.db"), b"pw").unwrap();
        let id = v
            .add_login(Login {
                title: String::new(),
                username: String::new(),
                password: String::new(),
                url: None,
                notes: None,
                totp: None,
                conflict_of: None,
                conflicted_at: None,
            })
            .unwrap();
        let login_ct_len = v.store().get(&id).unwrap().unwrap().ct.len();
        v.delete_item(&id).unwrap();
        let marker_ct_len = v.store().get(&id).unwrap().unwrap().ct.len();
        assert_eq!(
            login_ct_len, marker_ct_len,
            "a delete is indistinguishable from a minimal login by size"
        );
    }

    #[test]
    fn deleted_blob_with_standing_floor_is_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"pw-12345678").unwrap();
        drop(v);
        let store = Store::open(&path).unwrap();
        store.delete_meta(META_CONTROL_BLOB).unwrap();
        drop(store);
        let v = Vault::open(&path, b"pw-12345678").unwrap();
        assert_eq!(v.control_state(), ControlState::Tampered);
    }

    /// The downgrade path: deleting blob AND floor must not read as a
    /// pre-R5 vault (which a migration would re-MAC as clean). Absent blob
    /// is tamper, always.
    #[test]
    fn deleted_blob_and_floor_is_tamper_not_migration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let v = Vault::create(&path, b"pw-12345678").unwrap();
        drop(v);
        let store = Store::open(&path).unwrap();
        store.delete_meta(META_CONTROL_BLOB).unwrap();
        store.delete_meta(META_CONTROL_BLOB_VERSION).unwrap();
        drop(store);
        let v = Vault::open(&path, b"pw-12345678").unwrap();
        assert_eq!(v.control_state(), ControlState::Tampered);
    }

    /// A live handle that opened Verified treats a later-missing blob as
    /// tamper, whatever the floor says.
    #[test]
    fn live_handle_treats_later_missing_blob_as_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-12345678").unwrap();
        v.add_login(login("A")).unwrap();
        assert_eq!(v.control_state(), ControlState::Verified);
        let store = Store::open(&path).unwrap();
        store.delete_meta(META_CONTROL_BLOB).unwrap();
        store.delete_meta(META_CONTROL_BLOB_VERSION).unwrap();
        store
            .put_meta(crate::sync::META_SYNC_SERVER_URL, b"https://evil.example")
            .unwrap();
        drop(store);
        assert!(matches!(
            v.sync("http://127.0.0.1:1"),
            Err(Error::ControlTampered)
        ));
    }

    #[test]
    fn password_change_remacs_the_blob_under_the_new_kwk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
        v.add_login(login("A")).unwrap();
        let blob_before = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        v.change_password(b"old-pw-12345", b"new-pw-12345").unwrap();
        let blob_after = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        assert_ne!(blob_before, blob_after, "the blob must be re-MAC'd");
        drop(v);
        // The new password opens a verified vault; the old one does not.
        assert!(Vault::open(&path, b"old-pw-12345").is_err());
        let v = Vault::open(&path, b"new-pw-12345").unwrap();
        assert_eq!(v.control_state(), ControlState::Verified);
    }

    #[test]
    fn failed_password_change_leaves_old_password_and_old_blob_working() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"old-pw-12345").unwrap();
        v.add_login(login("A")).unwrap();
        let blob_before = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        // The injected pre-commit failure rolls the whole transaction back.
        assert!(v
            .change_password_impl(b"old-pw-12345", b"new-pw-12345", true)
            .is_err());
        let blob_after = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        assert_eq!(blob_before, blob_after, "rollback keeps the old blob");
        drop(v);
        let v = Vault::open(&path, b"old-pw-12345").unwrap();
        assert_eq!(v.control_state(), ControlState::Verified);
    }

    /// R5 review: editing a blob-governed meta key directly (blob untouched)
    /// must read as tamper at open, not Verified. One test per field class.
    #[test]
    fn direct_meta_edit_is_tamper_at_open() {
        for (key, value) in [
            (
                crate::sync::META_SYNC_SERVER_URL,
                &b"https://evil.example"[..],
            ),
            (crate::sync::META_SYNC_FOUNDER_PUB, &[7u8; 32][..]),
            (
                crate::keyring::META_ROTATION_COUNTER,
                &5u64.to_le_bytes()[..],
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("v.db");
            let v = Vault::create(&path, b"pw-12345678").unwrap();
            drop(v);
            let store = Store::open(&path).unwrap();
            store.put_meta(key, value).unwrap();
            drop(store);
            let mut v = Vault::open(&path, b"pw-12345678").unwrap();
            assert_eq!(
                v.control_state(),
                ControlState::Tampered,
                "edited {key} must read as tamper"
            );
            assert!(matches!(
                v.sync("http://127.0.0.1:1"),
                Err(Error::ControlTampered)
            ));
        }
    }

    /// A handle opened BEFORE the tamper must refuse control operations too
    /// (live re-verification), and must never re-seal over the tamper.
    #[test]
    fn pre_tamper_handle_refuses_and_never_blesses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-12345678").unwrap();
        v.add_login(login("A")).unwrap();
        let blob_before = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        // Attacker edits the rotation cursor directly, after this handle
        // opened (a second connection, as another process would).
        let store = Store::open(&path).unwrap();
        store
            .put_meta(crate::keyring::META_ROTATION_COUNTER, &5u64.to_le_bytes())
            .unwrap();
        drop(store);

        assert!(matches!(v.rotate_key(), Err(Error::ControlTampered)));
        assert!(matches!(
            v.change_password(b"pw-12345678", b"pw-87654321"),
            Err(Error::ControlTampered)
        ));
        let blob_after = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        assert_eq!(blob_before, blob_after, "the tamper must not be blessed");
    }

    /// Two live handles: A opens, the meta is edited behind it, then A's
    /// sync must refuse.
    #[test]
    fn second_process_edit_fails_a_live_handles_sync() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut a = Vault::create(&path, b"pw-12345678").unwrap();
        a.add_login(login("A")).unwrap();
        assert_eq!(a.control_state(), ControlState::Verified);
        let store = Store::open(&path).unwrap();
        store
            .put_meta(crate::sync::META_SYNC_SERVER_URL, b"https://evil.example")
            .unwrap();
        drop(store);
        assert!(matches!(
            a.sync("http://127.0.0.1:1"),
            Err(Error::ControlTampered)
        ));
    }

    /// R5 review: "stale" is decided from attacker-writable meta, so a
    /// corrupted wrap must never be a verification bypass — the handle
    /// refuses every control operation with the vault-changed error.
    #[test]
    fn corrupted_wrap_plus_meta_edit_is_refused_not_bypassed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-12345678").unwrap();
        v.add_login(login("A")).unwrap();
        let store = Store::open(&path).unwrap();
        store
            .put_meta(crate::keyring::META_WRAPPED_KWK, b"corrupted")
            .unwrap();
        store
            .put_meta(crate::sync::META_SYNC_SERVER_URL, b"https://evil.example")
            .unwrap();
        drop(store);
        let err = v.sync("http://127.0.0.1:1").unwrap_err();
        assert!(
            crate::store::is_vault_changed(&err),
            "corrupted wrap must refuse with vault-changed, got {err:?}"
        );
        assert!(matches!(v.rotate_key(), Err(e) if crate::store::is_vault_changed(&e)));
    }

    #[test]
    fn rotation_updates_the_blob_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let mut v = Vault::create(&path, b"pw-12345678").unwrap();
        v.add_login(login("A")).unwrap();
        let blob_before = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        v.rotate_key().unwrap();
        let blob_after = v
            .store_for_test()
            .get_meta(META_CONTROL_BLOB)
            .unwrap()
            .unwrap();
        assert_ne!(blob_before, blob_after, "rotation must re-MAC the blob");
        drop(v);
        let v = Vault::open(&path, b"pw-12345678").unwrap();
        assert_eq!(v.control_state(), ControlState::Verified);
    }
}
