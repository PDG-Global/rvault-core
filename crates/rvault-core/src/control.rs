// SPDX-License-Identifier: AGPL-3.0-or-later
//! The MAC'd control blob (finding R5, spec §4): one meta value that
//! authenticates the vault's control metadata — the rotation cursor, the
//! founder trust anchor, the sync repointing targets, and the locally
//! accepted epoch pointer — so a local attacker cannot silently edit or
//! revert them.
//!
//! ## Layout
//! - [`META_CONTROL_BLOB`]: canonical serialization of [`ControlFields`]
//!   (§4.6: fixed order, fixed-width fields raw, integers little-endian,
//!   variable fields u32-LE length-prefixed, absent == empty) followed by
//!   the 32-byte HMAC-SHA256.
//! - [`META_CONTROL_BLOB_VERSION`]: the version floor, written once when the
//!   blob is first written and deliberately OUTSIDE the blob — deleting the
//!   blob must leave the floor standing, or the check would be circular.
//!   Once the floor exists, blob absence is tamper, not migration.
//!
//! ## Key
//! `HKDF(salt = 32 zero bytes, ikm = KWK, info = "rvault-control-meta-mac-v1",
//! L = 32)` — never the vault key: an attacker holding an epoch-0 vault key
//! must not be able to forge control-meta authentication (spec §4.2).
//!
//! ## Failure modes (§4.3)
//! - Wrong master password: unchanged, Argon2id unwrap fails first.
//! - MAC mismatch, or blob deleted while the floor stands: tamper — the
//!   vault opens (items stay readable, export works) but every control
//!   operation (sync, pairing, rotation) fails closed with
//!   [`Error::ControlTampered`].
//! - Pre-floor vaults: current behaviour, plus migration on unlock (the
//!   blob is written LAST, as the commit marker; §4.5).

use crate::keyring::{
    Keyring, META_CURRENT_KEY_ID, META_CURRENT_ROTATED_BY, META_ROTATION_COUNTER,
};
use crate::store::{Store, StoreTx};
use crate::sync::{META_SYNC_CAPABILITY, META_SYNC_FOUNDER_PUB, META_SYNC_SERVER_URL};
use crate::vault_key::VaultKey;
use crate::{Error, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The canonical control serialization plus its HMAC-SHA256 tag.
pub const META_CONTROL_BLOB: &str = "control_blob";
/// The version floor (single byte). Lives outside the blob so that deleting
/// the blob cannot silently revert a vault to unauthenticated control meta.
pub const META_CONTROL_BLOB_VERSION: &str = "control_blob_version";
/// The blob format version this build writes.
pub const CONTROL_BLOB_VERSION: u8 = 1;

const MAC_INFO: &[u8] = b"rvault-control-meta-mac-v1";
const MAC_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

/// The MAC key: HKDF-SHA256(salt = 32 zero bytes, ikm = KWK, info, L = 32)
/// (spec §4.2 and the §4.6 test vector).
fn mac_key(kwk: &VaultKey) -> Zeroizing<[u8; 32]> {
    let out = ratchet_crypto::hkdf_derive(&[0u8; 32], kwk.as_bytes(), MAC_INFO, 32);
    Zeroizing::new(out.try_into().expect("hkdf_derive(32) returns 32 bytes"))
}

/// The control fields the blob authenticates (spec §4.1), in canonical
/// order. `latest_epoch_id`/`latest_epoch_hash` are zero until the epoch
/// machinery (§5) lands; the fields exist from v1 so the format never
/// changes under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlFields {
    pub current_key_id: [u8; 16],
    pub rotation_counter: u64,
    pub current_rotated_by: [u8; 32],
    /// The founder trust anchor. Absent (vault never synced/paired) encodes
    /// as 32 zero bytes.
    pub founder_pub: [u8; 32],
    pub sync_capability: Vec<u8>,
    pub sync_server_url: Vec<u8>,
    pub latest_epoch_id: u64,
    pub latest_epoch_hash: [u8; 32],
    pub blob_version: u8,
}

impl ControlFields {
    /// The §4.6 canonical serialization: fixed field order, fixed-width
    /// fields raw, integers little-endian, variable fields u32-LE length +
    /// bytes, absent == empty. No padding, tags, or trailing data.
    fn canonical(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(169 + self.sync_capability.len() + self.sync_server_url.len());
        out.extend_from_slice(&self.current_key_id);
        out.extend_from_slice(&self.rotation_counter.to_le_bytes());
        out.extend_from_slice(&self.current_rotated_by);
        out.extend_from_slice(&self.founder_pub);
        let cap_len = u32::try_from(self.sync_capability.len()).expect("control field fits in u32");
        out.extend_from_slice(&cap_len.to_le_bytes());
        out.extend_from_slice(&self.sync_capability);
        let url_len = u32::try_from(self.sync_server_url.len()).expect("control field fits in u32");
        out.extend_from_slice(&url_len.to_le_bytes());
        out.extend_from_slice(&self.sync_server_url);
        out.extend_from_slice(&self.latest_epoch_id.to_le_bytes());
        out.extend_from_slice(&self.latest_epoch_hash);
        out.push(self.blob_version);
        out
    }

    /// Parse the canonical form. Strict: exact field widths, and no trailing
    /// data — a malformed blob is tamper evidence, never a silent skip.
    fn from_canonical(bytes: &[u8]) -> Result<Self> {
        let bad = || Error::Crypto("control blob: malformed canonical form".into());
        fn take<'a>(p: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
            if p.len() < n {
                return Err(Error::Crypto(
                    "control blob: malformed canonical form".into(),
                ));
            }
            let (h, t) = p.split_at(n);
            *p = t;
            Ok(h)
        }
        let mut p = bytes;
        let current_key_id: [u8; 16] = take(&mut p, 16)?.try_into().map_err(|_| bad())?;
        let rotation_counter = u64::from_le_bytes(take(&mut p, 8)?.try_into().map_err(|_| bad())?);
        let current_rotated_by: [u8; 32] = take(&mut p, 32)?.try_into().map_err(|_| bad())?;
        let founder_pub: [u8; 32] = take(&mut p, 32)?.try_into().map_err(|_| bad())?;
        let cap_len = u32::from_le_bytes(take(&mut p, 4)?.try_into().map_err(|_| bad())?) as usize;
        let sync_capability = take(&mut p, cap_len)?.to_vec();
        let url_len = u32::from_le_bytes(take(&mut p, 4)?.try_into().map_err(|_| bad())?) as usize;
        let sync_server_url = take(&mut p, url_len)?.to_vec();
        let latest_epoch_id = u64::from_le_bytes(take(&mut p, 8)?.try_into().map_err(|_| bad())?);
        let latest_epoch_hash: [u8; 32] = take(&mut p, 32)?.try_into().map_err(|_| bad())?;
        let blob_version = take(&mut p, 1)?[0];
        if !p.is_empty() {
            return Err(bad());
        }
        Ok(ControlFields {
            current_key_id,
            rotation_counter,
            current_rotated_by,
            founder_pub,
            sync_capability,
            sync_server_url,
            latest_epoch_id,
            latest_epoch_hash,
            blob_version,
        })
    }
}

/// Seal: canonical bytes followed by the HMAC-SHA256 tag.
fn seal(fields: &ControlFields, kwk: &VaultKey) -> Vec<u8> {
    let canonical = fields.canonical();
    let key = mac_key(kwk);
    let mut mac = HmacSha256::new_from_slice(key.as_slice()).expect("HMAC accepts any key");
    mac.update(&canonical);
    let tag = mac.finalize().into_bytes();
    let mut out = canonical;
    out.extend_from_slice(&tag);
    out
}

/// Open: split the tag, verify it in constant time, then parse. Any
/// mismatch is [`Error::ControlTampered`].
fn open(stored: &[u8], kwk: &VaultKey) -> Result<ControlFields> {
    if stored.len() < MAC_LEN + 1 {
        return Err(Error::ControlTampered);
    }
    let (canonical, tag) = stored.split_at(stored.len() - MAC_LEN);
    let key = mac_key(kwk);
    let mut mac = HmacSha256::new_from_slice(key.as_slice()).expect("HMAC accepts any key");
    mac.update(canonical);
    mac.verify_slice(tag).map_err(|_| Error::ControlTampered)?;
    // A malformed canonical form under a valid MAC means a writer bug, not
    // an attack — but it is just as unverifiable, so it reads as tamper too.
    let fields = ControlFields::from_canonical(canonical).map_err(|_| Error::ControlTampered)?;
    if fields.blob_version != CONTROL_BLOB_VERSION {
        // A blob written by a newer build: not tamper, but not readable by
        // this build either. Fail closed the same way — never silently
        // accept unverifiable control meta.
        return Err(Error::ControlTampered);
    }
    Ok(fields)
}

/// The control state of an open vault handle (spec §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlState {
    /// Blob present, MAC-verified under this vault's KWK, and matching the
    /// live meta.
    Verified,
    /// MAC mismatch, blob deleted while the floor stands, or an unreadable
    /// blob: the vault opens (items readable, export works) but every
    /// control operation fails closed.
    Tampered,
}

/// Read the blob's source fields from the individual legacy meta keys.
/// Missing values encode as empty/zero (spec §4.6: absent == empty).
pub(crate) fn read_fields(store: &Store) -> Result<ControlFields> {
    let key16 = |name: &str| -> Result<[u8; 16]> {
        match store.get_meta(name)? {
            Some(v) => v
                .as_slice()
                .try_into()
                .map_err(|_| Error::Storage(format!("control: malformed {name}"))),
            None => Ok([0u8; 16]),
        }
    };
    let bytes32 = |name: &str| -> Result<[u8; 32]> {
        match store.get_meta(name)? {
            Some(v) => v
                .as_slice()
                .try_into()
                .map_err(|_| Error::Storage(format!("control: malformed {name}"))),
            None => Ok([0u8; 32]),
        }
    };
    let counter = match store.get_meta(META_ROTATION_COUNTER)? {
        Some(v) => u64::from_le_bytes(
            v.as_slice()
                .try_into()
                .map_err(|_| Error::Storage("control: malformed rotation_counter".into()))?,
        ),
        None => 0,
    };
    Ok(ControlFields {
        current_key_id: key16(META_CURRENT_KEY_ID)?,
        rotation_counter: counter,
        current_rotated_by: bytes32(META_CURRENT_ROTATED_BY)?,
        founder_pub: bytes32(META_SYNC_FOUNDER_PUB)?,
        sync_capability: store.get_meta(META_SYNC_CAPABILITY)?.unwrap_or_default(),
        sync_server_url: store.get_meta(META_SYNC_SERVER_URL)?.unwrap_or_default(),
        // The accepted-epoch pointer (§5.3: "pinned in the control blob").
        // Absent == zero: no epoch accepted yet.
        latest_epoch_id: match store.get_meta(crate::epoch::META_LATEST_EPOCH_ID)? {
            Some(v) => u64::from_le_bytes(
                v.as_slice()
                    .try_into()
                    .map_err(|_| Error::Storage("control: malformed epoch_latest_id".into()))?,
            ),
            None => 0,
        },
        latest_epoch_hash: bytes32(crate::epoch::META_LATEST_EPOCH_HASH)?,
        blob_version: CONTROL_BLOB_VERSION,
    })
}

/// Initialise a fresh vault's control blob (create / create_from_pairing):
/// floor first, blob last. Returns [`ControlState::Verified`] — a vault that
/// starts protected was never legacy.
pub(crate) fn init_new(store: &Store, kwk: &VaultKey) -> Result<ControlState> {
    store.put_meta(META_CONTROL_BLOB_VERSION, &[CONTROL_BLOB_VERSION])?;
    let fields = read_fields(store)?;
    store.put_meta(META_CONTROL_BLOB, &seal(&fields, kwk))?;
    Ok(ControlState::Verified)
}

/// Verify the blob against the vault's KWK at open (spec §4.3, hardened in
/// review): a missing blob is ALWAYS tamper — with or without the floor.
/// The floor is a plain meta key, so "no blob, no floor" cannot mean
/// "pre-R5 vault": that reading would let an attacker delete both and have
/// the next open migrate (re-MAC) their edited fields as clean. rvault has
/// only test vaults, so no legacy migration exists to preserve; pre-R5
/// vaults are re-created by export and import (spec §4.5 dropped in
/// review).
pub(crate) fn verify_on_open(store: &Store, kwk: &VaultKey) -> Result<ControlState> {
    match store.get_meta(META_CONTROL_BLOB)? {
        Some(stored) => match open(&stored, kwk) {
            // The MAC proves the blob is authentic; the comparison proves
            // the live meta IS the blob. An attacker who edits
            // `sync_server_url` or `founder_pub` directly and leaves the
            // blob alone must read as tamper, not Verified.
            Ok(fields) => {
                if fields == read_fields(store)? {
                    Ok(ControlState::Verified)
                } else {
                    Ok(ControlState::Tampered)
                }
            }
            Err(Error::ControlTampered) => Ok(ControlState::Tampered),
            Err(e) => Err(e),
        },
        None => Ok(ControlState::Tampered),
    }
}

/// The live check behind every control operation and every re-seal
/// (spec §4.3, review hardening): the stored blob must exist and its fields
/// must equal the current meta — another process may have edited meta after
/// this handle opened, and a re-seal must never bless unverified values.
/// Pre-floor vaults (no floor meta) pass: there is nothing to check against.
pub(crate) fn verify_current(store: &Store, kwk: &VaultKey) -> Result<()> {
    match store.get_meta(META_CONTROL_BLOB)? {
        Some(stored) => {
            let fields = open(&stored, kwk)?;
            if fields == read_fields(store)? {
                Ok(())
            } else {
                Err(Error::ControlTampered)
            }
        }
        // A live handle that opened Verified must treat a later-missing
        // blob as tamper, whatever the floor says: the handle already knows
        // the vault was protected.
        None => Err(Error::ControlTampered),
    }
}

/// Re-seal and rewrite the blob after a governed field changed (rotation
/// adopt, sync repoint, founder pin). The blob write is the LAST write, the
/// commit marker. Only ever called behind `verify_control_current`, so a
/// missing floor here means the meta was deleted mid-operation: tamper.
pub(crate) fn rewrite_if_protected(store: &Store, kwk: &VaultKey) -> Result<()> {
    if store.get_meta(META_CONTROL_BLOB_VERSION)?.is_none() {
        return Err(Error::ControlTampered);
    }
    let fields = read_fields(store)?;
    store.put_meta(META_CONTROL_BLOB, &seal(&fields, kwk))
}

/// Seal the current fields under a NEW KWK, ahead of the password-change
/// transaction (spec §4.7: all crypto before the transaction opens). The
/// returned bytes are written inside the transaction, last.
pub(crate) fn seal_for_kwk(store: &Store, kwk: &VaultKey, new_kwk: &VaultKey) -> Result<Vec<u8>> {
    // Never seal values we have not verified: the stored blob must match
    // the fields being re-MAC'd, or the password change would bless tamper.
    verify_current(store, kwk)?;
    Ok(seal(&read_fields(store)?, new_kwk))
}

/// The transactional half of the password change: the pre-sealed blob lands
/// after the keyring writes, the commit marker (spec §4.7).
pub(crate) fn put_sealed_tx(tx: &StoreTx<'_>, sealed: &[u8]) -> Result<()> {
    tx.put_meta(META_CONTROL_BLOB_VERSION, &[CONTROL_BLOB_VERSION])?;
    tx.put_meta(META_CONTROL_BLOB, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The spec §4.6 normative test vector: any implementation of §4.2 +
    /// §4.6 must reproduce these bytes and this HMAC.
    #[test]
    fn spec_test_vector() {
        let kwk_bytes: [u8; 32] = [
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b,
            0x7c, 0x7d, 0x7e, 0x7f,
        ];
        let kwk = VaultKey::from_bytes(kwk_bytes);
        let key = mac_key(&kwk);
        assert_eq!(
            hex::encode(key.as_slice()),
            "3bc1f2c5383bc983c253c6b5e583e85d7f33a6063050e6453291cbc8c4e31825"
        );
        let fields = ControlFields {
            current_key_id: [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            rotation_counter: 1,
            current_rotated_by: [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
                0x2c, 0x2d, 0x2e, 0x2f,
            ],
            founder_pub: [
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
                0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b,
                0x3c, 0x3d, 0x3e, 0x3f,
            ],
            sync_capability: b"sync:all".to_vec(),
            sync_server_url: b"https://sync.example.com".to_vec(),
            latest_epoch_id: 7,
            latest_epoch_hash: [
                0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
                0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b,
                0x5c, 0x5d, 0x5e, 0x5f,
            ],
            blob_version: 1,
        };
        let canonical = fields.canonical();
        assert_eq!(canonical.len(), 169);
        let sealed = seal(&fields, &kwk);
        assert_eq!(sealed.len(), 169 + 32);
        assert_eq!(
            hex::encode(&sealed[169..]),
            "4878d0e59a480b7ddca0c810cd90048f124e0ff348f243672090b1522c69c41d"
        );
        // Round-trips, and any single-bit flip fails closed.
        assert_eq!(open(&sealed, &kwk).unwrap(), fields);
        let mut tampered = sealed.clone();
        tampered[20] ^= 1;
        assert!(matches!(open(&tampered, &kwk), Err(Error::ControlTampered)));
    }
}
