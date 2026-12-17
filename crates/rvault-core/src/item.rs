// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Result, VaultKey};
use ratchet_crypto::cipher::{generate_nonce, Cipher};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    Login,
}

/// Sentinel `seal_format` for a record whose `ct` is **not** AEAD-sealed at
/// all — it is plaintext (e.g. an E4 revocation tombstone's bincode payload,
/// which names only public keys and carries no secret). Distinct from the
/// sealed formats below so a `ct` that must never be handed to `unseal` is
/// self-describing rather than masquerading as `SEAL_V2` ciphertext. Nothing
/// ever calls `unseal` on such a record (a tombstone always takes the
/// `Superseded` verdict on pull), so this is clarity, not a decrypt path.
pub const SEAL_NONE: u8 = 0;
/// Legacy seal format: AAD = `id` only.
pub const SEAL_V1: u8 = 1;
/// Legacy seal format: AAD = `id ‖ item_type_tag ‖ version_le`. Superseded by
/// [`SEAL_V3`] (which also binds `key_id`) but still authenticated on open so
/// items sealed before key rotation existed keep decrypting.
pub const SEAL_V2: u8 = 2;
/// Current seal format: AAD = `id ‖ item_type_tag ‖ version_le ‖ key_id(16)`.
/// Binding `key_id` into the AAD means a record whose `key_id` was tampered
/// with (e.g. by a malicious relay pointing it at a different held key) fails
/// to authenticate rather than silently opening under the wrong key.
pub const SEAL_V3: u8 = 3;

/// Maps an [`ItemType`] to its stable on-the-wire tag, used both in the v2
/// seal AAD (below) and in `rvault_proto::Record::item_type_tag` (see
/// `crate::sync`).
pub(crate) fn item_type_tag(t: ItemType) -> u8 {
    match t {
        ItemType::Login => 1,
    }
}

/// The inverse of [`item_type_tag`], used when converting a pulled
/// `rvault_proto::Record` back into a local `SealedItem`. Returns `None` for
/// an unrecognized tag (e.g. from a future item type this build doesn't
/// know about yet) so callers can skip the record rather than guess.
pub(crate) fn item_type_from_tag(tag: u8) -> Option<ItemType> {
    match tag {
        1 => Some(ItemType::Login),
        _ => None,
    }
}

/// Sealed bodies are padded (with trailing spaces) to a multiple of
/// this many bytes, so ciphertext length does not leak whether a record
/// is an edit or a delete. 256 so a `Deleted` marker and a minimal
/// login (all fields present but empty) land in the SAME first bucket —
/// that pairing is pinned by
/// `a_delete_and_a_minimal_login_seal_to_the_same_ciphertext_length`.
pub const SEAL_PAD_BUCKET: usize = 256;

fn aad_v2(id: &str, item_type: ItemType, version: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(id.len() + 1 + 8);
    aad.extend_from_slice(id.as_bytes());
    aad.push(item_type_tag(item_type));
    aad.extend_from_slice(&version.to_le_bytes());
    aad
}

/// v3 seal AAD: the full v2 prefix (`id ‖ item_type_tag ‖ version_le`) with the
/// 16-byte `key_id` appended. `key_id` is a fixed-width trailing field, so the
/// v2 bytes remain an unambiguous prefix — no length marker is needed. Binding
/// `key_id` here is what makes a swapped-key attack fail to authenticate.
fn aad_v3(id: &str, item_type: ItemType, version: u64, key_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = aad_v2(id, item_type, version);
    aad.extend_from_slice(key_id);
    aad
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Login {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    /// Set when this item is a recoverable CONFLICT COPY: the id of the
    /// original login both devices edited from the same base. Inside the
    /// sealed body on purpose (Thomas): as plaintext record metadata the
    /// server would learn which items were edited on two devices and
    /// when. Decrypted into `ItemSummary` on the device.
    #[serde(default)]
    pub conflict_of: Option<String>,
    /// When the conflict copy was made (unix seconds).
    #[serde(default)]
    pub conflicted_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemBody {
    Login(Login),
    /// Sealed delete marker (see [`Item::deleted`]): the delete syncs as
    /// an ordinary versioned record write the server cannot distinguish
    /// from an edit — no unauthenticated tombstone.
    Deleted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub item_type: ItemType,
    pub version: u64,
    pub body: ItemBody,
}

impl Item {
    pub fn new_login(login: Login) -> Self {
        Item {
            id: Uuid::new_v4().to_string(),
            item_type: ItemType::Login,
            version: 1,
            body: ItemBody::Login(login),
        }
    }

    /// A sealed delete marker for `id` at `version`: an ordinary
    /// versioned record whose sealed body is the `Deleted` marker. Peers
    /// keep the sealed marker row as their version memory (so a stale
    /// record can never resurrect the item) but hide it from get/list.
    pub fn deleted(id: &str, version: u64) -> Self {
        Item {
            id: id.to_string(),
            item_type: ItemType::Login,
            version,
            body: ItemBody::Deleted,
        }
    }

    pub fn is_deleted(&self) -> bool {
        matches!(self.body, ItemBody::Deleted)
    }
    pub fn title(&self) -> &str {
        match &self.body {
            ItemBody::Login(l) => &l.title,
            ItemBody::Deleted => "(deleted)",
        }
    }
    /// Seals the item under vault key `vk`, recording `key_id` (which key
    /// sealed it) both in the returned [`SealedItem`] and, via [`aad_v3`], in
    /// the AEAD associated data so it can't be swapped without breaking
    /// authentication. Callers pass the vault's current key id; the epoch-0
    /// sentinel ([`rvault_proto::EPOCH0_KEY_ID`]) is used for a pre-rotation
    /// single-key vault.
    pub fn seal(&self, vk: &VaultKey, key_id: [u8; 16]) -> Result<SealedItem> {
        // Serialized plaintext contains the cleartext password; zeroize on drop.
        // Padded with trailing spaces (valid JSON, ignored on parse) to a
        // fixed bucket, so a short `Deleted` marker and a minimal login
        // seal to the SAME ciphertext length — the server must not tell a
        // delete from an edit by size (Thomas).
        //
        // Two-pass, and pass 1 never buffers plaintext (Thomas's
        // follow-up): a counting writer learns the serialized length
        // while keeping NOTHING — a buffering probe Vec would leave
        // unzeroed copies behind on every reallocation, the very problem
        // the two-pass shape was meant to kill. Pass 2 serializes into a
        // buffer pre-sized to the padded length, so no reallocation (and
        // no unzeroed copy) ever happens there either.
        struct CountingWriter(usize);
        impl std::io::Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0 += buf.len();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut counter = CountingWriter(0);
        serde_json::to_writer(&mut counter, &self.body)?;
        let len = counter.0;
        let padded_len = len.div_ceil(SEAL_PAD_BUCKET) * SEAL_PAD_BUCKET;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(padded_len));
        serde_json::to_writer(&mut *plaintext, &self.body)?;
        plaintext.resize(padded_len, b' ');
        let cipher = Cipher::new(vk.as_bytes());
        let nonce = generate_nonce();
        let aad = aad_v3(&self.id, self.item_type, self.version, &key_id);
        let ct = cipher.encrypt(&nonce, &aad, &plaintext)?;
        Ok(SealedItem {
            id: self.id.clone(),
            item_type: self.item_type,
            version: self.version,
            key_id,
            nonce,
            ct,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedItem {
    pub id: String,
    pub item_type: ItemType,
    pub version: u64,
    /// Which vault key sealed `ct` (see the keyring / key-rotation model). A
    /// pre-rotation item uses [`rvault_proto::EPOCH0_KEY_ID`]. The Vault uses
    /// this to select the decryption key; it is bound into the v3 AAD.
    pub key_id: [u8; 16],
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
}

impl SealedItem {
    pub fn open(&self, vk: &VaultKey) -> Result<Item> {
        Ok(self.open_with_format(vk)?.0)
    }

    /// Opens the item, reporting which seal format authenticated it
    /// (`SEAL_V3`, `SEAL_V2`, or `SEAL_V1`). Tries the current v3 AAD (which
    /// binds `self.key_id`) first, falling back to the legacy v2 AAD
    /// (`id ‖ type ‖ version`) and then v1 (`id` only) so pre-existing vaults
    /// keep opening. A legacy v2 item whose row `key_id` is EPOCH0 (the value
    /// the store migration defaults it to) never sealed under v3, so its v3
    /// attempt simply fails and it authenticates under v2 — no data change
    /// needed. This fallback is not an authentication bypass: the ciphertext
    /// is AEAD-bound to whichever AAD it was sealed with, so a tampered item
    /// (including a swapped `key_id` on a real v3 item) fails all three checks.
    pub fn open_with_format(&self, vk: &VaultKey) -> Result<(Item, u8)> {
        let cipher = Cipher::new(vk.as_bytes());
        let aad3 = aad_v3(&self.id, self.item_type, self.version, &self.key_id);
        let aad2 = aad_v2(&self.id, self.item_type, self.version);
        // Decrypted plaintext contains the cleartext password; zeroize on drop.
        let (pt, fmt) = match cipher.decrypt(&self.nonce, &aad3, &self.ct) {
            Ok(pt) => (Zeroizing::new(pt), SEAL_V3),
            Err(_) => match cipher.decrypt(&self.nonce, &aad2, &self.ct) {
                Ok(pt) => (Zeroizing::new(pt), SEAL_V2),
                Err(_) => (
                    Zeroizing::new(cipher.decrypt(&self.nonce, self.id.as_bytes(), &self.ct)?),
                    SEAL_V1,
                ),
            },
        };
        let body: ItemBody = serde_json::from_slice(&pt)?;
        Ok((
            Item {
                id: self.id.clone(),
                item_type: self.item_type,
                version: self.version,
                body,
            },
            fmt,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VaultKey;

    /// Old-client interop pin for the epoch rollout (R1+R2): the reserved
    /// epoch tag `0xFE` must map to NO item type, so a pre-epoch build
    /// treats an epoch record as unrecognized and never applies it as an
    /// item. The dual-write transition depends on this.
    #[test]
    fn epoch_tag_maps_to_no_item_type() {
        assert_eq!(
            item_type_from_tag(rvault_proto::EPOCH_ITEM_TYPE_TAG),
            None,
            "0xFE is reserved for device epochs; it must never become an item"
        );
    }

    #[test]
    fn seal_open_roundtrip() {
        let vk = VaultKey::generate();
        let item = Item::new_login(Login {
            title: "GitHub".into(),
            username: "jez".into(),
            password: "hunter2".into(),
            url: Some("https://github.com".into()),
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        });
        let sealed = item.seal(&vk, [0u8; 16]).unwrap();
        assert!(!sealed.ct.is_empty());
        let opened = sealed.open(&vk).unwrap();
        assert_eq!(opened.id, item.id);
        match opened.body {
            ItemBody::Login(l) => assert_eq!(l.password, "hunter2"),
            ItemBody::Deleted => panic!("not a delete marker"),
        }
    }
    #[test]
    fn wrong_key_fails_to_open() {
        let vk = VaultKey::generate();
        let other = VaultKey::generate();
        let sealed = Item::new_login(Login {
            title: "x".into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
        .seal(&vk, [0u8; 16])
        .unwrap();
        assert!(sealed.open(&other).is_err());
    }
    #[test]
    fn login_without_totp_field_still_deserializes() {
        // body JSON as produced before the totp field existed
        let legacy = br#"{"kind":"login","title":"A","username":"u","password":"p","url":null,"notes":null}"#;
        let body: ItemBody = serde_json::from_slice(legacy).unwrap();
        match body {
            ItemBody::Login(l) => assert!(l.totp.is_none()),
            ItemBody::Deleted => panic!("not a delete marker"),
        }
    }
}

#[cfg(test)]
mod aead_v2_tests {
    use super::*;
    use crate::VaultKey;
    fn login(t: &str) -> Item {
        Item::new_login(Login {
            title: t.into(),
            username: "u".into(),
            password: "p".into(),
            url: None,
            notes: None,
            totp: None,
            conflict_of: None,
            conflicted_at: None,
        })
    }
    // helper: seal an item the OLD way (v1, AAD = id only) to simulate a legacy vault
    fn seal_v1(item: &Item, vk: &VaultKey) -> SealedItem {
        use ratchet_crypto::cipher::{generate_nonce, Cipher};
        let pt = serde_json::to_vec(&item.body).unwrap();
        let nonce = generate_nonce();
        let ct = Cipher::new(vk.as_bytes())
            .encrypt(&nonce, item.id.as_bytes(), &pt)
            .unwrap();
        SealedItem {
            id: item.id.clone(),
            item_type: item.item_type,
            version: item.version,
            key_id: [0u8; 16],
            nonce,
            ct,
        }
    }
    // helper: seal an item the v2 way (AAD = id‖type‖version, no key_id) to
    // simulate a vault created after v2 but before key rotation existed. The
    // stored `key_id` is EPOCH0 (what the store migration defaults it to), but
    // the ct is NOT bound to it, so open must fall back from v3 to v2.
    fn seal_v2(item: &Item, vk: &VaultKey) -> SealedItem {
        use ratchet_crypto::cipher::{generate_nonce, Cipher};
        let pt = serde_json::to_vec(&item.body).unwrap();
        let nonce = generate_nonce();
        let aad = super::aad_v2(&item.id, item.item_type, item.version);
        let ct = Cipher::new(vk.as_bytes())
            .encrypt(&nonce, &aad, &pt)
            .unwrap();
        SealedItem {
            id: item.id.clone(),
            item_type: item.item_type,
            version: item.version,
            key_id: [0u8; 16],
            nonce,
            ct,
        }
    }
    #[test]
    fn v3_roundtrip_reports_v3() {
        let vk = VaultKey::generate();
        let it = login("GH");
        let sealed = it.seal(&vk, [9u8; 16]).unwrap();
        assert_eq!(sealed.key_id, [9u8; 16]);
        let (opened, fmt) = sealed.open_with_format(&vk).unwrap();
        assert_eq!(fmt, SEAL_V3);
        assert_eq!(opened.title(), "GH");
    }
    #[test]
    fn legacy_v2_with_epoch0_key_id_still_opens_via_fallback() {
        let vk = VaultKey::generate();
        let it = login("V2");
        let sealed = seal_v2(&it, &vk);
        let (opened, fmt) = sealed.open_with_format(&vk).unwrap();
        assert_eq!(fmt, SEAL_V2, "a pre-rotation v2 item must fall back to v2");
        assert_eq!(opened.title(), "V2");
    }
    #[test]
    fn legacy_v1_still_opens_and_reports_v1() {
        let vk = VaultKey::generate();
        let it = login("Legacy");
        let sealed = seal_v1(&it, &vk);
        let (opened, fmt) = sealed.open_with_format(&vk).unwrap();
        assert_eq!(fmt, SEAL_V1);
        assert_eq!(opened.title(), "Legacy");
    }
    #[test]
    fn tampering_key_id_on_v3_is_detected() {
        // key_id is bound into the v3 AAD: flipping it (as a malicious relay
        // might, to point the record at a different held key) must fail to
        // authenticate under v3, and there is no v2/v1 fallback that matches.
        let vk = VaultKey::generate();
        let mut sealed = login("X").seal(&vk, [1u8; 16]).unwrap();
        sealed.key_id = [2u8; 16]; // tamper outside the ciphertext
        assert!(sealed.open(&vk).is_err(), "v3 AAD must authenticate key_id");
    }
    #[test]
    fn tampering_version_on_v3_is_detected() {
        let vk = VaultKey::generate();
        let mut sealed = login("X").seal(&vk, [1u8; 16]).unwrap();
        sealed.version = sealed.version.wrapping_add(1); // outside the ciphertext
        assert!(
            sealed.open(&vk).is_err(),
            "v3 AAD must authenticate version"
        );
    }
    #[test]
    fn wrong_key_still_fails() {
        let vk = VaultKey::generate();
        let other = VaultKey::generate();
        assert!(login("X")
            .seal(&vk, [1u8; 16])
            .unwrap()
            .open(&other)
            .is_err());
    }
}
