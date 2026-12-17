// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sealed epoch labels (the E3-follow-up wire change, "option C": random
//! nonce + carry-forward).
//!
//! A [`SealedLabel`] is `key_tag[4] ‖ nonce[12] ‖ ct[80]`: the padded
//! label (`len[1] ‖ label[len] ‖ zeros`, canonical) under AEAD with a
//! dedicated label key HKDF-derived from the vault key
//! ([`LABEL_KEY_INFO`]), AAD = SHA-256(capability) ‖ device pubkey. The
//! server and epoch validation see only opaque, fixed-size bytes;
//! rule-4's "labels otherwise identical" stays a byte comparison because
//! builders carry unchanged labels forward verbatim and never re-encrypt.
//!
//! Client-side rules that used to be wire rules:
//! - 1..=[`MAX_LABEL_BYTES`] UTF-8 bytes, enforced at seal and at open;
//! - control and bidi-override characters are rejected at seal and at
//!   open (a sealed label is attacker-controllable display text);
//! - padding must be canonical: a wrong length byte or non-zero filler
//!   rejects, so a label has exactly one valid encoding;
//! - a label that fails to open displays as "Unnamed device" plus the
//!   code — the trust screen is never blocked on it.

use crate::error::{Error, Result};
use crate::keyring::Keyring;
use crate::vault_key::VaultKey;
use ratchet_crypto::cipher::{generate_nonce, Cipher};
use rvault_proto::{SealedLabel, LABEL_KEY_INFO, LABEL_PLAINTEXT_BYTES, MAX_LABEL_BYTES};
use zeroize::Zeroizing;

/// Label hygiene (moved off the wire with sealing): labels are display
/// text — control or bidi-override characters could spoof another device
/// on trust screens.
pub fn label_characters_clean(name: &str) -> bool {
    !name.chars().any(|c| {
        c.is_control()
            || ('\u{202A}'..='\u{202E}').contains(&c) // LRE RLE PDF LRO RLO
            || ('\u{2066}'..='\u{2069}').contains(&c) // LRI RLI FSI PDI
            || matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}') // LRM RLM ALM
            || ('\u{200B}'..='\u{200D}').contains(&c) // ZWSP ZWNJ ZWJ
            || c == '\u{FEFF}' // BOM / zero-width no-break space
    })
}

/// The label key for one vault key: HKDF(0-salt, vault key,
/// [`LABEL_KEY_INFO`]) — never the vault key itself.
fn label_cipher(vk: &VaultKey) -> Cipher {
    let key = ratchet_crypto::hkdf_derive(&[0u8; 32], vk.as_bytes(), LABEL_KEY_INFO.as_bytes(), 32);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&key);
    Cipher::new(&bytes)
}

/// The AAD binding a sealed label to its bucket and device:
/// SHA-256(capability) ‖ pubkey — a ciphertext moved to another device
/// or bucket never opens.
fn label_aad(cap: &str, device: &[u8; 32]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&Sha256::digest(cap.as_bytes()));
    out.extend_from_slice(device);
    out
}

fn check_plaintext(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_LABEL_BYTES {
        return Err(Error::Crypto(format!(
            "epoch label must be 1..={MAX_LABEL_BYTES} bytes of UTF-8"
        )));
    }
    if !label_characters_clean(name) {
        return Err(Error::Crypto(
            "epoch label contains control or bidi characters".into(),
        ));
    }
    Ok(())
}

/// Seal `name` for `device` under the keyring's CURRENT key. Random
/// nonce every seal; unchanged labels are never re-sealed (builders
/// carry them forward verbatim).
pub fn seal_label(
    keyring: &Keyring,
    cap: &str,
    device: &[u8; 32],
    name: &str,
) -> Result<SealedLabel> {
    check_plaintext(name)?;
    let (key_id, vk) = keyring.current_key();
    let mut padded = Zeroizing::new([0u8; LABEL_PLAINTEXT_BYTES]);
    padded[0] = name.len() as u8;
    padded[1..1 + name.len()].copy_from_slice(name.as_bytes());
    let nonce = generate_nonce();
    let ct = label_cipher(vk).encrypt(&nonce, &label_aad(cap, device), &padded[..])?;
    let mut key_tag = [0u8; 4];
    key_tag.copy_from_slice(&key_id[..4]);
    let mut ct_arr = [0u8; 80];
    ct_arr.copy_from_slice(&ct);
    Ok(SealedLabel {
        key_tag,
        nonce,
        ct: ct_arr,
    })
}

/// Open a sealed label. Fails on unknown key tag, bad tag, non-canonical
/// padding, bad UTF-8, oversized or unhygienic content — the caller's
/// display fallback ("Unnamed device") takes over; the trust screen is
/// never blocked.
pub fn open_label(
    keyring: &Keyring,
    cap: &str,
    device: &[u8; 32],
    sealed: &SealedLabel,
) -> Result<String> {
    // Rotated key ids are random, so the 4-byte tag is a prefix lookup;
    // the AEAD decides among the (rare, at most a handful) candidates.
    let mut padded = None;
    for vk in keyring.get_by_tag(&sealed.key_tag) {
        if let Ok(pt) = label_cipher(vk).decrypt(&sealed.nonce, &label_aad(cap, device), &sealed.ct)
        {
            padded = Some(Zeroizing::new(pt));
            break;
        }
    }
    let padded = padded
        .ok_or_else(|| Error::Crypto("epoch label: unknown key tag or undecryptable".into()))?;
    // Canonical encoding: the length byte, the label, then zeros.
    let len = padded[0] as usize;
    if len == 0 || len > MAX_LABEL_BYTES {
        return Err(Error::Crypto("epoch label: bad length byte".into()));
    }
    if padded[1 + len..].iter().any(|b| *b != 0) {
        return Err(Error::Crypto("epoch label: non-canonical padding".into()));
    }
    let name = String::from_utf8(padded[1..1 + len].to_vec())
        .map_err(|_| Error::Crypto("epoch label: not UTF-8".into()))?;
    check_plaintext(&name)?;
    Ok(name)
}

/// The display view of an epoch's labels: every entry opens, or shows
/// "Unnamed device" — the code next to it is the identity (Victoria's
/// rule, Thomas's point 5).
pub fn labels_display(
    keyring: &Keyring,
    cap: &str,
    labels: &[([u8; 32], SealedLabel)],
) -> Vec<([u8; 32], String)> {
    labels
        .iter()
        .map(|(pk, sealed)| {
            (
                *pk,
                open_label(keyring, cap, pk, sealed)
                    .unwrap_or_else(|_| "Unnamed device".to_string()),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keyring() -> (tempfile::TempDir, crate::Vault) {
        let dir = tempfile::tempdir().unwrap();
        let v = crate::Vault::create(&dir.path().join("w.rvault"), b"pw").unwrap();
        (dir, v)
    }

    #[test]
    fn seal_open_roundtrip_and_canonical_padding() {
        let (_dir, v) = test_keyring();
        let kr = v.keyring();
        let device = [7u8; 32];
        let sealed = seal_label(&kr, "cap", &device, "Jez 的平板").unwrap();
        assert_eq!(
            open_label(&kr, "cap", &device, &sealed).unwrap(),
            "Jez 的平板"
        );
        // Wrong device or bucket never opens (AAD).
        assert!(open_label(&kr, "cap", &[8u8; 32], &sealed).is_err());
        assert!(open_label(&kr, "other", &device, &sealed).is_err());
        // Non-canonical filler rejects.
        let mut bad = sealed;
        bad.ct[10] ^= 1;
        assert!(open_label(&kr, "cap", &device, &bad).is_err());
    }

    #[test]
    fn seal_enforces_the_client_side_rules() {
        let (_dir, v) = test_keyring();
        let kr = v.keyring();
        let device = [7u8; 32];
        assert!(seal_label(&kr, "cap", &device, "").is_err());
        assert!(seal_label(&kr, "cap", &device, &"x".repeat(64)).is_err());
        assert!(seal_label(&kr, "cap", &device, &"y".repeat(63)).is_ok());
        assert!(seal_label(&kr, "cap", &device, "bad\u{202E}name").is_err());
        assert!(seal_label(&kr, "cap", &device, "tab\u{0007}let").is_err());
    }

    /// A padded block sealed with a VALID AEAD but a hand-built body —
    /// this is what actually exercises the padding check (a tampered
    /// ciphertext never gets past the AEAD tag).
    fn seal_padded(kr: &Keyring, cap: &str, device: &[u8; 32], padded: &[u8; 64]) -> SealedLabel {
        let (key_id, vk) = kr.current_key();
        let nonce = generate_nonce();
        let ct = label_cipher(vk)
            .encrypt(&nonce, &label_aad(cap, device), padded)
            .unwrap();
        let mut key_tag = [0u8; 4];
        key_tag.copy_from_slice(&key_id[..4]);
        let mut ct_arr = [0u8; 80];
        ct_arr.copy_from_slice(&ct);
        SealedLabel {
            key_tag,
            nonce,
            ct: ct_arr,
        }
    }

    #[test]
    fn non_canonical_padding_is_rejected_at_open() {
        let (_dir, v) = test_keyring();
        let kr = v.keyring();
        let device = [7u8; 32];
        // A non-zero filler byte past the label end.
        let mut bad_filler = [0u8; 64];
        bad_filler[0] = 2;
        bad_filler[1..3].copy_from_slice(b"hi");
        bad_filler[10] = 1;
        assert!(matches!(
            open_label(kr, "cap", &device, &seal_padded(kr, "cap", &device, &bad_filler)),
            Err(Error::Crypto(e)) if e.contains("non-canonical padding")
        ));
        // A zero length byte.
        let zero_len = [0u8; 64];
        assert!(matches!(
            open_label(kr, "cap", &device, &seal_padded(kr, "cap", &device, &zero_len)),
            Err(Error::Crypto(e)) if e.contains("length byte")
        ));
        // A length byte beyond the cap.
        let mut over = [0u8; 64];
        over[0] = 64;
        assert!(matches!(
            open_label(kr, "cap", &device, &seal_padded(kr, "cap", &device, &over)),
            Err(Error::Crypto(e)) if e.contains("length byte")
        ));
    }

    #[test]
    fn labels_open_across_a_key_rotation() {
        let (_dir, mut v) = test_keyring();
        let device = [7u8; 32];
        let old_sealed = seal_label(v.keyring(), "cap", &device, "old phone").unwrap();
        v.rotate_key().unwrap();
        // A label sealed under the OLD key still opens.
        assert_eq!(
            open_label(v.keyring(), "cap", &device, &old_sealed).unwrap(),
            "old phone"
        );
        // And a new seal under the NEW key opens too.
        let new_sealed = seal_label(v.keyring(), "cap", &device, "new laptop").unwrap();
        assert_eq!(
            open_label(v.keyring(), "cap", &device, &new_sealed).unwrap(),
            "new laptop"
        );
        assert_ne!(old_sealed.key_tag, new_sealed.key_tag);
    }

    #[test]
    fn a_seal_survives_the_wire_bytes_and_still_opens() {
        let (_dir, v) = test_keyring();
        let kr = v.keyring();
        let device = [7u8; 32];
        let sealed = seal_label(kr, "cap", &device, "wire phone").unwrap();
        // The exact 96-byte wire image: decode and open still work.
        let decoded = SealedLabel::from_bytes(&sealed.to_bytes());
        assert_eq!(decoded, sealed);
        assert_eq!(
            open_label(kr, "cap", &device, &decoded).unwrap(),
            "wire phone"
        );
        // And the serde image (what pull/upload actually carry).
        let blob = bincode::serialize(&sealed).unwrap();
        let parsed: SealedLabel = bincode::deserialize(&blob).unwrap();
        assert_eq!(
            open_label(kr, "cap", &device, &parsed).unwrap(),
            "wire phone"
        );
    }

    #[test]
    fn every_seal_uses_a_fresh_nonce() {
        let (_dir, v) = test_keyring();
        let kr = v.keyring();
        let device = [7u8; 32];
        let a = seal_label(&kr, "cap", &device, "same").unwrap();
        let b = seal_label(&kr, "cap", &device, "same").unwrap();
        assert_ne!(a.nonce, b.nonce, "re-sealing must not reuse a nonce");
        assert_ne!(a.ct, b.ct);
    }
}
