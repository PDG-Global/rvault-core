// SPDX-License-Identifier: AGPL-3.0-or-later
use ratchet_crypto::cipher::{generate_key, generate_nonce, Cipher};
use ratchet_crypto::IdentityKey;

#[test]
fn cipher_roundtrips() {
    let key = generate_key();
    let nonce = generate_nonce();
    let c = Cipher::new(&key);
    let ct = c.encrypt(&nonce, b"aad", b"hello vault").unwrap();
    let pt = c.decrypt(&nonce, b"aad", &ct).unwrap();
    assert_eq!(pt, b"hello vault");
}

#[test]
fn identity_sign_verify() {
    let k = IdentityKey::generate();
    let sig = k.sign(b"msg");
    assert!(k.verify(b"msg", &sig).is_ok());
    assert!(k.verify(b"tampered", &sig).is_err());
}
