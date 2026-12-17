// SPDX-License-Identifier: AGPL-3.0-or-later
use rvault_core::crypto::cipher::{generate_key, generate_nonce, Cipher};

#[test]
fn core_can_use_shared_crypto() {
    let c = Cipher::new(&generate_key());
    let n = generate_nonce();
    let ct = c.encrypt(&n, b"", b"secret").unwrap();
    assert_eq!(c.decrypt(&n, b"", &ct).unwrap(), b"secret");
}
