// SPDX-License-Identifier: AGPL-3.0-or-later
// Vendored from rvpn (PDG Global). Keep in sync manually; do not edit rvpn.
//! X3DH (Extended Triple Diffie-Hellman) key agreement
//!
//! Implementation based on Signal Protocol specification:
//! https://signal.org/docs/specifications/x3dh/

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::SigningKey;
use rand::SeedableRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use super::{
    constant_time_eq, hkdf_derive, EphemeralKey, IdentityKey, SharedSecret, Signature, Verifier,
    VerifyingKey,
};

/// Serialize a fixed-size byte array as base64
fn serialize_base64<S: Serializer, const N: usize>(
    bytes: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let encoded = BASE64.encode(bytes);
    serializer.serialize_str(&encoded)
}

/// Deserialize a fixed-size byte array from base64
fn deserialize_base64<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    let encoded: String = Deserialize::deserialize(deserializer)?;
    let decoded = BASE64.decode(&encoded).map_err(serde::de::Error::custom)?;
    decoded
        .try_into()
        .map_err(|_| serde::de::Error::custom("Invalid byte array length"))
}

/// Serialize optional fixed-size byte array as base64
fn serialize_base64_opt<S: Serializer, const N: usize>(
    bytes: &Option<[u8; N]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => serialize_base64(b, serializer),
        None => serializer.serialize_none(),
    }
}

/// Deserialize optional fixed-size byte array from base64
fn deserialize_base64_opt<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<Option<[u8; N]>, D::Error> {
    let encoded: Option<String> = Deserialize::deserialize(deserializer)?;
    match encoded {
        Some(s) => {
            let decoded = BASE64.decode(&s).map_err(serde::de::Error::custom)?;
            Ok(Some(decoded.try_into().map_err(|_| {
                serde::de::Error::custom("Invalid byte array length")
            })?))
        }
        None => Ok(None),
    }
}

/// The X25519 identity PUBLIC key matching this crate's private-side
/// identity conversion ([`ed25519_signing_key_to_x25519_private_key`]) —
/// i.e. `X25519PublicKey` of the X25519 private the same signing key
/// converts to. A device derives its OWN (it holds the signing key);
/// a peer MUST take it from the wire, never re-derive it from the Ed25519
/// public key alone: this crate's conversion maps the 32-byte seed with
/// X25519 clamping, which is deliberately what the (rvpn-vendored) wire
/// protocol has always used, and it does NOT equal the birational-map
/// conversion of the Ed25519 public point — the two disagree, and mixing
/// them silently breaks the handshake (R6 PR-B pin:
/// `identity_conversion_public_matches_private_side`).
pub fn identity_x25519_public_for_identity(identity: &crate::IdentityKey) -> [u8; 32] {
    let x_priv = X25519StaticSecret::from(ed25519_signing_key_to_x25519_private_key(
        &identity.signing_key,
    ));
    X25519PublicKey::from(&x_priv).to_bytes()
}

/// Derive an X25519 private key from an Ed25519 signing key.
///
/// This uses the Ed25519 private key seed (the first 32 bytes of the expanded secret)
/// and applies X25519 clamping to produce a valid X25519 private key.
///
/// NOTE (documented, wire-locked): this is NOT the libsodium/Signal
/// conversion (SHA-512(seed), first half, clamped). It is what the rvpn
/// wire protocol has always shipped, so it cannot change without a
/// coordinated migration; the conversion is internally consistent — every
/// participant derives it the same way — and produces a valid clamped
/// X25519 keypair, so the handshake's security is unaffected.
fn ed25519_signing_key_to_x25519_private_key(signing_key: &SigningKey) -> [u8; 32] {
    // The Ed25519 signing key's to_bytes() returns the seed (32 bytes)
    let seed = signing_key.to_bytes();

    // Apply X25519 clamping to the seed to get a valid X25519 private key
    // This follows the same clamping rules as X25519:
    // - Clear bit 0, 1, 2 of byte 0
    // - Clear bit 7 of byte 31
    // - Set bit 6 of byte 31
    let mut x25519_private = seed;
    x25519_private[0] &= 0b1111_1000;
    x25519_private[31] &= 0b0111_1111;
    x25519_private[31] |= 0b0100_0000;

    x25519_private
}

/// X3DH key bundle (published by server)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct X3DHPublicBundle {
    /// Identity public key (Ed25519, for signing)
    #[serde(
        serialize_with = "serialize_base64",
        deserialize_with = "deserialize_base64"
    )]
    pub identity_key: [u8; 32],
    /// Identity key for X3DH (X25519, derived from Ed25519 identity key)
    #[serde(
        serialize_with = "serialize_base64",
        deserialize_with = "deserialize_base64"
    )]
    pub identity_x25519_key: [u8; 32],
    /// Signed prekey (X25519)
    #[serde(
        serialize_with = "serialize_base64",
        deserialize_with = "deserialize_base64"
    )]
    pub signed_prekey: [u8; 32],
    /// Prekey signature
    #[serde(
        serialize_with = "serialize_base64",
        deserialize_with = "deserialize_base64"
    )]
    pub prekey_signature: [u8; 64],
    /// One-time prekey (X25519, optional)
    #[serde(
        serialize_with = "serialize_base64_opt",
        deserialize_with = "deserialize_base64_opt"
    )]
    pub one_time_prekey: Option<[u8; 32]>,
    /// Monotonic version of the identity key. Bumped by 1 every time the
    /// operator rotates the server identity via the chained-signature
    /// ceremony (see `rvpn_core::identity_pin::rotation_signature_message`).
    /// Bundles from pre-TOFU servers default to `1` so a fresh install of
    /// the new client can still deserialize them.
    #[serde(default = "default_identity_key_version")]
    pub identity_key_version: u32,
    /// Ed25519 signature over `new_identity_pub || new_version_le`, signed
    /// by the *previous* identity's private key. When present and valid,
    /// a client that already pinned the old identity can silently rotate
    /// its pin to the new one; when absent (or version = 1), no rotation
    /// is on offer.
    #[serde(
        default,
        serialize_with = "serialize_base64_opt",
        deserialize_with = "deserialize_base64_opt"
    )]
    pub rotation_signature: Option<[u8; 64]>,
}

impl X3DHPublicBundle {
    /// R6 (spec §6.1): the canonical, length-prefixed, domain-separated
    /// byte encoding of this bundle, used by the pairing commitment
    /// (`commit_A`) and the transcript digest. Fields in fixed struct
    /// order; every field length-prefixed (u32 LE); Option fields carry a
    /// presence tag (0x00/0x01) BEFORE their bytes so absent and present
    /// can never encode identically. This encoding is wire-frozen: any
    /// change silently changes every commitment and transcript digest.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        let mut out = Vec::with_capacity(256);
        lp(&mut out, b"rvault-x3dh-bundle-v1");
        lp(&mut out, &self.identity_key);
        lp(&mut out, &self.identity_x25519_key);
        lp(&mut out, &self.signed_prekey);
        lp(&mut out, &self.prekey_signature);
        match &self.one_time_prekey {
            Some(k) => {
                out.push(1);
                lp(&mut out, k);
            }
            None => out.push(0),
        }
        lp(&mut out, &self.identity_key_version.to_le_bytes());
        match &self.rotation_signature {
            Some(sig) => {
                out.push(1);
                lp(&mut out, sig);
            }
            None => out.push(0),
        }
        out
    }
}

fn default_identity_key_version() -> u32 {
    1
}

/// X3DH private keys (held by server)
#[derive(Clone)]
pub struct X3DHPrivateBundle {
    /// Identity signing key (Ed25519)
    pub identity_key: SigningKey,
    /// Identity key for X3DH (X25519, derived from Ed25519 identity key)
    pub identity_x25519_key: X25519StaticSecret,
    /// Signed prekey
    pub signed_prekey: X25519StaticSecret,
    /// One-time prekey
    pub one_time_prekey: Option<X25519StaticSecret>,
}

impl zeroize::Zeroize for X3DHPrivateBundle {
    fn zeroize(&mut self) {
        // SigningKey from ed25519-dalek does not implement Zeroize.
        // Replace with a random key to overwrite the old one.
        let mut rng = rand::rngs::StdRng::from_entropy();
        self.identity_key = SigningKey::generate(&mut rng);
        self.identity_x25519_key.zeroize();
        self.signed_prekey.zeroize();
        if let Some(ref mut otpk) = self.one_time_prekey {
            otpk.zeroize();
        }
    }
}

impl zeroize::ZeroizeOnDrop for X3DHPrivateBundle {}

/// X3DH initiator (client side)
pub struct X3DHInitiator {
    /// Client's identity key
    pub identity_key: IdentityKey,
    /// Client's ephemeral key
    pub ephemeral_key: EphemeralKey,
}

impl X3DHInitiator {
    /// Create a new X3DH initiator with a freshly generated identity key
    pub fn new() -> Self {
        Self {
            identity_key: IdentityKey::generate(),
            ephemeral_key: EphemeralKey::generate(),
        }
    }

    /// Create a new X3DH initiator from an existing identity key
    pub fn from_identity_key(identity_key: std::sync::Arc<IdentityKey>) -> Self {
        Self {
            identity_key: std::sync::Arc::try_unwrap(identity_key)
                .unwrap_or_else(|arc| (*arc).clone()),
            ephemeral_key: EphemeralKey::generate(),
        }
    }

    /// Perform X3DH key agreement (initiator side)
    ///
    /// Computes 4 DH secrets:
    /// - DH1 = IK_client * SPK_server
    /// - DH2 = EK_client * IK_server
    /// - DH3 = EK_client * SPK_server
    /// - DH4 = EK_client * OPK_server (if available)
    pub fn agree(
        &self,
        server_bundle: &X3DHPublicBundle,
    ) -> crate::Result<(SharedSecret, X3DHMaterial)> {
        // Derive X25519 private key from Ed25519 signing key for the client
        let ik_client_x25519_private =
            ed25519_signing_key_to_x25519_private_key(&self.identity_key.signing_key);

        // Derive the X25519 public key from the client's Ed25519 identity key
        let ik_client_x25519_public =
            X25519PublicKey::from(&X25519StaticSecret::from(ik_client_x25519_private));

        // R6 (spec §6.4): verify the bundle's prekey signature BEFORE any
        // DH, and reject a bundle whose signed prekey is the identity key
        // itself (which would collapse DH1/DH3 to the identity DH). This
        // verification is sound only because the pairing commitment
        // (spec §6.1) binds the ENTIRE bundle — including this Ed25519
        // identity key — before B acts on it; narrowing the commitment
        // silently orphans this check (§6.1's final paragraph is part of
        // the design).
        let bundle_identity_vk =
            VerifyingKey::from_bytes(&server_bundle.identity_key).map_err(|_| {
                crate::Error::HandshakeFailed(
                    "x3dh: bundle identity key is not a valid Ed25519 key".into(),
                )
            })?;
        if constant_time_eq(
            &server_bundle.signed_prekey,
            &server_bundle.identity_x25519_key,
        ) {
            return Err(crate::Error::HandshakeFailed(
                "x3dh: bundle signed prekey is the identity key itself".into(),
            ));
        }
        reject_canonical_low_order(&server_bundle.identity_x25519_key)?;
        reject_canonical_low_order(&server_bundle.signed_prekey)?;
        if let Some(opk) = &server_bundle.one_time_prekey {
            reject_canonical_low_order(opk)?;
        }
        bundle_identity_vk
            .verify(
                &server_bundle.signed_prekey,
                &Signature::from_bytes(&server_bundle.prekey_signature),
            )
            .map_err(|_| {
                crate::Error::HandshakeFailed(
                    "x3dh: prekey signature does not verify under the bundle identity key".into(),
                )
            })?;

        // DH1: IK_client * SPK_server
        let dh1 = x25519_diffie_hellman(&ik_client_x25519_private, &server_bundle.signed_prekey)?;

        // DH2: EK_client * IK_server (using the X25519 identity key from server)
        let dh2 = x25519_diffie_hellman(
            &self.ephemeral_key.private_key.to_bytes(),
            &server_bundle.identity_x25519_key,
        )?;

        // DH3: EK_client * SPK_server
        let dh3 = x25519_diffie_hellman(
            &self.ephemeral_key.private_key.to_bytes(),
            &server_bundle.signed_prekey,
        )?;

        // DH4: EK_client * OPK_server (if available)
        let dh4 = server_bundle
            .one_time_prekey
            .map(|opk| x25519_diffie_hellman(&self.ephemeral_key.private_key.to_bytes(), &opk))
            .transpose()?;

        // Concatenate DH results
        let mut dh_concat = Vec::with_capacity(32 * if dh4.is_some() { 4 } else { 3 });
        dh_concat.extend_from_slice(&dh1);
        dh_concat.extend_from_slice(&dh2);
        dh_concat.extend_from_slice(&dh3);
        if let Some(dh4) = &dh4 {
            dh_concat.extend_from_slice(dh4);
        }

        // Derive shared secret using HKDF, with both Ed25519 identity keys
        // bound in, initiator-then-responder (R6, spec §6.4)
        let shared_secret = derive_shared_secret(
            &dh_concat,
            &self.identity_key.verifying_key.to_bytes(),
            &server_bundle.identity_key,
        );

        let material = X3DHMaterial {
            ephemeral_public: self.ephemeral_key.public_key.to_bytes(),
            identity_public: self.identity_key.verifying_key.to_bytes(),
            identity_x25519_public: ik_client_x25519_public.to_bytes(),
            one_time_prekey: server_bundle.one_time_prekey,
        };

        Ok((shared_secret, material))
    }
}

impl Default for X3DHInitiator {
    fn default() -> Self {
        Self::new()
    }
}

/// X3DH responder (server side)
pub struct X3DHResponder {
    /// Server's private bundle
    pub private_bundle: X3DHPrivateBundle,
}

impl X3DHResponder {
    /// Create a new X3DH responder with a new identity
    pub fn new() -> Self {
        let identity_key = SigningKey::generate(&mut rand::rngs::StdRng::from_entropy());
        // Derive X25519 identity key from Ed25519 signing key
        let identity_x25519_key =
            X25519StaticSecret::from(ed25519_signing_key_to_x25519_private_key(&identity_key));
        let signed_prekey = X25519StaticSecret::random_from_rng(rand::rngs::StdRng::from_entropy());

        Self {
            private_bundle: X3DHPrivateBundle {
                identity_key,
                identity_x25519_key,
                signed_prekey,
                one_time_prekey: None,
            },
        }
    }

    /// Create a X3DH responder from an existing identity key
    pub fn from_identity(identity: crate::IdentityKey) -> Self {
        let identity_x25519_key = X25519StaticSecret::from(
            ed25519_signing_key_to_x25519_private_key(&identity.signing_key),
        );
        let signed_prekey = X25519StaticSecret::random_from_rng(rand::rngs::StdRng::from_entropy());

        // Clone signing_key via bytes since ed25519-dalek doesn't implement Clone
        let signing_key_bytes = identity.signing_key.to_bytes();
        let signing_key = SigningKey::from_bytes(&signing_key_bytes);

        Self {
            private_bundle: X3DHPrivateBundle {
                identity_key: signing_key,
                identity_x25519_key,
                signed_prekey,
                one_time_prekey: None,
            },
        }
    }

    /// Create a X3DH responder from an identity key and specific prekey bundle values
    /// This ensures the server uses the same keys that were published in the prekey bundle
    pub fn from_identity_with_bundle(
        identity: crate::IdentityKey,
        signed_prekey_bytes: [u8; 32],
    ) -> Self {
        let identity_x25519_key = X25519StaticSecret::from(
            ed25519_signing_key_to_x25519_private_key(&identity.signing_key),
        );
        let signed_prekey = X25519StaticSecret::from(signed_prekey_bytes);

        // Clone signing_key via bytes since ed25519-dalek doesn't implement Clone
        let signing_key_bytes = identity.signing_key.to_bytes();
        let signing_key = SigningKey::from_bytes(&signing_key_bytes);

        Self {
            private_bundle: X3DHPrivateBundle {
                identity_key: signing_key,
                identity_x25519_key,
                signed_prekey,
                one_time_prekey: None,
            },
        }
    }

    /// Generate a new one-time prekey
    pub fn generate_one_time_prekey(&mut self) -> [u8; 32] {
        let key = X25519StaticSecret::random_from_rng(rand::rngs::StdRng::from_entropy());
        let public = X25519PublicKey::from(&key);
        self.private_bundle.one_time_prekey = Some(key);
        public.to_bytes()
    }

    /// The public bundle corresponding to this responder's private bundle —
    /// what the peer publishes as its `join` slot body in the R6 pairing
    /// ceremony (spec §6.5). Signed prekey is freshly signed here.
    pub fn public_bundle(&self) -> X3DHPublicBundle {
        let pb = &self.private_bundle;
        let identity_key = pb.identity_key.verifying_key().to_bytes();
        let identity_x25519_key = X25519PublicKey::from(&pb.identity_x25519_key).to_bytes();
        let signed_prekey = X25519PublicKey::from(&pb.signed_prekey).to_bytes();
        let prekey_signature = {
            use ed25519_dalek::Signer as _;
            pb.identity_key.sign(&signed_prekey).to_bytes()
        };
        X3DHPublicBundle {
            identity_key,
            identity_x25519_key,
            signed_prekey,
            prekey_signature,
            one_time_prekey: pb
                .one_time_prekey
                .as_ref()
                .map(|k| X25519PublicKey::from(k).to_bytes()),
            identity_key_version: 1,
            rotation_signature: None,
        }
    }

    /// Perform X3DH key agreement (responder side)
    ///
    /// # Arguments
    ///
    /// * `client_identity_x25519` - The client's X25519 identity public key
    /// * `client_ephemeral` - The client's ephemeral public key
    /// * `used_one_time_prekey` - Whether the client used a one-time prekey (if so, server's OTPK is used)
    pub fn agree(
        &self,
        client_identity_x25519: &[u8; 32],
        client_ephemeral: &[u8; 32],
        used_one_time_prekey: bool,
        // R6 (spec §6.4): the client's Ed25519 identity key, bound into the
        // shared-secret derivation in fixed initiator-then-responder order.
        client_identity_ed25519: &[u8; 32],
    ) -> crate::Result<SharedSecret> {
        reject_canonical_low_order(client_identity_x25519)?;
        reject_canonical_low_order(client_ephemeral)?;
        // DH1: SPK_server * IK_client
        let dh1 = x25519_diffie_hellman(
            &self.private_bundle.signed_prekey.to_bytes(),
            client_identity_x25519,
        )?;

        // DH2: IK_server * EK_client
        let dh2 = x25519_diffie_hellman(
            &self.private_bundle.identity_x25519_key.to_bytes(),
            client_ephemeral,
        )?;

        // DH3: SPK_server * EK_client
        let dh3 = x25519_diffie_hellman(
            &self.private_bundle.signed_prekey.to_bytes(),
            client_ephemeral,
        )?;

        // DH4: OPK_server * EK_client (if client used an OTPK)
        let dh4 = if used_one_time_prekey {
            self.private_bundle
                .one_time_prekey
                .as_ref()
                .map(|opk| x25519_diffie_hellman(&opk.to_bytes(), client_ephemeral))
                .transpose()?
        } else {
            None
        };

        // Concatenate DH results
        let mut dh_concat = Vec::with_capacity(32 * if dh4.is_some() { 4 } else { 3 });
        dh_concat.extend_from_slice(&dh1);
        dh_concat.extend_from_slice(&dh2);
        dh_concat.extend_from_slice(&dh3);
        if let Some(dh4) = &dh4 {
            dh_concat.extend_from_slice(dh4);
        }

        let shared_secret = derive_shared_secret(
            &dh_concat,
            client_identity_ed25519,
            &self.private_bundle.identity_key.verifying_key().to_bytes(),
        );

        Ok(shared_secret)
    }

    /// Get public bundle for publishing
    pub fn get_public_bundle(&self) -> X3DHPublicBundle {
        let signed_prekey_public = X25519PublicKey::from(&self.private_bundle.signed_prekey);
        let identity_x25519_public =
            X25519PublicKey::from(&self.private_bundle.identity_x25519_key);

        // Sign the prekey
        use ed25519_dalek::Signer;
        let signature = self
            .private_bundle
            .identity_key
            .sign(&signed_prekey_public.to_bytes());

        // Include one-time prekey public key if available
        let one_time_prekey = self
            .private_bundle
            .one_time_prekey
            .as_ref()
            .map(|opk| X25519PublicKey::from(opk).to_bytes());

        X3DHPublicBundle {
            identity_key: self.private_bundle.identity_key.verifying_key().to_bytes(),
            identity_x25519_key: identity_x25519_public.to_bytes(),
            signed_prekey: signed_prekey_public.to_bytes(),
            prekey_signature: signature.to_bytes(),
            one_time_prekey,
            // First-ever bundle: version 1, no rotation signature. The
            // server CLI's `prekey-bundle --rotate-from ...` flow patches
            // both fields post-construction; see
            // `rvpn_server::main::prekey_bundle`.
            identity_key_version: 1,
            rotation_signature: None,
        }
    }

    /// Get the private signed_prekey for deterministic prekey (server needs this)
    pub fn get_signed_prekey_private(&self) -> [u8; 32] {
        self.private_bundle.signed_prekey.to_bytes()
    }
}

impl Default for X3DHResponder {
    fn default() -> Self {
        Self::new()
    }
}

/// Material exchanged during X3DH handshake
#[derive(Clone, Debug)]
pub struct X3DHMaterial {
    /// Ephemeral public key
    pub ephemeral_public: [u8; 32],
    /// Identity public key (Ed25519)
    pub identity_public: [u8; 32],
    /// Identity public key (X25519, for DH)
    pub identity_x25519_public: [u8; 32],
    /// One-time prekey used (if any)
    pub one_time_prekey: Option<[u8; 32]>,
}

/// Perform X25519 Diffie-Hellman.
///
/// R6 (spec §6.4): contributory check — an all-zero DH output means the
/// peer's public key is low-order (with clamped X25519 scalars every
/// low-order input lands here, canonical encoding or not), i.e. the peer
/// controls the shared value. The comparison is constant-time so the check
/// leaks nothing about the output, and it runs on EVERY DH, including the
/// one-time-prekey DH.
fn x25519_diffie_hellman(private_key: &[u8; 32], public_key: &[u8; 32]) -> crate::Result<[u8; 32]> {
    let private = X25519StaticSecret::from(*private_key);
    let public = X25519PublicKey::from(*public_key);
    let shared = private.diffie_hellman(&public);
    let bytes = shared.as_bytes();
    if constant_time_eq(bytes, &[0u8; 32]) {
        return Err(crate::Error::HandshakeFailed(
            "x3dh: DH output is all-zero (low-order peer key)".into(),
        ));
    }
    Ok(*bytes)
}

/// R6 (spec §6.4): reject the canonically-representable low-order public
/// inputs — the all-zero point and the order-2 point — at input parsing.
/// This parse-time check is only an early refusal: it deliberately does
/// NOT cover the order-8 points or the non-canonical p-1/p/p+1 encodings.
/// The real guarantee is the all-zero DH-OUTPUT check in
/// [`x25519_diffie_hellman`], which runs on every DH — a clamped scalar
/// times any small-order point yields zero, so every small-order input is
/// caught there regardless of encoding. These input rejects just turn the
/// two most obvious encodings into a clean rejection before the ceremony
/// runs.
fn reject_canonical_low_order(public_key: &[u8; 32]) -> crate::Result<()> {
    let mut order_two = [0u8; 32];
    order_two[0] = 1;
    if constant_time_eq(public_key, &[0u8; 32]) || constant_time_eq(public_key, &order_two) {
        return Err(crate::Error::HandshakeFailed(
            "x3dh: low-order public point rejected".into(),
        ));
    }
    Ok(())
}

/// Derive the shared secret from the DH results with BOTH Ed25519 identity
/// public keys bound into the HKDF info (R6, spec §6.4): canonical
/// length-prefixed encoding (u32 LE length, same byte format as
/// rvault-proto's `*_signing_bytes` builders), fixed
/// initiator-then-responder order — NOT sorted, which would hide who is
/// who — domain string first. A substituted identity key now changes S
/// itself, not just the SAS. The vendored "R-VPN-v1 X3DH" info is rvpn's
/// and stays rvpn's; rvault uses its own domain string.
fn derive_shared_secret(
    dh_results: &[u8],
    initiator_identity: &[u8; 32],
    responder_identity: &[u8; 32],
) -> SharedSecret {
    let domain = b"rvault-x3dh-v1";
    let mut info = Vec::with_capacity(4 + domain.len() + 4 + 32 + 4 + 32);
    info.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    info.extend_from_slice(domain);
    for key in [initiator_identity, responder_identity] {
        info.extend_from_slice(&(key.len() as u32).to_le_bytes());
        info.extend_from_slice(key);
    }
    let mut result = [0u8; 32];
    let derived = hkdf_derive(&[], dh_results, &info, 32);
    result.copy_from_slice(&derived);
    result
}

#[cfg(test)]
mod tests {
    /// PIN (R6 PR-B): the public-side identity derivation
    /// ([`identity_x25519_public_for_identity`]) must equal the public key
    /// of the private-side conversion used inside the handshake. A silent
    /// divergence here means initiator and responder compute DIFFERENT
    /// shared secrets with no error — exactly the failure this test exists
    /// to catch. Mutation: change either conversion and this goes red.
    #[test]
    fn identity_conversion_public_matches_private_side() {
        for _ in 0..8 {
            let id = crate::IdentityKey::generate();
            let priv_side_pub = {
                let x_priv = x25519_dalek::StaticSecret::from(
                    super::ed25519_signing_key_to_x25519_private_key(&id.signing_key),
                );
                x25519_dalek::PublicKey::from(&x_priv).to_bytes()
            };
            assert_eq!(
                priv_side_pub,
                super::identity_x25519_public_for_identity(&id),
            );
        }
    }

    /// The KDF domain keeps rvault and rvpn secrets apart (gate arm 5,
    ///): if the domain string ever reverts to the vendored rvpn one
    /// ("R-VPN-v1 X3DH"), both protocols would derive identical secrets
    /// from identical DH outputs — a cross-protocol attack. The pin
    /// derives under the rvpn domain by hand and asserts our secret never
    /// equals it.
    #[test]
    fn the_kdf_domain_keeps_rvault_and_rvpn_secrets_apart() {
        let dh = [7u8; 32];
        let ik = [1u8; 32];
        let rk = [2u8; 32];
        let ours = derive_shared_secret(&dh, &ik, &rk);
        let domain = b"R-VPN-v1 X3DH";
        let mut info = Vec::new();
        info.extend_from_slice(&(domain.len() as u32).to_le_bytes());
        info.extend_from_slice(domain);
        for key in [&ik, &rk] {
            info.extend_from_slice(&(key.len() as u32).to_le_bytes());
            info.extend_from_slice(key);
        }
        let rvpn = hkdf_derive(&[], &dh, &info, 32);
        assert_ne!(
            &ours[..],
            &rvpn[..],
            "rvault must never derive under the rvpn X3DH domain"
        );
    }

    use super::*;

    /// New bundles serialize both TOFU fields (version + optional rotation
    /// signature); a legacy bundle JSON that predates the format bump
    /// deserializes with version=1 and rotation_signature=None via
    /// `#[serde(default)]`. Guards against breaking old on-disk / on-wire
    /// bundles when we ship the format bump.
    #[test]
    fn bundle_serde_backwards_compatible() {
        // Take a real bundle, serialize it, strip out the two new fields
        // and confirm it still deserializes — this is the "old client's
        // bundle file loaded by the new client" migration case.
        let responder = X3DHResponder::new();
        let bundle = responder.get_public_bundle();
        let full_json = serde_json::to_value(&bundle).unwrap();
        let full_obj = full_json.as_object().unwrap();

        let legacy_obj: serde_json::Map<_, _> = full_obj
            .iter()
            .filter(|(k, _)| {
                k.as_str() != "identity_key_version" && k.as_str() != "rotation_signature"
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let legacy = serde_json::Value::Object(legacy_obj).to_string();

        let restored: X3DHPublicBundle =
            serde_json::from_str(&legacy).expect("legacy bundle decodes with defaults");
        assert_eq!(
            restored.identity_key_version, 1,
            "missing version defaults to 1"
        );
        assert!(restored.rotation_signature.is_none());

        // A new bundle with both TOFU fields set round-trips exactly.
        let mut rotated = bundle.clone();
        rotated.identity_key_version = 3;
        rotated.rotation_signature = Some([0x55; 64]);
        let json = serde_json::to_string(&rotated).expect("rotated bundle serializes");
        let back: X3DHPublicBundle =
            serde_json::from_str(&json).expect("rotated bundle round-trips");
        assert_eq!(back.identity_key_version, 3);
        assert_eq!(back.rotation_signature, Some([0x55; 64]));
    }

    #[test]
    fn responder_publishes_version_1_by_default() {
        // A fresh server always publishes version=1 with no rotation
        // signature. Rotation ceremony via the CLI patches the bundle
        // after construction (see rvpn-server prekey_bundle()).
        let responder = X3DHResponder::new();
        let bundle = responder.get_public_bundle();
        assert_eq!(bundle.identity_key_version, 1);
        assert!(bundle.rotation_signature.is_none());
    }

    #[test]
    fn test_x3dh_handshake() {
        // Create responder (server)
        let mut responder = X3DHResponder::new();
        let _otpk = responder.generate_one_time_prekey();
        let server_bundle = responder.get_public_bundle();

        // Create initiator (client)
        let initiator = X3DHInitiator::new();

        // Client performs X3DH - with OTPK available
        let (client_secret, material) = initiator.agree(&server_bundle).unwrap();

        // Server performs X3DH with the OTPK
        let used_otpk = material.one_time_prekey.is_some();
        let server_secret = responder
            .agree(
                &material.identity_x25519_public,
                &material.ephemeral_public,
                used_otpk,
                &material.identity_public,
            )
            .unwrap();

        // Secrets should match
        assert_eq!(client_secret, server_secret);
    }

    /// Test that simulates the bug where server's bundle is missing identity_x25519_key
    /// This happens when the prekey bundle JSON doesn't include the identity_x25519_key field.
    /// R6 (spec §6.4): the ceremony now REFUSES such a bundle outright — a
    /// zeroed identity_x25519_key is a canonical low-order point, rejected
    /// at input parsing — instead of silently deriving mismatched secrets.
    #[test]
    fn test_x3dh_handshake_missing_identity_x25519_key() {
        // Create responder (server)
        let responder = X3DHResponder::new();
        let server_bundle_full = responder.get_public_bundle();

        // Simulate what happens when the bundle is loaded from JSON without identity_x25519_key
        // The client falls back to [0u8; 32] for this field
        let server_bundle_broken = X3DHPublicBundle {
            identity_key: server_bundle_full.identity_key,
            identity_x25519_key: [0u8; 32], // BUG: This is what the client uses when field is missing
            signed_prekey: server_bundle_full.signed_prekey,
            prekey_signature: server_bundle_full.prekey_signature,
            one_time_prekey: server_bundle_full.one_time_prekey,
            identity_key_version: server_bundle_full.identity_key_version,
            rotation_signature: server_bundle_full.rotation_signature,
        };

        // Create initiator (client)
        let initiator = X3DHInitiator::new();

        // Client performs X3DH with the broken bundle (missing identity_x25519_key):
        // refused at input parsing — no DH runs against a zeroed key.
        let err = initiator.agree(&server_bundle_broken).unwrap_err();
        assert!(
            format!("{err}").contains("low-order public point"),
            "unexpected error: {err}"
        );
    }

    /// Test that shows the fix - when identity_x25519_key is properly included
    #[test]
    fn test_x3dh_handshake_with_identity_x25519_key() {
        // Create responder (server)
        let responder = X3DHResponder::new();
        let server_bundle = responder.get_public_bundle();

        // Create initiator (client)
        let initiator = X3DHInitiator::new();

        // Client performs X3DH with the complete bundle
        let (client_secret, material) = initiator.agree(&server_bundle).unwrap();

        // Server performs X3DH with its actual keys
        let server_secret = responder
            .agree(
                &material.identity_x25519_public,
                &material.ephemeral_public,
                false, // no OTPK used
                &material.identity_public,
            )
            .unwrap();

        // Secrets should match when identity_x25519_key is properly included
        assert_eq!(client_secret, server_secret);
    }

    // ---- R6 pairing-hardening pins (spec §6.4) ----

    /// A bundle whose prekey signature does not verify under its own
    /// identity key is rejected before any DH. Pin: deleting the verify
    /// block greens this test.
    #[test]
    fn a_forged_prekey_signature_aborts_before_any_dh() {
        let responder = X3DHResponder::new();
        let mut bundle = responder.get_public_bundle();
        bundle.prekey_signature[0] ^= 1;
        let initiator = X3DHInitiator::new();
        let err = initiator.agree(&bundle).unwrap_err();
        assert!(
            format!("{err}").contains("prekey signature"),
            "unexpected error: {err}"
        );
    }

    /// A bundle that uses its identity X25519 key AS the signed prekey
    /// collapses DH1/DH3 to the identity DH; it is rejected even though
    /// the identity key can validly sign it.
    #[test]
    fn an_identity_key_used_as_its_own_signed_prekey_is_rejected() {
        let responder = X3DHResponder::new();
        let mut bundle = responder.get_public_bundle();
        bundle.signed_prekey = bundle.identity_x25519_key;
        // Re-sign so only the identity-as-prekey check can reject it.
        use ed25519_dalek::Signer;
        bundle.prekey_signature = responder
            .private_bundle
            .identity_key
            .sign(&bundle.signed_prekey)
            .to_bytes();
        let initiator = X3DHInitiator::new();
        let err = initiator.agree(&bundle).unwrap_err();
        assert!(
            format!("{err}").contains("identity key itself"),
            "unexpected error: {err}"
        );
    }

    /// Canonical low-order publics are rejected at input parsing — the
    /// signed prekey is validly signed so only the low-order input check
    /// can fire.
    #[test]
    fn a_canonical_low_order_point_is_rejected_at_input() {
        let responder = X3DHResponder::new();
        let mut bundle = responder.get_public_bundle();
        bundle.signed_prekey = [0u8; 32];
        use ed25519_dalek::Signer;
        bundle.prekey_signature = responder
            .private_bundle
            .identity_key
            .sign(&bundle.signed_prekey)
            .to_bytes();
        let initiator = X3DHInitiator::new();
        let err = initiator.agree(&bundle).unwrap_err();
        assert!(
            format!("{err}").contains("low-order public point"),
            "unexpected error: {err}"
        );
    }

    /// The contributory check: an all-zero DH output aborts the ceremony.
    /// Pin: deleting the ct_eq check in `x25519_diffie_hellman` greens it.
    #[test]
    fn an_all_zero_dh_output_aborts_the_ceremony() {
        let private = [7u8; 32];
        let err = x25519_diffie_hellman(&private, &[0u8; 32]).unwrap_err();
        assert!(
            format!("{err}").contains("all-zero"),
            "unexpected error: {err}"
        );
    }

    /// The identity binding is ORDERED: swapping initiator/responder keys
    /// changes the shared secret (fixed initiator-then-responder order).
    /// Pin: sorting or dropping the order greens it.
    #[test]
    fn swapped_roles_yield_a_different_shared_secret() {
        let dh = [42u8; 96];
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_ne!(
            derive_shared_secret(&dh, &a, &b),
            derive_shared_secret(&dh, &b, &a)
        );
    }

    /// Known-answer test for the S derivation, cross-checked against an
    /// independent Python (RFC 5869) re-implementation. Pins the exact
    /// derivation — domain string, length-prefix width, field order — so
    /// reverting ANY of it (e.g. back to the vendored "R-VPN-v1 X3DH"
    /// info) goes red. Fixed inputs: dh_results = bytes 0..96,
    /// initiator = [1;32], responder = [2;32].
    #[test]
    fn the_shared_secret_derivation_matches_the_known_answer() {
        let dh: Vec<u8> = (0u8..96).collect();
        let a = [1u8; 32];
        let b = [2u8; 32];
        let expected: [u8; 32] =
            hex::decode("b4f9d2f1e5b0c9e5b86c6875251dd5b3fe0ad60a306c387f2ff54eeb746278ee")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(derive_shared_secret(&dh, &a, &b), expected);
    }

    /// Substituting an identity key changes S itself, not just the SAS.
    /// Pin: removing the identity keys from the HKDF info greens it.
    #[test]
    fn substituting_an_identity_key_changes_the_shared_secret() {
        let dh = [42u8; 96];
        let a = [1u8; 32];
        let b = [2u8; 32];
        let evil = [3u8; 32];
        assert_ne!(
            derive_shared_secret(&dh, &a, &b),
            derive_shared_secret(&dh, &a, &evil)
        );
    }
}
