// SPDX-License-Identifier: AGPL-3.0-only
//! X3DH device pairing + blind vault-key transfer (C2 Task 3).
//!
//! This is how a brand-new device (B) joins an existing vault's sync bucket
//! without the server ever learning the vault key: the two devices derive a
//! shared secret via X3DH (Signal's Extended Triple Diffie-Hellman,
//! `ratchet_crypto::x3dh`), display a short authentication string (SAS)
//! derived from that secret for the user to visually compare out-of-band,
//! and only once the user confirms the two match does device A (1)
//! authorize B into the bucket (a normal, counter-fresh
//! `SyncClient::add_device`, signed by A — see `crate::sync`) and (2)
//! encrypt the vault key to the X3DH secret and deposit it through the
//! server's blind `/pair` endpoint for B to fetch and decrypt.
//!
//! # Trust model: two-way out-of-band codes, not a server-relayed MITM defense
//!
//! Both the invite code ([`PairingInvite::encode`], A → B) and the join
//! code ([`PairingJoin`], B → A) are carried by the **user**, directly
//! between their own two devices, over a channel the user trusts is
//! authentic (typed by hand, scanned as a QR code across a table, read
//! aloud on a call they placed, etc.). **The sync server is never in the
//! path of either code** and never sees anything but the already-opaque,
//! X3DH-encrypted vault key deposited via `/pair` — see
//! [`Vault::pair_approve`]/[`Vault::pair_finish`]. That two-way,
//! server-independent transfer *is* this module's actual authentication
//! boundary: if an attacker can intercept and rewrite *both* out-of-band
//! transfers undetected, no protocol built on top of them (X3DH included)
//! can help, and this module makes no claim otherwise.
//!
//! Given that, [`pairing_sas`] is a **final integrity check** on top of
//! that boundary, not the primary defense against an active
//! man-in-the-middle. What it *does* catch: transcription errors (a
//! mistyped or garbled code) and a *non-adaptive* corruption/substitution
//! of one side's public material somewhere between generation and use —
//! either case changes the X3DH bundle one side ends up agreeing on,
//! which makes A's and B's independently-computed SAS values diverge, and
//! an attentive user comparing them will notice. What it does **not**
//! claim to detect: an *active, adaptive* attacker sitting in the path of
//! a *relayed* pairing message, with the opportunity to grind the SAS's
//! bounded search space offline before forwarding a substituted message
//! on. That attack requires a relayed message to grind against in the
//! first place — a precondition this module's two-way out-of-band
//! transfer model rules out structurally, not cryptographically. See
//! `mitm_that_substitutes_a_s_bundle_makes_the_two_sides_sas_diverge`'s doc
//! comment below for the precise (narrower) claim that test proves.
//!
//! # Adapting `ratchet_crypto::x3dh`'s real API
//!
//! The vendored X3DH implementation is written from a client/server
//! perspective (a VPN client authenticating to a VPN server), not a
//! symmetric device-pairing one, so the terminology here is repurposed:
//! device A (the existing, already-authorized device extending an invite)
//! plays the **responder** role (`X3DHResponder`, publishing a prekey
//! bundle and completing the handshake once it receives B's ephemeral/
//! identity material), and device B (the new device) plays the
//! **initiator** role (`X3DHInitiator::from_identity_key`, which generates
//! a fresh ephemeral key and calls `.agree(&bundle)`). Concretely:
//!
//! - A: `X3DHResponder::from_identity(a_identity)` →
//!   `get_public_bundle() -> X3DHPublicBundle` (sent to B inside
//!   [`PairingInvite`]); later `responder.agree(&b_x25519_identity_pub,
//!   &b_ephemeral_pub, false)` (no one-time prekey is generated for
//!   pairing — see below) `-> SharedSecret`.
//! - B: `X3DHInitiator::from_identity_key(Arc::new(b_identity))` →
//!   `.agree(&bundle) -> (SharedSecret, X3DHMaterial)`, where
//!   `X3DHMaterial::{identity_x25519_public, ephemeral_public}` are exactly
//!   the two 32-byte values A's `responder.agree` needs back (carried in
//!   [`PairingJoin`]).
//!
//! Neither side generates a one-time prekey (`X3DHResponder::
//! generate_one_time_prekey`) — pairing is always a live, synchronous
//! exchange (the user is watching both screens to compare the SAS), so the
//! offline-prekey half of X3DH's design (letting an initiator complete a
//! handshake against a responder who isn't currently online) buys nothing
//! here; both sides simply pass `used_one_time_prekey = false`.

use crate::ratchet_session::{self, role_for, RatchetRole};
use crate::sync::{next_device_op_counter, SyncClient};
use crate::vault::Vault;
use crate::vault_key::{derive_luk, VaultKey};
use crate::{Error, Result};
use data_encoding::BASE32_NOPAD;
use rand::RngCore;
use ratchet_crypto::cipher::{generate_nonce, Cipher};
use ratchet_crypto::x3dh::{X3DHInitiator, X3DHPublicBundle, X3DHResponder};
use ratchet_crypto::DoubleRatchet;
use ratchet_crypto::{IdentityKey, SigningKey};
use rvault_proto::{
    authorize_device_bytes, pairing_deposit_bytes, pairing_fetch_bytes, DeviceEntry, PairingPayload,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain-separation AAD prefix for the AEAD encryption of the vault key
/// during pairing transfer. Distinct from every other AEAD use in this
/// crate (vault-key master-password wrap, device-identity wrap, item seal)
/// so a ciphertext from one context can never be replayed/confused as
/// another.
const PAIR_VAULTKEY_AAD_PREFIX: &[u8] = b"rvault-pair-vaultkey-v1";
/// Domain-separation info prefix for [`pairing_sas`]'s HKDF derivation.
const SAS_INFO_PREFIX: &[u8] = b"rvault-pairing-sas-v1";

/// How long a pairing ceremony remains valid, measured from
/// [`PairingInvite::created_at`] (unix seconds). Both [`Vault::pair_approve`]
/// (device A) and [`Vault::pair_finish`] (device B) reject a ceremony older
/// than this — a stale invite/join rediscovered well outside a live pairing
/// session can no longer be completed, bounding how long a leaked invite
/// code (or a leaked, not-yet-fetched `/pair` deposit) remains exploitable.
const PAIRING_TTL_SECS: u64 = 10 * 60; // 10 minutes

/// Wall-clock seam: the only place this module reads the system clock. Kept
/// as a single trivial function (rather than threading a `now` parameter
/// through the public API) so the public `pair_invite`/`pair_approve`/
/// `pair_finish` signatures stay simple; the actual expiry *decision* is
/// [`check_pairing_not_expired`], a pure function of two explicit
/// timestamps that's unit-tested directly without touching the real clock,
/// and integration tests exercise expiry by constructing a
/// [`PairingInviteState`]/[`PairingJoinState`] with a `created_at` set
/// deliberately far in the past rather than mocking this function.
fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Rejects a pairing ceremony whose `created_at` (unix seconds, set once by
/// device A in [`Vault::pair_invite`] and carried unchanged by both sides'
/// state) is more than [`PAIRING_TTL_SECS`] away from `now` in *either*
/// direction: too far in the past is the obvious stale-ceremony case: too
/// far in the future would mean trusting a `created_at` a malformed/
/// malicious invite claims is later than it is, which would otherwise buy
/// extra validity window for free.
fn check_pairing_not_expired(created_at: u64, now: u64) -> Result<()> {
    let age = now.saturating_sub(created_at);
    let future_skew = created_at.saturating_sub(now);
    if age > PAIRING_TTL_SECS || future_skew > PAIRING_TTL_SECS {
        return Err(Error::Sync(
            "pairing ceremony has expired — start a new pairing invite".into(),
        ));
    }
    Ok(())
}

/// The invitation device A prints (as [`PairingInvite::encode`]'s pairing
/// code) for device B to scan or type in. Carries everything B needs to run
/// the X3DH initiator side and know where to sync afterward — but nothing
/// secret: `a_x3dh_bundle` is a *public* prekey bundle (A's private prekey
/// material never leaves A, see [`PairingInviteState`]), and `capability`,
/// while a bearer credential for the *bucket*, grants no more access than
/// B already needs to sync once paired.
///
/// `Debug` is hand-written (not derived): `capability` is a bearer
/// credential and `token` is a pairing secret, neither should ever appear
/// in a log line via a stray `{:?}`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PairingInvite {
    pub capability: String,
    pub server_url: String,
    pub a_identity_pub: [u8; 32],
    pub a_x3dh_bundle: X3DHPublicBundle,
    /// The bucket's REAL founding device's Ed25519 verifying-key bytes —
    /// device A's own locally-pinned [`crate::sync::META_SYNC_FOUNDER_PUB`]
    /// anchor, not necessarily `a_identity_pub` itself.
    ///
    /// For a device A that created the bucket, this equals `a_identity_pub`
    /// (A is its own founder). For a device A that was itself brought in by
    /// an earlier pairing, this is instead whatever founder A learned
    /// *then* — i.e. it is propagated transitively, hop by hop, rather than
    /// reset to the immediate inviter at every pairing.
    ///
    /// This is the field that fixes a chained-pairing correctness bug: a
    /// device chain founder F → A → B, if B naively pinned its immediate
    /// inviter A as its trust anchor, would resolve its trusted device set
    /// by walking *downward* from A (see
    /// [`crate::sync::verified_authorized_devices`]) — which never reaches
    /// F (the founder authorized A "upward", not the reverse) or anything F
    /// authorized directly. B would then silently reject every record F (or
    /// a founder-authorized peer) ever wrote: fail-closed (no forgery
    /// possible), but badly under-connected. Carrying the true founder
    /// through every invite and pinning *that* (see
    /// [`Vault::create_from_pairing`]/[`Vault::pair_finish`]) keeps every
    /// device in a chain — regardless of how many hops deep it joined —
    /// resolving to the same trusted set.
    ///
    /// Not secret — it's a public device verifying key, exactly as
    /// sensitive as `a_identity_pub` — but kept out of `Debug` output like
    /// every other key in this struct, on the general principle that no key
    /// material belongs in a stray log line even when it isn't secret.
    pub founder_pub: [u8; 32],
    /// One-time pairing token, freshly randomized per invite. Folded into
    /// the AAD that binds the vault-key transfer ciphertext
    /// ([`pairing_vaultkey_aad`]), so a payload encrypted for one pairing
    /// ceremony can never be (mis)decrypted as if it belonged to another —
    /// on top of the per-recipient-pubkey scoping the server itself already
    /// enforces on `/pair`.
    pub token: [u8; 16],
    /// Unix seconds when device A generated this invite. Bounds how long
    /// the whole ceremony remains completable — see [`PAIRING_TTL_SECS`]
    /// and [`check_pairing_not_expired`]. Not secret (it's not useful to an
    /// attacker on its own), so it's shown in full by `Debug`.
    pub created_at: u64,
}

impl std::fmt::Debug for PairingInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingInvite")
            .field("capability", &"<redacted>")
            .field("server_url", &self.server_url)
            .field("a_identity_pub", &format_args!("<32 bytes>"))
            .field("a_x3dh_bundle", &"<X3DHPublicBundle>")
            .field("founder_pub", &format_args!("<32 bytes>"))
            .field("token", &"<redacted>")
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl PairingInvite {
    /// Serializes this invite and base32-encodes it into a single printable
    /// pairing code for out-of-band transfer to device B (copy/paste,
    /// QR-code, etc. — Task 4's CLI concern; this just produces the string).
    pub fn encode(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self)?;
        Ok(BASE32_NOPAD.encode(&bytes))
    }

    /// Inverse of [`PairingInvite::encode`]. Case-insensitive (the encoder
    /// always emits uppercase, but a human retyping a code may not).
    pub fn decode(code: &str) -> Result<Self> {
        let normalized = code.trim().to_ascii_uppercase();
        let bytes = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|_| Error::Storage("malformed pairing code".into()))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// Device A's in-memory state between [`Vault::pair_invite`] and
/// [`Vault::pair_approve`]: the X3DH responder holding A's private prekey
/// material (never sent anywhere — only [`X3DHResponder::get_public_bundle`]'s
/// output, inside [`PairingInvite`], ever crosses a wire), plus the
/// identity/capability/token needed to complete the ceremony. Dropping this
/// without calling `pair_approve` simply abandons the pairing attempt; the
/// responder's private key material zeroizes on drop
/// (`X3DHPrivateBundle: ZeroizeOnDrop`), and `token` zeroizes via
/// `Zeroizing<[u8; 16]>`.
pub struct PairingInviteState {
    responder: X3DHResponder,
    a_identity_pub: [u8; 32],
    capability: Zeroizing<String>,
    token: Zeroizing<[u8; 16]>,
    created_at: u64,
}

impl PairingInviteState {
    /// The plaintext on-disk *shape* of [`PairingInviteState`] — never
    /// written to disk on its own; always immediately AEAD-sealed into a
    /// [`SealedPairingInviteState`] by [`Vault::seal_pairing_invite_state`].
    /// Kept as a private intermediate type (rather than inlining its fields
    /// into the seal/unseal functions) purely so serialization stays a
    /// single `serde_json::to_vec`/`from_slice` call instead of hand-rolled
    /// field-by-field (de)serialization.
    fn to_persisted(&self) -> PairingInviteStatePersisted {
        PairingInviteStatePersisted {
            signed_prekey: self.responder.private_bundle.signed_prekey.to_bytes(),
            a_identity_pub: self.a_identity_pub,
            capability: self.capability.as_str().to_string(),
            token: *self.token,
            created_at: self.created_at,
        }
    }
}

/// Plaintext shape of [`PairingInviteState`], used only as the ephemeral
/// plaintext input/output of [`Vault::seal_pairing_invite_state`]/
/// [`Vault::unseal_pairing_invite_state`] — **never itself written to
/// disk**. See [`SealedPairingInviteState`] for what actually crosses the
/// filesystem (an opaque AEAD ciphertext).
///
/// Reconstructing an identical [`PairingInviteState`] does **not** require
/// persisting device A's identity key: [`X3DHResponder::from_identity_with_bundle`]
/// is a pure function of (the identity key, the one value generated fresh
/// per invite — the signed-prekey secret), and A's identity is always
/// re-derivable from the already-open vault
/// ([`crate::vault::Vault::device_identity`]).
///
/// Holds SECRET material in cleartext (`signed_prekey`, `token`) — derives
/// `Zeroize`/`ZeroizeOnDrop` so every copy (the value serialized just
/// before encryption, and the value deserialized just after decryption) is
/// scrubbed the moment it goes out of scope, on every path including an
/// early error return.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PairingInviteStatePersisted {
    signed_prekey: [u8; 32],
    a_identity_pub: [u8; 32],
    capability: String,
    token: [u8; 16],
    created_at: u64,
}

impl std::fmt::Debug for PairingInviteStatePersisted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingInviteStatePersisted")
            .field("signed_prekey", &"<redacted>")
            .field("a_identity_pub", &format_args!("<32 bytes>"))
            .field("capability", &"<redacted>")
            .field("token", &"<redacted>")
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl PairingInviteStatePersisted {
    fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Reconstructs the exact [`PairingInviteState`] `pair invite` produced,
    /// given device A's (already-open-vault-derived) identity key.
    fn into_state(self, a_identity: IdentityKey) -> PairingInviteState {
        let responder = X3DHResponder::from_identity_with_bundle(a_identity, self.signed_prekey);
        PairingInviteState {
            responder,
            a_identity_pub: self.a_identity_pub,
            capability: Zeroizing::new(self.capability.clone()),
            token: Zeroizing::new(self.token),
            created_at: self.created_at,
        }
    }
}

/// Domain-separation info string for the HKDF-derived subkey that seals
/// device A's persisted pending-invite state at rest (see
/// [`Vault::seal_pairing_invite_state`]). Distinct from every other use of
/// the vault key in this crate (the master-password wrap itself,
/// device-identity wrap, item seal, the pairing vault-key transfer AEAD)
/// so this ciphertext can never be replayed/confused as belonging to a
/// different context, and a compromise of one context's key never helps
/// against another.
const INVITE_STATE_WRAP_INFO: &[u8] = b"rvault-pair-invite-state-wrap-v1";

/// On-disk form of [`PairingInviteState`] between `rvault pair invite` and
/// `rvault pair approve` — two separate `rvault` process invocations, so a
/// single in-memory `Vault` method call can't span them. **This is what
/// actually gets written to the pending-invite-state file**; unlike the
/// cleartext `PairingInviteStatePersisted` it wraps, `nonce`+`ct` are
/// genuinely opaque without device A's vault key: a leaked/backed-up copy
/// of this file is useless on its own.
///
/// Sealed with ChaCha20-Poly1305 under a key HKDF-derived from A's own
/// vault key ([`Vault::seal_pairing_invite_state`]) — device A's vault is
/// open at both `pair invite` and `pair approve` (unlike device B, which
/// has no vault yet at `pair join` — see [`SealedPairingJoinState`] for why
/// B's equivalent uses a password-derived key instead), so reusing the
/// vault key (rather than prompting for a second secret) adds no new
/// exposure: whoever can decrypt this file could already open the vault
/// directly.
#[derive(Serialize, Deserialize)]
pub struct SealedPairingInviteState {
    nonce: [u8; 12],
    ct: Vec<u8>,
}

impl SealedPairingInviteState {
    /// Serializes to bytes ready to write to a (0600-permissioned) file.
    /// Contains no secret in a form usable without device A's vault key.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Inverse of [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// The message device B sends back to device A after running the X3DH
/// initiator side: B's device identity pubkey (the key A will authorize
/// into the bucket) and B's X3DH material, plus the echoed pairing token so
/// A can confirm this join corresponds to the invite it issued.
///
/// `Debug` is hand-written for consistency with [`PairingInvite`]: `token`
/// is a pairing secret and must not appear in a log line.
#[derive(Clone, Serialize, Deserialize)]
pub struct PairingJoin {
    pub b_identity_pub: [u8; 32],
    pub b_identity_x25519_pub: [u8; 32],
    pub b_ephemeral_pub: [u8; 32],
    pub token: [u8; 16],
}

impl std::fmt::Debug for PairingJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingJoin")
            .field("b_identity_pub", &format_args!("<32 bytes>"))
            .field("b_identity_x25519_pub", &format_args!("<32 bytes>"))
            .field("b_ephemeral_pub", &format_args!("<32 bytes>"))
            .field("token", &"<redacted>")
            .finish()
    }
}

impl PairingJoin {
    /// Serializes this join and base32-encodes it into a single printable
    /// "code2" for out-of-band transfer back to device A — the mirror of
    /// [`PairingInvite::encode`]/`decode`. Nothing secret is embedded here
    /// beyond the echoed one-time pairing token (which A already knows —
    /// it minted it), so printing this code is exactly this module's
    /// intended output, same as code1.
    pub fn encode(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self)?;
        Ok(BASE32_NOPAD.encode(&bytes))
    }

    /// Inverse of [`PairingJoin::encode`]. Case-insensitive, same as
    /// [`PairingInvite::decode`].
    pub fn decode(code: &str) -> Result<Self> {
        let normalized = code.trim().to_ascii_uppercase();
        let bytes = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|_| Error::Storage("malformed pairing code".into()))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// Device B's in-memory state between [`Vault::pair_join`] and
/// [`Vault::pair_finish`]. Holds everything needed to fetch and decrypt the
/// deposited vault key and install the new vault, once the user has
/// confirmed the SAS matches. `shared_secret` and `b_identity` (an
/// `IdentityKey`, `ZeroizeOnDrop`) both zeroize on drop; `capability`
/// zeroizes via `Zeroizing<String>`; `token` zeroizes via
/// `Zeroizing<[u8; 16]>`.
pub struct PairingJoinState {
    b_identity: IdentityKey,
    shared_secret: Zeroizing<[u8; 32]>,
    a_identity_pub: [u8; 32],
    /// The bucket's REAL founding device, carried from
    /// [`PairingInvite::founder_pub`] — this, not `a_identity_pub`, is what
    /// [`Vault::pair_finish`] pins as B's trust anchor. See
    /// [`PairingInvite::founder_pub`]'s docs for why.
    founder_pub: [u8; 32],
    capability: Zeroizing<String>,
    server_url: String,
    token: Zeroizing<[u8; 16]>,
    created_at: u64,
}

impl PairingJoinState {
    /// The SAS device B should be displaying for this ceremony, recomputed
    /// (not stored/trusted from anywhere) — a pure function of this state's
    /// own fields, same value [`Vault::pair_join`] already returned
    /// alongside this state. Exposed so a caller (the CLI's `pair finish`,
    /// running in a separate process invocation from `pair join` — see
    /// [`PairingJoinStatePersisted`]'s docs) can re-display it for a final
    /// user confirmation without threading the original return value
    /// through a second process.
    pub fn sas(&self) -> String {
        let b_identity_pub = self.b_identity.verifying_key.to_bytes();
        pairing_sas(&self.shared_secret, &self.a_identity_pub, &b_identity_pub)
    }

    fn to_persisted(&self) -> PairingJoinStatePersisted {
        PairingJoinStatePersisted {
            b_identity_seed: self.b_identity.signing_key.to_bytes(),
            shared_secret: *self.shared_secret,
            a_identity_pub: self.a_identity_pub,
            founder_pub: self.founder_pub,
            capability: self.capability.as_str().to_string(),
            server_url: self.server_url.clone(),
            token: *self.token,
            created_at: self.created_at,
        }
    }

    /// Encrypts this state ready to persist between `rvault pair join` and
    /// a later, separate `rvault pair finish` invocation — see
    /// [`SealedPairingJoinState`]'s docs for why this uses a
    /// password-derived key (device B has no vault yet to hold a vault key
    /// in, unlike device A's [`Vault::seal_pairing_invite_state`]).
    /// `master_password` should be the password the caller intends to use
    /// to create B's vault at `pair finish` — reusing it here (rather than
    /// asking for a separate secret) is what lets a single password,
    /// entered once per command, protect both the pending state and the
    /// vault it becomes.
    pub fn seal(&self, master_password: &[u8]) -> Result<SealedPairingJoinState> {
        let persisted = self.to_persisted();
        let plaintext = Zeroizing::new(persisted.to_bytes()?);

        let mut salt = vec![0u8; JOIN_STATE_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let kek = derive_luk(
            master_password,
            &salt,
            JOIN_STATE_M_COST,
            JOIN_STATE_T_COST,
            JOIN_STATE_P_COST,
        )?;
        let nonce = generate_nonce();
        let ct = Cipher::new(&kek).encrypt(&nonce, JOIN_STATE_WRAP_AAD, &plaintext)?;
        Ok(SealedPairingJoinState {
            salt,
            nonce,
            ct,
            m_cost: JOIN_STATE_M_COST,
            t_cost: JOIN_STATE_T_COST,
            p_cost: JOIN_STATE_P_COST,
        })
    }
}

/// Plaintext shape of [`PairingJoinState`], used only as the ephemeral
/// plaintext input/output of [`PairingJoinState::seal`]/
/// [`SealedPairingJoinState::unseal`] — **never itself written to disk**.
/// See [`SealedPairingJoinState`] for what actually crosses the
/// filesystem (an opaque, password-protected AEAD ciphertext).
///
/// Holds SECRET material in cleartext (`b_identity_seed` — B's private
/// device signing key; `shared_secret` — the X3DH result; `token`).
/// Derives `Zeroize`/`ZeroizeOnDrop` so every copy (the value serialized
/// just before encryption, and the value deserialized just after
/// decryption) is scrubbed the moment it goes out of scope, on every path
/// including an early error return.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PairingJoinStatePersisted {
    b_identity_seed: [u8; 32],
    shared_secret: [u8; 32],
    a_identity_pub: [u8; 32],
    founder_pub: [u8; 32],
    capability: String,
    server_url: String,
    token: [u8; 16],
    created_at: u64,
}

impl std::fmt::Debug for PairingJoinStatePersisted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingJoinStatePersisted")
            .field("b_identity_seed", &"<redacted>")
            .field("shared_secret", &"<redacted>")
            .field("a_identity_pub", &format_args!("<32 bytes>"))
            .field("founder_pub", &format_args!("<32 bytes>"))
            .field("capability", &"<redacted>")
            .field("server_url", &self.server_url)
            .field("token", &"<redacted>")
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl PairingJoinStatePersisted {
    fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Reconstructs the exact [`PairingJoinState`] `pair join` produced.
    fn into_state(self) -> PairingJoinState {
        let signing_key = SigningKey::from_bytes(&self.b_identity_seed);
        let verifying_key = signing_key.verifying_key();
        PairingJoinState {
            b_identity: IdentityKey {
                signing_key,
                verifying_key,
            },
            shared_secret: Zeroizing::new(self.shared_secret),
            a_identity_pub: self.a_identity_pub,
            founder_pub: self.founder_pub,
            capability: Zeroizing::new(self.capability.clone()),
            server_url: self.server_url.clone(),
            token: Zeroizing::new(self.token),
            created_at: self.created_at,
        }
    }
}

/// Domain-separation AAD for the AEAD that seals device B's persisted
/// pending-join state at rest. Distinct from every other AEAD use in this
/// crate (see [`INVITE_STATE_WRAP_INFO`]'s docs for the same reasoning
/// applied to device A's side).
const JOIN_STATE_WRAP_AAD: &[u8] = b"rvault-pair-join-state-wrap-v1";
/// Salt length for [`SealedPairingJoinState`]'s password-based key
/// derivation, matching [`crate::vault_key::VaultKey`]'s own salt length.
const JOIN_STATE_SALT_LEN: usize = 16;
/// Argon2id parameters for [`SealedPairingJoinState`]'s password-based key
/// derivation. Deliberately the *same* cost parameters
/// `crate::vault_key::VaultKey::wrap` uses for the vault master-password
/// wrap itself: this ciphertext protects material (B's permanent device
/// signing key, the X3DH shared secret, the bucket capability) at least as
/// sensitive as the vault key it will shortly become part of, so it gets
/// no weaker a KDF. Persisted per-[`SealedPairingJoinState`] (not just
/// assumed) so a future change to these constants never breaks a pending
/// ceremony's already-written file.
///
/// In test builds (`cfg(test)` / the `cheap-test-kdf` dev-feature) these are
/// the negligible fixture cost instead, so ceremony-heavy tests don't pay
/// production KDF cost; the params persist with the blob, so test fixtures
/// exercise the identical seal/unseal code paths (see
/// `crate::vault_key::TEST_FIXTURE_COST`).
#[cfg(not(any(test, feature = "cheap-test-kdf")))]
const JOIN_STATE_M_COST: u32 = 65536; // 64 MiB
#[cfg(not(any(test, feature = "cheap-test-kdf")))]
const JOIN_STATE_T_COST: u32 = 3;
#[cfg(not(any(test, feature = "cheap-test-kdf")))]
const JOIN_STATE_P_COST: u32 = 1;
#[cfg(any(test, feature = "cheap-test-kdf"))]
const JOIN_STATE_M_COST: u32 = crate::vault_key::TEST_FIXTURE_M_COST;
#[cfg(any(test, feature = "cheap-test-kdf"))]
const JOIN_STATE_T_COST: u32 = crate::vault_key::TEST_FIXTURE_T_COST;
#[cfg(any(test, feature = "cheap-test-kdf"))]
const JOIN_STATE_P_COST: u32 = crate::vault_key::TEST_FIXTURE_P_COST;

/// On-disk form of [`PairingJoinState`] between `rvault pair join` and
/// `rvault pair finish` — two separate `rvault` process invocations, so a
/// single in-memory `PairingJoinState` can't span them, and (unlike device
/// A) device B has no vault yet at `pair join` to derive an at-rest key
/// from. **This is what actually gets written to the pending-join-state
/// file**; unlike the cleartext `PairingJoinStatePersisted` it wraps,
/// `nonce`+`ct` are genuinely opaque without the master password B intends
/// to use for its new vault: a leaked/backed-up copy of this file is
/// useless on its own, and — because [`Self::unseal`] requires the *same*
/// password [`Vault::pair_finish`] will use to create B's vault — B enters
/// that password exactly twice across the whole ceremony (once at `pair
/// join` to seal, once at `pair finish` to unseal-and-create), not once
/// per secret.
#[derive(Serialize, Deserialize)]
pub struct SealedPairingJoinState {
    /// Argon2id salt, fresh per ceremony (never reused, unlike a vault's
    /// long-lived `WrappedKey` salt — this ciphertext is deleted the
    /// moment `pair finish` succeeds).
    salt: Vec<u8>,
    nonce: [u8; 12],
    ct: Vec<u8>,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

impl SealedPairingJoinState {
    /// Serializes to bytes ready to write to a (0600-permissioned) file.
    /// Contains no secret in a form usable without `master_password`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Inverse of [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Decrypts and reconstructs the exact [`PairingJoinState`] `pair join`
    /// produced, given the same `master_password` [`PairingJoinState::seal`]
    /// was called with. A wrong password (or a corrupted/tampered file)
    /// surfaces as [`Error::BadPassword`], matching
    /// [`crate::vault_key::VaultKey::unwrap`]'s convention for the same
    /// failure mode.
    pub fn unseal(&self, master_password: &[u8]) -> Result<PairingJoinState> {
        let kek = derive_luk(
            master_password,
            &self.salt,
            self.m_cost,
            self.t_cost,
            self.p_cost,
        )?;
        let plaintext = Zeroizing::new(
            Cipher::new(&kek)
                .decrypt(&self.nonce, JOIN_STATE_WRAP_AAD, &self.ct)
                .map_err(|_| Error::BadPassword)?,
        );
        let persisted = PairingJoinStatePersisted::from_bytes(&plaintext)?;
        Ok(persisted.into_state())
    }
}

/// Number of distinct SAS values displayed (6 decimal digits).
const SAS_MODULUS: u32 = 1_000_000;
/// Largest multiple of [`SAS_MODULUS`] that fits in a `u32`
/// (`4294 * 1_000_000`). HKDF output `n < SAS_REJECTION_CEILING` is kept and
/// reduced mod `SAS_MODULUS`; `n >= SAS_REJECTION_CEILING` is *rejected* and
/// re-derived with an incremented counter — see [`pairing_sas`]'s doc
/// comment for why a plain `% SAS_MODULUS` without this step is biased.
const SAS_REJECTION_CEILING: u32 = (u32::MAX / SAS_MODULUS) * SAS_MODULUS;

/// Derives the 6-digit short authentication string (SAS) both devices
/// display for a final, out-of-band integrity comparison (see this module's
/// top-level "Trust model" docs for exactly what this does and does not
/// claim to catch): `HKDF(ikm = shared_secret, info = "rvault-pairing-sas-v1"
/// ‖ a_id_pub ‖ b_id_pub ‖ counter_le(4))`, with `counter` starting at 0 and
/// incrementing until the derived `u32` falls in `[0, SAS_REJECTION_CEILING)`
/// (unbiased rejection sampling — see [`SAS_REJECTION_CEILING`]'s doc
/// comment), then reduced mod [`SAS_MODULUS`].
///
/// A plain `u32::from_be_bytes(..) % 1_000_000` (an earlier version of this
/// function) is measurably biased: `u32::MAX % 1_000_000 == 967_295`, so the
/// low `967_296` output values each occur one more time across the full
/// `u32` range than the remaining `32_704` values — roughly a 0.02%
/// deviation from uniform per digit-string. Rejecting the `967_296` values
/// at the top of the range (`[SAS_REJECTION_CEILING, u32::MAX]`) and
/// re-deriving removes that bias entirely; the rejection probability per
/// draw is `967_296 / 2^32 ≈ 0.0225%`, so in practice this returns after a
/// single HKDF call the overwhelming majority of the time.
///
/// Deterministic and symmetric in the sense that *both* A and B compute
/// exactly the same value from the same three inputs (fixed field order:
/// `a` always first) — that's what makes it useful as a comparison check at
/// all, and the counter-based rejection loop always takes the same number
/// of iterations for both sides since it's a pure function of those same
/// inputs. It is **not** a MAC or commitment in the cryptographic sense B
/// and A "prove" anything to each other with; its value is that a party who
/// does not hold the genuine `shared_secret` (e.g. because one side's public
/// material was corrupted or substituted somewhere between generation and
/// use) produces a different 6-digit code with overwhelming probability,
/// which an attentive user comparing the two out of band will notice.
pub fn pairing_sas(shared_secret: &[u8; 32], a_id_pub: &[u8; 32], b_id_pub: &[u8; 32]) -> String {
    let mut counter: u32 = 0;
    loop {
        let mut info = Vec::with_capacity(SAS_INFO_PREFIX.len() + 32 + 32 + 4);
        info.extend_from_slice(SAS_INFO_PREFIX);
        info.extend_from_slice(a_id_pub);
        info.extend_from_slice(b_id_pub);
        info.extend_from_slice(&counter.to_le_bytes());
        let out = ratchet_crypto::hkdf_derive(&[], shared_secret, &info, 4);
        let n = u32::from_be_bytes(out.try_into().expect("hkdf_derive(len=4) returns 4 bytes"));
        if n < SAS_REJECTION_CEILING {
            return format!("{:06}", n % SAS_MODULUS);
        }
        counter += 1;
    }
}

/// Domain-separated AAD binding the vault-key transfer ciphertext to this
/// specific pairing ceremony: the bucket capability (so a payload can never
/// be replayed into a different bucket's pairing), B's identity pubkey
/// (redundant with the server's own per-recipient scoping of `/pair`, but
/// belt-and-braces — the AAD check is enforced by the AEAD tag itself, not
/// by trusting the server to route correctly), and the one-time pairing
/// token (so a payload can never be reinterpreted under a different
/// ceremony's token even if capability and recipient happened to collide).
fn pairing_vaultkey_aad(cap: &str, b_identity_pub: &[u8; 32], token: &[u8; 16]) -> Vec<u8> {
    let cap_bytes = cap.as_bytes();
    let mut out =
        Vec::with_capacity(PAIR_VAULTKEY_AAD_PREFIX.len() + 8 + cap_bytes.len() + 32 + 16);
    out.extend_from_slice(PAIR_VAULTKEY_AAD_PREFIX);
    out.extend_from_slice(&(cap_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(cap_bytes);
    out.extend_from_slice(b_identity_pub);
    out.extend_from_slice(token);
    out
}

/// The plaintext transferred (X3DH-sealed) from the inviting device A to a
/// joining device B during pairing: not merely the raw vault-key bytes, but
/// the vault key **together with its current rotation identity** (`key_id` +
/// LWW `counter`). Carrying the identity is what lets a device that pairs with
/// an already-rotated inviter join AT the inviter's current key — installing it
/// under its real `key_id` as the current key at the right counter (see
/// [`Vault::create_from_pairing`]) — rather than being stranded at epoch-0 and
/// unable to open any current-key record.
///
/// Bincode-encoded (the crate's canonical binary encoding). Only ever exists
/// in cleartext inside the AEAD region sealed to the X3DH shared secret `S`;
/// the server sees only opaque ciphertext, exactly as it did for the bare
/// `[u8; 32]` this replaced.
///
/// `Debug` is hand-written to redact `vault_key` (secret key material must
/// never reach a log line via a stray `{:?}`); `key_id`/`counter` are
/// non-secret. Derives `Zeroize`/`ZeroizeOnDrop` so the decrypted struct — and
/// its `vault_key` field specifically — is scrubbed the moment it goes out of
/// scope on B's side.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct PairedKey {
    pub(crate) key_id: [u8; 16],
    pub(crate) counter: u64,
    pub(crate) vault_key: [u8; 32],
}

impl std::fmt::Debug for PairedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairedKey")
            .field("key_id", &format_args!("<16 bytes>"))
            .field("counter", &self.counter)
            .field("vault_key", &"<redacted>")
            .finish()
    }
}

impl Vault {
    /// Device A (already synced at least once — pairing invites a NEW
    /// device into an EXISTING bucket, so one must already exist) begins a
    /// pairing ceremony: builds a fresh X3DH responder bundle bound to this
    /// device's own identity key, a random one-time pairing token, and
    /// returns both the [`PairingInvite`] to encode/transmit to B and the
    /// [`PairingInviteState`] this same call must be resumed with later
    /// (via [`Vault::pair_sas_for_join`] and [`Vault::pair_approve`]).
    pub fn pair_invite(&self) -> Result<(PairingInvite, PairingInviteState)> {
        self.require_control_ok()?;
        let capability = self.sync_capability()?.ok_or_else(|| {
            Error::Sync("vault must sync at least once before inviting a pairing device".into())
        })?;
        let server_url = self.sync_server_url()?.ok_or_else(|| {
            Error::Sync("vault must sync at least once before inviting a pairing device".into())
        })?;

        // An inviter that has already synced (guaranteed by the checks
        // above) always has a locally-pinned founder — see
        // `Vault::ensure_bucket`, which pins one unconditionally the first
        // time a bucket capability appears, and the pre-C2 upgrade backfill
        // path there for vaults that synced before founder-pinning existed.
        // Absence here would mean this vault is in a state that should be
        // structurally impossible; surface it as an error rather than
        // silently falling back to `a_identity_pub` (the very bug this
        // field exists to fix).
        let founder_pub = self.sync_founder_pub()?.ok_or_else(|| {
            Error::Sync(
                "inviting device has a bucket but no locally-pinned sync founder \
                 (unexpected — refusing to invite without a real founder to propagate)"
                    .into(),
            )
        })?;

        let a_identity = self.device_identity()?;
        let a_identity_pub = a_identity.verifying_key.to_bytes();
        let responder = X3DHResponder::from_identity(a_identity);
        let a_x3dh_bundle = responder.get_public_bundle();

        let mut token = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut token);
        let created_at = now_unix_secs();

        let invite = PairingInvite {
            capability: capability.clone(),
            server_url,
            a_identity_pub,
            a_x3dh_bundle,
            founder_pub,
            token,
            created_at,
        };
        let state = PairingInviteState {
            responder,
            a_identity_pub,
            capability: Zeroizing::new(capability),
            token: Zeroizing::new(token),
            created_at,
        };
        Ok((invite, state))
    }

    /// Derives the subkey that seals device A's persisted pending-invite
    /// state at rest (see [`SealedPairingInviteState`]'s docs): HKDF over
    /// this vault's own vault key, domain-separated by
    /// [`INVITE_STATE_WRAP_INFO`] from every other use of the vault key.
    fn pairing_invite_state_wrap_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        let derived = ratchet_crypto::hkdf_derive(
            &[],
            self.vault_key().as_bytes(),
            INVITE_STATE_WRAP_INFO,
            32,
        );
        let arr: [u8; 32] = derived
            .try_into()
            .map_err(|_| Error::Crypto("hkdf_derive(32) returned an unexpected length".into()))?;
        Ok(Zeroizing::new(arr))
    }

    /// Encrypts `state` ready to persist between `pair invite` and a later,
    /// separate `pair approve` invocation — see
    /// [`SealedPairingInviteState`]'s docs for why this reuses A's own
    /// vault key rather than a separate secret.
    pub fn seal_pairing_invite_state(
        &self,
        state: &PairingInviteState,
    ) -> Result<SealedPairingInviteState> {
        let persisted = state.to_persisted();
        let plaintext = Zeroizing::new(persisted.to_bytes()?);
        let key = self.pairing_invite_state_wrap_key()?;
        let nonce = generate_nonce();
        let ct = Cipher::new(&key).encrypt(&nonce, INVITE_STATE_WRAP_INFO, &plaintext)?;
        Ok(SealedPairingInviteState { nonce, ct })
    }

    /// Decrypts and reconstructs the exact [`PairingInviteState`] `pair
    /// invite` produced. Must be called on the *same* vault `pair invite`
    /// was run against (the wrap key is derived from this vault's own vault
    /// key) — a mismatch surfaces as [`Error::Crypto`] (AEAD tag failure),
    /// never a silent wrong-state result.
    pub fn unseal_pairing_invite_state(
        &self,
        sealed: &SealedPairingInviteState,
    ) -> Result<PairingInviteState> {
        let key = self.pairing_invite_state_wrap_key()?;
        let plaintext = Zeroizing::new(
            Cipher::new(&key)
                .decrypt(&sealed.nonce, INVITE_STATE_WRAP_INFO, &sealed.ct)
                .map_err(|_| {
                    Error::Crypto(
                        "failed to decrypt pending pairing invite state (wrong vault?)".into(),
                    )
                })?,
        );
        let persisted = PairingInviteStatePersisted::from_bytes(&plaintext)?;
        Ok(persisted.into_state(self.device_identity()?))
    }

    /// Device B (brand new — no vault exists yet, which is why this is an
    /// associated function rather than a `&self`/`&mut self` method) parses
    /// a pairing code from A and runs the X3DH initiator side against A's
    /// bundle: generates B's own device identity key (which will become
    /// this device's permanent signing identity if pairing completes — see
    /// [`Vault::pair_finish`]), derives the shared secret, and computes the
    /// SAS for the user to compare against what A is showing.
    ///
    /// Returns `(message-to-send-back-to-A, sas-to-display, state-to-resume-
    /// with-pair_finish)`. Nothing here talks to the network or a server —
    /// it's pure local computation plus generating B's identity key.
    ///
    /// Rejects an already-expired invite up front (see
    /// [`check_pairing_not_expired`]) rather than doing the X3DH work for a
    /// ceremony that [`Vault::pair_approve`]/[`Vault::pair_finish`] would
    /// reject anyway.
    pub fn pair_join(code: &str) -> Result<(PairingJoin, String, PairingJoinState)> {
        let invite = PairingInvite::decode(code)?;
        check_pairing_not_expired(invite.created_at, now_unix_secs())?;

        let b_identity = IdentityKey::generate();
        let b_identity_pub = b_identity.verifying_key.to_bytes();

        let initiator = X3DHInitiator::from_identity_key(Arc::new(b_identity));
        let (shared_secret, material) = initiator.agree(&invite.a_x3dh_bundle)?;

        let join = PairingJoin {
            b_identity_pub,
            b_identity_x25519_pub: material.identity_x25519_public,
            b_ephemeral_pub: material.ephemeral_public,
            token: invite.token,
        };
        let sas = pairing_sas(&shared_secret, &invite.a_identity_pub, &b_identity_pub);

        let state = PairingJoinState {
            // Partial move out of `initiator`: we already captured
            // `b_identity_pub` above, and nothing else from `initiator` is
            // needed after `agree` returned.
            b_identity: initiator.identity_key,
            shared_secret: Zeroizing::new(shared_secret),
            a_identity_pub: invite.a_identity_pub,
            founder_pub: invite.founder_pub,
            capability: Zeroizing::new(invite.capability),
            server_url: invite.server_url,
            token: Zeroizing::new(invite.token),
            created_at: invite.created_at,
        };
        Ok((join, sas, state))
    }

    /// Device A, having received B's [`PairingJoin`], completes the X3DH
    /// responder side to derive the (same) shared secret B derived, and
    /// computes the SAS A should display — **without** committing anything
    /// (no network calls, no authorization, no vault-key deposit). The
    /// caller is expected to show this alongside B's independently-computed
    /// SAS and only proceed to [`Vault::pair_approve`] once the user
    /// confirms, out of band, that the two match.
    ///
    /// X3DH agreement is a pure function of A's private prekey material
    /// (held in `state`) and B's public values (in `join`), so calling this
    /// and then `pair_approve` recomputes the identical shared secret both
    /// times — there is no inconsistency risk from computing it twice.
    pub fn pair_sas_for_join(
        &self,
        state: &PairingInviteState,
        join: &PairingJoin,
    ) -> Result<String> {
        let shared = Zeroizing::new(state.responder.agree(
            &join.b_identity_x25519_pub,
            &join.b_ephemeral_pub,
            false,
        )?);
        Ok(pairing_sas(
            &shared,
            &state.a_identity_pub,
            &join.b_identity_pub,
        ))
    }

    /// Device A commits the pairing: (1) authorizes B's device pubkey into
    /// the bucket via a normal, counter-fresh, A-signed
    /// `SyncClient::add_device` (see `crate::sync`'s device-chain docs —
    /// this is what lets B's later records verify as authorized, and what
    /// makes B's authorization chain root at A), and (2) encrypts this
    /// vault's key to the X3DH shared secret (fresh nonce, AAD domain- and
    /// ceremony-bound via [`pairing_vaultkey_aad`]) and deposits it through
    /// the server's blind `/pair` endpoint for B to fetch.
    ///
    /// Callers MUST only call this after the user has confirmed (out of
    /// band) that A's and B's independently-displayed SAS values match
    /// (see [`Vault::pair_sas_for_join`]'s docs) — this method itself does
    /// not (and cannot) verify that confirmation happened; it is the
    /// deliberate design point where "the user says the codes match" turns
    /// into "commit the pairing," per this module's top-level docs.
    ///
    /// The vault key is never sent anywhere except as this X3DH-`S`-
    /// encrypted ciphertext — the server, and anyone without the shared
    /// secret, only ever sees opaque bytes.
    ///
    /// Also rejects a `join` whose token doesn't match this invite's, and a
    /// ceremony older than [`PAIRING_TTL_SECS`] (see
    /// [`check_pairing_not_expired`]).
    pub fn pair_approve(&self, state: &PairingInviteState, join: &PairingJoin) -> Result<()> {
        self.require_control_ok()?;
        if join.token != *state.token {
            return Err(Error::Sync("pairing token mismatch".into()));
        }
        check_pairing_not_expired(state.created_at, now_unix_secs())?;
        let server_url = self.sync_server_url()?.ok_or_else(|| {
            Error::Sync("vault must sync at least once before approving a pairing".into())
        })?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        rt.block_on(self.pair_approve_async(state, join, &server_url))
    }

    async fn pair_approve_async(
        &self,
        state: &PairingInviteState,
        join: &PairingJoin,
        server_url: &str,
    ) -> Result<()> {
        let shared = Zeroizing::new(state.responder.agree(
            &join.b_identity_x25519_pub,
            &join.b_ephemeral_pub,
            false,
        )?);

        let cap = state.capability.as_str();
        let client = SyncClient::new(server_url);

        // (1) Authorize B, signed by A, with a strict-successor op_counter
        // (same anti-replay freshness rule as every other device mutation —
        // see `crate::sync::next_device_op_counter`'s docs).
        let devices = client.list_devices(cap).await?;
        let op_counter = next_device_op_counter(&devices);
        let a_identity = self.device_identity()?;
        let auth_sig = a_identity
            .sign(&authorize_device_bytes(
                cap,
                &join.b_identity_pub,
                op_counter,
            ))
            .to_vec();
        let entry = DeviceEntry {
            device_pub: join.b_identity_pub,
            authorized_by: state.a_identity_pub,
            auth_sig,
            op_counter,
        };
        if !client.add_device(cap, &entry).await? {
            return Err(Error::Sync(
                "pairing: add_device rejected (stale counter — retry the pairing)".into(),
            ));
        }

        // (2) Encrypt the vault key — bundled with its rotation identity
        // (`key_id` + LWW `counter`) as a `PairedKey` — to the X3DH shared
        // secret and deposit it. `self.vault_key()` never leaves this process
        // except as this ciphertext. Carrying `key_id`/`counter` (not just the
        // bare 32 bytes) is what lets a device paired after A has rotated join
        // AT A's current key rather than at epoch-0 (see
        // [`Vault::create_from_pairing`]). The serialized plaintext lives only
        // in a `Zeroizing` buffer, scrubbed the moment it drops.
        let paired = PairedKey {
            key_id: self.current_key_id(),
            counter: self.rotation_counter(),
            vault_key: *self.vault_key().as_bytes(),
        };
        let plaintext = Zeroizing::new(
            bincode::serialize(&paired)
                .map_err(|e| Error::Crypto(format!("pairing: encode paired key: {e}")))?,
        );
        let aad = pairing_vaultkey_aad(cap, &join.b_identity_pub, &state.token);
        let nonce = generate_nonce();
        let ct = Cipher::new(&shared).encrypt(&nonce, &aad, &plaintext)?;
        let sig_payload = PairingPayload {
            recipient_pub: join.b_identity_pub,
            nonce,
            ct,
            depositor_pub: state.a_identity_pub,
            sig: Vec::new(),
        };
        let sig = a_identity
            .sign(&pairing_deposit_bytes(cap, &sig_payload))
            .to_vec();
        let payload = PairingPayload { sig, ..sig_payload };
        client.pair_deposit(cap, &payload).await?;

        // (3) Establish + persist a forward-secret ratchet session with B,
        // seeded from the SAME X3DH shared secret `S`, keyed by B's device
        // pubkey. Role is decided deterministically by `role_for` so A and B
        // pick opposite (Alice/Bob) sides. This MUST happen before `shared`
        // is dropped at end of scope. A save failure is NON-fatal: pairing has
        // already succeeded (B is authorized and the vault key is deposited),
        // and the pair simply falls back to record sync until a session is
        // re-established — consistent with how `pair_finish` treats a failed
        // bootstrap sync as still-successful pairing.
        let a_device_pub = a_identity.verifying_key.to_bytes();
        let dr = match role_for(&a_device_pub, &join.b_identity_pub) {
            RatchetRole::Alice => DoubleRatchet::init_alice(*shared, [0u8; 32]),
            RatchetRole::Bob => DoubleRatchet::init_bob(*shared),
        };
        if let Err(e) =
            ratchet_session::save_session(self.store(), self.vault_key(), &join.b_identity_pub, &dr)
        {
            // Redacted: only the error kind, never key/session material.
            eprintln!("warning: failed to persist ratchet session after pairing: {e}");
        }
        Ok(())
    }

    /// Device B, having had the SAS confirmed by the user, fetches the
    /// deposited vault key, decrypts it with the X3DH shared secret,
    /// installs it as a brand-new vault at `path` (wrapped under
    /// `master_password`, exactly like [`Vault::create`] — this device's
    /// own local master password, chosen independently of A's), pins the
    /// bucket's REAL founding device as this vault's founding trust anchor
    /// (`crate::sync::META_SYNC_FOUNDER_PUB` — [`PairingJoinState::founder_pub`],
    /// carried from [`PairingInvite::founder_pub`]; **not** `a_identity_pub`,
    /// which is only the immediate inviter and may be several pairing hops
    /// below the true founder — see [`PairingInvite::founder_pub`]'s docs
    /// for why pinning the inviter instead would under-connect B's trust in
    /// a chained topology), and finally bootstraps by running a full sync
    /// (pulling every existing record).
    ///
    /// Returns the opened vault and the outcome of that bootstrap sync:
    /// `Ok(pulled)` with how many records it pulled, or `Err(e)` if vault
    /// creation/install (everything up to and including pinning the
    /// founder) succeeded but the bootstrap sync itself failed (e.g. a
    /// transient network error). **The latter is still a successful
    /// pairing** — B's vault already holds the correct vault key and
    /// founder pin at that point, so callers must not treat an `Err` here
    /// as pairing having failed, undo/delete the vault just created, or
    /// otherwise unwind: the caller should surface the sync error
    /// informationally and tell the user a plain, later `Vault::sync` will
    /// fetch what the bootstrap sync missed. Only a failure *before* the
    /// vault exists (expired ceremony, fetch/decrypt failure, disk error
    /// creating it, ...) is a genuine pairing failure and surfaces as the
    /// outer `Err`.
    ///
    /// On success (of the outer `Result`), `state`'s shared secret and B's
    /// plaintext copy of the fetched vault key have already been consumed
    /// and zeroized — the only place the vault key now exists in cleartext
    /// is inside the returned, already-open `Vault`.
    ///
    /// Rejects a ceremony older than [`PAIRING_TTL_SECS`] (see
    /// [`check_pairing_not_expired`]) before ever contacting the server.
    pub fn pair_finish(
        path: &Path,
        master_password: &[u8],
        state: PairingJoinState,
    ) -> Result<(Vault, Result<usize>)> {
        check_pairing_not_expired(state.created_at, now_unix_secs())?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        let payload = rt.block_on(Self::fetch_pairing_payload(&state))?;
        // Drop the runtime before this thread later builds another one via
        // `Vault::sync` below — `Runtime::block_on` panics if called while
        // already inside another runtime's context, even a different
        // instance, so the fetch's runtime must be fully torn down first.
        drop(rt);

        let self_pub = state.b_identity.verifying_key.to_bytes();
        if payload.recipient_pub != self_pub {
            return Err(Error::Sync("pairing payload recipient mismatch".into()));
        }

        let aad = pairing_vaultkey_aad(&state.capability, &self_pub, &state.token);
        let vk_plaintext = Zeroizing::new(
            Cipher::new(&state.shared_secret)
                .decrypt(&payload.nonce, &aad, &payload.ct)
                .map_err(|_| {
                    Error::Crypto(
                        "pairing: failed to decrypt vault key (wrong shared secret — \
                         did the SAS actually match?)"
                            .into(),
                    )
                })?,
        );
        // The decrypted plaintext is a bincode `PairedKey` (vault key + its
        // rotation identity), not a bare `[u8; 32]`. A deserialize failure means
        // a corrupt or version-incompatible pairing payload. `paired` zeroizes
        // on drop (ZeroizeOnDrop); after building the `VaultKey` we also scrub
        // its `vault_key` field explicitly so the raw bytes don't linger.
        let mut paired: PairedKey = bincode::deserialize(&vk_plaintext).map_err(|_| {
            Error::Crypto("pairing: corrupt or incompatible paired key payload".into())
        })?;
        let vk = VaultKey::from_bytes(paired.vault_key);
        let key_id = paired.key_id;
        let counter = paired.counter;
        paired.vault_key.zeroize();

        // The REAL founder (propagated from `PairingInvite::founder_pub`,
        // through `PairingJoinState::founder_pub` — see both fields' docs),
        // NOT `state.a_identity_pub` (the immediate inviter, which in a
        // chained pairing may not be the founder at all). This is the fix
        // for the chained-pairing under-trust bug: pinning the true founder
        // here is what lets `verified_authorized_devices` resolve the same
        // trusted set for every device in a chain, no matter how many
        // pairing hops deep it joined.
        let founder = state.founder_pub;
        let server_url = state.server_url.clone();
        // A disjoint-field move+borrow: `state.b_identity` is moved out
        // while `&state.capability` is borrowed in the same call, which the
        // borrow checker permits because they're different fields of the
        // same owned local. Passing `&state.capability` (a `Zeroizing<String>`)
        // directly avoids making an extra, non-zeroizing `String` copy of a
        // bearer credential purely to satisfy the `&str` parameter.
        let mut vault = Vault::create_from_pairing(
            path,
            master_password,
            vk,
            key_id,
            counter,
            // LWW tiebreak value for the joined key: the immediate inviter's
            // device pub. Only matters on an equal-counter collision, and since
            // the joined key_id already equals the inviter's current key_id it
            // never changes which key is current — see
            // `Vault::create_from_pairing`.
            state.a_identity_pub,
            state.b_identity,
            founder,
            &state.capability,
            &server_url,
        )?;

        // Establish + persist a forward-secret ratchet session with A, seeded
        // from the SAME X3DH shared secret `S`, keyed by A's device pubkey.
        // `role_for` decides Alice/Bob deterministically so this side picks the
        // opposite role to A. Done here while `state.shared_secret` /
        // `state.a_identity_pub` are still in scope (only `state.b_identity`
        // was moved into `create_from_pairing`). A save failure is NON-fatal —
        // pairing has already succeeded; the pair falls back to record sync
        // until a session is re-established, exactly like the bootstrap-sync
        // best-effort contract below.
        let dr = match role_for(&self_pub, &state.a_identity_pub) {
            RatchetRole::Alice => DoubleRatchet::init_alice(*state.shared_secret, [0u8; 32]),
            RatchetRole::Bob => DoubleRatchet::init_bob(*state.shared_secret),
        };
        if let Err(e) = ratchet_session::save_session(
            vault.store(),
            vault.vault_key(),
            &state.a_identity_pub,
            &dr,
        ) {
            // Redacted: only the error kind, never key/session material.
            eprintln!("warning: failed to persist ratchet session after pairing: {e}");
        }

        // From this point on, the vault has been durably created and
        // installed with the correct vault key and founder pin — pairing
        // has, in every meaningful sense, already succeeded. The bootstrap
        // sync below is best-effort: a transient failure here (network
        // blip, server hiccup, ...) must not be reported as pairing having
        // failed (it hasn't), and must not cause the caller to delete or
        // otherwise unwind the vault just created — a plain `Vault::sync`
        // later will fetch whatever this bootstrap attempt missed. See this
        // method's doc comment for the full contract.
        let bootstrap_sync = vault.sync(&server_url).map(|report| report.pulled);
        Ok((vault, bootstrap_sync))
    }

    async fn fetch_pairing_payload(state: &PairingJoinState) -> Result<PairingPayload> {
        let client = SyncClient::new(state.server_url.as_str());
        let self_pub = state.b_identity.verifying_key.to_bytes();
        let sig = state
            .b_identity
            .sign(&pairing_fetch_bytes(&state.capability, &self_pub))
            .to_vec();
        client.pair_fetch(&state.capability, &self_pub, &sig).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Login;
    use rvault_server::{app as server_app, SqliteStore};

    struct TestServer {
        _dir: tempfile::TempDir,
        db_path: std::path::PathBuf,
        url: String,
        _rt: tokio::runtime::Runtime,
    }

    fn start_server() -> TestServer {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("server.db");
        let store = Arc::new(SqliteStore::open(&db_path).unwrap());
        let router = server_app(store, None, false);

        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        TestServer {
            _dir: dir,
            db_path,
            url: format!("http://{addr}"),
            _rt: rt,
        }
    }

    fn sample_login(title: &str, password: &str) -> Login {
        Login {
            title: title.into(),
            username: "jez".into(),
            password: password.into(),
            url: None,
            notes: None,
            totp: None,
        }
    }

    /// The full happy-path handshake, end to end: A invites, B joins (SAS
    /// computed on both sides and asserted equal — the thing that would
    /// have caught a MITM), A approves (authorizes B + deposits the
    /// X3DH-encrypted vault key), B finishes (decrypts, installs, pins A as
    /// founder, bootstraps). Asserts every security-relevant outcome: B can
    /// decrypt A's pre-existing item after bootstrap, B's device is
    /// authorized in the bucket (and chains to A), and the server's on-disk
    /// state — including the one-time `/pair` payload itself — never
    /// contained the cleartext vault key.
    #[test]
    fn full_pairing_handshake_transfers_the_vault_key_and_authorizes_b() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        let item_id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap(); // A must have synced once before it can invite.

        // --- A: invite ---
        let (invite, invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();

        // --- B: join ---
        let (join, sas_b, join_state) = Vault::pair_join(&code).unwrap();

        // --- SAS must match on both sides before either proceeds ---
        let sas_a = a.pair_sas_for_join(&invite_state, &join).unwrap();
        assert_eq!(
            sas_a, sas_b,
            "SAS must match on both sides for a genuine, untampered exchange"
        );
        assert_eq!(sas_a.len(), 6);
        assert!(sas_a.chars().all(|c| c.is_ascii_digit()));

        // --- A: approve (authorize B + deposit X3DH-encrypted vault key) ---
        a.pair_approve(&invite_state, &join).unwrap();

        // --- B: finish (decrypt, install, pin founder, bootstrap) ---
        let (mut b, bootstrap_sync) =
            Vault::pair_finish(&path_b, b"b-master-pw", join_state).unwrap();
        assert_eq!(
            bootstrap_sync.unwrap(),
            1,
            "bootstrap sync must pull A's pre-existing item"
        );

        // B can decrypt A's item — proof it received the SAME vault key.
        let item = b.get(&item_id).unwrap();
        assert_eq!(item.title(), "GitHub");
        match &item.body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "hunter2"),
        }

        // B's device identity is the one A actually authorized (not some
        // other, unrelated freshly-generated identity).
        assert_eq!(b.device_pub().unwrap(), join.b_identity_pub);

        // B's founder anchor is pinned to A, not to itself: B's
        // authorization chain roots at the device that invited it.
        assert_eq!(
            b.store_for_test()
                .get_meta(crate::sync::META_SYNC_FOUNDER_PUB)
                .unwrap()
                .unwrap(),
            a.device_pub().unwrap()
        );

        // B is genuinely authorized server-side, chained to A: A can now
        // sync and see whatever B later pushes (exercised by having B push
        // a new item and A pull it).
        let new_id = b.add_login(sample_login("Email", "b-secret")).unwrap();
        let b_sync = b.sync(&server.url).unwrap();
        assert_eq!(b_sync.pushed, 1);
        let a_sync = a.sync(&server.url).unwrap();
        assert_eq!(
            a_sync.pulled, 1,
            "A must accept B's record: B's authorization chains back to A, the locally-pinned founder"
        );
        assert_eq!(a.get(&new_id).unwrap().title(), "Email");

        // --- Zero-knowledge assertions ---
        // The server's on-disk DB must never contain the cleartext vault
        // key bytes anywhere (records table, pairing table, WAL, ...).
        let vk_bytes = *b.vault_key().as_bytes();
        assert_eq!(
            a.vault_key().as_bytes(),
            &vk_bytes,
            "sanity: A and B share the same vault key"
        );
        let raw = std::fs::read(&server.db_path).unwrap();
        assert!(
            !raw.windows(vk_bytes.len()).any(|w| w == vk_bytes),
            "server DB must never contain the cleartext vault key"
        );
        assert!(
            !contains_bytes(&raw, b"hunter2"),
            "server DB must never contain a cleartext vault item password"
        );
    }

    /// After a full pairing, BOTH devices must have persisted a ratchet
    /// session keyed by the other's device pubkey, seeded from the same X3DH
    /// shared secret with opposite roles — proven by a message A encrypts on
    /// its session decrypting cleanly on B's session.
    #[test]
    fn pairing_persists_a_working_ratchet_session_on_both_sides() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(&server.url).unwrap();

        let (invite, invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let (join, sas_b, join_state) = Vault::pair_join(&code).unwrap();
        let sas_a = a.pair_sas_for_join(&invite_state, &join).unwrap();
        assert_eq!(sas_a, sas_b);
        a.pair_approve(&invite_state, &join).unwrap();
        let (b, _bootstrap) = Vault::pair_finish(&path_b, b"b-master-pw", join_state).unwrap();

        let a_pub = a.device_pub().unwrap();
        let b_pub = b.device_pub().unwrap();

        // A has a session keyed by B; B has a session keyed by A.
        let mut a_session =
            ratchet_session::load_session(a.store_for_test(), a.vault_key(), &b_pub)
                .unwrap()
                .expect("A must have a session for B after pairing");
        assert!(
            ratchet_session::load_session(b.store_for_test(), b.vault_key(), &a_pub)
                .unwrap()
                .is_some(),
            "B must have a session for A after pairing"
        );

        // A message A encrypts on its session decrypts on B's session: proves
        // both were seeded with the same S and hold opposite (Alice/Bob) roles.
        let msg = a_session.encrypt(b"forward-secret delta", b"").unwrap();
        let mut b_session =
            ratchet_session::load_session(b.store_for_test(), b.vault_key(), &a_pub)
                .unwrap()
                .unwrap();
        assert_eq!(
            b_session.decrypt(&msg, b"").unwrap(),
            b"forward-secret delta"
        );
    }

    /// Regression test for the chained-pairing founder-propagation fix
    /// (see [`PairingInvite::founder_pub`]'s docs for the full mechanism):
    /// founding device F creates the bucket and adds an item; F pairs A in
    /// (a normal, single-hop pairing); then A — **not** the founder — pairs
    /// in a third device B. Before the fix, B pinned its immediate inviter
    /// A as its trust anchor, so `verified_authorized_devices` (which walks
    /// *downward* from the pinned founder) resolved B's trusted set to only
    /// `{A, B}`: F's own record (`device_pub == F`, no `authorized_by`
    /// chain from A) would never be in that set, so B would silently drop
    /// it — fail-closed, but badly under-connected. After the fix, B pins F
    /// (propagated transitively through both invites), so its trusted set
    /// is `{F, A, B}` and it accepts F's record like any other
    /// legitimately-authorized peer.
    #[test]
    fn chained_pairing_pins_the_true_founder_and_b_still_trusts_the_founders_records() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_f = dir.path().join("f.db");
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        // --- F: the true founding device. Creates the bucket, adds an
        // item, syncs. ---
        let mut f = Vault::create(&path_f, b"f-master-pw").unwrap();
        let f_item_id = f
            .add_login(sample_login("F's Vault Item", "f-secret"))
            .unwrap();
        f.sync(&server.url).unwrap();

        // --- F pairs A in (single-hop; A's founder == F == itself here). ---
        let (invite_fa, invite_state_fa) = f.pair_invite().unwrap();
        assert_eq!(
            invite_fa.founder_pub,
            f.device_pub().unwrap(),
            "F is its own founder, so its invite must propagate its own key"
        );
        let code_fa = invite_fa.encode().unwrap();
        let (join_fa, sas_a, join_state_fa) = Vault::pair_join(&code_fa).unwrap();
        let sas_f = f.pair_sas_for_join(&invite_state_fa, &join_fa).unwrap();
        assert_eq!(sas_f, sas_a);
        f.pair_approve(&invite_state_fa, &join_fa).unwrap();
        let (a, a_bootstrap) = Vault::pair_finish(&path_a, b"a-master-pw", join_state_fa).unwrap();
        assert_eq!(
            a_bootstrap.unwrap(),
            1,
            "A's bootstrap sync must pull F's pre-existing item"
        );
        assert_eq!(
            a.store_for_test()
                .get_meta(crate::sync::META_SYNC_FOUNDER_PUB)
                .unwrap()
                .unwrap(),
            f.device_pub().unwrap(),
            "A (paired directly by the founder) must pin F as founder"
        );

        // --- A (NOT the founder) pairs B in: the chained hop under test. ---
        let (invite_ab, invite_state_ab) = a.pair_invite().unwrap();
        assert_eq!(
            invite_ab.founder_pub,
            f.device_pub().unwrap(),
            "A's invite must propagate the REAL founder F, not A's own identity"
        );
        assert_ne!(
            invite_ab.founder_pub, invite_ab.a_identity_pub,
            "sanity: in this chained scenario the founder and the immediate inviter differ"
        );
        let code_ab = invite_ab.encode().unwrap();
        let (join_ab, sas_b, join_state_ab) = Vault::pair_join(&code_ab).unwrap();
        let sas_a2 = a.pair_sas_for_join(&invite_state_ab, &join_ab).unwrap();
        assert_eq!(sas_a2, sas_b);
        a.pair_approve(&invite_state_ab, &join_ab).unwrap();
        let (mut b, b_bootstrap) =
            Vault::pair_finish(&path_b, b"b-master-pw", join_state_ab).unwrap();

        // --- The fix under test: B's pinned founder must be F, not A. ---
        assert_eq!(
            b.store_for_test()
                .get_meta(crate::sync::META_SYNC_FOUNDER_PUB)
                .unwrap()
                .unwrap(),
            f.device_pub().unwrap(),
            "B must pin the true founder F (two pairing hops up), not its immediate inviter A"
        );
        assert_ne!(
            b.store_for_test()
                .get_meta(crate::sync::META_SYNC_FOUNDER_PUB)
                .unwrap()
                .unwrap(),
            a.device_pub().unwrap(),
            "B's founder pin must NOT be A — that is exactly the bug this test guards against"
        );

        // --- B's bootstrap sync must have accepted F's founder-authored
        // record: this is the actual observable consequence of the bug.
        // Before the fix, B's trusted set (resolved by walking downward
        // from a wrongly-pinned A) would be {A, B}, F's record would never
        // verify as authorized, and this would pull 0 (or, if A had pushed
        // something itself, would omit F's item specifically). ---
        assert_eq!(
            b_bootstrap.unwrap(),
            1,
            "B must accept F's founder-authored record, not silently reject it"
        );

        // --- B can actually decrypt F's item: proof the trust chain (and
        // shared vault key) both work two pairing hops up, not just one. ---
        let item = b.get(&f_item_id).unwrap();
        assert_eq!(item.title(), "F's Vault Item");
        match &item.body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "f-secret"),
        }

        // --- Full bidirectional confirmation: F pushes a new item; B must
        // pull it on a later sync (not just the bootstrap one), proving the
        // trust chain holds on an ordinary steady-state sync too. ---
        let f_new_id = f
            .add_login(sample_login("F's Second Item", "f-secret-2"))
            .unwrap();
        f.sync(&server.url).unwrap();
        let b_sync = b.sync(&server.url).unwrap();
        assert_eq!(
            b_sync.pulled, 1,
            "B must keep accepting F's records on steady-state sync, not just at bootstrap"
        );
        assert_eq!(b.get(&f_new_id).unwrap().title(), "F's Second Item");
    }

    /// Device A's pending-invite state, once sealed, round-trips through
    /// `unseal_pairing_invite_state` (given the same vault) and — the actual
    /// point of this fix — the sealed bytes on the wire/disk never contain
    /// the cleartext capability, pairing token, or X3DH signed-prekey
    /// secret that the old (pre-fix) cleartext-JSON persisted form did.
    #[test]
    fn seal_pairing_invite_state_round_trips_and_hides_every_secret_field() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        a.sync(&server.url).unwrap();

        let (invite, state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let sealed = a.seal_pairing_invite_state(&state).unwrap();
        let sealed_bytes = sealed.to_bytes().unwrap();

        let capability = a.sync_capability().unwrap().unwrap();
        assert!(
            !contains_bytes(&sealed_bytes, capability.as_bytes()),
            "sealed invite state must not contain the cleartext bucket capability"
        );
        for field in ["signed_prekey", "\"capability\"", "\"token\""] {
            assert!(
                !contains_bytes(&sealed_bytes, field.as_bytes()),
                "sealed invite state must not expose the old cleartext field {field:?}"
            );
        }

        // Round-trips: the reconstructed state completes the same ceremony.
        let restored = a
            .unseal_pairing_invite_state(
                &SealedPairingInviteState::from_bytes(&sealed_bytes).unwrap(),
            )
            .unwrap();
        let (join, sas_b, _join_state) = Vault::pair_join(&code).unwrap();
        let sas_a = a.pair_sas_for_join(&restored, &join).unwrap();
        assert_eq!(sas_a, sas_b);
        assert!(a.pair_approve(&restored, &join).is_ok());
    }

    /// A different vault's key cannot unseal device A's pending-invite
    /// state — the wrap key is derived from the specific vault that
    /// created it, not a shared/global secret.
    #[test]
    fn unseal_pairing_invite_state_with_a_different_vault_fails() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_other = dir.path().join("other.db");
        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        let mut other = Vault::create(&path_other, b"other-pw").unwrap();
        a.sync(&server.url).unwrap();
        other.sync(&server.url).unwrap();

        let (_invite, state) = a.pair_invite().unwrap();
        let sealed = a.seal_pairing_invite_state(&state).unwrap();

        assert!(other.unseal_pairing_invite_state(&sealed).is_err());
    }

    /// Device B's pending-join state, once sealed under a chosen master
    /// password, round-trips through `unseal` with that same password, the
    /// sealed bytes never contain B's identity seed / the X3DH shared
    /// secret / the bucket capability in cleartext, and the wrong password
    /// is rejected rather than silently returning garbage.
    #[test]
    fn pairing_join_state_seal_round_trips_and_hides_every_secret_field() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        a.sync(&server.url).unwrap();

        let (invite, _invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let (_join, _sas, join_state) = Vault::pair_join(&code).unwrap();

        let b_identity_seed = join_state.b_identity.signing_key.to_bytes();
        let shared_secret = *join_state.shared_secret;
        let capability = join_state.capability.as_str().to_string();

        let sealed = join_state.seal(b"b-master-pw").unwrap();
        let sealed_bytes = sealed.to_bytes().unwrap();

        assert!(
            !contains_bytes(&sealed_bytes, &b_identity_seed),
            "sealed join state must not contain B's cleartext device identity seed"
        );
        assert!(
            !contains_bytes(&sealed_bytes, &shared_secret),
            "sealed join state must not contain the cleartext X3DH shared secret"
        );
        assert!(
            !contains_bytes(&sealed_bytes, capability.as_bytes()),
            "sealed join state must not contain the cleartext bucket capability"
        );
        for field in [
            "b_identity_seed",
            "shared_secret",
            "\"capability\"",
            "\"token\"",
            "server_url",
        ] {
            assert!(
                !contains_bytes(&sealed_bytes, field.as_bytes()),
                "sealed join state must not expose the old cleartext field {field:?}"
            );
        }

        // Wrong password: rejected, not silently wrong.
        assert!(matches!(
            sealed.unseal(b"wrong-password"),
            Err(Error::BadPassword)
        ));

        // Right password: round-trips to a state that completes the ceremony.
        let restored = sealed.unseal(b"b-master-pw").unwrap();
        assert_eq!(
            restored.b_identity.verifying_key.to_bytes(),
            join_state.b_identity.verifying_key.to_bytes()
        );
        assert_eq!(restored.sas(), join_state.sas());
    }

    /// Proves the narrow, correctly-scoped claim about the SAS described in
    /// this module's top-level "Trust model" docs — **not** general
    /// MITM-resistance. Under the two-way out-of-band code model this
    /// module implements (both the invite and the join code are carried by
    /// the user directly between their own two devices; the sync server is
    /// never in that path), the scenario this test models is: the invite
    /// code got corrupted or substituted somewhere between A generating it
    /// and B consuming it (a bit flip in transcription, a compromised
    /// clipboard, a QR code photographed wrong, etc.), *not* an
    /// active attacker relaying the exchange in real time and grinding the
    /// SAS's bounded search space before forwarding a substituted message
    /// on — that adaptive-relay attack requires a relayed message to grind
    /// against in the first place, which the two-way OOB model structurally
    /// doesn't provide, so it isn't (and can't be) exercised here.
    ///
    /// What this test does prove: if A's X3DH prekey ends up different
    /// between what A actually holds and what B agreed on, B derives a
    /// DIFFERENT shared secret than A — so the SAS device A displays
    /// (computed from A's real, unmodified private state) and the SAS
    /// device B displays (computed from the corrupted/substituted bundle)
    /// diverge. A user comparing the two out of band would see they don't
    /// match and abort — the final-integrity-check property the SAS is
    /// actually designed to provide.
    #[test]
    fn mitm_that_substitutes_a_s_bundle_makes_the_two_sides_sas_diverge() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");

        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        a.sync(&server.url).unwrap();

        let (invite, invite_state) = a.pair_invite().unwrap();

        // The invite code is corrupted/substituted (e.g. a bit flip in
        // transcription) between A generating it and B consuming it —
        // modeled here as a single flipped byte in the signed prekey.
        let mut tampered_invite = invite.clone();
        tampered_invite.a_x3dh_bundle.signed_prekey[0] ^= 0xFF;
        let tampered_code = tampered_invite.encode().unwrap();

        let (join_from_tampered, sas_b, _join_state) = Vault::pair_join(&tampered_code).unwrap();

        // A computes its SAS from its own genuine, uncorrupted private
        // state and B's join material (only A's own outbound invite was
        // corrupted in this scenario, not B's response).
        let sas_a = a
            .pair_sas_for_join(&invite_state, &join_from_tampered)
            .unwrap();

        assert_ne!(
            sas_a, sas_b,
            "tampering with A's X3DH bundle in transit must make the two sides' SAS diverge"
        );
    }

    /// Sanity check on [`pairing_sas`] itself: changing any one of the three
    /// inputs changes the output, and it's otherwise deterministic.
    #[test]
    fn pairing_sas_is_deterministic_and_sensitive_to_every_input() {
        let s = [7u8; 32];
        let a_pub = [1u8; 32];
        let b_pub = [2u8; 32];

        assert_eq!(
            pairing_sas(&s, &a_pub, &b_pub),
            pairing_sas(&s, &a_pub, &b_pub)
        );

        let mut other_s = s;
        other_s[0] ^= 0xFF;
        assert_ne!(
            pairing_sas(&s, &a_pub, &b_pub),
            pairing_sas(&other_s, &a_pub, &b_pub)
        );

        let mut other_a = a_pub;
        other_a[0] ^= 0xFF;
        assert_ne!(
            pairing_sas(&s, &a_pub, &b_pub),
            pairing_sas(&s, &other_a, &b_pub)
        );

        let mut other_b = b_pub;
        other_b[0] ^= 0xFF;
        assert_ne!(
            pairing_sas(&s, &a_pub, &b_pub),
            pairing_sas(&s, &a_pub, &other_b)
        );

        let sas = pairing_sas(&s, &a_pub, &b_pub);
        assert_eq!(sas.len(), 6);
        assert!(sas.chars().all(|c| c.is_ascii_digit()));
    }

    /// A pairing invite cannot be created before the vault has ever synced
    /// (no capability/server_url on record yet) — pairing invites a new
    /// device into an EXISTING bucket.
    #[test]
    fn pair_invite_requires_a_prior_sync() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let a = Vault::create(&path, b"pw").unwrap();
        assert!(a.pair_invite().is_err());
    }

    /// A join built against a mismatched (wrong) token — e.g. a stale
    /// invite reused, or a message an attacker spliced together from two
    /// different pairing ceremonies — is rejected by `pair_approve` rather
    /// than silently proceeding.
    #[test]
    fn pair_approve_rejects_a_join_with_a_mismatched_token() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let mut a = Vault::create(&path_a, b"pw").unwrap();
        a.sync(&server.url).unwrap();

        let (invite, invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let (mut join, _sas, _state) = Vault::pair_join(&code).unwrap();
        join.token[0] ^= 0xFF;

        assert!(a.pair_approve(&invite_state, &join).is_err());
    }

    /// Pure boundary-value test of the expiry check itself — no clock
    /// mocking needed since both `created_at` and `now` are explicit
    /// parameters. Confirms the window is inclusive at exactly
    /// `PAIRING_TTL_SECS` in either direction (past staleness and future
    /// clock skew) and rejects one second past it.
    #[test]
    fn check_pairing_not_expired_boundaries() {
        let now = 1_000_000u64;
        assert!(check_pairing_not_expired(now, now).is_ok());
        assert!(check_pairing_not_expired(now - PAIRING_TTL_SECS, now).is_ok());
        assert!(check_pairing_not_expired(now - PAIRING_TTL_SECS - 1, now).is_err());
        assert!(check_pairing_not_expired(now + PAIRING_TTL_SECS, now).is_ok());
        assert!(check_pairing_not_expired(now + PAIRING_TTL_SECS + 1, now).is_err());
    }

    /// `Vault::pair_join` rejects an invite code that was already stale by
    /// the time B tried to use it, before doing any X3DH work.
    #[test]
    fn pair_join_rejects_an_already_expired_invite_code() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let mut a = Vault::create(&path_a, b"pw").unwrap();
        a.sync(&server.url).unwrap();

        let (mut invite, _invite_state) = a.pair_invite().unwrap();
        invite.created_at = now_unix_secs().saturating_sub(PAIRING_TTL_SECS + 1);
        let stale_code = invite.encode().unwrap();

        assert!(Vault::pair_join(&stale_code).is_err());
    }

    /// A ceremony that has aged past [`PAIRING_TTL_SECS`] since A generated
    /// the invite is rejected by `pair_approve`, even though the SAS/token
    /// would otherwise check out. Simulates staleness by directly setting
    /// the (private, but accessible to this child module)
    /// `PairingInviteState::created_at` field into the past, rather than
    /// mocking the system clock.
    #[test]
    fn pair_approve_rejects_an_expired_invite() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let mut a = Vault::create(&path_a, b"pw").unwrap();
        a.sync(&server.url).unwrap();

        let (invite, mut invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let (join, _sas, _join_state) = Vault::pair_join(&code).unwrap();

        invite_state.created_at = now_unix_secs().saturating_sub(PAIRING_TTL_SECS + 1);

        let err = a.pair_approve(&invite_state, &join).unwrap_err();
        assert!(
            err.to_string().contains("expired"),
            "error should mention expiry, got: {err}"
        );
    }

    /// Same expiry enforcement on B's side: `pair_finish` rejects a
    /// ceremony older than [`PAIRING_TTL_SECS`] before ever contacting the
    /// server (no bucket sync or A-side approval needed to observe this —
    /// the expiry check runs first).
    #[test]
    fn pair_finish_rejects_an_expired_join() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");
        let mut a = Vault::create(&path_a, b"pw").unwrap();
        a.sync(&server.url).unwrap();

        let (invite, _invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let (_join, _sas, mut join_state) = Vault::pair_join(&code).unwrap();

        join_state.created_at = now_unix_secs().saturating_sub(PAIRING_TTL_SECS + 1);

        // `Vault` doesn't implement `Debug`, so `Result::unwrap_err` (which
        // requires the `Ok` type to be `Debug` for its panic message) can't
        // be used here — match instead.
        match Vault::pair_finish(&path_b, b"b-pw", join_state) {
            Ok(_) => panic!("expected pair_finish to reject an expired pairing ceremony"),
            Err(err) => assert!(
                err.to_string().contains("expired"),
                "error should mention expiry, got: {err}"
            ),
        }
    }

    /// Locks in the rejection-sampling constant used by [`pairing_sas`] to
    /// remove the modulo bias: it must be an exact multiple of
    /// `SAS_MODULUS` (otherwise the reduction below it wouldn't be uniform)
    /// and the gap up to `u32::MAX` — the rejected region — must be smaller
    /// than `SAS_MODULUS` itself (otherwise it wouldn't be the *largest*
    /// such multiple, and rejection sampling would still be biased).
    #[test]
    fn sas_rejection_ceiling_is_the_largest_multiple_of_the_modulus_below_u32_max() {
        assert_eq!(SAS_REJECTION_CEILING, 4_294_000_000u32);
        assert_eq!(SAS_REJECTION_CEILING % SAS_MODULUS, 0);
        // Both sides are compile-time constants, so this is a const-eval
        // check rather than a runtime one (clippy: assertions_on_constants)
        // — kept as an explicit, named assertion (rather than folded away
        // silently) so a future change to either constant that breaks the
        // "largest multiple below u32::MAX" property fails to compile.
        const _: () = assert!((u32::MAX - SAS_REJECTION_CEILING) < SAS_MODULUS);
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// (F4) A device that RE-PAIRS after the inviter has already ROTATED joins
    /// AT the inviter's CURRENT key — carried by the new `PairedKey` (key_id +
    /// counter + vault_key) — rather than being stranded at epoch-0. B's
    /// current key_id must equal A's post-rotation key_id (not `EPOCH0`), and B
    /// must open a current-key item immediately after the bootstrap sync.
    #[test]
    fn re_pairing_after_a_rotation_joins_at_the_inviters_current_key() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let path_b = dir.path().join("b.db");

        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        a.add_login(sample_login("Old", "old-secret")).unwrap();
        a.sync(&server.url).unwrap();

        // A rotates BEFORE inviting B: its current key becomes a random,
        // post-epoch-0 key_id at counter 1. Then A writes an item under it.
        let rotated_id = a.rotate_key().unwrap();
        assert_ne!(rotated_id, rvault_proto::EPOCH0_KEY_ID);
        a.sync(&server.url).unwrap();
        let item_id = a
            .add_login(sample_login("Current", "current-secret"))
            .unwrap();
        a.sync(&server.url).unwrap();
        assert_eq!(a.current_key_id(), rotated_id);
        assert_eq!(a.rotation_counter(), 1);

        // --- pair B in ---
        let (invite, invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let (join, sas_b, join_state) = Vault::pair_join(&code).unwrap();
        let sas_a = a.pair_sas_for_join(&invite_state, &join).unwrap();
        assert_eq!(sas_a, sas_b);
        a.pair_approve(&invite_state, &join).unwrap();
        let (b, bootstrap) = Vault::pair_finish(&path_b, b"b-master-pw", join_state).unwrap();
        bootstrap.expect("bootstrap sync must pull A's records");

        // B joined AT A's CURRENT (rotated) key, not epoch-0.
        assert_eq!(
            b.current_key_id(),
            a.current_key_id(),
            "B must join at the inviter's current key_id"
        );
        assert_eq!(b.current_key_id(), rotated_id);
        assert_ne!(b.current_key_id(), rvault_proto::EPOCH0_KEY_ID);

        // B opens a current-key item immediately (proof it holds the real key
        // under the real key_id, not a stranded epoch-0 key).
        let item = b.get(&item_id).unwrap();
        assert_eq!(item.title(), "Current");
        match &item.body {
            crate::ItemBody::Login(l) => assert_eq!(l.password, "current-secret"),
        }

        // Fix round 1 (cleanliness): the legacy→KWK bootstrap's vestigial
        // epoch-0 duplicate is dropped — B maps only the real, current key_id.
        assert!(
            b.key_for(&rvault_proto::EPOCH0_KEY_ID).is_none(),
            "the vestigial epoch-0 duplicate must be dropped after adopting the real key_id"
        );

        // And it survives a reopen from disk (the drop was persisted).
        drop(b);
        let b = Vault::open(&path_b, b"b-master-pw").unwrap();
        assert_eq!(b.current_key_id(), rotated_id);
        assert!(
            b.key_for(&rvault_proto::EPOCH0_KEY_ID).is_none(),
            "epoch-0 must stay absent across a reopen"
        );
        assert_eq!(b.get(&item_id).unwrap().title(), "Current");
    }
}

#[cfg(test)]
mod join_state_cost_tests {
    //! The persisted `SealedPairingJoinState` carries its own Argon2 params
    //! and is unsealed from a file that crosses the filesystem between two
    //! process runs — so its params are attacker-writable, exactly like a
    //! `WrappedKey`'s (Thomas's CHANGES on the floors PR). The range check
    //! lives in `derive_luk` itself, so these tests pin the join-state path
    //! rejecting below-floor and above-ceiling params just like the
    //! main-path tests do.
    use super::*;

    /// Hand-build a `SealedPairingJoinState`-shaped JSON blob with the given
    /// params; the ciphertext is garbage either way — a param-rejection must
    /// happen BEFORE any derivation or decryption (asserted via timing:
    /// these tests return instantly, while even one in-range derivation
    /// would take materially longer).
    fn tampered_join_state(m_cost: u32, t_cost: u32, p_cost: u32) -> Vec<u8> {
        serde_json::json!({
            "salt": vec![7u8; 16],
            "nonce": vec![0u8; 12],
            "ct": vec![0u8; 16],
            "m_cost": m_cost,
            "t_cost": t_cost,
            "p_cost": p_cost,
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn join_state_below_floor_params_fail_before_deriving() {
        let sealed = SealedPairingJoinState::from_bytes(&tampered_join_state(32768, 3, 1))
            .expect("shape is valid");
        let start = std::time::Instant::now();
        let result = sealed.unseal(b"whatever password");
        assert!(matches!(
            result,
            Err(Error::Crypto(msg))
                if msg == "stored argon2 params below the supported minimum"
        ));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(100),
            "below-floor rejection must not run any Argon2 work"
        );
    }

    #[test]
    fn join_state_above_ceiling_params_fail_before_allocating() {
        let sealed = SealedPairingJoinState::from_bytes(&tampered_join_state(1 << 31, 3, 1))
            .expect("shape is valid");
        let start = std::time::Instant::now();
        let result = sealed.unseal(b"whatever password");
        assert!(matches!(
            result,
            Err(Error::Crypto(msg))
                if msg == "stored argon2 params above the supported maximum"
        ));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(100),
            "above-ceiling rejection must not attempt the allocation"
        );
    }
}
