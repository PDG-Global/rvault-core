// SPDX-License-Identifier: AGPL-3.0-or-later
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
use ratchet_crypto::EphemeralKey;
use ratchet_crypto::{IdentityKey, Signer, SigningKey};
use rvault_proto::{
    authorize_device_bytes, pairbox_delete_bytes, pairbox_fetch_bytes, pairbox_write_bytes,
    DeviceEntry,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
/// R6 (spec §6.1): pairing-code wire version. v2 codes are
/// `[PAIRING_CODE_VERSION_V2] ‖ serde_json payload`, base32-encoded; the
/// leading byte is checked on decode so a v1 code (whose base32 decodes to
/// JSON, first byte `{` = 0x7B) is refused OUTRIGHT — the v1 ceremony path
/// (capability + raw bundle in the code) must not be reachable from a v2
/// client (spec §6 + Thomas's downgrade point 8).
const PAIRING_CODE_VERSION_V2: u8 = 2;
/// R6 (spec §6.1): domain-separation prefix for the ZRTP-ordered
/// commitment `commit_A` published in code1.
const PAIR_COMMIT_PREFIX: &[u8] = b"rvault-pairing-commit-v1";
/// R6 (spec §6.3): domain-separation prefix for the transcript digest —
/// the record of exactly what both sides committed to (both bundles, both
/// identity keys, commit_A, r_A, the code version byte, and the token).
const PAIR_TRANSCRIPT_PREFIX: &[u8] = b"rvault-pairing-transcript-v1";
/// R6 (spec §6.3): SAS v2 info prefix — v2 values are cryptographically
/// unrelated to v1's six digits.
const SAS_INFO_PREFIX_V2: &[u8] = b"rvault-pairing-sas-v2";
/// R6 (spec §6.2): AAD prefix for the v2 deposit AEAD. v2's B does NOT
/// hold the capability at decrypt time (it arrives INSIDE this payload),
/// so the v1 AAD's capability term is replaced by the transcript digest —
/// the ceremony's full identity. The capability's integrity ride is the
/// AEAD tag over the plaintext that carries it.
const PAIR_VAULTKEY_AAD_PREFIX_V2: &[u8] = b"rvault-pair-vaultkey-v2";
/// R6 (spec §6.3): the EFF short wordlist size (see
/// [`crate::wordlist::EFF_SHORT_WORDS`]).
const SAS_WORD_MODULUS: u32 = 1296;
/// Largest multiple of [`SAS_WORD_MODULUS`] that fits in a `u16`
/// (`50 * 1296`); the rejection-sampling ceiling per word — same
/// construction as v1's digit SAS, widened to the wordlist.
const SAS_WORD_REJECTION_CEILING: u32 = 50 * 1296;
/// R6 (spec §6.5): pairbox poll cadence — the reveal (B side) and the join
/// and match slots (A side) are polled until they appear or the ceremony
/// TTL expires.
const PAIRBOX_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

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
    /// R6 (spec §6.2): NO capability — code1 is pairing metadata that
    /// expires with the ceremony, never a bearer credential. The
    /// capability moves behind the SAS check, inside the deposit
    /// plaintext (see [`Vault::pair_approve`]).
    ///
    /// R6 (spec §6.1): NO X3DH bundle either — only its ZRTP-ordered
    /// commitment [`PairingInvite::commit_a`]. The bundle itself is
    /// revealed through the pairbox AFTER B has committed its join (see
    /// [`Vault::pair_join`]'s reveal step).
    pub server_url: String,
    pub a_identity_pub: [u8; 32],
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
    /// One-time pairing token, freshly randomized per invite (128 bits).
    /// Folded into the AAD that binds the vault-key transfer ciphertext
    /// ([`pairing_vaultkey_aad`]), and — R6 — the ADDRESS of the ceremony's
    /// pairbox slots: the wire carries only `H(token)`, never the raw token
    /// (see [`pairbox_slot_hash`]).
    pub token: [u8; 16],
    /// R6 (spec §6.1): `SHA-256` over the canonical commitment encoding —
    /// domain prefix, A's full canonical bundle bytes, the fresh 16-byte
    /// `r_A`, and the token (see [`pairing_commitment`]). B verifies the
    /// revealed bundle against this BEFORE computing the shared secret; a
    /// relay that substituted the bundle in transit has exactly one SAS
    /// guess and loses it here.
    pub commit_a: [u8; 32],
    /// Unix seconds when device A generated this invite. Bounds how long
    /// the whole ceremony remains completable — see [`PAIRING_TTL_SECS`]
    /// and [`check_pairing_not_expired`]. Not secret (it's not useful to an
    /// attacker on its own), so it's shown in full by `Debug`.
    pub created_at: u64,
}

impl std::fmt::Debug for PairingInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingInvite")
            .field("server_url", &self.server_url)
            .field("a_identity_pub", &format_args!("<32 bytes>"))
            .field("founder_pub", &format_args!("<32 bytes>"))
            .field("token", &"<redacted>")
            .field("commit_a", &format_args!("<32 bytes>"))
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl PairingInvite {
    /// Serializes this invite and base32-encodes it into a single printable
    /// pairing code for out-of-band transfer to device B (copy/paste,
    /// QR-code, etc. — Task 4's CLI concern; this just produces the string).
    pub fn encode(&self) -> Result<String> {
        // v2 wire: a literal version byte in front of the JSON payload
        // (Thomas's downgrade point), then base32.
        let mut bytes = Vec::with_capacity(256);
        bytes.push(PAIRING_CODE_VERSION_V2);
        bytes.extend_from_slice(&serde_json::to_vec(self)?);
        Ok(BASE32_NOPAD.encode(&bytes))
    }

    /// Inverse of [`PairingInvite::encode`]. Case-insensitive (the encoder
    /// always emits uppercase, but a human retyping a code may not).
    ///
    /// R6 downgrade refusal: anything that isn't a v2 code — in particular
    /// a v1 code (base32 of bare JSON, first byte `{`) — is refused with an
    /// upgrade message. A stripped-down v1 code must never take a v2
    /// client down the capability-in-code1 path.
    pub fn decode(code: &str) -> Result<Self> {
        let normalized = code.trim().to_ascii_uppercase();
        let bytes = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|_| Error::Storage("malformed pairing code".into()))?;
        if bytes.first() != Some(&PAIRING_CODE_VERSION_V2) {
            return Err(Error::Storage(
                "pairing code is from an incompatible app version — update the app on both devices and start the pairing again"
                    .into(),
            ));
        }
        Ok(serde_json::from_slice(&bytes[1..])?)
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
    /// R6 (spec §6.1): the fresh 16-byte commitment randomness, revealed
    /// with the bundle after B's join arrives.
    r_a: Zeroizing<[u8; 16]>,
    /// R6 (spec §6.1): A's own public bundle — no longer in code1; revealed
    /// through the pairbox, and hashed into the transcript digest.
    bundle: X3DHPublicBundle,
    /// The server's base URL — where this ceremony's pairbox lives.
    server_url: String,
    /// R6 (Thomas's review): the first join body A saw, pinned — a
    /// SECOND, different join for the same code means the ceremony is
    /// compromised (an attacker who saw code1 raced B), and is burned.
    first_join_body: Option<Vec<u8>>,
    /// R6: the ceremony was aborted/cancelled on A's side. Terminal.
    burned: bool,
    /// R6: the deposit was committed (approve succeeded) — after this,
    /// `pair_cancel_invite` is a no-op (an `onDisappear` after success
    /// must never undo anything).
    completed: bool,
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
            v: PAIRING_CODE_VERSION_V2,
            signed_prekey: self.responder.private_bundle.signed_prekey.to_bytes(),
            a_identity_pub: self.a_identity_pub,
            capability: self.capability.as_str().to_string(),
            token: *self.token,
            created_at: self.created_at,
            r_a: *self.r_a,
            bundle_json: serde_json::to_string(&self.bundle)
                .expect("X3DHPublicBundle serialization is infallible"),
            server_url: self.server_url.clone(),
            first_join_body: self.first_join_body.clone(),
            burned: self.burned,
            completed: self.completed,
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
    /// Persisted-format version — R6's v2 adds `r_a`/`bundle`; a v1
    /// sealed state is refused (the ceremony it belonged to is
    /// unredeemable under the new wire protocol anyway).
    v: u8,
    signed_prekey: [u8; 32],
    a_identity_pub: [u8; 32],
    capability: String,
    token: [u8; 16],
    created_at: u64,
    r_a: [u8; 16],
    /// A's public bundle, serialized as JSON (`X3DHPublicBundle` has no
    /// Zeroize; it carries only public keys + a signature, nothing
    /// secret).
    bundle_json: String,
    server_url: String,
    /// R6 review: the first-join pin and the terminal flags survive the
    /// seal/unseal boundary.
    #[serde(default)]
    first_join_body: Option<Vec<u8>>,
    #[serde(default)]
    burned: bool,
    #[serde(default)]
    completed: bool,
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
        let persisted: Self = serde_json::from_slice(bytes)?;
        if persisted.v != PAIRING_CODE_VERSION_V2 {
            return Err(Error::Storage(
                "pending pairing state is from an incompatible app version — start the pairing again"
                    .into(),
            ));
        }
        Ok(persisted)
    }

    /// Reconstructs the exact [`PairingInviteState`] `pair invite` produced,
    /// given device A's (already-open-vault-derived) identity key.
    fn into_state(self, a_identity: IdentityKey) -> Result<PairingInviteState> {
        let responder = X3DHResponder::from_identity_with_bundle(a_identity, self.signed_prekey);
        let bundle: X3DHPublicBundle = serde_json::from_str(&self.bundle_json)
            .map_err(|_| Error::Storage("corrupt persisted pairing bundle".into()))?;
        Ok(PairingInviteState {
            responder,
            a_identity_pub: self.a_identity_pub,
            capability: Zeroizing::new(self.capability.clone()),
            token: Zeroizing::new(self.token),
            created_at: self.created_at,
            r_a: Zeroizing::new(self.r_a),
            bundle,
            server_url: self.server_url.clone(),
            first_join_body: self.first_join_body.clone(),
            burned: self.burned,
            completed: self.completed,
        })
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
    /// The canonical pairbox `join`-slot body: length-prefixed fields in
    /// fixed order. R6 (spec §6.5) — the join travels through the pairbox,
    /// never as a hand-moved "code2".
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 * (8 + 32));
        for part in [
            &self.b_identity_pub,
            &self.b_identity_x25519_pub,
            &self.b_ephemeral_pub,
        ] {
            out.extend_from_slice(&(part.len() as u64).to_le_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    /// Inverse of [`PairingJoin::canonical_bytes`]. Fails closed on any
    /// trailing/short data.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        fn take(cursor: &mut &[u8]) -> Result<[u8; 32]> {
            if cursor.len() < 8 {
                return Err(Error::Storage("malformed join body".into()));
            }
            // Compare as u64 BEFORE any `as usize` cast: on 32-bit targets
            // a hostile length word could truncate below a multiple of 64.
            let len = u64::from_le_bytes(cursor[..8].try_into().unwrap());
            *cursor = &cursor[8..];
            if len != 32u64 || cursor.len() < 32 {
                return Err(Error::Storage("malformed join body".into()));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&cursor[..32]);
            *cursor = &cursor[32..];
            Ok(out)
        }
        let mut cursor = bytes;
        let b_identity_pub = take(&mut cursor)?;
        let b_identity_x25519_pub = take(&mut cursor)?;
        let b_ephemeral_pub = take(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(Error::Storage(
                "malformed join body (trailing bytes)".into(),
            ));
        }
        Ok(PairingJoin {
            b_identity_pub,
            b_identity_x25519_pub,
            b_ephemeral_pub,
            token: [0u8; 16], // filled by the caller from the ceremony state
        })
    }
}

/// The pairbox `reveal` slot's body (R6, spec §6.1): A's full X3DH bundle
/// (JSON — it has only public material) plus the commitment randomness.
#[derive(Serialize, Deserialize)]
struct RevealBody {
    bundle_json: String,
    r_a: [u8; 16],
}

/// Verifies a pairbox slot's writer signature over
/// [`pairbox_write_bytes`] — the same check the server ran, re-run
/// client-side so a malicious server that skipped it can't inject a slot.
fn verify_slot_sig(
    slot: &crate::sync::PairboxSlotView,
    hash: &[u8; 32],
    slot_name: &str,
) -> Result<()> {
    use ratchet_crypto::Verifier;
    let vk = ratchet_crypto::VerifyingKey::from_bytes(&slot.writer_pub)
        .map_err(|_| Error::Sync("pairing: malformed slot writer key".into()))?;
    let sig = ratchet_crypto::Signature::try_from(slot.sig.as_slice())
        .map_err(|_| Error::Sync("pairing: malformed slot signature".into()))?;
    vk.verify(
        &pairbox_write_bytes(hash, slot_name, &slot.writer_pub, &slot.body),
        &sig,
    )
    .map_err(|_| Error::Sync("pairing: slot signature invalid — aborting".into()))
}

/// Burns B's side of a failed ceremony: deletes B's own join slot (the
/// only slot B may delete — writer-scoped). Best-effort: the TTL sweeps
/// the rest.
async fn burn_join_slot(
    client: &SyncClient,
    hash: &[u8; 32],
    b_identity: &IdentityKey,
) -> Result<()> {
    let b_pub = b_identity.verifying_key.to_bytes();
    let sig = b_identity
        .signing_key
        .sign(&pairbox_delete_bytes(hash, "join", &b_pub))
        .to_vec();
    client.pairbox_delete(hash, "join", &b_pub, &sig).await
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
    /// R6: the ceremony has two phases — `Pending` (join posted, awaiting
    /// A's reveal; holds the ephemeral private key) and `Ready` (reveal
    /// verified, shared secret + transcript computed). The split exists so
    /// a UI can show "waiting for the other device" between them instead
    /// of blocking inside one call.
    phase: JoinPhase,
    a_identity_pub: [u8; 32],
    /// The bucket's REAL founding device, carried from
    /// [`PairingInvite::founder_pub`] — this, not `a_identity_pub`, is what
    /// [`Vault::pair_finish`] pins as B's trust anchor. See
    /// [`PairingInvite::founder_pub`]'s docs for why.
    founder_pub: [u8; 32],
    /// R6 (spec §6.2): NO capability here — B never holds it in this
    /// state; it arrives only inside the post-SAS deposit plaintext, in
    /// [`Vault::pair_finish`].
    server_url: String,
    token: Zeroizing<[u8; 16]>,
    created_at: u64,
    /// R6: `commit_a` from code1 — the ZRTP commitment B verifies A's
    /// reveal against before any DH happens.
    commit_a: [u8; 32],
    /// R6: B's own join body (canonical bytes) — a transcript input,
    /// kept so the transcript is frozen exactly as B published it.
    bundle: Vec<u8>,
    /// Set once the deposit has been fetched (pair finish): after that,
    /// `pair_cancel_join` is a no-op (Thomas: an `onDisappear` after
    /// success must never burn anything).
    deposit_fetched: bool,
}

/// The two phases of B's pairing state (R6). `Pending` carries the X3DH
/// ephemeral private key (secret — zeroized); `Ready` carries the derived
/// shared secret and the frozen transcript digest (the body of B's signed
/// `match` confirmation, re-verified by A before the deposit).
enum JoinPhase {
    Pending {
        ephemeral_private: Zeroizing<[u8; 32]>,
    },
    Ready {
        shared_secret: Zeroizing<[u8; 32]>,
        transcript: [u8; 32],
    },
    /// R6 (Thomas's review): the ceremony was burned (a Don't match, a
    /// commitment mismatch, a cancel). Terminal — every later step
    /// refuses. The server side is tombstoned by the same action.
    Burned,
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
    /// The Ready-phase secrets (shared secret + transcript) — every
    /// post-reveal step needs both, and none may run before the reveal.
    fn ready_parts(&self) -> Result<(&Zeroizing<[u8; 32]>, &[u8; 32])> {
        match &self.phase {
            JoinPhase::Ready {
                shared_secret,
                transcript,
            } => Ok((shared_secret, transcript)),
            JoinPhase::Pending { .. } => Err(Error::Pairing(
                "the other device hasn't revealed yet — wait for the words first".into(),
            )),
            JoinPhase::Burned => Err(Error::PairingBurned),
        }
    }

    /// The word SAS device B displays (recomputed from this state's own
    /// fields — a pure function, same value [`Vault::pair_join`] returned).
    pub fn sas(&self) -> String {
        let (shared_secret, transcript) = match &self.phase {
            JoinPhase::Ready {
                shared_secret,
                transcript,
            } => (shared_secret, transcript),
            // R6: no reveal yet → no shared secret → no words. The FFI
            // polls [`Vault::pair_poll_reveal`] until it yields them.
            JoinPhase::Pending { .. } | JoinPhase::Burned => return String::new(),
        };
        let b_identity_pub = self.b_identity.verifying_key.to_bytes();
        pairing_sas_words_display(&pairing_sas_words(
            shared_secret,
            &self.a_identity_pub,
            &b_identity_pub,
            &self.founder_pub,
            &self.server_url,
            transcript,
        ))
    }

    fn to_persisted(&self) -> PairingJoinStatePersisted {
        let (ephemeral_private, shared_secret, transcript) = match &self.phase {
            JoinPhase::Pending { ephemeral_private } => (Some(**ephemeral_private), None, None),
            JoinPhase::Ready {
                shared_secret,
                transcript,
            } => (None, Some(**shared_secret), Some(*transcript)),
            JoinPhase::Burned => (None, None, None),
        };
        PairingJoinStatePersisted {
            v: PAIRING_CODE_VERSION_V2,
            b_identity_seed: self.b_identity.signing_key.to_bytes(),
            ephemeral_private,
            shared_secret,
            transcript,
            a_identity_pub: self.a_identity_pub,
            founder_pub: self.founder_pub,
            server_url: self.server_url.clone(),
            token: *self.token,
            created_at: self.created_at,
            commit_a: self.commit_a,
            bundle: self.bundle.clone(),
            burned: matches!(self.phase, JoinPhase::Burned),
            deposit_fetched: self.deposit_fetched,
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

/// In-memory-only serialization envelope for [`PairingJoinState`] — the
/// bytes sealed under the master password by
/// [`SealedPairingJoinState::seal`] and recovered by
/// [`SealedPairingJoinState::unseal`] — **never itself written to disk**.
/// See [`SealedPairingJoinState`] for what actually crosses the
/// filesystem (an opaque, password-protected AEAD ciphertext).
///
/// Holds SECRET material in cleartext (`b_identity_seed` — B's private
/// device signing key; `ephemeral_private`/`shared_secret` per phase;
/// `token`). Derives `Zeroize`/`ZeroizeOnDrop` so every copy (the value
/// serialized just before encryption, and the value deserialized just
/// after decryption) is scrubbed the moment it goes out of scope, on
/// every path including an early error return.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PairingJoinStatePersisted {
    /// Persisted-format version — R6's v2 drops `capability` (B no longer
    /// holds it pre-deposit) and adds the phase fields.
    v: u8,
    b_identity_seed: [u8; 32],
    /// Present in the `Pending` phase (awaiting A's reveal); gone once
    /// the shared secret is derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ephemeral_private: Option<[u8; 32]>,
    /// Present in the `Ready` phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_secret: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transcript: Option<[u8; 32]>,
    a_identity_pub: [u8; 32],
    founder_pub: [u8; 32],
    server_url: String,
    token: [u8; 16],
    created_at: u64,
    commit_a: [u8; 32],
    bundle: Vec<u8>,
    /// R6 review: a burned ceremony stays burned across the seal/unseal
    /// boundary (the sealed file survives `pair join` → `pair finish`).
    #[serde(default)]
    burned: bool,
    #[serde(default)]
    deposit_fetched: bool,
}

impl std::fmt::Debug for PairingJoinStatePersisted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingJoinStatePersisted")
            .field("b_identity_seed", &"<redacted>")
            .field("ephemeral_private", &"<redacted>")
            .field("shared_secret", &"<redacted>")
            .field("transcript", &"<32 bytes>")
            .field("a_identity_pub", &format_args!("<32 bytes>"))
            .field("founder_pub", &format_args!("<32 bytes>"))
            .field("server_url", &self.server_url)
            .field("token", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("commit_a", &format_args!("<32 bytes>"))
            .field("bundle", &format_args!("<{} bytes>", self.bundle.len()))
            .finish()
    }
}

impl PairingJoinStatePersisted {
    fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let persisted: Self = serde_json::from_slice(bytes)?;
        if persisted.v != PAIRING_CODE_VERSION_V2 {
            return Err(Error::Storage(
                "pending pairing state is from an incompatible app version — start the pairing again"
                    .into(),
            ));
        }
        // Phase consistency: Pending = ephemeral only; Ready =
        // shared+transcript; Burned = the flag and nothing else.
        match (
            &persisted.ephemeral_private,
            &persisted.shared_secret,
            &persisted.transcript,
            persisted.burned,
        ) {
            (Some(_), None, None, false) | (None, Some(_), Some(_), false) => {}
            (None, None, None, true) => {}
            _ => {
                return Err(Error::Storage(
                    "pending pairing state is inconsistent — start the pairing again".into(),
                ));
            }
        }
        Ok(persisted)
    }

    /// Reconstructs the exact [`PairingJoinState`] `pair join` produced.
    fn into_state(mut self) -> PairingJoinState {
        let signing_key = SigningKey::from_bytes(&self.b_identity_seed);
        let verifying_key = signing_key.verifying_key();
        // `std::mem::take` (not field moves): this type is ZeroizeOnDrop,
        // so partial moves are forbidden — take copies out, let Drop
        // scrub the left-behind defaults.
        let phase = match (
            self.ephemeral_private.take(),
            self.shared_secret.take(),
            self.transcript.take(),
            self.burned,
        ) {
            (Some(eph), None, None, false) => JoinPhase::Pending {
                ephemeral_private: Zeroizing::new(eph),
            },
            (None, Some(secret), Some(transcript), false) => JoinPhase::Ready {
                shared_secret: Zeroizing::new(secret),
                transcript,
            },
            (None, None, None, true) => JoinPhase::Burned,
            // unreachable: `from_bytes` rejects every other combination
            _ => unreachable!("persisted pairing state phase was validated at load"),
        };
        PairingJoinState {
            b_identity: IdentityKey {
                signing_key,
                verifying_key,
            },
            phase,
            a_identity_pub: self.a_identity_pub,
            founder_pub: self.founder_pub,
            server_url: self.server_url.clone(),
            token: Zeroizing::new(self.token),
            created_at: self.created_at,
            commit_a: self.commit_a,
            bundle: std::mem::take(&mut self.bundle),
            deposit_fetched: self.deposit_fetched,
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

// ---------------------------------------------------------------------------
// R6 ceremony primitives (spec §6.1–§6.3)
// ---------------------------------------------------------------------------

/// R6 (spec §6.5): the pairbox slot address — SHA-256 of the pairing
/// token. The raw token never crosses the wire; the server stores and
/// routes by this hash only.
pub fn pairbox_slot_hash(token: &[u8; 16]) -> [u8; 32] {
    use sha2::Digest;
    let mut out = [0u8; 32];
    out.copy_from_slice(&sha2::Sha256::digest(token));
    out
}

/// R6 (spec §6.1 + Thomas's session-binding point): the ZRTP-ordered
/// commitment published in code1 —
/// `SHA-256("rvault-pairing-commit-v1" ‖ lp(bundle_canonical) ‖ lp(r_A) ‖
/// lp(token))`. Binding the token (the ceremony's session id) stops a
/// reveal from an earlier ceremony being replayed into this one.
fn pairing_commitment(bundle_canonical: &[u8], r_a: &[u8; 16], token: &[u8; 16]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(PAIR_COMMIT_PREFIX);
    for part in [bundle_canonical, r_a, token] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// R6 (spec §6.3 + Thomas's point 4): the transcript digest — the record
/// of exactly what both sides committed to: the code VERSION BYTE,
/// `commit_A`, `r_A`, A's revealed canonical bundle bytes, A's identity
/// key, all three of B's join values, and the token. Everything
/// length-prefixed, fixed order. This digest is the SAS's transcript input
/// AND the body of B's signed `match` confirmation, so it must stand on
/// its own.
fn pairing_transcript_digest(
    commit_a: &[u8; 32],
    r_a: &[u8; 16],
    bundle_canonical: &[u8],
    a_identity_pub: &[u8; 32],
    join: &PairingJoin,
    token: &[u8; 16],
) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(PAIR_TRANSCRIPT_PREFIX);
    h.update([PAIRING_CODE_VERSION_V2]);
    for part in [
        commit_a.as_slice(),
        r_a,
        bundle_canonical,
        a_identity_pub,
        &join.b_identity_pub,
        &join.b_identity_x25519_pub,
        &join.b_ephemeral_pub,
        token,
    ] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// R6 (spec §6.3): the word-based SAS — 4 words from the EFF short
/// wordlist (~41 bits), same rejection-sampling construction as v1's
/// digits widened to the wordlist modulus, over
/// `HKDF(shared_secret, "rvault-pairing-sas-v2" ‖ a_id ‖ b_id ‖
/// founder_pub ‖ lp(server_url) ‖ transcript_digest ‖ counter_le)`.
/// Binding `founder_pub` and `server_url` closes the gap where
/// substituting either left the displayed code untouched; the transcript
/// digest binds both sides' full public material. NO capability in the
/// input (§6.2: B cannot compute a SAS over a value it has not received —
/// the capability's integrity ride is the deposit AEAD).
pub fn pairing_sas_words(
    shared_secret: &[u8; 32],
    a_id_pub: &[u8; 32],
    b_id_pub: &[u8; 32],
    founder_pub: &[u8; 32],
    server_url: &str,
    transcript_digest: &[u8; 32],
) -> [String; 4] {
    let mut words: Vec<String> = Vec::with_capacity(4);
    let mut counter: u32 = 0;
    while words.len() < 4 {
        let mut info = Vec::with_capacity(
            SAS_INFO_PREFIX_V2.len() + 32 + 32 + 32 + 8 + server_url.len() + 32 + 4,
        );
        info.extend_from_slice(SAS_INFO_PREFIX_V2);
        info.extend_from_slice(a_id_pub);
        info.extend_from_slice(b_id_pub);
        info.extend_from_slice(founder_pub);
        info.extend_from_slice(&(server_url.len() as u64).to_le_bytes());
        info.extend_from_slice(server_url.as_bytes());
        info.extend_from_slice(transcript_digest);
        info.extend_from_slice(&counter.to_le_bytes());
        let out = ratchet_crypto::hkdf_derive(&[], shared_secret, &info, 2);
        let n =
            u16::from_be_bytes(out.try_into().expect("hkdf_derive(len=2) returns 2 bytes")) as u32;
        if n < SAS_WORD_REJECTION_CEILING {
            words.push(
                crate::wordlist::EFF_SHORT_WORDS[(n % SAS_WORD_MODULUS) as usize].to_string(),
            );
        }
        counter += 1;
    }
    [
        words[0].clone(),
        words[1].clone(),
        words[2].clone(),
        words[3].clone(),
    ]
}

/// The display form of a word SAS: the four words space-joined (the CLI
/// prints this; the FFI returns it as one string).
pub fn pairing_sas_words_display(words: &[String; 4]) -> String {
    words.join(" ")
}

/// Domain-separated AAD binding the vault-key transfer ciphertext to this
/// specific pairing ceremony: the bucket capability (so a payload can never
/// be replayed into a different bucket's pairing), B's identity pubkey
/// (redundant with the server's own per-recipient scoping of `/pair`, but
/// belt-and-braces — the AAD check is enforced by the AEAD tag itself, not
/// by trusting the server to route correctly), and the one-time pairing
/// token (so a payload can never be reinterpreted under a different
/// ceremony's token even if capability and recipient happened to collide).
/// R6 (spec §6.2): the v2 deposit AAD — B does NOT hold the capability at
/// decrypt time (it arrives inside this payload), so the capability term
/// of v1's AAD is replaced by the transcript digest, the ceremony's full
/// identity (both bundles, both identity keys, commit_A, r_A, the version
/// byte, the token). A payload can never be (mis)decrypted into a ceremony
/// other than the one whose words were compared; the capability's
/// integrity ride is the AEAD tag over the plaintext carrying it.
fn pairing_vaultkey_aad_v2(
    b_identity_pub: &[u8; 32],
    token: &[u8; 16],
    transcript: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAIR_VAULTKEY_AAD_PREFIX_V2.len() + 32 + 16 + 32);
    out.extend_from_slice(PAIR_VAULTKEY_AAD_PREFIX_V2);
    out.extend_from_slice(b_identity_pub);
    out.extend_from_slice(token);
    out.extend_from_slice(transcript);
    out
}

/// The v2 deposit plaintext (bincode): the vault-key bundle AND the
/// capability (R6 — the capability leaves code1 and moves here, behind
/// the SAS check).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PairingDeposit {
    paired: PairedKey,
    capability: String,
}

/// The pairbox `deposit` slot's body.
#[derive(Serialize, Deserialize)]
struct DepositBody {
    nonce: String,
    ct: String,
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

        // R6 (Thomas's review): fail NOW, not at approve, when this
        // device could never authorize the join (post-genesis = admin-only).
        self.epoch_require_admin_for_pairing()?;

        let a_identity = self.device_identity()?;
        let a_identity_pub = a_identity.verifying_key.to_bytes();
        let responder = X3DHResponder::from_identity(a_identity);
        let bundle = responder.get_public_bundle();

        let mut token = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut token);
        // R6 (spec §6.1): the commitment randomness — code1 carries only
        // commit_A; the bundle and r_A are revealed through the pairbox
        // after B's join commits B's public values.
        let mut r_a = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut r_a);
        let created_at = now_unix_secs();
        let commit_a = pairing_commitment(&bundle.canonical_bytes(), &r_a, &token);

        let invite = PairingInvite {
            server_url: server_url.clone(),
            a_identity_pub,
            founder_pub,
            token,
            commit_a,
            created_at,
        };
        let state = PairingInviteState {
            responder,
            a_identity_pub,
            capability: Zeroizing::new(capability),
            token: Zeroizing::new(token),
            created_at,
            r_a: Zeroizing::new(r_a),
            bundle,
            server_url,
            first_join_body: None,
            burned: false,
            completed: false,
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
        persisted.into_state(self.device_identity()?)
    }

    /// R6: **B's first step** — builds B's bundle, writes the signed `join`
    /// slot to the pairbox, and returns the state in its `Pending` phase
    /// (no shared secret yet). The UI shows "waiting for the other device"
    /// from here; [`Vault::pair_poll_reveal`] completes the ceremony.
    pub fn pair_join_begin(code: &str) -> Result<PairingJoinState> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        rt.block_on(Self::pair_join_begin_async(code))
    }

    /// R6: **B's poll for A's reveal.** Returns `Ok(None)` while the reveal
    /// hasn't arrived; on arrival verifies the ZRTP commitment and
    /// completes X3DH, transitioning `state` to `Ready` and returning the
    /// four SAS words. A commitment mismatch aborts the ceremony **and
    /// burns B's join slot** (spec §6.1 — no retry).
    pub fn pair_poll_reveal(state: &mut PairingJoinState) -> Result<Option<String>> {
        if let JoinPhase::Ready { .. } = state.phase {
            return Ok(Some(state.sas()));
        }
        if state.created_at + PAIRING_TTL_SECS <= now_unix_secs() {
            return Err(Error::Pairing(
                "pairing code expired before the other device answered — start again".into(),
            ));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        rt.block_on(Self::pair_poll_reveal_async(state))
    }

    /// R6: **B's complete blocking join** (CLI and tests): begin, then poll
    /// until the reveal lands. Returns the Ready state and the SAS words.
    pub fn pair_join(code: &str) -> Result<(PairingJoinState, String)> {
        let mut state = Self::pair_join_begin(code)?;
        loop {
            if let Some(words) = Self::pair_poll_reveal(&mut state)? {
                return Ok((state, words));
            }
            // R6 (Thomas/Victoria's review): the blocking call is
            // TTL-capped — it cannot be interrupted from Swift, so it must
            // end on its own when the ceremony expires.
            if check_pairing_not_expired(state.created_at, now_unix_secs()).is_err() {
                return Err(Error::PairingWaiting);
            }
            std::thread::sleep(PAIRBOX_POLL_INTERVAL);
        }
    }

    async fn pair_join_begin_async(code: &str) -> Result<PairingJoinState> {
        let invite = PairingInvite::decode(code)?; // v2-only; v1 codes refused here
        check_pairing_not_expired(invite.created_at, now_unix_secs())?;
        let commit_a = invite.commit_a;

        // Fresh identity for this pairing; B keeps the seed to construct
        // its final device identity at pair finish.
        let b_identity = IdentityKey::generate();
        let b_pub = b_identity.verifying_key.to_bytes();
        let b_ik_x25519_pub =
            ratchet_crypto::x3dh::identity_x25519_public_for_identity(&b_identity);
        let ephemeral_key = EphemeralKey::generate();
        let join = PairingJoin {
            b_identity_pub: b_pub,
            b_identity_x25519_pub: b_ik_x25519_pub,
            b_ephemeral_pub: ephemeral_key.public_key.to_bytes(),
            token: invite.token,
        };
        // B's join body: its public X3DH values as canonical bytes, frozen
        // in the pairbox BEFORE A's reveal is fetched (ZRTP order).
        let body = join.canonical_bytes();

        let h = pairbox_slot_hash(&invite.token);
        let client = SyncClient::new(invite.server_url.clone());
        let join_sig = b_identity.sign(&pairbox_write_bytes(&h, "join", &b_pub, &body));
        client
            .pairbox_put(&h, "join", &b_pub, &body, &join_sig, None)
            .await?;

        let ephemeral_private: [u8; 32] = ephemeral_key.private_key.to_bytes();
        Ok(PairingJoinState {
            b_identity,
            phase: JoinPhase::Pending {
                ephemeral_private: Zeroizing::new(ephemeral_private),
            },
            a_identity_pub: invite.a_identity_pub,
            founder_pub: invite.founder_pub,
            server_url: invite.server_url,
            token: Zeroizing::new(invite.token),
            created_at: invite.created_at,
            commit_a,
            bundle: body,
            deposit_fetched: false,
        })
    }

    async fn pair_poll_reveal_async(state: &mut PairingJoinState) -> Result<Option<String>> {
        let ephemeral_private = match &state.phase {
            JoinPhase::Pending { ephemeral_private } => **ephemeral_private,
            JoinPhase::Ready { .. } => return Ok(Some(state.sas())),
            JoinPhase::Burned => return Err(Error::PairingBurned),
        };
        let h = pairbox_slot_hash(&state.token);
        let client = SyncClient::new(state.server_url.clone());
        let Some(slot) = client.pairbox_get(&h, "reveal", None).await? else {
            return Ok(None);
        };
        // Parse + verify (ZRTP order, spec §6.1): the slot writer must be
        // A, the slot signature must be A's over the whole body, and the
        // revealed (bundle, r_A) must open code1's commitment — all BEFORE
        // any DH happens. EVERY failure here burns the ceremony (Thomas,
        // review): the burn is best-effort (the TTL sweeps what a
        // failed delete leaves) and the REAL error is always the one
        // returned.
        macro_rules! burn_and_fail {
            ($e:expr) => {{
                let _ = burn_join_slot(&client, &h, &state.b_identity).await;
                state.phase = JoinPhase::Burned;
                return Err($e);
            }};
        }
        if slot.writer_pub != state.a_identity_pub {
            burn_and_fail!(Error::Pairing(
                "reveal slot writer is not the inviter — aborting this pairing".into(),
            ));
        }
        if let Err(e) = verify_slot_sig(&slot, &h, "reveal") {
            burn_and_fail!(e);
        }
        let reveal: RevealBody = match serde_json::from_slice(&slot.body) {
            Ok(r) => r,
            Err(_) => burn_and_fail!(Error::Pairing(
                "malformed reveal in the pairing mailbox".into(),
            )),
        };
        let bundle: X3DHPublicBundle = match serde_json::from_str(&reveal.bundle_json) {
            Ok(b) => b,
            Err(_) => burn_and_fail!(Error::Pairing(
                "malformed responder bundle in the reveal".into(),
            )),
        };
        let bundle_canonical = bundle.canonical_bytes();
        let expected = pairing_commitment(&bundle_canonical, &reveal.r_a, &state.token);
        if !bool::from(expected.ct_eq(&state.commit_a)) {
            burn_and_fail!(Error::Pairing(
                "pairing commitment mismatch — the codes on the two devices disagree; \
                 this pairing is aborted and the code is burned. Start over."
                    .into(),
            ));
        }
        // Commitment verified — now derive. Rebuild the initiator from B's
        // identity + the carried ephemeral private key. The byte copy is
        // Zeroizing-wrapped so the secret doesn't linger past the agree.
        let secret_copy = Zeroizing::new(ephemeral_private);
        let secret = X25519StaticSecret::from(*secret_copy);
        let b_ephemeral_pub = X25519PublicKey::from(&secret).to_bytes();
        let ephemeral_key = EphemeralKey {
            private_key: secret,
            public_key: X25519PublicKey::from(b_ephemeral_pub),
        };
        let initiator = X3DHInitiator {
            identity_key: state.b_identity.clone(),
            ephemeral_key,
        };
        let (shared_secret, _material) = initiator
            .agree(&bundle)
            .map_err(|e| Error::Pairing(format!("X3DH agreement failed: {e}")))?;
        let b_pub = state.b_identity.verifying_key.to_bytes();
        let join_view = PairingJoin {
            b_identity_pub: b_pub,
            b_identity_x25519_pub: ratchet_crypto::x3dh::identity_x25519_public_for_identity(
                &state.b_identity,
            ),
            b_ephemeral_pub,
            token: *state.token,
        };
        let transcript = pairing_transcript_digest(
            &state.commit_a,
            &reveal.r_a,
            &bundle_canonical,
            &state.a_identity_pub,
            &join_view,
            &state.token,
        );
        state.phase = JoinPhase::Ready {
            shared_secret: Zeroizing::new(shared_secret),
            transcript,
        };
        Ok(Some(state.sas()))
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
    /// R6 (spec §6.1/§6.5): device A polls the pairbox `join` slot ONCE.
    /// Returns `Ok(None)` while B hasn't posted yet (the caller polls on a
    /// UI timer). When the join is present: its signature is verified, A
    /// publishes its `reveal` slot (bundle + r_A — the ZRTP-ordered reveal
    /// that B is waiting on; idempotent-safe, so a repeated poll before
    /// the write lands is harmless), runs the responder side, and returns
    /// `(join, words)` — the join for [`Vault::pair_approve`] and the
    /// four-word SAS for the user to compare.
    pub fn pair_poll_join(
        &self,
        state: &mut PairingInviteState,
    ) -> Result<Option<(PairingJoin, String)>> {
        self.require_control_ok()?;
        check_pairing_not_expired(state.created_at, now_unix_secs())?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        rt.block_on(self.pair_poll_join_async(state))
    }

    async fn pair_poll_join_async(
        &self,
        state: &mut PairingInviteState,
    ) -> Result<Option<(PairingJoin, String)>> {
        if state.burned {
            return Err(Error::PairingBurned);
        }
        let client = SyncClient::new(state.server_url.as_str());
        let hash = pairbox_slot_hash(&state.token);
        let Some(slot) = client.pairbox_get(&hash, "join", None).await? else {
            return Ok(None);
        };
        // R6 (Thomas's review): A accepts only the FIRST join it ever
        // saw. A second, different body under the same code means a race
        // (an attacker who saw code1) — burn: deleting A's reveal
        // tombstones the hash server-side, and this state is terminal.
        // Every bad-join abort burns the same way.
        macro_rules! a_burn_and_fail {
            ($e:expr) => {{
                let a_identity = self.device_identity()?;
                let sig = a_identity
                    .signing_key
                    .sign(&pairbox_delete_bytes(
                        &hash,
                        "reveal",
                        &state.a_identity_pub,
                    ))
                    .to_vec();
                let _ = client
                    .pairbox_delete(&hash, "reveal", &state.a_identity_pub, &sig)
                    .await;
                state.burned = true;
                return Err($e);
            }};
        }
        match &state.first_join_body {
            None => state.first_join_body = Some(slot.body.clone()),
            Some(prev) if *prev != slot.body => {
                a_burn_and_fail!(Error::Pairing(
                    "a second, different join arrived for this code — the ceremony is burned"
                        .into(),
                ));
            }
            Some(_) => {}
        }
        if let Err(e) = verify_slot_sig(&slot, &hash, "join") {
            a_burn_and_fail!(e);
        }
        let mut join = match PairingJoin::from_canonical_bytes(&slot.body) {
            Ok(j) => j,
            Err(e) => a_burn_and_fail!(e),
        };
        if slot.writer_pub != join.b_identity_pub {
            a_burn_and_fail!(Error::Pairing(
                "join slot writer is not the join's device — the ceremony is burned".into(),
            ));
        }
        join.token = *state.token;

        // The ZRTP-ordered reveal (spec §6.1 step 3): A publishes its
        // bundle + r_A only now that B's public values are committed in
        // the join slot. Idempotent (identical rewrite → 200).
        let a_identity = self.device_identity()?;
        let reveal_body = serde_json::to_vec(&RevealBody {
            bundle_json: serde_json::to_string(&state.bundle)
                .expect("X3DHPublicBundle serialization is infallible"),
            r_a: *state.r_a,
        })?;
        let reveal_sig = a_identity
            .sign(&pairbox_write_bytes(
                &hash,
                "reveal",
                &state.a_identity_pub,
                &reveal_body,
            ))
            .to_vec();
        client
            .pairbox_put(
                &hash,
                "reveal",
                &state.a_identity_pub,
                &reveal_body,
                &reveal_sig,
                None,
            )
            .await?;

        let shared = Zeroizing::new(state.responder.agree(
            &join.b_identity_x25519_pub,
            &join.b_ephemeral_pub,
            false,
            &join.b_identity_pub,
        )?);
        let transcript = pairing_transcript_digest(
            &pairing_commitment(&state.bundle.canonical_bytes(), &state.r_a, &state.token),
            &state.r_a,
            &state.bundle.canonical_bytes(),
            &state.a_identity_pub,
            &join,
            &state.token,
        );
        let words = pairing_sas_words(
            &shared,
            &state.a_identity_pub,
            &join.b_identity_pub,
            &self
                .sync_founder_pub()?
                .ok_or_else(|| Error::Sync("vault has a bucket but no pinned founder".into()))?,
            &state.server_url,
            &transcript,
        );
        Ok(Some((join, pairing_sas_words_display(&words))))
    }

    /// R6: device B's Match tap — signs and posts the `match` slot (body:
    /// the transcript digest). A refuses to deposit until this verifies
    /// (spec §6.2: the capability moves only after BOTH sides confirmed).
    pub fn pair_confirm_match(state: &PairingJoinState) -> Result<()> {
        let transcript = match &state.phase {
            JoinPhase::Ready { transcript, .. } => *transcript,
            JoinPhase::Pending { .. } => {
                return Err(Error::Pairing(
                    "the other device hasn't revealed yet — wait for the words first".into(),
                ));
            }
            JoinPhase::Burned => return Err(Error::PairingBurned),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        rt.block_on(async {
            let client = SyncClient::new(state.server_url.as_str());
            let hash = pairbox_slot_hash(&state.token);
            let b_pub = state.b_identity.verifying_key.to_bytes();
            let sig = state
                .b_identity
                .signing_key
                .sign(&pairbox_write_bytes(&hash, "match", &b_pub, &transcript))
                .to_vec();
            client
                .pairbox_put(&hash, "match", &b_pub, &transcript, &sig, None)
                .await?;
            Ok(())
        })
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
    pub fn pair_approve(&self, state: &mut PairingInviteState, join: &PairingJoin) -> Result<()> {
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
        state: &mut PairingInviteState,
        join: &PairingJoin,
        server_url: &str,
    ) -> Result<()> {
        if state.burned {
            return Err(Error::PairingBurned);
        }
        let shared = Zeroizing::new(state.responder.agree(
            &join.b_identity_x25519_pub,
            &join.b_ephemeral_pub,
            false,
            &join.b_identity_pub,
        )?);

        let cap = state.capability.as_str();
        let client = SyncClient::new(server_url);
        let hash = pairbox_slot_hash(&state.token);
        let a_identity = self.device_identity()?;

        // (0) R6 (spec §6.2, Thomas's point 6): the deposit waits for BOTH
        // confirmations — the user tapped Match on THIS device (that's why
        // pair_approve is running at all) AND B's signed `match` slot must
        // carry THIS ceremony's transcript digest. A missing/invalid match
        // is a distinctive "waiting" error; the caller (UI/CLI) re-polls
        // until B taps Match or the TTL expires. A WRONG digest is an
        // abort: the ceremonies have crossed — burn the code (delete our
        // reveal slot; the one-write rule blocks reuse within the TTL).
        let transcript = pairing_transcript_digest(
            &pairing_commitment(&state.bundle.canonical_bytes(), &state.r_a, &state.token),
            &state.r_a,
            &state.bundle.canonical_bytes(),
            &state.a_identity_pub,
            join,
            &state.token,
        );
        match client.pairbox_get(&hash, "match", None).await? {
            None => {
                return Err(Error::PairingWaiting);
            }
            Some(m) => {
                if m.writer_pub != join.b_identity_pub {
                    return Err(Error::Sync(
                        "pairing: match slot signed by the wrong device — aborting".into(),
                    ));
                }
                verify_slot_sig(&m, &hash, "match")?;
                if m.body != transcript {
                    let reveal_sig = a_identity
                        .sign(&pairbox_delete_bytes(
                            &hash,
                            "reveal",
                            &state.a_identity_pub,
                        ))
                        .to_vec();
                    let _ = client
                        .pairbox_delete(&hash, "reveal", &state.a_identity_pub, &reveal_sig)
                        .await;
                    state.burned = true;
                    return Err(Error::Pairing(
                        "the other device confirmed a DIFFERENT ceremony — the channel may be                          intercepted; start a new invite"
                            .into(),
                    ));
                }
            }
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
        // R6 (spec §6.2): the capability travels ONLY here — inside the
        // post-SAS deposit plaintext, never in any code.
        let deposit = PairingDeposit {
            paired,
            capability: cap.to_string(),
        };
        let plaintext = Zeroizing::new(
            bincode::serialize(&deposit)
                .map_err(|e| Error::Crypto(format!("pairing: encode deposit: {e}")))?,
        );
        let aad = pairing_vaultkey_aad_v2(&join.b_identity_pub, &state.token, &transcript);
        let nonce = generate_nonce();
        let ct = Cipher::new(&shared).encrypt(&nonce, &aad, &plaintext)?;
        let body = serde_json::to_vec(&DepositBody {
            nonce: hex::encode(nonce),
            ct: hex::encode(&ct),
        })?;
        let sig = a_identity
            .sign(&pairbox_write_bytes(
                &hash,
                "deposit",
                &state.a_identity_pub,
                &body,
            ))
            .to_vec();
        client
            .pairbox_put(
                &hash,
                "deposit",
                &state.a_identity_pub,
                &body,
                &sig,
                Some(cap),
            )
            .await
            .map_err(|e| match e {
                Error::PairingConflict => Error::Pairing(
                    "a conflicting deposit is already posted for this code — aborting".into(),
                ),
                other => other,
            })?;

        // (2) Authorize B — AFTER the deposit (Thomas's review): an
        // authorize failure must not leave a "partially paired" device
        // that is authorized but has no key. On failure we delete the
        // deposit we just posted (best effort; the delete tombstones the
        // ceremony hash) and fail the whole ceremony.
        let authorize_res: Result<()> = async {
            // (1) Authorize B. R6 epoch-native: post-genesis the device-chain
            // op is refused (409 epoch_required), so A signs an add-device
            // EPOCH instead — admin-only (that's R1 working as intended);
            // pre-genesis the plain device-chain op (unchanged).
            if self.epoch_effective_trusted()?.is_some() {
                let epoch = self
                    .epoch_build_add(&join.b_identity_pub, "Paired device")
                    .map_err(|e| match e {
                        Error::NotAdmin(_) => Error::NotAdmin("pair new devices".to_string()),
                        other => other,
                    })?;
                self.pin_pending_epoch(&epoch)?;
                // The async variant: this runs inside pair_approve_async's
                // runtime, and the sync flush would try to build a nested one.
                self.flush_pending_epoch_upload_async(server_url).await?;
            } else {
                // Signed by A, with a strict-successor op_counter (same
                // anti-replay freshness rule as every other device mutation —
                // see `crate::sync::next_device_op_counter`'s docs).
                let devices = client.list_devices(cap).await?;
                let op_counter = next_device_op_counter(&devices);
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
            }
            Ok(())
        }
        .await;
        if let Err(e) = authorize_res {
            let del_sig = a_identity
                .sign(&pairbox_delete_bytes(
                    &hash,
                    "deposit",
                    &state.a_identity_pub,
                ))
                .to_vec();
            let _ = client
                .pairbox_delete(&hash, "deposit", &state.a_identity_pub, &del_sig)
                .await;
            return Err(match e {
                Error::NotAdmin(_) => Error::NotAdmin("pair new devices".to_string()),
                other => Error::Pairing(format!(
                    "pairing incomplete — the new device was NOT authorized; start a new                      invite ({other})"
                )),
            });
        }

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
        state.completed = true;
        Ok(())
    }

    /// Device A cancels the ceremony — the user tapped Don't match, closed
    /// the sheet, or the app backgrounded mid-ceremony (Victoria/Thomas,
    /// review). The ceremony is BURNED, not just closed: deleting A's
    /// slots (reveal, deposit — whichever exist) tombstones the ceremony
    /// hash server-side, so no slot under it accepts a write again until
    /// the TTL sweeps it. Best effort: a failed delete still leaves the
    /// TTL. Idempotent; a no-op once the deposit was committed (a
    /// successful approve) — nothing may be undone from there.
    pub fn pair_cancel_invite(&self, state: &mut PairingInviteState) -> Result<()> {
        if state.completed {
            return Ok(());
        }
        if state.burned {
            return Ok(());
        }
        state.burned = true;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        let server_url = state.server_url.clone();
        let token = *state.token;
        let a_pub = state.a_identity_pub;
        rt.block_on(async {
            let client = SyncClient::new(server_url);
            let hash = pairbox_slot_hash(&token);
            let a_identity = self.device_identity()?;
            for slot in ["reveal", "deposit"] {
                let sig = a_identity
                    .sign(&pairbox_delete_bytes(&hash, slot, &a_pub))
                    .to_vec();
                // Best effort by design: an error here must never mask the
                // fact that the local state is already burned.
                let _ = client.pairbox_delete(&hash, slot, &a_pub, &sig).await;
            }
            Ok(())
        })
    }

    /// Device B cancels the ceremony — Don't match, a closed sheet, or the
    /// app backgrounded mid-ceremony. Same burn semantics as
    /// [`Vault::pair_cancel_invite`]: deleting B's slots (join, match)
    /// tombstones the hash server-side. Best effort and idempotent; a
    /// no-op once the deposit has been fetched.
    pub fn pair_cancel_join(state: &mut PairingJoinState) -> Result<()> {
        if state.deposit_fetched {
            return Ok(());
        }
        if matches!(state.phase, JoinPhase::Burned) {
            return Ok(());
        }
        state.phase = JoinPhase::Burned;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        let server_url = state.server_url.clone();
        let token = *state.token;
        rt.block_on(async {
            let client = SyncClient::new(server_url);
            let hash = pairbox_slot_hash(&token);
            let b_pub = state.b_identity.verifying_key.to_bytes();
            for slot in ["join", "match"] {
                let sig = state
                    .b_identity
                    .sign(&pairbox_delete_bytes(&hash, slot, &b_pub))
                    .to_vec();
                let _ = client.pairbox_delete(&hash, slot, &b_pub, &sig).await;
            }
            Ok(())
        })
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
        state: &mut PairingJoinState,
    ) -> Result<(Vault, Result<usize>)> {
        check_pairing_not_expired(state.created_at, now_unix_secs())?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start pairing runtime: {e}")))?;
        let (nonce, deposit_ct) = rt.block_on(Self::fetch_pairing_deposit(state))?;
        // The deposit is fetched — from here a "cancel" is meaningless,
        // so `pair_cancel_join` becomes a no-op (Thomas: an `onDisappear`
        // after success must never burn anything).
        state.deposit_fetched = true;
        // Drop the runtime before this thread later builds another one via
        // `Vault::sync` below — `Runtime::block_on` panics if called while
        // already inside another runtime's context, even a different
        // instance, so the fetch's runtime must be fully torn down first.
        drop(rt);

        let self_pub = state.b_identity.verifying_key.to_bytes();

        // R6 (spec §6.2): the AAD binds B's identity, the token, and the
        // transcript digest — the ceremony's full identity. B deliberately
        // does NOT need the capability to decrypt: it arrives inside.
        let (shared_secret, transcript) = state.ready_parts()?;
        // Zeroizing-wrapped copy: `init_alice`/`init_bob` take the array
        // by value, so a plain copy would linger on the stack past use.
        let shared_secret_copy = Zeroizing::new(**shared_secret);
        let transcript_copy: [u8; 32] = *transcript;
        let aad = pairing_vaultkey_aad_v2(&self_pub, &state.token, &transcript_copy);
        let deposit_plaintext = Zeroizing::new(
            Cipher::new(shared_secret)
                .decrypt(&nonce, &aad, &deposit_ct)
                .map_err(|_| {
                    Error::Crypto(
                        "pairing: failed to decrypt vault key (wrong shared secret — \
                         did the words actually match?)"
                            .into(),
                    )
                })?,
        );
        // The decrypted plaintext is a bincode `PairedKey` (vault key + its
        // rotation identity), not a bare `[u8; 32]`. A deserialize failure means
        // a corrupt or version-incompatible pairing payload. `paired` zeroizes
        // on drop (ZeroizeOnDrop); after building the `VaultKey` we also scrub
        // its `vault_key` field explicitly so the raw bytes don't linger.
        // R6 (spec §6.2): the plaintext is a bincode `PairingDeposit` —
        // the `PairedKey` (vault key + rotation identity) AND the bucket
        // capability, which B learns ONLY here, behind the SAS check.
        // (PairedKey is deliberately not Clone — secret material — so
        // destructure in place and zeroize the whole struct after.)
        let mut deposit: PairingDeposit = bincode::deserialize(&deposit_plaintext)
            .map_err(|_| Error::Crypto("pairing: corrupt or incompatible deposit".into()))?;
        let capability = Zeroizing::new(std::mem::take(&mut deposit.capability));
        let vk = VaultKey::from_bytes(deposit.paired.vault_key);
        let key_id = deposit.paired.key_id;
        let counter = deposit.paired.counter;
        deposit.zeroize();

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
        // `state.b_identity` is CLONED for the create — the state itself
        // stays alive so a WAITING retry (the FFI/UI re-calling
        // `pair_finish`) still has the identity. Passing `&state.capability`
        // (a `Zeroizing<String>`) directly avoids making an extra,
        // non-zeroizing `String` copy of a bearer credential purely to
        // satisfy the `&str` parameter.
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
            state.b_identity.clone(),
            founder,
            &capability,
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
            RatchetRole::Alice => DoubleRatchet::init_alice(*shared_secret_copy, [0u8; 32]),
            RatchetRole::Bob => DoubleRatchet::init_bob(*shared_secret_copy),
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

    /// R6: fetch the deposit from the pairbox (signed fetch — proof B
    /// holds the join writer's key), waiting until A's approve lands it.
    /// Also cleans up B's own slots (join, match) once the deposit is in
    /// hand — writer-scoped deletes; the TTL sweeps A's.
    async fn fetch_pairing_deposit(state: &PairingJoinState) -> Result<([u8; 12], Vec<u8>)> {
        let client = SyncClient::new(state.server_url.as_str());
        let hash = pairbox_slot_hash(&state.token);
        let self_pub = state.b_identity.verifying_key.to_bytes();
        let fetch_sig = state
            .b_identity
            .signing_key
            .sign(&pairbox_fetch_bytes(&hash, &self_pub))
            .to_vec();
        // The TTL check happens in the caller (); the fetch
        // itself makes exactly one attempt and returns WAITING when the
        // deposit is not there yet.
        let Some(slot) = client
            .pairbox_get(&hash, "deposit", Some((&self_pub, &fetch_sig)))
            .await?
        else {
            // R6 (Thomas/Victoria's review): a missing deposit is not
            // fatal — A may simply not have approved yet. Typed WAITING;
            // the caller re-polls (in the FFI the UI re-calls finish).
            return Err(Error::PairingWaiting);
        };
        if slot.writer_pub != state.a_identity_pub {
            return Err(Error::Sync(
                "pairing: deposit signed by the wrong device — aborting".into(),
            ));
        }
        verify_slot_sig(&slot, &hash, "deposit")?;
        let body: DepositBody = serde_json::from_slice(&slot.body)
            .map_err(|_| Error::Sync("pairing: malformed deposit body".into()))?;
        let nonce_vec = hex::decode(&body.nonce)
            .map_err(|_| Error::Sync("pairing: malformed deposit nonce".into()))?;
        let nonce: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| Error::Sync("pairing: malformed deposit nonce".into()))?;
        let ct = hex::decode(&body.ct)
            .map_err(|_| Error::Sync("pairing: malformed deposit ciphertext".into()))?;

        // Best-effort cleanup of B's own slots (writer-scoped).
        for slot_name in ["join", "match"] {
            let del_sig = state
                .b_identity
                .signing_key
                .sign(&pairbox_delete_bytes(&hash, slot_name, &self_pub))
                .to_vec();
            let _ = client
                .pairbox_delete(&hash, slot_name, &self_pub, &del_sig)
                .await;
        }
        Ok((nonce, ct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Login;
    use rvault_server::{app as server_app, BlobStore, SqliteStore};
    use std::sync::Arc;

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
            conflict_of: None,
            conflicted_at: None,
        }
    }

    /// A synced vault A holding one login, ready to invite (R6: a prior
    /// sync is required so the founder pin exists).
    fn synced_vault_a(dir: &tempfile::TempDir, server_url: &str) -> (Vault, String) {
        let path_a = dir.path().join("a.db");
        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        let item_id = a.add_login(sample_login("GitHub", "hunter2")).unwrap();
        a.sync(server_url).unwrap();
        (a, item_id)
    }

    /// Polls A's pairbox for B's join, publishing the reveal on arrival.
    fn a_poll_until_join(a: &Vault, state: &mut PairingInviteState) -> (PairingJoin, String) {
        for _ in 0..200 {
            if let Some((join, words)) = a.pair_poll_join(&mut *state).unwrap() {
                return (join, words);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("B's join never arrived in the pairbox");
    }

    /// A's approve with the match-slot wait: `Error::PairingWaiting` is
    /// transient — poll until B's signed match lands (or a real error).
    fn a_approve_when_ready(a: &Vault, state: &mut PairingInviteState, join: &PairingJoin) {
        for _ in 0..200 {
            match a.pair_approve(&mut *state, join) {
                Ok(()) => return,
                Err(Error::PairingWaiting) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => panic!("pair_approve failed: {e}"),
            }
        }
        panic!("B's match confirmation never arrived");
    }

    /// The full v2 ceremony: B's half runs on a worker thread (join blocks
    /// polling for the reveal); the main thread drives A. Returns B's
    /// finished vault, the bootstrap pull count, and the SAS words.
    fn run_ceremony(a: &mut Vault, path_b: &std::path::Path) -> (Vault, usize, String) {
        let (invite, mut invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let b_thread = std::thread::spawn(move || {
            let (join_state, words_b) = Vault::pair_join(&code).unwrap();
            Vault::pair_confirm_match(&join_state).unwrap();
            (words_b, join_state)
        });
        let (join, words_a) = a_poll_until_join(a, &mut invite_state);
        let (words_b, mut join_state) = b_thread.join().unwrap();
        assert_eq!(words_a, words_b, "the words must match on both sides");
        a_approve_when_ready(a, &mut invite_state, &join);
        let (b, boot) = Vault::pair_finish(path_b, b"b-master-pw", &mut join_state).unwrap();
        (b, boot.unwrap(), words_b)
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    // ---- ceremony (live server) ----

    /// The happy path, end to end: A invites (code1 carries NO capability
    /// and NO bundle — R6), B joins through the pairbox, the ZRTP reveal,
    /// the words match, B's signed match gates A's deposit, B finishes and
    /// bootstraps A's pre-existing item. The server's database never holds
    /// the cleartext vault key.
    #[test]
    fn full_pairing_ceremony_transfers_the_vault_key_and_authorizes_b() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, item_id) = synced_vault_a(&dir, &server.url);
        let vault_key_bytes = *a.vault_key().as_bytes();

        let path_b = dir.path().join("b.db");
        let (b, pulled, _words) = run_ceremony(&mut a, &path_b);
        assert_eq!(pulled, 1, "bootstrap sync must pull A's pre-existing item");
        let item = b.get(&item_id).unwrap();
        let crate::item::ItemBody::Login(got) = item.body else {
            panic!("expected a login item");
        };
        assert_eq!(got.title, "GitHub");
        assert_eq!(got.password, "hunter2");

        // B is an authorized device in the bucket.
        let devices = b.list_devices().unwrap();
        let b_pub = b.device_identity().unwrap().verifying_key.to_bytes();
        assert!(
            devices.contains(&b_pub),
            "B's device pubkey must be authorized in the bucket"
        );

        // Zero-knowledge: the server's on-disk bytes never contained the
        // cleartext vault key (the deposit is X3DH-encrypted).
        let server_bytes = std::fs::read(&server.db_path).unwrap();
        assert!(
            !contains_bytes(&server_bytes, &vault_key_bytes),
            "server database must never contain the cleartext vault key"
        );
    }

    /// R6 (spec §6.1): a reveal whose (bundle, r_A) does not open code1's
    /// commitment aborts the ceremony AND burns B's join slot — no retry on
    /// the same code. Simulated by corrupting B's copy of the commitment
    /// (equivalent to a relay that substituted the reveal).
    #[test]
    fn a_reveal_that_fails_the_commitment_burns_the_ceremony() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (a, _item) = synced_vault_a(&dir, &server.url);
        let (invite, mut invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();

        // B begins (posts its join), then we corrupt its commitment copy.
        let mut join_state = Vault::pair_join_begin(&code).unwrap();
        join_state.commit_a = [0xAA; 32];

        // A publishes its (good) reveal.
        let (_join, _words) = a_poll_until_join(&a, &mut invite_state);

        // B's poll: commitment mismatch → Pairing error, and the join slot
        // must be GONE afterwards (burned).
        let err = loop {
            match Vault::pair_poll_reveal(&mut join_state) {
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Ok(Some(_)) => panic!("a commitment mismatch must never produce words"),
                Err(e) => break e,
            }
        };
        assert!(
            matches!(err, Error::Pairing(ref m) if m.contains("commitment mismatch")),
            "expected the commitment-mismatch abort, got: {err}"
        );
        let h = pairbox_slot_hash(&invite.token);
        let client = SyncClient::new(&server.url);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let join_slot = rt.block_on(client.pairbox_get(&h, "join", None)).unwrap();
        assert!(
            join_slot.is_none(),
            "the mismatched ceremony must burn the join slot"
        );
    }

    /// R6 (spec §6.2): A's deposit waits for B's SIGNED match — approve
    /// before B's confirmation yields `PairingWaiting` (transient), and a
    /// match slot carrying a DIFFERENT transcript digest aborts the
    /// ceremony (crossed ceremonies) and tears down A's reveal.
    #[test]
    fn the_deposit_waits_for_bs_match_and_aborts_on_a_crossed_transcript() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (a, _item) = synced_vault_a(&dir, &server.url);
        let (invite, mut invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();

        let mut join_state = Vault::pair_join_begin(&code).unwrap();
        let (join, _words_a) = a_poll_until_join(&a, &mut invite_state);
        // B gets its words (reveal is good) but the user has NOT tapped
        // Match — no match slot yet.
        loop {
            if Vault::pair_poll_reveal(&mut join_state).unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        // Approve now → waiting (distinctive transient error, not a failure).
        let err = a.pair_approve(&mut invite_state, &join).unwrap_err();
        assert!(matches!(err, Error::PairingWaiting), "got: {err}");

        // A crossed ceremony: B's match slot carries a DIFFERENT digest
        // (signed by B, so the writer/signature checks pass — only the
        // digest comparison can catch it).
        let wrong = [0xEE; 32];
        let h = pairbox_slot_hash(&invite.token);
        let client = SyncClient::new(&server.url);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let b_pub = join_state.b_identity.verifying_key.to_bytes();
        let sig = join_state
            .b_identity
            .signing_key
            .sign(&pairbox_write_bytes(&h, "match", &b_pub, &wrong))
            .to_vec();
        rt.block_on(client.pairbox_put(&h, "match", &b_pub, &wrong, &sig, None))
            .unwrap();

        let err = a.pair_approve(&mut invite_state, &join).unwrap_err();
        assert!(
            matches!(err, Error::Pairing(ref m) if m.contains("DIFFERENT ceremony")),
            "expected the crossed-ceremony abort, got: {err}"
        );
        // A burned its reveal on the way out.
        let reveal = rt.block_on(client.pairbox_get(&h, "reveal", None)).unwrap();
        assert!(
            reveal.is_none(),
            "a crossed ceremony must burn A's reveal slot"
        );
    }

    /// Re-pairing after a key rotation joins B at A's CURRENT key: A
    /// rotates, writes an item under the new key, then pairs; B's bootstrap
    /// can read items written under both the old and the new key.
    #[test]
    fn re_pairing_after_a_rotation_joins_at_the_inviters_current_key() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.db");
        let mut a = Vault::create(&path_a, b"a-master-pw").unwrap();
        a.add_login(sample_login("Old", "old-secret")).unwrap();
        a.sync(&server.url).unwrap();

        let rotated_id = a.rotate_key().unwrap();
        assert_ne!(rotated_id, rvault_proto::EPOCH0_KEY_ID);
        a.sync(&server.url).unwrap();
        let item_id = a
            .add_login(sample_login("Current", "current-secret"))
            .unwrap();
        a.sync(&server.url).unwrap();

        let path_b = dir.path().join("b.db");
        let (b, _pulled, _w) = run_ceremony(&mut a, &path_b);
        let item = b.get(&item_id).unwrap();
        let crate::item::ItemBody::Login(got) = item.body else {
            panic!("expected a login item");
        };
        assert_eq!(got.password, "current-secret");
    }

    /// v1 pairing codes are refused outright (version byte, R6 Thomas
    /// point 5): the TLV is structurally valid but the version is 1.
    #[test]
    fn a_v1_pairing_code_is_refused() {
        // v1's wire shape: bare JSON (no version byte), base32-encoded.
        let v1_json = br#"{"server_url":"http://x","a_identity_pub":"AA==","capability":"c","token":"AA==","a_x3dh_bundle":"AA==","created_at":1}"#;
        let encoded = BASE32_NOPAD.encode(v1_json);
        let err = Vault::pair_join_begin(&encoded)
            .err()
            .expect("v1 must be refused");
        assert!(
            format!("{err}").contains("incompatible app version"),
            "got: {err}"
        );
    }

    #[test]
    fn pair_invite_requires_a_prior_sync() {
        let dir = tempfile::tempdir().unwrap();
        let a = Vault::create(&dir.path().join("a.db"), b"a-master-pw").unwrap();
        let err = a.pair_invite().err().expect("must require a prior sync");
        assert!(format!("{err}").contains("sync"), "got: {err}");
    }

    #[test]
    fn pair_join_rejects_an_expired_invite_code() {
        let invite = PairingInvite {
            server_url: "http://127.0.0.1:1".into(),
            a_identity_pub: [1u8; 32],
            founder_pub: [1u8; 32],
            token: [2u8; 16],
            commit_a: [3u8; 32],
            created_at: now_unix_secs().saturating_sub(PAIRING_TTL_SECS + 60),
        };
        let code = invite.encode().unwrap();
        let err = Vault::pair_join_begin(&code)
            .err()
            .expect("expired must fail");
        assert!(format!("{err}").contains("expired"), "got: {err}");
    }

    #[test]
    fn pair_approve_rejects_an_expired_invite_state() {
        let mut state = PairingInviteState {
            responder: X3DHResponder::new(),
            a_identity_pub: [1u8; 32],
            capability: Zeroizing::new("cap".to_string()),
            token: Zeroizing::new([2u8; 16]),
            created_at: now_unix_secs().saturating_sub(PAIRING_TTL_SECS + 60),
            r_a: Zeroizing::new([3u8; 16]),
            bundle: X3DHResponder::new().public_bundle(),
            server_url: "http://127.0.0.1:1".into(),
            first_join_body: None,
            burned: false,
            completed: false,
        };
        let join = PairingJoin {
            b_identity_pub: [4u8; 32],
            b_identity_x25519_pub: [5u8; 32],
            b_ephemeral_pub: [6u8; 32],
            token: [2u8; 16],
        };
        let dir = tempfile::tempdir().unwrap();
        let a = Vault::create(&dir.path().join("a.db"), b"a-master-pw").unwrap();
        let err = a.pair_approve(&mut state, &join).unwrap_err();
        assert!(format!("{err}").contains("expired"), "got: {err}");
    }

    // ---- pure unit tests: commitment / transcript / word SAS ----

    /// The ZRTP commitment is deterministic and sensitive to every input —
    /// a substituted bundle, nonce, or token produces a different commit.
    #[test]
    fn the_pairing_commitment_is_deterministic_and_sensitive_to_every_input() {
        let bundle = b"canonical-bundle-bytes";
        let r_a = [7u8; 16];
        let token = [9u8; 16];
        let base = pairing_commitment(bundle, &r_a, &token);
        assert_eq!(base, pairing_commitment(bundle, &r_a, &token));
        assert_ne!(base, pairing_commitment(b"other-bundle", &r_a, &token));
        assert_ne!(base, pairing_commitment(bundle, &[8u8; 16], &token));
        assert_ne!(base, pairing_commitment(bundle, &r_a, &[10u8; 16]));
    }

    /// The transcript digest is deterministic and sensitive to every one
    /// of its inputs (both sides' values, the version byte is inside).
    #[test]
    fn the_transcript_digest_is_deterministic_and_sensitive_to_every_input() {
        let commit = [1u8; 32];
        let r_a = [2u8; 16];
        let bundle = b"a-bundle";
        let a_id = [3u8; 32];
        let join = PairingJoin {
            b_identity_pub: [4u8; 32],
            b_identity_x25519_pub: [5u8; 32],
            b_ephemeral_pub: [6u8; 32],
            token: [7u8; 16],
        };
        let token = [7u8; 16];
        let base = pairing_transcript_digest(&commit, &r_a, bundle, &a_id, &join, &token);
        assert_eq!(
            base,
            pairing_transcript_digest(&commit, &r_a, bundle, &a_id, &join, &token)
        );
        assert_ne!(
            base,
            pairing_transcript_digest(&[9u8; 32], &r_a, bundle, &a_id, &join, &token)
        );
        assert_ne!(
            base,
            pairing_transcript_digest(&commit, &[9u8; 16], bundle, &a_id, &join, &token)
        );
        assert_ne!(
            base,
            pairing_transcript_digest(&commit, &r_a, b"other", &a_id, &join, &token)
        );
        assert_ne!(
            base,
            pairing_transcript_digest(&commit, &r_a, bundle, &[9u8; 32], &join, &token)
        );
        let mut join2 = PairingJoin { ..join };
        join2.b_ephemeral_pub = [9u8; 32];
        assert_ne!(
            base,
            pairing_transcript_digest(&commit, &r_a, bundle, &a_id, &join2, &token)
        );
        assert_ne!(
            base,
            pairing_transcript_digest(&commit, &r_a, bundle, &a_id, &join, &[9u8; 16])
        );
    }

    /// The word SAS: four words, all from the EFF short list, deterministic
    /// for fixed inputs, and sensitive to every input (the capability is
    /// deliberately NOT an input — §6.2).
    #[test]
    fn the_word_sas_is_four_wordlist_words_deterministic_and_sensitive() {
        let shared = [1u8; 32];
        let a = [2u8; 32];
        let b = [3u8; 32];
        let founder = [4u8; 32];
        let url = "http://server";
        let transcript = [5u8; 32];
        let w = pairing_sas_words(&shared, &a, &b, &founder, url, &transcript);
        assert_eq!(w.len(), 4);
        for word in &w {
            assert!(
                crate::wordlist::EFF_SHORT_WORDS.contains(&word.as_str()),
                "{word} not in the EFF short list"
            );
        }
        assert_eq!(
            w,
            pairing_sas_words(&shared, &a, &b, &founder, url, &transcript)
        );
        assert_ne!(
            w,
            pairing_sas_words(&[9u8; 32], &a, &b, &founder, url, &transcript)
        );
        assert_ne!(
            w,
            pairing_sas_words(&shared, &[9u8; 32], &b, &founder, url, &transcript)
        );
        assert_ne!(
            w,
            pairing_sas_words(&shared, &a, &[9u8; 32], &founder, url, &transcript)
        );
        assert_ne!(
            w,
            pairing_sas_words(&shared, &a, &b, &[9u8; 32], url, &transcript)
        );
        assert_ne!(
            w,
            pairing_sas_words(&shared, &a, &b, &founder, "http://other", &transcript)
        );
        assert_ne!(
            w,
            pairing_sas_words(&shared, &a, &b, &founder, url, &[9u8; 32])
        );
        let display = pairing_sas_words_display(&w);
        assert_eq!(display.split(' ').count(), 4);
    }

    /// Rejection-sampling constants: the ceiling is the largest multiple
    /// of the wordlist size not exceeding the u16 range — every u16 draw
    /// is either accepted (uniform modulo the list size) or redrawn.
    #[test]
    fn the_word_rejection_ceiling_is_exact() {
        let ceiling = SAS_WORD_REJECTION_CEILING as u64;
        assert_eq!(ceiling, 50 * 1296);
        assert_eq!(ceiling % 1296, 0);
        assert!(ceiling <= 65536);
        assert!(65536 - ceiling < 1296);
    }

    /// The EFF short wordlist: exactly 1296 unique entries, lowercase
    /// alphabetic or hyphenated, 3–5 chars (the list's own invariants).
    #[test]
    fn the_wordlist_is_the_eff_short_list() {
        let words = &crate::wordlist::EFF_SHORT_WORDS;
        assert_eq!(words.len(), 1296);
        let mut seen = std::collections::HashSet::new();
        for w in words {
            assert!(seen.insert(w), "duplicate word {w}");
            assert!(
                (3..=5).contains(&w.len()),
                "{w} outside the EFF-short 3–5 char bound"
            );
            assert!(
                w.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
                "{w} has a non-list character"
            );
        }
    }

    /// The pairbox slot address: deterministic SHA-256 of the token — the
    /// raw token never crosses the wire.
    #[test]
    fn the_pairbox_slot_hash_is_sha256_of_the_token() {
        use sha2::Digest;
        let token = [7u8; 16];
        let expected: [u8; 32] = sha2::Sha256::digest(token).into();
        assert_eq!(pairbox_slot_hash(&token), expected);
        assert_ne!(pairbox_slot_hash(&token), pairbox_slot_hash(&[8u8; 16]));
    }

    /// The v2 deposit AAD binds B's identity, the token, and the
    /// transcript — changing any one changes the AAD (the AEAD then fails
    /// to open on the other side).
    #[test]
    fn the_deposit_aad_binds_identity_token_and_transcript() {
        let base = pairing_vaultkey_aad_v2(&[1u8; 32], &[2u8; 16], &[3u8; 32]);
        assert_eq!(
            base,
            pairing_vaultkey_aad_v2(&[1u8; 32], &[2u8; 16], &[3u8; 32])
        );
        assert_ne!(
            base,
            pairing_vaultkey_aad_v2(&[9u8; 32], &[2u8; 16], &[3u8; 32])
        );
        assert_ne!(
            base,
            pairing_vaultkey_aad_v2(&[1u8; 32], &[9u8; 16], &[3u8; 32])
        );
        assert_ne!(
            base,
            pairing_vaultkey_aad_v2(&[1u8; 32], &[2u8; 16], &[9u8; 32])
        );
    }

    /// PairingJoin canonical encoding round-trips and refuses trailing
    /// garbage and short inputs (fail-closed parsing).
    #[test]
    fn the_join_canonical_encoding_round_trips_and_fails_closed() {
        let join = PairingJoin {
            b_identity_pub: [1u8; 32],
            b_identity_x25519_pub: [2u8; 32],
            b_ephemeral_pub: [3u8; 32],
            token: [4u8; 16],
        };
        let bytes = join.canonical_bytes();
        let back = PairingJoin::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(back.b_identity_pub, join.b_identity_pub);
        assert_eq!(back.b_ephemeral_pub, join.b_ephemeral_pub);
        let mut trailed = bytes.clone();
        trailed.push(0);
        assert!(PairingJoin::from_canonical_bytes(&trailed).is_err());
        assert!(PairingJoin::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    /// code1's TLV round-trips, carries the version byte 2, and code1
    /// contains neither the capability nor any bundle (R6 §6.2/§6.1).
    #[test]
    fn code1_carries_no_capability_and_no_bundle() {
        let invite = PairingInvite {
            server_url: "http://server".into(),
            a_identity_pub: [1u8; 32],
            founder_pub: [2u8; 32],
            token: [3u8; 16],
            commit_a: [4u8; 32],
            created_at: 1_700_000_000,
        };
        let code = invite.encode().unwrap();
        let raw = BASE32_NOPAD
            .decode(code.to_ascii_uppercase().as_bytes())
            .unwrap();
        assert_eq!(raw[0], PAIRING_CODE_VERSION_V2);
        // Only the expected public values appear; nothing secret is in the
        // invite by construction (no such fields exist) — pin the WIRE
        // shape: server_url ‖ a_identity ‖ founder ‖ token ‖ commit ‖ time.
        let back = PairingInvite::decode(&code).unwrap();
        assert_eq!(back.server_url, invite.server_url);
        assert_eq!(back.commit_a, invite.commit_a);
        assert_eq!(back.created_at, invite.created_at);
    }

    #[test]
    fn check_pairing_not_expired_boundaries() {
        let created = 1_000u64;
        assert!(check_pairing_not_expired(created, created + PAIRING_TTL_SECS - 1).is_ok());
        assert!(check_pairing_not_expired(created, created + PAIRING_TTL_SECS).is_ok());
        assert!(check_pairing_not_expired(created, created + PAIRING_TTL_SECS + 1).is_err());
        // and symmetric for clock skew into the future
        assert!(check_pairing_not_expired(created, created - PAIRING_TTL_SECS).is_ok());
        assert!(check_pairing_not_expired(created, created - PAIRING_TTL_SECS - 1).is_err());
    }

    /// The sealed pending-join state (what B writes between `pair join`
    /// and `pair finish`) contains no cleartext secrets.
    #[test]
    fn the_sealed_join_state_contains_no_cleartext_secrets() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (a, _item) = synced_vault_a(&dir, &server.url);
        let (invite, _invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();

        let join_state = Vault::pair_join_begin(&code).unwrap();
        let b_seed = join_state.b_identity.signing_key.to_bytes();
        let ephemeral = match &join_state.phase {
            JoinPhase::Pending { ephemeral_private } => **ephemeral_private,
            _ => panic!("fresh join state must be Pending"),
        };
        let sealed = join_state.seal(b"b-master-pw").unwrap();
        let bytes = sealed.to_bytes().unwrap();
        assert!(
            !contains_bytes(&bytes, &b_seed),
            "sealed state must not contain B's identity seed"
        );
        assert!(
            !contains_bytes(&bytes, &ephemeral),
            "sealed state must not contain the ephemeral private key"
        );
        assert!(
            !contains_bytes(&bytes, &invite.token),
            "sealed state must not contain the raw pairing token"
        );

        // And it round-trips.
        let sealed2 = SealedPairingJoinState::from_bytes(&bytes).unwrap();
        let restored = sealed2.unseal(b"b-master-pw").unwrap();
        assert_eq!(restored.a_identity_pub, join_state.a_identity_pub);
        assert!(matches!(restored.phase, JoinPhase::Pending { .. }));
    }

    /// The sealed state refuses wrong passwords and tampered ciphertext.
    #[test]
    fn the_sealed_join_state_refuses_wrong_passwords_and_tampering() {
        let server = start_server();
        let dir = tempfile::tempdir().unwrap();
        let (a, _item) = synced_vault_a(&dir, &server.url);
        let (invite, _s) = a.pair_invite().unwrap();
        let join_state = Vault::pair_join_begin(&invite.encode().unwrap()).unwrap();
        let sealed = join_state.seal(b"correct").unwrap();
        let bytes = sealed.to_bytes().unwrap();

        assert!(SealedPairingJoinState::from_bytes(&bytes)
            .unwrap()
            .unseal(b"wrong")
            .is_err());
        // Flip a byte deep inside the ciphertext (not the JSON framing) —
        // the AEAD must refuse it.
        let mut parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        {
            let ct = parsed["ct"].as_array_mut().unwrap();
            let mid = ct.len() / 2;
            let v = ct[mid].as_u64().unwrap();
            ct[mid] = serde_json::Value::from(v ^ 1);
        }
        let tampered_bytes = serde_json::to_vec(&parsed).unwrap();
        let tampered = SealedPairingJoinState::from_bytes(&tampered_bytes).unwrap();
        assert!(tampered.unseal(b"correct").is_err());
    }

    // ---- R6 review pins (Thomas's review): burns are real, conflicts
    // are typed aborts, WAITING is retryable, epoch-native pairing ----

    /// Burn is real: A's cancel tombstones the ceremony hash server-side —
    /// a fresh join on the SAME code is refused with the typed Burned
    /// error, and A's own later poll is refused locally.
    #[test]
    fn a_burn_tombstones_the_code_and_blocks_a_fresh_join() {
        let dir = tempfile::TempDir::new().unwrap();
        let srv = start_server();
        let (mut a, _id) = synced_vault_a(&dir, &srv.url);

        let (invite, mut invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        // Drive B only as far as the join post so A publishes the reveal —
        // the cancel must burn a ceremony that is live on the server. B's
        // blocking `pair_join` runs on a worker thread (it waits for A's
        // reveal, which only the main thread below publishes).
        let code_t = code.clone();
        let b_thread = std::thread::spawn(move || {
            let (join_state, words_b) = Vault::pair_join(&code_t).unwrap();
            (words_b, join_state)
        });
        let (_join, _words_a) = a_poll_until_join(&mut a, &mut invite_state);
        let (_words_b, join_state) = b_thread.join().unwrap();

        // Don't match / closed sheet → burn. Not "just close the screen".
        a.pair_cancel_invite(&mut invite_state).unwrap();
        assert!(invite_state.burned, "the cancel must burn the state");
        let err = a.pair_poll_join(&mut invite_state).unwrap_err();
        assert!(
            matches!(err, Error::PairingBurned),
            "a burned invite state must refuse to poll, got: {err}"
        );
        // Idempotent.
        a.pair_cancel_invite(&mut invite_state).unwrap();

        // The tombstone is server-side: a FRESH join attempt on the same
        // code is refused by the server, typed.
        match Vault::pair_join_begin(&code) {
            Err(e) => assert!(
                matches!(e, Error::PairingBurned),
                "a fresh join on a burned code must be refused, got: {e}"
            ),
            Ok(_) => panic!("a fresh join on a burned code must be refused"),
        }

        // B's own cancel path: burn the join too, idempotent, and terminal.
        let mut join_state = join_state;
        Vault::pair_cancel_join(&mut join_state).unwrap();
        match Vault::pair_confirm_match(&join_state) {
            Err(e) => assert!(
                matches!(e, Error::PairingBurned),
                "a burned join state must refuse the Match tap, got: {e}"
            ),
            Ok(()) => panic!("a burned join state must refuse the Match tap"),
        }
        Vault::pair_cancel_join(&mut join_state).unwrap();
    }

    /// A conflicting join write is not a boolean to ignore — it is the
    /// clearest sign of interception (an attacker who saw code1 raced B to
    /// the join slot), and is a typed abort.
    #[test]
    fn a_conflicting_join_is_a_typed_abort() {
        let dir = tempfile::TempDir::new().unwrap();
        let srv = start_server();
        let (mut a, _id) = synced_vault_a(&dir, &srv.url);

        let (invite, _invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let invite_b = PairingInvite::decode(&code).unwrap();

        // The attacker squats the join slot FIRST (it saw code1).
        let attacker = IdentityKey::generate();
        let attacker_pub = attacker.verifying_key.to_bytes();
        let h = pairbox_slot_hash(&invite_b.token);
        let squat_body = PairingJoin {
            b_identity_pub: attacker_pub,
            b_identity_x25519_pub: ratchet_crypto::x3dh::identity_x25519_public_for_identity(
                &attacker,
            ),
            b_ephemeral_pub: [9u8; 32],
            token: invite_b.token,
        }
        .canonical_bytes();
        let sig = attacker
            .sign(&pairbox_write_bytes(&h, "join", &attacker_pub, &squat_body))
            .to_vec();
        let client = crate::sync::SyncClient::new(&srv.url);
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(client.pairbox_put(&h, "join", &attacker_pub, &squat_body, &sig, None))
            .unwrap();

        // The real B arrives second: the conflict is a typed abort, not a
        // silently-overwritten slot.
        match Vault::pair_join_begin(&code) {
            Err(e) => assert!(
                matches!(e, Error::PairingConflict),
                "a squatted join slot must abort B with PairingConflict, got: {e}"
            ),
            Ok(_) => panic!("a squatted join slot must abort B"),
        }
    }

    /// WAITING semantics (Victoria): B's finish returns the typed
    /// PairingWaiting until A deposits, the state stays valid, and the
    /// retry succeeds after the approve.
    #[test]
    fn pair_finish_waits_for_the_deposit_then_succeeds_on_retry() {
        let dir = tempfile::TempDir::new().unwrap();
        let srv = start_server();
        let (mut a, _id) = synced_vault_a(&dir, &srv.url);

        let (invite, mut invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        let b_thread = std::thread::spawn(move || {
            let (join_state, words_b) = Vault::pair_join(&code).unwrap();
            Vault::pair_confirm_match(&join_state).unwrap();
            (words_b, join_state)
        });
        let (join, words_a) = a_poll_until_join(&mut a, &mut invite_state);
        let (words_b, mut join_state) = b_thread.join().unwrap();
        assert_eq!(words_a, words_b);

        // A has NOT approved yet: finish is WAITING, typed, and the state
        // survives for the retry.
        let path_b = dir.path().join("b-waiting.rvault");
        match Vault::pair_finish(&path_b, b"b-pw", &mut join_state) {
            Err(e) => assert!(
                matches!(e, Error::PairingWaiting),
                "a missing deposit must be WAITING, got: {e}"
            ),
            Ok(_) => panic!("a missing deposit must be WAITING"),
        }
        assert!(!path_b.exists(), "WAITING must not create the vault");
        assert_eq!(join_state.sas(), words_b, "the state must stay valid");

        // After A approves, the retry succeeds.
        a_approve_when_ready(&mut a, &mut invite_state, &join);
        let (_b, boot) = Vault::pair_finish(&path_b, b"b-pw", &mut join_state).unwrap();
        assert!(boot.is_ok());

        // After a successful finish, a cancel is a no-op (an onDisappear
        // after success must never burn anything).
        Vault::pair_cancel_join(&mut join_state).unwrap();
    }

    /// Epoch-native pairing (Thomas's blocker 3): post-genesis the pairing
    /// writes an EPOCH add row — the device-chain add would be refused by
    /// the server, so a successful post-genesis ceremony proves the epoch
    /// path. B ends up in the epoch set, and the vault key + capability
    /// arrive (a synced item round-trips).
    #[test]
    fn post_genesis_pairing_uses_the_epoch_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let srv = start_server();
        let (mut a, _id) = synced_vault_a(&dir, &srv.url);

        // Migrate A's vault to the epoch system (genesis, A admin).
        let a_pub = a.device_identity().unwrap().verifying_key.to_bytes();
        let genesis = a
            .epoch_genesis_build(vec![(a_pub, "A".into())], vec![a_pub])
            .unwrap();
        a.pin_pending_epoch(&genesis).unwrap();
        a.flush_pending_epoch_upload().unwrap();
        assert!(a.epoch_effective_trusted().unwrap().is_some());

        // Pair B in. On a post-genesis vault the device-chain add is
        // refused by the server, so this ceremony succeeding proves the
        // epoch add was used.
        let path_b = dir.path().join("b-epoch.rvault");
        let (mut b, _boot, _words) = run_ceremony(&mut a, &path_b);
        let b_pub = b.device_identity().unwrap().verifying_key.to_bytes();

        // B is in the epoch set (the add row reached it via sync).
        b.sync(&srv.url).unwrap();
        let trusted = b
            .epoch_effective_trusted()
            .unwrap()
            .expect("B must see the epoch set after pairing");
        assert!(
            trusted.contains(&b_pub),
            "B's device must be in the epoch trusted set"
        );
        assert!(trusted.contains(&a_pub));

        // A non-admin member cannot pair new devices (typed).
        match b.pair_invite() {
            Err(e) => assert!(
                matches!(e, Error::NotAdmin(_)),
                "a non-admin member must get the typed NotAdmin error, got: {e}"
            ),
            Ok(_) => panic!("a non-admin member must not be able to invite"),
        }
    }

    /// A accepts only the FIRST join it saw: if the join slot body changes
    /// underneath it (an attacker who saw code1 raced B and managed to
    /// flip the slot), A burns — the poll errors and the state is
    /// terminal. The test tampers with the row directly in the server's
    /// own database, since the API alone cannot produce the flip (a
    /// delete tombstones the hash).
    #[test]
    fn a_refuses_a_second_join_and_burns() {
        let dir = tempfile::TempDir::new().unwrap();
        let srv = start_server();
        let (mut a, _id) = synced_vault_a(&dir, &srv.url);

        let (invite, mut invite_state) = a.pair_invite().unwrap();
        let code = invite.encode().unwrap();
        // B joins (its body becomes the pinned first join), but stops
        // before the reveal poll — we drive the tamper in between.
        let code_t = code.clone();
        let b_thread = std::thread::spawn(move || {
            let (join_state, words_b) = Vault::pair_join(&code_t).unwrap();
            (words_b, join_state)
        });
        let (_join, _words_a) = a_poll_until_join(&mut a, &mut invite_state);
        let (_words_b, mut join_state) = b_thread.join().unwrap();
        assert!(
            invite_state.first_join_body.is_some(),
            "the first join must be pinned"
        );

        // Tamper: flip the join slot body directly in the server's DB.
        // The stored key is the keyed derivative of the raw hash.
        use sha2::Digest;
        let invite_b = PairingInvite::decode(&code).unwrap();
        let raw_hash = pairbox_slot_hash(&invite_b.token);
        let mut hh = sha2::Sha256::new();
        hh.update(b"rvault-pairbox-store-v1");
        hh.update(raw_hash);
        let stored = hex::encode(hh.finalize());
        let forged = PairingJoin {
            b_identity_pub: [0xabu8; 32],
            b_identity_x25519_pub: [0xabu8; 32],
            b_ephemeral_pub: [0xcdu8; 32],
            token: invite_b.token,
        }
        .canonical_bytes();
        let conn = rusqlite::Connection::open(&srv.db_path).unwrap();
        let n = conn
            .execute(
                "UPDATE pairbox SET body = ?1 WHERE slot_hash = ?2 AND slot = 'join'",
                rusqlite::params![forged, stored],
            )
            .unwrap();
        assert_eq!(n, 1, "the tamper must hit exactly one row");

        // A's next poll sees a body that differs from the pinned first
        // join — the ceremony is burned and terminal.
        let err = a.pair_poll_join(&mut invite_state).unwrap_err();
        assert!(
            matches!(err, Error::Pairing(_)),
            "a second join must burn, got: {err}"
        );
        assert!(invite_state.burned);
        // B's blocking join completed BEFORE the tamper (its reveal
        // commitment verified against the real first join) — B keeps its
        // words, but A is terminal and will never deposit, so B's finish
        // only ever gets WAITING (bounded by the TTL).
        let path_b = dir.path().join("b-secondjoin.rvault");
        match Vault::pair_finish(&path_b, b"b-pw", &mut join_state) {
            Err(e) => assert!(
                matches!(e, Error::PairingWaiting),
                "a burned A must never deposit, got: {e}"
            ),
            Ok(_) => panic!("a burned ceremony must not finish"),
        }
    }

    /// Pre-genesis pairing stays on the device chain: no epoch set exists,
    /// and the server holds the signed authorize op for B.
    #[test]
    fn pre_genesis_pairing_uses_the_device_chain() {
        let dir = tempfile::TempDir::new().unwrap();
        let srv = start_server();
        let (mut a, _id) = synced_vault_a(&dir, &srv.url);
        assert!(a.epoch_effective_trusted().unwrap().is_none());

        let path_b = dir.path().join("b-pre.rvault");
        let (mut b, _boot, _words) = run_ceremony(&mut a, &path_b);
        let b_pub = b.device_identity().unwrap().verifying_key.to_bytes();
        assert!(b.epoch_effective_trusted().unwrap().is_none());

        // The authorize op is on the device chain, signed by A — read it
        // back out of the server's own store (the test owns the DB).
        let (invite2, mut invite_state2) = a.pair_invite().unwrap();
        let code2 = invite2.encode().unwrap();
        let b_thread2 = std::thread::spawn(move || {
            let (js, w) = Vault::pair_join(&code2).unwrap();
            Vault::pair_confirm_match(&js).unwrap();
            js
        });
        let (join2, _wa) = a_poll_until_join(&mut a, &mut invite_state2);
        let mut js2 = b_thread2.join().unwrap();
        a_approve_when_ready(&mut a, &mut invite_state2, &join2);
        let path_c = dir.path().join("c-pre.rvault");
        let (_c, _boot2) = Vault::pair_finish(&path_c, b"c-pw", &mut js2).unwrap();
        let c_pub = _c.device_identity().unwrap().verifying_key.to_bytes();
        let store = SqliteStore::open(&srv.db_path).unwrap();
        let cap = rvault_proto::Capability(invite_state2.capability.clone().to_string());
        let devices = store.list_devices(&cap).unwrap();
        assert!(
            devices.iter().any(|d| d.device_pub == c_pub),
            "pre-genesis pairing must write the device-chain authorize op"
        );
    }
}
