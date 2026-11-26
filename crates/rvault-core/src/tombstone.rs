// SPDX-License-Identifier: AGPL-3.0-only
//! Server-independent device revocation via signed tombstone records (E4).
//!
//! Today a device is "revoked" only by the server actually dropping its
//! `DeviceEntry` from `GET /devices`. A malicious or compromised server can
//! simply keep serving a stale-but-valid entry, so a revoked device's records
//! (and ratchet deltas) would still be admitted by honest peers. E4 closes
//! that gap: `Vault::revoke_device` additionally writes a durable **tombstone
//! record** — a normal signed [`Record`] carrying a reserved
//! [`item_type_tag`](TOMBSTONE_ITEM_TYPE_TAG) whose `ct` is the bincode of a
//! [`RevocationTombstone`]. Because it is an ordinary record, it rides the
//! same founder-verified, seq-cursored `/records` sync every device already
//! runs; the server cannot withhold it without also breaking the record sync
//! it is trusted to relay.
//!
//! Every honest device honors a tombstone entirely locally, regardless of what
//! the server's device list claims: it prunes the revoked key out of the
//! founder-anchored authorized-device set that gates *both* record and delta
//! writers (so a revoked device's records AND deltas are rejected), and it
//! deletes any ratchet session with the revoked peer. See
//! [`verify_tombstone`], [`apply_tombstones_to_trust_set`], and their wiring
//! in `crate::sync::Vault::authorized_devices`.
//!
//! ## Trust / authenticity (single signature, per the E4 ruling)
//! A tombstone's authenticity is the enclosing `Record.sig` (Ed25519 over
//! [`record_signing_bytes`]) — the *same* signature the pull path already
//! verifies and founder-anchors. There is deliberately no redundant inner
//! signature. A tombstone is honored iff:
//! 1. `record.item_type_tag == TOMBSTONE_ITEM_TYPE_TAG`;
//! 2. `record.sig` verifies over `record_signing_bytes(cap, record)` under
//!    `record.device_pub`;
//! 3. the inner `revoked_by_pub == record.device_pub` (the revoker names
//!    itself as the revoker — no third party can be forged in);
//! 4. the target is **not** the founder (the local trust anchor is
//!    un-revocable — decision 2);
//! 5. `op_counter != 0` (freshness floor);
//! 6. the revoker is a device this honoring vault has **ever** seen
//!    founder-authorized — i.e. it is in `current-founder-verified-set ∪
//!    persisted-known-set` (see `META_KNOWN_DEVICES`); and
//! 7. the revoker is not **itself** already revoked (including by an
//!    earlier tombstone processed in the same ascending pass).
//!
//! ### Why the persisted known set (closing the suppression asymmetry)
//! Checking the revoker against only the *current* server-derived authorized
//! set would let a malicious server defeat a NON-founder device's revocation:
//! it need only withhold the revoker's own `DeviceEntry` from a peer, and the
//! revoker — now absent from the freshly-computed set — would be rejected, so
//! the revocation silently fails (only the locally-pinned founder would
//! survive such suppression). We therefore persist a monotonically-growing set
//! of every device this vault has ever independently verified as
//! founder-authorized (`verified_authorized_devices` ∪ into
//! `META_KNOWN_DEVICES` each sync — every member was founder-chain-verified
//! when added, so remembering it is safe) and accept a revoker that is in that
//! union. Honest residual: a brand-new device that has *never* seen the
//! revoker authorized, while the server simultaneously withholds the revoker's
//! entry, has no independent basis to trust that revoker yet — the standard
//! first-sync bootstrap caveat.
//!
//! ### "Not itself revoked" via a single ascending pass
//! Condition 7 is load-bearing: a since-revoked (possibly compromised) device
//! must not sign *newly-honored* tombstones even though it is still in the
//! known set. [`honor_tombstones`] processes candidate tombstones in ASCENDING
//! `op_counter` order — which is chronological revoke order, since `op_counter`
//! is a single per-bucket monotonic device-mutation counter — applying each to
//! the revoked set as it goes, so a revoker an earlier (lower-`op_counter` or
//! founder) tombstone already revoked cannot have its own later tombstones
//! honored. Because revocation is monotonic (no un-revoke) and the founder is
//! never revoked, this single pass is sufficient — no fixpoint needed.
//!
//! ## Monotonicity / anti-replay
//! Honored tombstones are persisted locally (see `META_REVOKED_DEVICES`), keyed
//! by revoked device, keeping the highest `op_counter` seen. A replayed or
//! stale tombstone (`op_counter <=` the stored one) is ignored, and once a
//! device is revoked it stays revoked on every honoring device even if the
//! server later stops serving the tombstone — that local persistence is what
//! makes revocation genuinely server-independent (re-adding a revoked device
//! is out of scope). The tombstone `Record.version` is set to `op_counter`, so
//! the existing LWW version-monotonic upsert keeps the newest tombstone and a
//! replayed older one is a server-side no-op too.

use std::collections::{BTreeMap, BTreeSet};

use ratchet_crypto::{IdentityKey, Signature, Verifier, VerifyingKey};
use rvault_proto::{record_signing_bytes, Record, RevocationTombstone};

use crate::item::SEAL_NONE;
use crate::ratchet_session::delete_session;
use crate::store::Store;
use crate::{Error, Result};

/// Reserved `Record::item_type_tag` value marking a record as a revocation
/// tombstone rather than a vault item. Chosen as `0xFF`, a value
/// `crate::item::item_type_from_tag` deliberately does not map to any item
/// type (so a tombstone is never mistaken for — or applied as — a vault
/// item), leaving the low tag space free for real item types.
pub const TOMBSTONE_ITEM_TYPE_TAG: u8 = 0xFF;

/// Reserved, stable `item_id` prefix for tombstone records: the full id is
/// `"__rvault_tombstone__:<revoked_device_hex>"`. One tombstone id per
/// revoked device, so re-revoking the same device updates (LWW) the same
/// record rather than piling up new ones.
const TOMBSTONE_ITEM_ID_PREFIX: &str = "__rvault_tombstone__:";

/// Meta key under which the locally-honored revocation set is persisted: a
/// bincode `BTreeMap<[u8;32], u64>` mapping each revoked device pubkey to the
/// highest `op_counter` seen for it. Presence == revoked. Persisting locally
/// (rather than re-deriving from the server every sync) is what keeps a
/// revocation in force even if the server later withholds the tombstone.
pub const META_REVOKED_DEVICES: &str = "revoked_devices";

/// Meta key under which the monotonically-growing set of every device this
/// vault has ever independently verified as founder-authorized is persisted: a
/// bincode `BTreeSet<[u8;32]>`. Each sync unions the current
/// `verified_authorized_devices` result into it; it never shrinks. This is the
/// server-independent basis for admitting a NON-founder revoker whose own
/// `DeviceEntry` a malicious server is withholding — see the module docs
/// ("Why the persisted known set").
pub const META_KNOWN_DEVICES: &str = "known_devices";

/// The reserved tombstone `item_id` for a given revoked device.
pub fn tombstone_item_id(revoked: &[u8; 32]) -> String {
    format!("{TOMBSTONE_ITEM_ID_PREFIX}{}", hex::encode(revoked))
}

/// Builds and signs the tombstone [`Record`] attesting that `target` was
/// revoked by `identity`'s device at `op_counter`.
///
/// The record is an ordinary signed record (so it rides the existing
/// founder-verified `/records` sync): reserved [`TOMBSTONE_ITEM_TYPE_TAG`],
/// the reserved [`tombstone_item_id`], `version = op_counter` (drives the LWW
/// upsert), and `ct = bincode(RevocationTombstone)`. `ct` is unsealed
/// plaintext by design — a tombstone carries no secret. The returned record
/// is fully signed over [`record_signing_bytes`] and ready to `put_record`.
pub fn build_tombstone_record(
    cap: &str,
    identity: &IdentityKey,
    target: &[u8; 32],
    op_counter: u64,
) -> Result<Record> {
    let device_pub = identity.verifying_key.to_bytes();
    let payload = RevocationTombstone {
        revoked_device_pub: *target,
        revoked_by_pub: device_pub,
        op_counter,
    };
    let ct = bincode::serialize(&payload)
        .map_err(|_| Error::Sync("tombstone: failed to serialize payload".into()))?;
    let mut rec = Record {
        item_id: tombstone_item_id(target),
        item_type_tag: TOMBSTONE_ITEM_TYPE_TAG,
        version: op_counter,
        // Unsealed: the payload is plaintext bincode, NOT an AEAD-sealed item —
        // `SEAL_NONE` marks it as such so it is never mistaken for ciphertext
        // (a tombstone always takes the `Superseded` verdict on pull and is
        // never handed to `unseal`).
        seal_format: SEAL_NONE,
        // A tombstone's `ct` is plaintext bincode, not sealed under any vault
        // key, so it belongs to no key epoch: the epoch-0 sentinel is the
        // natural neutral value (and keeps signing bytes stable).
        key_id: rvault_proto::EPOCH0_KEY_ID,
        nonce: [0u8; 12],
        ct,
        updated_at: now_millis(),
        device_pub,
        sig: Vec::new(),
        // Server-authoritative (see `Record::seq`): the client never assigns it.
        seq: 0,
    };
    rec.sig = identity.sign(&record_signing_bytes(cap, &rec)).to_vec();
    Ok(rec)
}

/// The intrinsic (stateless) claim a tombstone [`Record`] makes, once its
/// self-contained checks pass: "`revoker` revoked `revoked` at `op_counter`".
/// Eligibility of the revoker (has this vault ever seen it authorized? is it
/// itself revoked?) is deliberately NOT decided here — that is stateful and
/// handled by [`honor_tombstones`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TombstoneClaim {
    pub revoker: [u8; 32],
    pub revoked: [u8; 32],
    pub op_counter: u64,
}

/// Validates the intrinsic, self-contained part of a candidate tombstone
/// [`Record`] and returns the [`TombstoneClaim`] it makes, or `None` (silently
/// ignored, never an error) if any check fails: correct `item_type_tag`; the
/// enclosing `Record.sig` verifies over [`record_signing_bytes`] under
/// `record.device_pub`; the inner `revoked_by_pub == record.device_pub` (the
/// revoker names itself); the target is not the `founder` (un-revocable trust
/// anchor); and `op_counter != 0` (freshness floor). Whether the revoker is
/// *eligible* to be honored is decided statefully by [`honor_tombstones`].
pub fn verify_tombstone(record: &Record, cap: &str, founder: &[u8; 32]) -> Option<TombstoneClaim> {
    if record.item_type_tag != TOMBSTONE_ITEM_TYPE_TAG {
        return None;
    }
    // The enclosing record signature must verify under its device_pub.
    if !record_sig_is_valid(record, &record_signing_bytes(cap, record)) {
        return None;
    }
    let payload: RevocationTombstone = bincode::deserialize(&record.ct).ok()?;
    // The record's `item_id` must be the reserved id for THIS target, so a
    // single authorized-but-malicious device cannot write many distinct-id
    // records all revoking one victim (which would evade the per-target LWW
    // dedup — `version = op_counter` keyed on `(cap, item_id)` — and inflate
    // the tombstone-record population that honoring iterates and Ed25519-
    // verifies). Binding id→target collapses each target to one tombstone row.
    if record.item_id != tombstone_item_id(&payload.revoked_device_pub) {
        return None;
    }
    // The revoker must name itself (no third party can be forged in).
    if payload.revoked_by_pub != record.device_pub {
        return None;
    }
    // The founder / local trust anchor is un-revocable.
    if payload.revoked_device_pub == *founder {
        return None;
    }
    // Freshness floor (op_counter is a u64; 0 is the never-used baseline).
    if payload.op_counter == 0 {
        return None;
    }
    Some(TombstoneClaim {
        revoker: record.device_pub,
        revoked: payload.revoked_device_pub,
        op_counter: payload.op_counter,
    })
}

/// Honors a batch of candidate tombstone `records` against `eligible_revokers`
/// (the founder-verified-current ∪ persisted-known set — see the module docs),
/// monotonically updating `revoked`. Returns `true` iff `revoked` changed.
///
/// Tombstones are processed in ASCENDING `op_counter` order (== chronological
/// revoke order, since `op_counter` is one per-bucket monotonic
/// device-mutation counter), applying each to `revoked` as it goes, so a
/// revoker that an earlier tombstone already revoked cannot have its own later
/// tombstones honored (condition 7 — a since-revoked device signs no
/// newly-honored tombstones). Because revocation is monotonic and the founder
/// is never revoked, this single pass is sufficient (no fixpoint needed).
pub fn honor_tombstones(
    records: &[Record],
    cap: &str,
    founder: &[u8; 32],
    eligible_revokers: &BTreeSet<[u8; 32]>,
    revoked: &mut BTreeMap<[u8; 32], u64>,
) -> bool {
    let mut claims: Vec<TombstoneClaim> = records
        .iter()
        .filter_map(|rec| verify_tombstone(rec, cap, founder))
        .collect();
    // Ascending op_counter == chronological revoke order.
    claims.sort_by_key(|c| c.op_counter);

    let mut changed = false;
    for claim in claims {
        // Eligibility: the revoker must be a device this vault has ever seen
        // founder-authorized, and must not itself already be revoked (by a
        // prior persisted revocation OR one applied earlier in this ascending
        // pass). The founder is always eligible (it is unioned into the known
        // set) and can never be in `revoked` (targets equal to it are dropped
        // by `verify_tombstone`).
        if !eligible_revokers.contains(&claim.revoker) {
            continue;
        }
        if revoked.contains_key(&claim.revoker) {
            continue;
        }
        if merge_revoked(revoked, claim.revoked, claim.op_counter) {
            changed = true;
        }
    }
    changed
}

/// Removes every revoked device in `revoked` from the trusted `set`. The
/// founder is never in `revoked` (see [`verify_tombstone`]), so this can never
/// prune the trust anchor.
pub fn apply_tombstones_to_trust_set(
    set: &mut std::collections::HashSet<[u8; 32]>,
    revoked: &BTreeMap<[u8; 32], u64>,
) {
    for revoked_pub in revoked.keys() {
        set.remove(revoked_pub);
    }
}

/// Loads the locally-persisted revoked-device set from `store` meta. Returns an
/// empty map if none has ever been stored.
///
/// A corrupt/undeserializable blob is deliberately treated as EMPTY (fail
/// OPEN), not an error. This is the deliberate anti-wedge choice: honoring
/// re-reads every tombstone record from seq 0 on each sync, so an empty (or
/// garbled-then-emptied) local set self-heals — the durable tombstone records
/// re-establish it on the very next pull. Failing CLOSED here (e.g. refusing to
/// sync, or treating "can't read" as "trust nobody") would instead let a single
/// corrupt local byte wedge sync entirely. So the server-independence guarantee
/// leans on this local cache only in a bounded, self-healing way: worst case is
/// one sync where a just-corrupted cache is rebuilt from the records, after
/// which the revocation is back in force.
pub fn load_revoked(store: &Store) -> BTreeMap<[u8; 32], u64> {
    match store.get_meta(META_REVOKED_DEVICES) {
        Ok(Some(blob)) => bincode::deserialize(&blob).unwrap_or_default(),
        _ => BTreeMap::new(),
    }
}

/// Loads the locally-persisted "ever-seen founder-authorized" device set from
/// `store` meta. Empty if none stored; a corrupt blob is treated as empty for
/// the same self-healing anti-wedge reason as [`load_revoked`] — it is rebuilt
/// (unioned) from the current founder-verified set on each sync.
pub fn load_known_devices(store: &Store) -> BTreeSet<[u8; 32]> {
    match store.get_meta(META_KNOWN_DEVICES) {
        Ok(Some(blob)) => bincode::deserialize(&blob).unwrap_or_default(),
        _ => BTreeSet::new(),
    }
}

/// Persists the known-authorized device set back to `store` meta (bincode).
pub fn save_known_devices(store: &Store, known: &BTreeSet<[u8; 32]>) -> Result<()> {
    let blob = bincode::serialize(known)
        .map_err(|_| Error::Storage("failed to serialize known-device set".into()))?;
    store.put_meta(META_KNOWN_DEVICES, &blob)
}

/// Monotonically merges a freshly-verified `(revoked_pub, op_counter)` into
/// `revoked`, returning `true` iff it changed the map (a brand-new revocation,
/// or a strictly-higher `op_counter` for one already present). A stale or
/// replayed lower-or-equal `op_counter` is ignored (returns `false`).
pub fn merge_revoked(
    revoked: &mut BTreeMap<[u8; 32], u64>,
    revoked_pub: [u8; 32],
    op_counter: u64,
) -> bool {
    match revoked.get(&revoked_pub) {
        Some(&existing) if op_counter <= existing => false,
        _ => {
            revoked.insert(revoked_pub, op_counter);
            true
        }
    }
}

/// Persists the revoked-device set back to `store` meta (bincode).
pub fn save_revoked(store: &Store, revoked: &BTreeMap<[u8; 32], u64>) -> Result<()> {
    let blob = bincode::serialize(revoked)
        .map_err(|_| Error::Storage("failed to serialize revoked-device set".into()))?;
    store.put_meta(META_REVOKED_DEVICES, &blob)
}

/// Deletes any local ratchet session with each revoked peer (idempotent). A
/// failure to delete one session is logged (redacted) and skipped — it must
/// never abort sync.
pub fn delete_revoked_sessions(store: &Store, revoked: &BTreeMap<[u8; 32], u64>) {
    for revoked_pub in revoked.keys() {
        if delete_session(store, revoked_pub).is_err() {
            tracing::warn!("tombstone: failed to delete ratchet session for a revoked peer");
        }
    }
}

/// Verifies `record.sig` is a valid Ed25519 signature by `record.device_pub`
/// over `message`. Never panics on malformed key/signature bytes — both are
/// attacker-controlled wire input.
fn record_sig_is_valid(record: &Record, message: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(&record.device_pub) else {
        return false;
    };
    let Ok(sig) = Signature::try_from(record.sig.as_slice()) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn signed_tombstone(cap: &str, revoker: &IdentityKey, target: &[u8; 32], op: u64) -> Record {
        build_tombstone_record(cap, revoker, target, op).unwrap()
    }

    #[test]
    fn verify_returns_the_claim_for_a_genuine_tombstone() {
        let cap = "CAP";
        let revoker = IdentityKey::generate();
        let revoker_pub = revoker.verifying_key.to_bytes();
        let founder = [9u8; 32];
        let target = [7u8; 32];
        let rec = signed_tombstone(cap, &revoker, &target, 3);

        assert_eq!(
            verify_tombstone(&rec, cap, &founder),
            Some(TombstoneClaim {
                revoker: revoker_pub,
                revoked: target,
                op_counter: 3,
            })
        );
    }

    #[test]
    fn verify_rejects_a_tombstone_targeting_the_founder() {
        let cap = "CAP";
        let revoker = IdentityKey::generate();
        let founder = [9u8; 32];
        // Target IS the founder.
        let rec = signed_tombstone(cap, &revoker, &founder, 5);
        assert_eq!(verify_tombstone(&rec, cap, &founder), None);
    }

    #[test]
    fn verify_rejects_op_counter_zero() {
        let cap = "CAP";
        let revoker = IdentityKey::generate();
        let founder = [9u8; 32];
        let target = [7u8; 32];
        let rec = signed_tombstone(cap, &revoker, &target, 0);
        assert_eq!(verify_tombstone(&rec, cap, &founder), None);
    }

    #[test]
    fn verify_rejects_a_forged_inner_revoked_by() {
        let cap = "CAP";
        let revoker = IdentityKey::generate();
        let revoker_pub = revoker.verifying_key.to_bytes();
        let founder = [9u8; 32];
        let target = [7u8; 32];

        // Signer is a real key, but the inner `revoked_by_pub` names a
        // DIFFERENT device — the record signs correctly, but the self-naming
        // check must reject it.
        let payload = RevocationTombstone {
            revoked_device_pub: target,
            revoked_by_pub: [1u8; 32], // != signer
            op_counter: 2,
        };
        let mut rec = Record {
            item_id: tombstone_item_id(&target),
            item_type_tag: TOMBSTONE_ITEM_TYPE_TAG,
            version: 2,
            seal_format: SEAL_NONE,
            key_id: rvault_proto::EPOCH0_KEY_ID,
            nonce: [0u8; 12],
            ct: bincode::serialize(&payload).unwrap(),
            updated_at: 0,
            device_pub: revoker_pub,
            sig: Vec::new(),
            seq: 0,
        };
        rec.sig = revoker.sign(&record_signing_bytes(cap, &rec)).to_vec();
        assert_eq!(verify_tombstone(&rec, cap, &founder), None);
    }

    #[test]
    fn verify_rejects_a_tombstone_whose_item_id_does_not_match_the_target() {
        let cap = "CAP";
        let revoker = IdentityKey::generate();
        let revoker_pub = revoker.verifying_key.to_bytes();
        let founder = [9u8; 32];
        let target = [7u8; 32];

        // A well-formed, correctly-signed tombstone for `target`, but stored
        // under a DIFFERENT item_id (here, some other device's reserved id).
        // The id→target binding must reject it, so one device can't spam many
        // distinct-id records all revoking the same victim.
        let payload = RevocationTombstone {
            revoked_device_pub: target,
            revoked_by_pub: revoker_pub,
            op_counter: 2,
        };
        let mut rec = Record {
            item_id: tombstone_item_id(&[42u8; 32]), // != tombstone_item_id(target)
            item_type_tag: TOMBSTONE_ITEM_TYPE_TAG,
            version: 2,
            seal_format: SEAL_NONE,
            key_id: rvault_proto::EPOCH0_KEY_ID,
            nonce: [0u8; 12],
            ct: bincode::serialize(&payload).unwrap(),
            updated_at: 0,
            device_pub: revoker_pub,
            sig: Vec::new(),
            seq: 0,
        };
        rec.sig = revoker.sign(&record_signing_bytes(cap, &rec)).to_vec();
        assert_eq!(verify_tombstone(&rec, cap, &founder), None);
        // Sanity: the SAME payload under the CORRECT id verifies.
        let mut ok = rec.clone();
        ok.item_id = tombstone_item_id(&target);
        ok.sig = revoker.sign(&record_signing_bytes(cap, &ok)).to_vec();
        assert!(verify_tombstone(&ok, cap, &founder).is_some());
    }

    #[test]
    fn verify_rejects_a_wrong_capability_signature() {
        let revoker = IdentityKey::generate();
        let founder = [9u8; 32];
        let target = [7u8; 32];
        // Signed for CAP_A but verified against CAP_B.
        let rec = signed_tombstone("CAP_A", &revoker, &target, 1);
        assert_eq!(verify_tombstone(&rec, "CAP_B", &founder), None);
    }

    #[test]
    fn honor_ignores_a_revoker_never_seen_authorized() {
        let cap = "CAP";
        let revoker = IdentityKey::generate();
        let founder = [9u8; 32];
        let target = [7u8; 32];
        let rec = signed_tombstone(cap, &revoker, &target, 1);

        // The eligibility set does NOT contain the revoker.
        let eligible = BTreeSet::from([founder]);
        let mut revoked = BTreeMap::new();
        assert!(!honor_tombstones(
            &[rec],
            cap,
            &founder,
            &eligible,
            &mut revoked
        ));
        assert!(revoked.is_empty());
    }

    #[test]
    fn honor_accepts_a_revoker_in_the_known_set_even_if_absent_now() {
        let cap = "CAP";
        let revoker = IdentityKey::generate();
        let revoker_pub = revoker.verifying_key.to_bytes();
        let founder = [9u8; 32];
        let target = [7u8; 32];
        let rec = signed_tombstone(cap, &revoker, &target, 4);

        // The revoker is in the persisted "ever seen" eligibility set (it need
        // not be in any current server-derived set).
        let eligible = BTreeSet::from([founder, revoker_pub]);
        let mut revoked = BTreeMap::new();
        assert!(honor_tombstones(
            &[rec],
            cap,
            &founder,
            &eligible,
            &mut revoked
        ));
        assert_eq!(revoked.get(&target), Some(&4));
    }

    /// The load-bearing ascending-pass property: a device B revoked by an
    /// earlier (lower-op_counter) tombstone cannot have its OWN later tombstone
    /// honored, even though B is in the known set.
    #[test]
    fn honor_does_not_let_a_since_revoked_device_revoke_others() {
        let cap = "CAP";
        let founder_id = IdentityKey::generate();
        let founder = founder_id.verifying_key.to_bytes();
        let b = IdentityKey::generate();
        let b_pub = b.verifying_key.to_bytes();
        let victim = [7u8; 32];

        // op_counter 2: founder revokes B.
        let founder_revokes_b = signed_tombstone(cap, &founder_id, &b_pub, 2);
        // op_counter 5: B (later) tries to revoke `victim`. B is in the known
        // set, but by the time we reach op 5 B is already revoked (op 2).
        let b_revokes_victim = signed_tombstone(cap, &b, &victim, 5);

        let eligible = BTreeSet::from([founder, b_pub]);
        let mut revoked = BTreeMap::new();
        // Deliberately pass them out of order to prove the internal sort.
        let changed = honor_tombstones(
            &[b_revokes_victim, founder_revokes_b],
            cap,
            &founder,
            &eligible,
            &mut revoked,
        );
        assert!(changed);
        assert_eq!(revoked.get(&b_pub), Some(&2), "B is revoked by the founder");
        assert!(
            !revoked.contains_key(&victim),
            "a since-revoked device's later tombstone must not be honored"
        );
    }

    #[test]
    fn honor_ignores_a_revoker_already_revoked_in_a_prior_sync() {
        let cap = "CAP";
        let founder = [9u8; 32];
        let b = IdentityKey::generate();
        let b_pub = b.verifying_key.to_bytes();
        let victim = [7u8; 32];
        let b_revokes_victim = signed_tombstone(cap, &b, &victim, 5);

        let eligible = BTreeSet::from([founder, b_pub]);
        // B was revoked on an earlier sync (persisted).
        let mut revoked = BTreeMap::from([(b_pub, 2u64)]);
        assert!(!honor_tombstones(
            &[b_revokes_victim],
            cap,
            &founder,
            &eligible,
            &mut revoked
        ));
        assert!(!revoked.contains_key(&victim));
    }

    #[test]
    fn merge_is_monotonic_per_device() {
        let mut revoked = BTreeMap::new();
        let dev = [7u8; 32];
        assert!(
            merge_revoked(&mut revoked, dev, 3),
            "new revocation applies"
        );
        assert!(
            !merge_revoked(&mut revoked, dev, 3),
            "equal op_counter is a replay, ignored"
        );
        assert!(
            !merge_revoked(&mut revoked, dev, 2),
            "lower op_counter is stale, ignored"
        );
        assert!(
            merge_revoked(&mut revoked, dev, 5),
            "strictly higher op_counter advances"
        );
        assert_eq!(revoked.get(&dev), Some(&5));
    }

    #[test]
    fn apply_prunes_revoked_but_never_the_founder() {
        let founder = [9u8; 32];
        let a = [1u8; 32];
        let b = [2u8; 32];
        let mut set = HashSet::from([founder, a, b]);
        let mut revoked = BTreeMap::new();
        revoked.insert(b, 4u64);
        apply_tombstones_to_trust_set(&mut set, &revoked);
        assert!(set.contains(&founder));
        assert!(set.contains(&a));
        assert!(!set.contains(&b), "revoked device pruned");
    }
}
