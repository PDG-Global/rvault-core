// SPDX-License-Identifier: AGPL-3.0-only
//! R1+R2 device-set epochs — client-side validation, admission and fork
//! handling (spec §5.3, §5.4; implementation step E2).
//!
//! One signed, hash-chained [`DeviceEpoch`] names the full trusted-device
//! set. This module is the client side:
//!
//! - **Validation** ([`validate_structure`], [`validate_genesis`],
//!   [`validate_successor`]) — every §5.3 rule, including the rule-4
//!   authority exception in the one normative wording: a non-admin signer
//!   may remove **only itself**, i.e. the epoch is honored iff
//!   `E.admins == P.admins` and `E.devices == P.devices \ {signer_pub}` and
//!   `E.labels == P.labels \ {signer_pub's entry}`; any other change by a
//!   non-admin — including a label-only rename — is rejected.
//! - **Admission state** — the accepted epoch is held locally
//!   ([`META_EPOCH_CURRENT`]) and its `(id, hash)` pointer is pinned in the
//!   R5 control blob (via [`META_LATEST_EPOCH_ID`] /
//!   [`META_LATEST_EPOCH_HASH`], which the blob MACs), so a rollback of the
//!   accepted epoch on disk reads as `Tampered` at the next verification.
//! - **Forks** (§5.4) — a competing epoch at the held height, or a
//!   successor that does not extend the held chain, is **parked, never
//!   auto-resolved**: once both branches have been seen, no arriving epoch
//!   advances the held state until the user resolves the fork through
//!   [`Vault::resolve_epoch_fork`], which records the audit entry (chosen
//!   hash, rejected hash, both signers, timestamp).
//!
//! Admission of *records* is unchanged in E2 (walk-based): the epoch is
//! validated and held, not yet authoritative for record admission. The
//! server-side mirror of these rules lands with E4; the flows that produce
//! epochs (genesis, revocation) with E3.
//!
//! **Crash window (accepted, fail-closed):** acceptance writes
//! `META_EPOCH_PREVIOUS`/`META_EPOCH_CURRENT`/the pointer keys and then
//! rewrites the control blob, as separate autocommit writes (the pull path
//! holds `&Store`, and `Store::transaction` needs `&mut`). A crash
//! between them leaves the blob and the pointer mismatched, which the next
//! open reads as `Tampered` — the fail-closed direction, deliberately
//! kept over widening the borrow: a power cut costs the user an
//! export-and-review, never a silent state.

use crate::error::{Error, Result};
use crate::store::Store;
use crate::vault::Vault;
use ratchet_crypto::{Signature, VerifyingKey};
use rvault_proto::{
    device_epoch_hash, epoch_signing_bytes, DeviceEpoch, EPOCH_FLAG_ENDS_DUAL_WRITE,
};
use serde::{Deserialize, Serialize};

/// The locally-held, accepted epoch (bincode of [`DeviceEpoch`]).
/// Self-authenticating (signed and hash-chained); the pinned
/// [`META_LATEST_EPOCH_HASH`] anchors it against on-disk substitution.
pub const META_EPOCH_CURRENT: &str = "epoch_current";
/// The held epoch's **predecessor** (bincode of [`DeviceEpoch`]), kept
/// alongside so a fork challenger at the held height can be validated
/// against the same predecessor the held epoch extends (review fix: a
/// challenger is parked only if it is a valid successor of that epoch —
/// otherwise any stranger key could freeze the chain). Absent when the
/// held epoch is genesis, or after taking a challenger whose predecessor
/// we never held. Its hash must equal the held epoch's
/// `predecessor_hash` — checked on load.
pub const META_EPOCH_PREVIOUS: &str = "epoch_previous";
/// The live "latest accepted epoch" pointer, mirrored into the R5 control
/// blob on every rewrite (spec §5.3: "the epoch (its hash) is pinned in the
/// control blob"). Zero when no epoch has been accepted.
pub const META_LATEST_EPOCH_ID: &str = "epoch_latest_id";
/// See [`META_LATEST_EPOCH_ID`]. 32 bytes; zero when no epoch accepted.
pub const META_LATEST_EPOCH_HASH: &str = "epoch_latest_hash";
/// A parked fork (bincode of [`ParkedFork`]): present iff an unresolved
/// fork exists. While present, no arriving epoch is applied (§5.4).
pub const META_EPOCH_FORK: &str = "epoch_fork";
/// The locally-pinned epoch whose upload the server has not confirmed
/// yet (§5.7 commit-then-upload; bincode of [`PendingUpload`]). Written
/// by the E3 flows; read here so the pull path can tell "a fork" apart
/// from "our own unconfirmed epoch".
pub const META_EPOCH_UPLOAD_PENDING: &str = "epoch_upload_pending";
/// Append-only audit log (bincode of `Vec<AuditEntry>`): acceptances, fork
/// parkings and fork resolutions (§5.4: "recorded locally as an audit
/// entry").
pub const META_EPOCH_AUDIT: &str = "epoch_audit";
/// Set when the held epoch no longer contains this device's own key
/// (§5.3 rule 6): the device drops sync identity use; data stays readable.
pub const META_EPOCH_REMOVED: &str = "epoch_removed_device";

/// The label length cap (bytes of UTF-8). Labels exist so humans can tell
/// devices apart in fork, transfer and pairing prompts; anything longer is
/// abuse surface, not a name.
pub const MAX_LABEL_BYTES: usize = 64;

/// Every flag bit this build understands (spec §5.1). Any other bit set is
/// a hard rejection — an epoch carrying an unknown marker must not be
/// silently honored by a build that cannot interpret it.
pub const KNOWN_EPOCH_FLAGS: u64 = EPOCH_FLAG_ENDS_DUAL_WRITE;

/// Why an epoch was rejected. Each variant names exactly one spec rule, so
/// tests pin one rule each and a regression names the rule it broke.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochReject {
    /// `sig` is not exactly 64 bytes (workspace serde convention; spec §5.1).
    MalformedSignature,
    /// `epoch_id != op_counter` (they are the same counter, §5.1).
    CounterMismatch,
    /// An unknown `flags` bit is set (spec §5.1 / E1 flags word).
    UnknownFlags,
    /// `devices` is not strictly ascending and duplicate-free (§5.3 rule 5).
    DevicesNotSortedUnique,
    /// `admins` is not strictly ascending and duplicate-free (§5.3 rule 5).
    AdminsNotSortedUnique,
    /// `admins` is empty — one epoch must never strand the vault with no
    /// signing authority (§5.3 rule 5).
    AdminsEmpty,
    /// `admins` is not a subset of `devices` (§5.3 rule 5).
    AdminsNotSubset,
    /// `labels` is not sorted by pubkey with unique keys (§5.3 rule 5).
    LabelsNotSortedUnique,
    /// A label is empty or longer than [`MAX_LABEL_BYTES`].
    LabelLength,
    /// A label contains control or bidi-override characters — display
    /// text that could spoof another device on trust screens.
    LabelCharacters,
    /// The label set does not cover exactly the device set — one label per
    /// device, no label for a non-device (§5.3 rule 5).
    LabelDeviceMismatch,
    /// The signature does not verify over `epoch_signing_bytes(cap, E)`
    /// under `signer_pub` (§5.3 rule 1).
    BadSignature,
    /// Genesis: `predecessor_hash` is not `0^32` or `epoch_id` is not 1.
    BadGenesisLink,
    /// `signer_pub` is not in the *predecessor's* device set (§5.3 rule 1;
    /// for genesis: not in its own device set — an epoch cannot smuggle in
    /// a signer the previous set never trusted).
    SignerNotTrusted,
    /// `op_counter != predecessor.op_counter + 1` — not the exact
    /// successor (§5.3 rule 2).
    NotExactSuccessor,
    /// `predecessor_hash != device_epoch_hash(predecessor)` (§5.3 rule 3).
    PredecessorHashMismatch,
    /// The device/admin/label sets changed but the signer is not in the
    /// predecessor's *admin* set, and the change is not the single allowed
    /// self-removal (§5.3 rule 4, one wording).
    AuthorityViolation,
}

impl std::fmt::Display for EpochReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            EpochReject::MalformedSignature => "signature is not exactly 64 bytes",
            EpochReject::CounterMismatch => "epoch_id != op_counter",
            EpochReject::UnknownFlags => "unknown flags bit set",
            EpochReject::DevicesNotSortedUnique => "devices not sorted and unique",
            EpochReject::AdminsNotSortedUnique => "admins not sorted and unique",
            EpochReject::AdminsEmpty => "epoch would leave zero admins",
            EpochReject::AdminsNotSubset => "admins not a subset of devices",
            EpochReject::LabelsNotSortedUnique => "labels not sorted by pubkey with unique keys",
            EpochReject::LabelLength => "label empty or over the length cap",
            EpochReject::LabelCharacters => "label contains control or bidi characters",
            EpochReject::LabelDeviceMismatch => "not exactly one label per device",
            EpochReject::BadSignature => "epoch signature does not verify",
            EpochReject::BadGenesisLink => "bad genesis link (predecessor_hash or epoch_id)",
            EpochReject::SignerNotTrusted => "signer not in the trusted device set",
            EpochReject::NotExactSuccessor => "not the exact successor (op_counter)",
            EpochReject::PredecessorHashMismatch => "predecessor_hash mismatch",
            EpochReject::AuthorityViolation => {
                "set change by a non-admin that is not the signer's own removal"
            }
        };
        f.write_str(s)
    }
}

/// Structural rules that hold for every epoch, genesis or successor,
/// regardless of chain position (§5.3 rule 5 plus the wire-level rules).
pub fn validate_structure(epoch: &DeviceEpoch) -> std::result::Result<(), EpochReject> {
    if epoch.sig.len() != 64 {
        return Err(EpochReject::MalformedSignature);
    }
    if epoch.epoch_id != epoch.op_counter {
        return Err(EpochReject::CounterMismatch);
    }
    if epoch.flags & !KNOWN_EPOCH_FLAGS != 0 {
        return Err(EpochReject::UnknownFlags);
    }
    fn sorted_unique(v: &[[u8; 32]]) -> bool {
        v.windows(2).all(|w| w[0] < w[1])
    }
    if !sorted_unique(&epoch.devices) {
        return Err(EpochReject::DevicesNotSortedUnique);
    }
    if !sorted_unique(&epoch.admins) {
        return Err(EpochReject::AdminsNotSortedUnique);
    }
    if epoch.admins.is_empty() {
        return Err(EpochReject::AdminsEmpty);
    }
    if !epoch.admins.iter().all(|a| epoch.devices.contains(a)) {
        return Err(EpochReject::AdminsNotSubset);
    }
    // Labels: sorted by pubkey with unique keys; exactly one label per
    // device — a label for a non-device is as much a violation as a device
    // with no label ("one label per device", §5.3 rule 5; the self-removal
    // wording in rule 4 relies on it).
    if !epoch.labels.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(EpochReject::LabelsNotSortedUnique);
    }
    if epoch
        .labels
        .iter()
        .any(|(_, name)| name.is_empty() || name.len() > MAX_LABEL_BYTES)
    {
        return Err(EpochReject::LabelLength);
    }
    if epoch
        .labels
        .iter()
        .any(|(_, name)| !label_characters_clean(name))
    {
        return Err(EpochReject::LabelCharacters);
    }
    let label_keys: Vec<[u8; 32]> = epoch.labels.iter().map(|(pk, _)| *pk).collect();
    if label_keys != epoch.devices {
        return Err(EpochReject::LabelDeviceMismatch);
    }
    Ok(())
}

/// Label hygiene (settled in the E3 design review): labels are display
/// text chosen by whoever has authority — a malicious one could carry
/// control or bidi-override characters to spoof another device's
/// identity on trust-decision screens. Rejected at the same boundary as
/// the length cap.
pub fn label_characters_clean(name: &str) -> bool {
    !name.chars().any(|c| {
        c.is_control()
            || ('\u{202A}'..='\u{202E}').contains(&c) // LRE RLE PDF LRO RLO
            || ('\u{2066}'..='\u{2069}').contains(&c) // LRI RLI FSI PDI
    })
}

/// Verify the epoch's own signature over `epoch_signing_bytes(cap, E)`
/// under `signer_pub` (§5.3 rule 1, first half).
fn verify_epoch_sig(cap: &str, epoch: &DeviceEpoch) -> std::result::Result<(), EpochReject> {
    let vk = VerifyingKey::from_bytes(&epoch.signer_pub).map_err(|_| EpochReject::BadSignature)?;
    let sig = Signature::try_from(epoch.sig.as_slice()).map_err(|_| EpochReject::BadSignature)?;
    // verify_strict: small-order / non-canonical signatures are rejected —
    // an epoch is consensus data, malleability has no place here.
    vk.verify_strict(&epoch_signing_bytes(cap, epoch), &sig)
        .map_err(|_| EpochReject::BadSignature)
}

/// Validate a genesis epoch (no locally-held predecessor): structural
/// rules, the genesis link (`predecessor_hash == 0^32`, `epoch_id == 1`),
/// the signer in its own device set, and the signature (§5.3 rules 1 and 5
/// with no predecessor to chain from).
pub fn validate_genesis(cap: &str, epoch: &DeviceEpoch) -> std::result::Result<(), EpochReject> {
    validate_structure(epoch)?;
    if epoch.predecessor_hash != [0u8; 32] || epoch.epoch_id != 1 {
        return Err(EpochReject::BadGenesisLink);
    }
    if !epoch.devices.contains(&epoch.signer_pub) {
        return Err(EpochReject::SignerNotTrusted);
    }
    verify_epoch_sig(cap, epoch)
}

/// Validate `epoch` as the exact successor of the held `pred`
/// (§5.3 rules 1–5):
///
/// 1. the signature verifies under `signer_pub`, and `signer_pub` is in the
///    **predecessor's** device set;
/// 2. `op_counter == pred.op_counter + 1` (exact successor);
/// 3. `predecessor_hash == device_epoch_hash(cap, pred)`;
/// 4. authority: if the device, admin or label sets changed, the signer
///    must be in the predecessor's **admin** set — with exactly one
///    exception, stated identically here, in the server (§5.11) and in the
///    tests: a non-admin signer may remove **only itself**, i.e. the epoch
///    is honored iff `E.admins == P.admins` and
///    `E.devices == P.devices \ {signer_pub}` and
///    `E.labels == P.labels \ {signer_pub's entry}` (the signer's own label
///    leaves with the device). Any other change by a non-admin — including
///    a label-only rename — is rejected;
/// 5. set invariants (checked in [`validate_structure`]).
pub fn validate_successor(
    cap: &str,
    pred: &DeviceEpoch,
    epoch: &DeviceEpoch,
) -> std::result::Result<(), EpochReject> {
    validate_structure(epoch)?;
    if !pred.devices.contains(&epoch.signer_pub) {
        return Err(EpochReject::SignerNotTrusted);
    }
    verify_epoch_sig(cap, epoch)?;
    if epoch.op_counter != pred.op_counter.saturating_add(1) {
        return Err(EpochReject::NotExactSuccessor);
    }
    if epoch.predecessor_hash != device_epoch_hash(cap, pred) {
        return Err(EpochReject::PredecessorHashMismatch);
    }
    if epoch.devices != pred.devices || epoch.admins != pred.admins || epoch.labels != pred.labels {
        let is_self_removal = epoch.admins == pred.admins
            && epoch.devices
                == pred
                    .devices
                    .iter()
                    .copied()
                    .filter(|d| *d != epoch.signer_pub)
                    .collect::<Vec<_>>()
            && epoch.labels
                == pred
                    .labels
                    .iter()
                    .filter(|(pk, _)| *pk != epoch.signer_pub)
                    .cloned()
                    .collect::<Vec<_>>();
        if !is_self_removal && !pred.admins.contains(&epoch.signer_pub) {
            return Err(EpochReject::AuthorityViolation);
        }
    }
    Ok(())
}

/// A locally-pinned epoch whose upload is not yet confirmed (E3, §5.7).
/// Survives crashes and reopens; the flows re-attempt it while it
/// stands.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingUpload {
    /// The epoch to upload (already accepted locally).
    pub epoch: DeviceEpoch,
    /// Devices this epoch removes. They stay out of the
    /// locally-effective trusted set until the upload confirms —
    /// including across a stale-upload rebase, where the server's newer
    /// epoch may still list them (the E3 design-review rule).
    pub removals: Vec<[u8; 32]>,
    /// Unix time of the first upload attempt (for "revocation pending"
    /// UX).
    pub first_attempt_unix: i64,
}

/// Load the pending upload, if one stands.
pub fn load_pending_upload(store: &Store) -> Result<Option<PendingUpload>> {
    match store.get_meta(META_EPOCH_UPLOAD_PENDING)? {
        Some(raw) => bincode::deserialize(&raw)
            .map(Some)
            .map_err(|_| Error::Storage("epoch: malformed pending upload".into())),
        None => Ok(None),
    }
}

/// A parked fork (§5.4): the held branch and the challenger that competed
/// with it. Parked, never auto-resolved.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParkedFork {
    /// The branch this client already held when the challenger arrived.
    pub held: DeviceEpoch,
    /// The competing branch (same height with a different hash, or a
    /// successor that does not extend `held`).
    pub challenger: DeviceEpoch,
    /// Unix time the fork was first seen.
    pub parked_at_unix: i64,
    /// The walk-authorized device set the challenger was validated against
    /// at park time. Fork resolution re-validates against this same
    /// snapshot — the resolution is a user decision, not a re-pull, and
    /// the trust basis must not shift under it.
    pub trusted_snapshot: Vec<[u8; 32]>,
}

/// One audit-log entry (§5.4: the resolution record; acceptances and
/// parkings are logged too, so the history is complete).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub kind: AuditKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AuditKind {
    /// A genesis epoch was accepted.
    AcceptedGenesis {
        epoch_hash: [u8; 32],
        signer: [u8; 32],
    },
    /// A successor epoch was accepted and pinned.
    AcceptedSuccessor {
        epoch_hash: [u8; 32],
        signer: [u8; 32],
    },
    /// A competing epoch was parked (never auto-resolved).
    ForkParked {
        held_hash: [u8; 32],
        challenger_hash: [u8; 32],
        challenger_signer: [u8; 32],
    },
    /// The user resolved a fork: which branch was chosen, which was
    /// rejected, and both signers (§5.4's mandatory audit record).
    ForkResolved {
        chosen_hash: [u8; 32],
        rejected_hash: [u8; 32],
        chosen_signer: [u8; 32],
        rejected_signer: [u8; 32],
    },
    /// The held epoch no longer contains this device's key (§5.3 rule 6):
    /// the device dropped sync identity use; data stays readable.
    RemovedByEpoch { epoch_hash: [u8; 32] },
    /// E3: the same-height challenger turned out to race OUR OWN
    /// unconfirmed (pinned, never uploaded) epoch — not a user fork:
    /// the challenger was validated and adopted, our epoch dropped for
    /// a rebuild, and the pending removals stayed in force throughout
    /// (§5.7 as settled in the E3 design review).
    AutoRebasedOverPending {
        dropped_hash: [u8; 32],
        adopted_hash: [u8; 32],
        adopted_signer: [u8; 32],
    },
}

/// Which branch the user keeps when resolving a fork ([`Vault::resolve_epoch_fork`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkChoice {
    /// Keep the branch this client already held.
    KeepHeld,
    /// Take the challenger (abandon the held branch).
    TakeChallenger,
}

/// What happened when a pulled epoch was applied ([`Vault::apply_pulled_epoch`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochApply {
    /// The same epoch (by hash) is already held — a redelivery no-op.
    Noop,
    /// Genesis accepted and pinned.
    AcceptedGenesis,
    /// A successor accepted and pinned.
    AcceptedSuccessor,
    /// Accepted, and the epoch no longer contains this device's own key:
    /// §5.3 rule 6 applied (sync identity dropped; data stays readable).
    AcceptedRemovingUs,
    /// The epoch competes with the held chain and was parked (§5.4).
    Parked,
    /// A fork is already parked and unresolved: no arriving epoch advances
    /// the held state (§5.4).
    ForkUnresolved,
    /// The epoch is behind the held height, or ahead but not connected to
    /// it — provably stale or unverifiable from here; ignored.
    IgnoredStale,
    /// Validation failed (the reason names the rule).
    Rejected(String),
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Load the locally-held epoch, if any. Tamper-evident: the held object's
/// hash must equal the pinned [`META_LATEST_EPOCH_HASH`] — an on-disk
/// substitution of the stored epoch reads as [`Error::ControlTampered`]
/// (the pin itself is MAC'd in the R5 control blob).
pub fn load_current(store: &Store, cap: &str) -> Result<Option<DeviceEpoch>> {
    let Some(raw) = store.get_meta(META_EPOCH_CURRENT)? else {
        return Ok(None);
    };
    let epoch: DeviceEpoch = bincode::deserialize(&raw)
        .map_err(|_| Error::Storage("epoch: malformed stored epoch".into()))?;
    let pin = store.get_meta(META_LATEST_EPOCH_HASH)?.unwrap_or_default();
    let pinned: [u8; 32] = pin
        .as_slice()
        .try_into()
        .map_err(|_| Error::Storage("epoch: malformed pinned hash".into()))?;
    if device_epoch_hash(cap, &epoch) != pinned {
        return Err(Error::ControlTampered);
    }
    Ok(Some(epoch))
}

/// Load the held epoch's predecessor, if we hold one. Anchored: its hash
/// must equal the held epoch's `predecessor_hash` field — a substituted
/// predecessor reads as [`Error::ControlTampered`], same as a substituted
/// current.
pub fn load_previous(store: &Store, cap: &str) -> Result<Option<DeviceEpoch>> {
    let (Some(current), Some(raw)) = (
        load_current(store, cap)?,
        store.get_meta(META_EPOCH_PREVIOUS)?,
    ) else {
        return Ok(None);
    };
    let previous: DeviceEpoch = bincode::deserialize(&raw)
        .map_err(|_| Error::Storage("epoch: malformed stored predecessor".into()))?;
    if device_epoch_hash(cap, &previous) != current.predecessor_hash {
        return Err(Error::ControlTampered);
    }
    Ok(Some(previous))
}

/// Load the parked fork, if one is unresolved.
pub fn load_fork(store: &Store) -> Result<Option<ParkedFork>> {
    match store.get_meta(META_EPOCH_FORK)? {
        Some(raw) => bincode::deserialize(&raw)
            .map(Some)
            .map_err(|_| Error::Storage("epoch: malformed parked fork".into())),
        None => Ok(None),
    }
}

/// Load the audit log (empty when absent).
pub fn load_audit(store: &Store) -> Result<Vec<AuditEntry>> {
    match store.get_meta(META_EPOCH_AUDIT)? {
        Some(raw) => bincode::deserialize(&raw)
            .map_err(|_| Error::Storage("epoch: malformed audit log".into())),
        None => Ok(Vec::new()),
    }
}

/// True while §5.3 rule 6 has fired for this device (the held epoch removed
/// it): sync identity use is dropped; data stays readable.
pub fn removed_by_epoch(store: &Store) -> Result<bool> {
    Ok(store.get_meta(META_EPOCH_REMOVED)?.is_some())
}

fn save_fork(store: &Store, fork: &ParkedFork) -> Result<()> {
    store.put_meta(
        META_EPOCH_FORK,
        &bincode::serialize(fork).map_err(|e| Error::Storage(e.to_string()))?,
    )
}

fn append_audit(store: &Store, entry: AuditEntry) -> Result<()> {
    let mut log = load_audit(store)?;
    log.push(entry);
    store.put_meta(
        META_EPOCH_AUDIT,
        &bincode::serialize(&log).map_err(|e| Error::Storage(e.to_string()))?,
    )
}

/// A snapshot of this vault's epoch state, for the apps (fork screen,
/// "who signed" history, removed-device notice).
#[derive(Clone, Debug)]
pub struct EpochState {
    pub current: Option<DeviceEpoch>,
    pub current_hash: Option<[u8; 32]>,
    pub fork: Option<ParkedFork>,
    pub removed: bool,
}

impl Vault {
    /// The current epoch state for UI: held epoch (if any), its hash, any
    /// parked fork, and the rule-6 removed flag.
    pub fn epoch_state(&self) -> Result<EpochState> {
        let cap = self
            .store()
            .get_meta(crate::sync::META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        let current = load_current(self.store(), &cap)?;
        let current_hash = current.as_ref().map(|e| device_epoch_hash(&cap, e));
        Ok(EpochState {
            current,
            current_hash,
            fork: load_fork(self.store())?,
            removed: removed_by_epoch(self.store())?,
        })
    }

    /// The epoch audit log (acceptances, parkings, resolutions).
    pub fn epoch_audit(&self) -> Result<Vec<AuditEntry>> {
        load_audit(self.store())
    }

    /// Apply an epoch pulled from the server (§5.3, §5.4). The record-level
    /// wrapper (authorized signer, record signature) has already been
    /// verified by the pull path; this is the epoch-level decision.
    ///
    /// On acceptance the `(id, hash)` pointer is pinned in the R5 control
    /// blob — the blob is rewritten as the commit marker, after the meta
    /// pointer keys land — so a later on-disk rollback of "which epoch do I
    /// hold" reads as [`Error::ControlTampered`].
    pub(crate) fn apply_pulled_epoch(
        &self,
        cap: &str,
        epoch: &DeviceEpoch,
        trusted: &std::collections::HashSet<[u8; 32]>,
    ) -> Result<EpochApply> {
        // A fork is parked: nothing advances until the user resolves (§5.4).
        if load_fork(self.store())?.is_some() {
            return Ok(EpochApply::ForkUnresolved);
        }
        let held = load_current(self.store(), cap)?;
        let hash = device_epoch_hash(cap, epoch);

        let Some(pred) = held else {
            // No epoch held: genesis or nothing — and genesis is NOT
            // trust-on-first-use from the server (review fix): the signer
            // must be a device this client already trusts, and the genesis
            // set may drop devices but never add strangers.
            if let Err(why) = validate_genesis(cap, epoch)
                .map_err(|e| e.to_string())
                .and_then(|_| self.check_genesis_trust(epoch, trusted))
            {
                return Ok(EpochApply::Rejected(why));
            }
            return self.accept_epoch(epoch, hash, true);
        };

        let held_hash = device_epoch_hash(cap, &pred);
        if hash == held_hash {
            return Ok(EpochApply::Noop);
        }
        if epoch.epoch_id <= pred.epoch_id {
            // Same height, different content → fork. Older → provably
            // stale, can never be promoted (§5.1).
            if epoch.epoch_id == pred.epoch_id {
                // E3 (§5.7, settled in the design review): if the epoch
                // we hold is OUR OWN unconfirmed upload — pinned but
                // never confirmed by the server — this is not a user
                // fork at all: another admin simply landed first. Their
                // epoch is validated exactly like a parked challenger
                // would be, adopted, and ours is dropped for the
                // rebase; the pending record (and with it the pending
                // removals, which never stop being in force locally)
                // stands.
                if let Some(pending) = load_pending_upload(self.store())? {
                    if device_epoch_hash(cap, &pending.epoch) == held_hash {
                        if let Err(why) = self.validate_challenger(cap, epoch, trusted) {
                            return Ok(EpochApply::Rejected(why));
                        }
                        // The chain window's predecessor is the common
                        // parent both epochs extended — NOT our dropped
                        // unconfirmed epoch.
                        let common_parent = load_previous(self.store(), cap)?;
                        let applied = self.accept_epoch_with_previous(
                            epoch,
                            hash,
                            false,
                            common_parent.as_ref(),
                        )?;
                        append_audit(
                            self.store(),
                            AuditEntry {
                                at_unix: now_unix(),
                                kind: AuditKind::AutoRebasedOverPending {
                                    dropped_hash: held_hash,
                                    adopted_hash: hash,
                                    adopted_signer: epoch.signer_pub,
                                },
                            },
                        )?;
                        return Ok(applied);
                    }
                }
                return self.park_fork(cap, &pred, held_hash, epoch, trusted);
            }
            return Ok(EpochApply::IgnoredStale);
        }
        if epoch.epoch_id > pred.epoch_id.saturating_add(1) {
            // Ahead but not connected: the chain link between is missing —
            // nothing to validate against (the server serves one row, LWW;
            // it will move again). Never silently advance.
            return Ok(EpochApply::IgnoredStale);
        }
        // Height is exactly next: must chain from the held epoch. A
        // successor that names a different parent at the held height
        // claims a fork branch we do not hold — it cannot be validated
        // against anything, so it is ignored, never parked (review fix).
        if epoch.predecessor_hash != held_hash {
            return Ok(EpochApply::IgnoredStale);
        }
        match validate_successor(cap, &pred, epoch) {
            Ok(()) => self.accept_epoch(epoch, hash, false),
            Err(why) => Ok(EpochApply::Rejected(why.to_string())),
        }
    }

    /// The genesis trust anchor (review fix): with nothing held, the wire
    /// validation alone would let a server hand this client a self-signed
    /// genesis naming attacker devices. Genesis must chain to trust the
    /// client already has: the signer must be walk-authorized or the
    /// pinned founder, and every device in the set must be walk-authorized
    /// or the signer itself (the ceremony may drop devices, never add
    /// strangers).
    fn check_genesis_trust(
        &self,
        epoch: &DeviceEpoch,
        trusted: &std::collections::HashSet<[u8; 32]>,
    ) -> std::result::Result<(), String> {
        let founder = self
            .store()
            .get_meta(crate::sync::META_SYNC_FOUNDER_PUB)
            .map_err(|e| e.to_string())?
            .map(|v| <[u8; 32]>::try_from(v.as_slice()))
            .transpose()
            .map_err(|_| "epoch: malformed founder pin".to_string())?;
        let signer_trusted =
            trusted.contains(&epoch.signer_pub) || Some(epoch.signer_pub) == founder;
        if !signer_trusted {
            return Err("genesis signer is not a trusted device".to_string());
        }
        if !epoch
            .devices
            .iter()
            .all(|d| trusted.contains(d) || *d == epoch.signer_pub)
        {
            return Err("genesis set adds a device the client never trusted".to_string());
        }
        Ok(())
    }

    /// Accept a validated epoch: store it, pin the pointer in the control
    /// blob (commit marker last), audit, and apply §5.3 rule 6 when the new
    /// set no longer contains this device.
    fn accept_epoch(
        &self,
        epoch: &DeviceEpoch,
        hash: [u8; 32],
        genesis: bool,
    ) -> Result<EpochApply> {
        self.accept_epoch_with_previous(epoch, hash, genesis, None)
    }

    /// `previous_override`: the epoch to store as the chain window's
    /// predecessor instead of the outgoing one. Used by the E3
    /// unconfirmed-upload override (§5.7): the adopted epoch's
    /// predecessor is the COMMON parent (what the dropped unconfirmed
    /// epoch itself extended), not the dropped epoch.
    fn accept_epoch_with_previous(
        &self,
        epoch: &DeviceEpoch,
        hash: [u8; 32],
        genesis: bool,
        previous_override: Option<&DeviceEpoch>,
    ) -> Result<EpochApply> {
        // Never seal values we have not verified (spec §4): re-verify the
        // live control state before moving governed fields.
        self.verify_control_current()?;
        // Shift the chain window: the outgoing epoch becomes the
        // predecessor a future fork challenger is validated against (see
        // META_EPOCH_PREVIOUS). Genesis starts the window empty.
        let cap = self
            .store()
            .get_meta(crate::sync::META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        if genesis {
            self.store().delete_meta(META_EPOCH_PREVIOUS)?;
        } else if let Some(prev) = previous_override {
            self.store().put_meta(
                META_EPOCH_PREVIOUS,
                &bincode::serialize(prev).map_err(|e| Error::Storage(e.to_string()))?,
            )?;
        } else if let Some(outgoing) = load_current(self.store(), &cap)? {
            self.store().put_meta(
                META_EPOCH_PREVIOUS,
                &bincode::serialize(&outgoing).map_err(|e| Error::Storage(e.to_string()))?,
            )?;
        }
        self.store().put_meta(
            META_EPOCH_CURRENT,
            &bincode::serialize(epoch).map_err(|e| Error::Storage(e.to_string()))?,
        )?;
        self.store()
            .put_meta(META_LATEST_EPOCH_ID, &epoch.epoch_id.to_le_bytes())?;
        self.store().put_meta(META_LATEST_EPOCH_HASH, &hash)?;
        // The blob rewrite is the commit marker: the pointer is MAC'd from
        // here on, and rewinding it on disk reads as Tampered.
        self.rewrite_control_blob()?;
        append_audit(
            self.store(),
            AuditEntry {
                at_unix: now_unix(),
                kind: if genesis {
                    AuditKind::AcceptedGenesis {
                        epoch_hash: hash,
                        signer: epoch.signer_pub,
                    }
                } else {
                    AuditKind::AcceptedSuccessor {
                        epoch_hash: hash,
                        signer: epoch.signer_pub,
                    }
                },
            },
        )?;
        // §5.3 rule 6: our own key dropped out of the set — this device was
        // removed. Drop sync identity use; data stays readable.
        let own = self.device_identity()?.verifying_key.to_bytes();
        if !epoch.devices.contains(&own) {
            self.store()
                .put_meta(META_EPOCH_REMOVED, &epoch.epoch_id.to_le_bytes())?;
            append_audit(
                self.store(),
                AuditEntry {
                    at_unix: now_unix(),
                    kind: AuditKind::RemovedByEpoch { epoch_hash: hash },
                },
            )?;
            return Ok(EpochApply::AcceptedRemovingUs);
        }
        Ok(if genesis {
            EpochApply::AcceptedGenesis
        } else {
            EpochApply::AcceptedSuccessor
        })
    }

    /// Park a competing epoch (§5.4): the held branch stays; the challenger
    /// is recorded for the user's decision. A challenger is parked only if
    /// it is a **valid successor of the same predecessor the held epoch
    /// extends** (review fix): `validate_successor` against the stored
    /// predecessor — signer in that predecessor's devices, rule-4
    /// authority, the same `predecessor_hash` — or, when the held epoch is
    /// genesis, `validate_genesis` plus the genesis trust anchor. Anything
    /// else is rejected, never parked: otherwise any stranger key could
    /// freeze the chain and reach the user's "choose a branch" screen.
    fn park_fork(
        &self,
        cap: &str,
        held: &DeviceEpoch,
        held_hash: [u8; 32],
        challenger: &DeviceEpoch,
        trusted: &std::collections::HashSet<[u8; 32]>,
    ) -> Result<EpochApply> {
        if let Err(why) = self.validate_challenger(cap, challenger, trusted) {
            return Ok(EpochApply::Rejected(why));
        }
        let fork = ParkedFork {
            held: held.clone(),
            challenger: challenger.clone(),
            parked_at_unix: now_unix(),
            trusted_snapshot: trusted.iter().copied().collect(),
        };
        save_fork(self.store(), &fork)?;
        append_audit(
            self.store(),
            AuditEntry {
                at_unix: now_unix(),
                kind: AuditKind::ForkParked {
                    held_hash,
                    challenger_hash: device_epoch_hash(cap, challenger),
                    challenger_signer: challenger.signer_pub,
                },
            },
        )?;
        Ok(EpochApply::Parked)
    }

    /// Validate a fork challenger against the same predecessor the held
    /// epoch extends (see [`Vault::park_fork`]). Shared by parking and by
    /// [`Vault::resolve_epoch_fork`], which re-runs it before installing
    /// the challenger.
    fn validate_challenger(
        &self,
        cap: &str,
        challenger: &DeviceEpoch,
        trusted: &std::collections::HashSet<[u8; 32]>,
    ) -> std::result::Result<(), String> {
        match load_previous(self.store(), cap).map_err(|e| e.to_string())? {
            Some(previous) => {
                validate_successor(cap, &previous, challenger).map_err(|e| e.to_string())
            }
            None => validate_genesis(cap, challenger)
                .map_err(|e| e.to_string())
                .and_then(|_| self.check_genesis_trust(challenger, trusted)),
        }
    }

    /// The user's fork resolution (§5.4 — the only way a fork ever
    /// resolves): keep the held branch or take the challenger. Records the
    /// mandatory audit entry (chosen hash, rejected hash, both signers,
    /// timestamp). Taking the challenger re-runs the challenger validation
    /// before anything is installed.
    pub fn resolve_epoch_fork(&self, choice: ForkChoice) -> Result<()> {
        let cap = self
            .store()
            .get_meta(crate::sync::META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        let Some(fork) = load_fork(self.store())? else {
            return Err(Error::Crypto("epoch: no unresolved fork".into()));
        };
        if choice == ForkChoice::TakeChallenger {
            // Re-validate before installing: the challenger becomes the
            // held chain only if it is still a valid successor of the same
            // predecessor the outgoing epoch extends.
            let trusted: std::collections::HashSet<[u8; 32]> =
                fork.trusted_snapshot.iter().copied().collect();
            self.validate_challenger(&cap, &fork.challenger, &trusted)
                .map_err(Error::Crypto)?;
        }
        let held_hash = device_epoch_hash(&cap, &fork.held);
        let challenger_hash = device_epoch_hash(&cap, &fork.challenger);
        let (chosen_hash, rejected_hash, chosen_signer, rejected_signer) = match choice {
            ForkChoice::KeepHeld => (
                held_hash,
                challenger_hash,
                fork.held.signer_pub,
                fork.challenger.signer_pub,
            ),
            ForkChoice::TakeChallenger => (
                challenger_hash,
                held_hash,
                fork.challenger.signer_pub,
                fork.held.signer_pub,
            ),
        };
        // Resolve first (clear the park), then switch branches if asked —
        // both behind the control-state verification, since taking the
        // challenger moves blob-governed fields.
        self.verify_control_current()?;
        self.store().delete_meta(META_EPOCH_FORK)?;
        if choice == ForkChoice::TakeChallenger {
            // We never held the challenger's predecessor: the chain window
            // restarts empty (a later challenger at this height cannot be
            // validated and is rejected, never parked).
            self.store().delete_meta(META_EPOCH_PREVIOUS)?;
            self.store().put_meta(
                META_EPOCH_CURRENT,
                &bincode::serialize(&fork.challenger).map_err(|e| Error::Storage(e.to_string()))?,
            )?;
            self.store().put_meta(
                META_LATEST_EPOCH_ID,
                &fork.challenger.epoch_id.to_le_bytes(),
            )?;
            self.store()
                .put_meta(META_LATEST_EPOCH_HASH, &challenger_hash)?;
            self.rewrite_control_blob()?;
        }
        append_audit(
            self.store(),
            AuditEntry {
                at_unix: now_unix(),
                kind: AuditKind::ForkResolved {
                    chosen_hash,
                    rejected_hash,
                    chosen_signer,
                    rejected_signer,
                },
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Vault;
    use ratchet_crypto::{Signer, SigningKey};
    use rvault_proto::EPOCH_FLAG_ENDS_DUAL_WRITE;

    const CAP: &str = "sync:test-bucket";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pubof(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }

    fn label(pk: [u8; 32], name: &str) -> ([u8; 32], String) {
        (pk, name.to_string())
    }

    /// A structurally valid, signed genesis epoch over devices [a, b] with
    /// `a` the sole admin and signer.
    fn genesis(a: &SigningKey, b: &SigningKey) -> DeviceEpoch {
        let mut e = DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: sorted2(pubof(a), pubof(b)),
            admins: vec![pubof(a)],
            labels: sorted2_labels(pubof(a), pubof(b), "a phone", "b laptop"),
            flags: 0,
            op_counter: 1,
            signer_pub: pubof(a),
            sig: vec![],
        };
        e.sig = a.sign(&epoch_signing_bytes(CAP, &e)).to_vec();
        e
    }

    fn sorted2(x: [u8; 32], y: [u8; 32]) -> Vec<[u8; 32]> {
        let mut v = vec![x, y];
        v.sort();
        v
    }

    fn sorted2_labels(x: [u8; 32], y: [u8; 32], nx: &str, ny: &str) -> Vec<([u8; 32], String)> {
        let mut v = vec![label(x, nx), label(y, ny)];
        v.sort_by_key(|(pk, _)| *pk);
        v
    }

    /// Sign `e` (mutating sig) with `k` after setting `signer_pub`.
    fn resign(e: &mut DeviceEpoch, k: &SigningKey) {
        e.signer_pub = pubof(k);
        e.sig = k.sign(&epoch_signing_bytes(CAP, e)).to_vec();
    }

    /// The successor of `pred` with the same sets, signed by `k` (a
    /// freshness epoch — nothing changed).
    fn freshness(pred: &DeviceEpoch, k: &SigningKey) -> DeviceEpoch {
        let mut e = DeviceEpoch {
            epoch_id: pred.epoch_id + 1,
            predecessor_hash: device_epoch_hash(CAP, pred),
            devices: pred.devices.clone(),
            admins: pred.admins.clone(),
            labels: pred.labels.clone(),
            flags: pred.flags,
            op_counter: pred.op_counter + 1,
            signer_pub: pubof(k),
            sig: vec![],
        };
        e.sig = k.sign(&epoch_signing_bytes(CAP, &e)).to_vec();
        e
    }

    // ---------- structural rules ----------

    #[test]
    fn structure_rejects_each_broken_invariant() {
        let a = key(1);
        let b = key(2);
        let good = genesis(&a, &b);
        assert_eq!(validate_structure(&good), Ok(()));

        let cases: Vec<(fn(&DeviceEpoch) -> DeviceEpoch, EpochReject)> = vec![
            (
                |e| {
                    let mut e = e.clone();
                    e.sig = vec![0u8; 63];
                    e
                },
                EpochReject::MalformedSignature,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.op_counter += 1;
                    e
                },
                EpochReject::CounterMismatch,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.flags = EPOCH_FLAG_ENDS_DUAL_WRITE << 1;
                    e
                },
                EpochReject::UnknownFlags,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.devices.reverse();
                    if e.devices.windows(2).all(|w| w[0] < w[1]) {
                        e.devices.push(e.devices[0]);
                    }
                    e
                },
                EpochReject::DevicesNotSortedUnique,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.admins = vec![];
                    e
                },
                EpochReject::AdminsEmpty,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.admins = vec![[0xEE; 32]];
                    e
                },
                EpochReject::AdminsNotSubset,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.labels[0].1 = String::new();
                    e
                },
                EpochReject::LabelLength,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.labels[0].1 = "x".repeat(super::MAX_LABEL_BYTES + 1);
                    e
                },
                EpochReject::LabelLength,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.labels.pop();
                    e
                },
                EpochReject::LabelDeviceMismatch,
            ),
            (
                |e| {
                    let mut e = e.clone();
                    e.labels.push(([0xAB; 32], "ghost".into()));
                    e.labels.sort_by_key(|(pk, _)| *pk);
                    e
                },
                EpochReject::LabelDeviceMismatch,
            ),
        ];
        for (mutate, want) in cases {
            let e = mutate(&good);
            assert_eq!(
                validate_structure(&e),
                Err(want.clone()),
                "structural rule {want} must fire"
            );
        }
        // A duplicate device entry is caught too.
        let mut dup = good.clone();
        dup.devices.push(good.devices[0]);
        dup.devices.sort();
        assert_eq!(
            validate_structure(&dup),
            Err(EpochReject::DevicesNotSortedUnique)
        );
        // The known flag is accepted.
        let mut flagged = good.clone();
        flagged.flags = EPOCH_FLAG_ENDS_DUAL_WRITE;
        assert_eq!(validate_structure(&flagged), Ok(()));
    }

    // ---------- genesis validation ----------

    #[test]
    fn genesis_rules() {
        let a = key(1);
        let b = key(2);
        let good = genesis(&a, &b);
        assert_eq!(validate_genesis(CAP, &good), Ok(()));

        let mut nonzero_link = good.clone();
        nonzero_link.predecessor_hash = [1u8; 32];
        assert_eq!(
            validate_genesis(CAP, &nonzero_link),
            Err(EpochReject::BadGenesisLink)
        );

        let mut wrong_id = good.clone();
        wrong_id.epoch_id = 2;
        wrong_id.op_counter = 2;
        assert_eq!(
            validate_genesis(CAP, &wrong_id),
            Err(EpochReject::BadGenesisLink)
        );

        // Signer not in its own device set.
        let c = key(3);
        let mut outsider = good.clone();
        resign(&mut outsider, &c);
        assert_eq!(
            validate_genesis(CAP, &outsider),
            Err(EpochReject::SignerNotTrusted)
        );

        // Bad signature (signed for another bucket — the cap binds).
        assert_eq!(
            validate_genesis("sync:other", &good),
            Err(EpochReject::BadSignature)
        );

        // Garbage sig bytes.
        let mut garbage = good.clone();
        garbage.sig = vec![0xFF; 64];
        assert_eq!(
            validate_genesis(CAP, &garbage),
            Err(EpochReject::BadSignature)
        );
    }

    // ---------- successor validation + the authority table ----------

    #[test]
    fn successor_chain_rules() {
        let a = key(1);
        let b = key(2);
        let g = genesis(&a, &b);
        let f = freshness(&g, &a);
        assert_eq!(validate_successor(CAP, &g, &f), Ok(()));

        let mut skip = f.clone();
        skip.epoch_id = g.epoch_id + 2;
        skip.op_counter = g.op_counter + 2;
        resign(&mut skip, &a);
        assert_eq!(
            validate_successor(CAP, &g, &skip),
            Err(EpochReject::NotExactSuccessor)
        );

        let mut wrong_parent = f.clone();
        wrong_parent.predecessor_hash = [9u8; 32];
        resign(&mut wrong_parent, &a);
        assert_eq!(
            validate_successor(CAP, &g, &wrong_parent),
            Err(EpochReject::PredecessorHashMismatch)
        );

        // A signer the predecessor never contained cannot self-admit.
        let c = key(3);
        let mut smuggle = f.clone();
        resign(&mut smuggle, &c);
        assert_eq!(
            validate_successor(CAP, &g, &smuggle),
            Err(EpochReject::SignerNotTrusted)
        );
    }

    #[test]
    fn authority_table_and_the_one_self_removal_exception() {
        let a = key(1); // admin
        let b = key(2); // non-admin
        let g = genesis(&a, &b);

        // Non-admin freshness epoch (sets unchanged): allowed — any trusted
        // device may sign a no-op epoch (§5.5 table, row 1).
        let f_by_b = freshness(&g, &b);
        assert_eq!(
            validate_successor(CAP, &g, &f_by_b),
            Ok(()),
            "unchanged sets: any trusted device may sign"
        );

        // Non-admin removing ITSELF (exact shape: admins unchanged, devices
        // minus signer, labels minus the signer's own entry): allowed.
        let mut self_out = freshness(&g, &b);
        self_out.devices.retain(|d| *d != pubof(&b));
        self_out.labels.retain(|(pk, _)| *pk != pubof(&b));
        self_out.sig = b.sign(&epoch_signing_bytes(CAP, &self_out)).to_vec();
        assert_eq!(validate_successor(CAP, &g, &self_out), Ok(()));

        // Self-removal that KEEPS its own label entry: rejected (rule 5's
        // one-label-per-device — the label must leave with the device).
        let mut kept_label = freshness(&g, &b);
        kept_label.devices.retain(|d| *d != pubof(&b));
        kept_label.sig = b.sign(&epoch_signing_bytes(CAP, &kept_label)).to_vec();
        assert_eq!(
            validate_successor(CAP, &g, &kept_label),
            Err(EpochReject::LabelDeviceMismatch)
        );

        // Non-admin removing SOMEONE ELSE (the admin): rejected.
        let mut removes_admin = freshness(&g, &b);
        removes_admin.devices.retain(|d| *d != pubof(&a));
        removes_admin.admins.retain(|d| *d != pubof(&a));
        removes_admin.labels.retain(|(pk, _)| *pk != pubof(&a));
        // admins would now be b — non-empty and ⊆ devices, so only the
        // authority rule can stop it.
        removes_admin.admins = vec![pubof(&b)];
        removes_admin.sig = b.sign(&epoch_signing_bytes(CAP, &removes_admin)).to_vec();
        assert_eq!(
            validate_successor(CAP, &g, &removes_admin),
            Err(EpochReject::AuthorityViolation)
        );

        // Non-admin label-only rename: rejected (labels are what users read).
        let mut rename = freshness(&g, &b);
        rename
            .labels
            .iter_mut()
            .for_each(|(_, n)| *n = "attacker chose this".into());
        rename.sig = b.sign(&epoch_signing_bytes(CAP, &rename)).to_vec();
        assert_eq!(
            validate_successor(CAP, &g, &rename),
            Err(EpochReject::AuthorityViolation)
        );

        // Admin rename: allowed.
        let mut admin_rename = freshness(&g, &a);
        admin_rename
            .labels
            .iter_mut()
            .for_each(|(_, n)| *n = "renamed by admin".into());
        admin_rename.sig = a.sign(&epoch_signing_bytes(CAP, &admin_rename)).to_vec();
        assert_eq!(validate_successor(CAP, &g, &admin_rename), Ok(()));

        // Admin removing the non-admin: allowed.
        let mut admin_removes_b = freshness(&g, &a);
        admin_removes_b.devices.retain(|d| *d != pubof(&b));
        admin_removes_b.labels.retain(|(pk, _)| *pk != pubof(&b));
        admin_removes_b.sig = a.sign(&epoch_signing_bytes(CAP, &admin_removes_b)).to_vec();
        assert_eq!(validate_successor(CAP, &g, &admin_removes_b), Ok(()));

        // Emptying the admin set: rejected regardless of signer (rule 5).
        let mut no_admins = freshness(&g, &a);
        no_admins.admins = vec![];
        no_admins.sig = a.sign(&epoch_signing_bytes(CAP, &no_admins)).to_vec();
        assert_eq!(
            validate_successor(CAP, &g, &no_admins),
            Err(EpochReject::AdminsEmpty)
        );

        // Non-admin ADDING a device (the stolen-phone case, R1): rejected.
        let c = key(3);
        let mut adds = freshness(&g, &b);
        adds.devices.push(pubof(&c));
        adds.devices.sort();
        adds.labels.push(label(pubof(&c), "attacker's phone"));
        adds.labels.sort_by_key(|(pk, _)| *pk);
        adds.sig = b.sign(&epoch_signing_bytes(CAP, &adds)).to_vec();
        assert_eq!(
            validate_successor(CAP, &g, &adds),
            Err(EpochReject::AuthorityViolation)
        );
    }

    // ---------- vault-level: acceptance, blob pin, rule 6, forks ----------

    /// The walk-authorized set these tests judge trust against: the
    /// vault's own device (and nothing else unless a test adds to it).
    fn trusted_of(v: &Vault) -> std::collections::HashSet<[u8; 32]> {
        let own = v.device_identity().unwrap().verifying_key.to_bytes();
        std::collections::HashSet::from([own])
    }

    fn test_vault(dir: &tempfile::TempDir) -> Vault {
        let v = Vault::create(&dir.path().join("v.rvault"), b"masterpw").unwrap();
        // Epoch hashes bind the bucket capability; a vault that has synced
        // holds it in meta (`ensure_bucket`). Pin the test cap so the
        // meta-driven paths (`epoch_state`, fork resolution) hash with the
        // same cap the tests apply epochs under.
        v.store()
            .put_meta(crate::sync::META_SYNC_CAPABILITY, CAP.as_bytes())
            .unwrap();
        // The capability is a blob-governed field: re-seal, exactly like
        // `ensure_bucket` does after pinning it.
        v.rewrite_control_blob().unwrap();
        v
    }

    /// Genesis whose device set is exactly this vault's own device, admin
    /// and signer — the shape E3's ceremony will produce for a fresh
    /// single-device bucket.
    fn own_genesis(v: &Vault) -> DeviceEpoch {
        let id = v.device_identity().unwrap();
        let own = id.verifying_key.to_bytes();
        let mut e = DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: vec![own],
            admins: vec![own],
            labels: vec![label(own, "this phone")],
            flags: 0,
            op_counter: 1,
            signer_pub: own,
            sig: vec![],
        };
        e.sig = id.sign(&epoch_signing_bytes(CAP, &e)).to_vec();
        e
    }

    #[test]
    fn accepted_epoch_is_pinned_in_the_control_blob() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(&dir);
        // No sync capability pinned in this unit vault: apply under the
        // test cap, which pins the same way.
        let g = own_genesis(&v);
        let hash = device_epoch_hash(CAP, &g);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap(),
            EpochApply::AcceptedGenesis
        );
        assert_eq!(
            v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap(),
            EpochApply::Noop,
            "redelivery of the held epoch is a no-op"
        );
        // The blob's epoch pointer moved: read it back through the blob.
        let state = crate::control::verify_on_open(v.store(), v.keyring().kwk()).unwrap();
        assert_eq!(state, crate::control::ControlState::Verified);
        let fields = crate::control::read_fields(v.store()).unwrap();
        assert_eq!(fields.latest_epoch_id, 1);
        assert_eq!(fields.latest_epoch_hash, hash);

        // Rolling the pointer back on disk reads as Tampered at the next
        // verification — the R5 pin does its job.
        v.store()
            .put_meta(META_LATEST_EPOCH_ID, &0u64.to_le_bytes())
            .unwrap();
        v.store()
            .put_meta(META_LATEST_EPOCH_HASH, &[0u8; 32])
            .unwrap();
        assert!(matches!(
            crate::control::verify_current(v.store(), v.keyring().kwk()),
            Err(Error::ControlTampered)
        ));
        // And the stored epoch object itself is anchored: substituting it
        // is tamper too.
        v.store()
            .put_meta(META_LATEST_EPOCH_ID, &1u64.to_le_bytes())
            .unwrap();
        v.store().put_meta(META_LATEST_EPOCH_HASH, &hash).unwrap();
        let a = key(9);
        let other = genesis(&a, &key(10));
        v.store()
            .put_meta(META_EPOCH_CURRENT, &bincode::serialize(&other).unwrap())
            .unwrap();
        assert!(matches!(
            load_current(v.store(), CAP),
            Err(Error::ControlTampered)
        ));
    }

    #[test]
    fn successor_acceptance_and_audit() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(&dir);
        let id = v.device_identity().unwrap();
        let g = own_genesis(&v);
        v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap();
        let f = {
            let mut e = freshness(&g, &id.signing_key);
            e.sig = id.sign(&epoch_signing_bytes(CAP, &e)).to_vec();
            e
        };
        assert_eq!(
            v.apply_pulled_epoch(CAP, &f, &trusted_of(&v)).unwrap(),
            EpochApply::AcceptedSuccessor
        );
        let log = load_audit(v.store()).unwrap();
        assert!(matches!(log[0].kind, AuditKind::AcceptedGenesis { .. }));
        assert!(matches!(log[1].kind, AuditKind::AcceptedSuccessor { .. }));
        // An invalid successor is rejected and changes nothing.
        let mut bad = freshness(&f, &id.signing_key);
        bad.sig = id.sign(&epoch_signing_bytes(CAP, &bad)).to_vec();
        bad.sig[10] ^= 0xFF; // forged: signature no longer verifies
        assert_eq!(
            v.apply_pulled_epoch(CAP, &bad, &trusted_of(&v)).unwrap(),
            EpochApply::Rejected(EpochReject::BadSignature.to_string())
        );
        let state = v.epoch_state().unwrap();
        assert_eq!(state.current.unwrap().epoch_id, f.epoch_id);
    }

    #[test]
    fn rule6_self_removal_drops_sync_use_but_keeps_reads() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = test_vault(&dir);
        // Held epoch contains us; the successor (signed by the admin —
        // which, in this fixture, is a *different* device still in the set)
        // removes us. Build a two-device epoch where the vault's device is
        // NOT the admin: admin = external key, vault's device = member.
        let id = v.device_identity().unwrap();
        let own = id.verifying_key.to_bytes();
        let admin = key(7);
        let mut g = DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: sorted2(own, pubof(&admin)),
            admins: vec![pubof(&admin)],
            labels: sorted2_labels(own, pubof(&admin), "this phone", "admin laptop"),
            flags: 0,
            op_counter: 1,
            signer_pub: pubof(&admin),
            sig: vec![],
        };
        g.sig = admin.sign(&epoch_signing_bytes(CAP, &g)).to_vec();
        // The walk-authorized set here covers both paired devices.
        let trusted = std::collections::HashSet::from([own, pubof(&admin)]);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &g, &trusted).unwrap(),
            EpochApply::AcceptedGenesis
        );

        // Admin signs the epoch removing us.
        let mut out = freshness(&g, &admin);
        out.devices.retain(|d| *d != own);
        out.labels.retain(|(pk, _)| *pk != own);
        out.sig = admin.sign(&epoch_signing_bytes(CAP, &out)).to_vec();
        assert_eq!(
            v.apply_pulled_epoch(CAP, &out, &trusted).unwrap(),
            EpochApply::AcceptedRemovingUs
        );
        assert!(removed_by_epoch(v.store()).unwrap());
        assert!(matches!(
            load_audit(v.store()).unwrap().last().unwrap().kind,
            AuditKind::RemovedByEpoch { .. }
        ));
        // Sync identity use is refused; reads and export stay open.
        assert!(matches!(v.sync("http://127.0.0.1:1"), Err(Error::Sync(_))));
        assert!(v.list().is_ok());
        assert!(v.exportable_logins().is_ok());
    }

    #[test]
    fn forks_park_and_never_auto_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(&dir);
        let id = v.device_identity().unwrap();
        let g = own_genesis(&v);
        v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap();

        // A competing epoch at the same height, signed by the same admin
        // (compromised-signer case): structurally valid, valid signature,
        // different content (different label).
        let mut challenger = own_genesis(&v);
        challenger.labels[0].1 = "renamed by attacker".into();
        challenger.sig = id.sign(&epoch_signing_bytes(CAP, &challenger)).to_vec();
        assert_eq!(
            v.apply_pulled_epoch(CAP, &challenger, &trusted_of(&v))
                .unwrap(),
            EpochApply::Parked
        );
        // Held state unchanged.
        let state = v.epoch_state().unwrap();
        assert_eq!(state.current_hash.unwrap(), device_epoch_hash(CAP, &g));
        assert!(state.fork.is_some());

        // While unresolved, NOTHING advances — not even an n+2 that extends
        // one branch (§5.4: "no arriving epoch ... silently advances it").
        let n2 = freshness(&challenger, &id.signing_key);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &n2, &trusted_of(&v)).unwrap(),
            EpochApply::ForkUnresolved
        );
        let state = v.epoch_state().unwrap();
        assert_eq!(state.current_hash.unwrap(), device_epoch_hash(CAP, &g));

        // A garbage challenger is rejected, not parked (no fake fork screens).
        let mut garbage = own_genesis(&v);
        garbage.labels[0].1 = "unsigned rename".into();
        garbage.sig = vec![0xEE; 64];
        // (No fork parked at this point? Resolve first to test cleanly.)
        v.resolve_epoch_fork(ForkChoice::KeepHeld).unwrap();
        assert!(matches!(
            v.apply_pulled_epoch(CAP, &garbage, &trusted_of(&v))
                .unwrap(),
            EpochApply::Rejected(_)
        ));
        assert!(v.epoch_state().unwrap().fork.is_none());

        // Park again, then take the challenger: the pin moves, the audit
        // entry carries both hashes and both signers.
        v.apply_pulled_epoch(CAP, &challenger, &trusted_of(&v))
            .unwrap();
        v.resolve_epoch_fork(ForkChoice::TakeChallenger).unwrap();
        let state = v.epoch_state().unwrap();
        assert_eq!(
            state.current_hash.unwrap(),
            device_epoch_hash(CAP, &challenger)
        );
        assert!(state.fork.is_none());
        let log = load_audit(v.store()).unwrap();
        let resolutions: Vec<_> = log
            .iter()
            .filter(|e| matches!(e.kind, AuditKind::ForkResolved { .. }))
            .collect();
        assert_eq!(resolutions.len(), 2);
        if let AuditKind::ForkResolved {
            chosen_hash,
            rejected_hash,
            ..
        } = &resolutions[1].kind
        {
            assert_eq!(*chosen_hash, device_epoch_hash(CAP, &challenger));
            assert_eq!(*rejected_hash, device_epoch_hash(CAP, &g));
        } else {
            unreachable!()
        }
        // After taking the challenger, its freshness successor validates
        // against the new held chain.
        let n2b = freshness(&challenger, &id.signing_key);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &n2b, &trusted_of(&v)).unwrap(),
            EpochApply::AcceptedSuccessor
        );
    }

    #[test]
    fn stale_and_gap_epochs_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(&dir);
        let id = v.device_identity().unwrap();
        let g = own_genesis(&v);
        v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap();
        let f1 = freshness(&g, &id.signing_key);
        v.apply_pulled_epoch(CAP, &f1, &trusted_of(&v)).unwrap();

        // Older than held: ignored, never promoted.
        let mut older = own_genesis(&v);
        older.labels[0].1 = "older branch".into();
        older.sig = id.sign(&epoch_signing_bytes(CAP, &older)).to_vec();
        assert_eq!(
            v.apply_pulled_epoch(CAP, &older, &trusted_of(&v)).unwrap(),
            EpochApply::IgnoredStale
        );

        // Ahead but not connected (gap): ignored, never silently advances.
        let f2 = freshness(&f1, &id.signing_key);
        let mut gap = freshness(&f2, &id.signing_key);
        gap.sig = id.sign(&epoch_signing_bytes(CAP, &gap)).to_vec();
        assert_eq!(
            v.apply_pulled_epoch(CAP, &gap, &trusted_of(&v)).unwrap(),
            EpochApply::IgnoredStale
        );
        assert_eq!(
            v.epoch_state().unwrap().current.unwrap().epoch_id,
            f1.epoch_id
        );
    }

    // ---------- review round 2: trust enters only through the chain ----------

    /// A two-admin chain at height 2: genesis by `a` over [a, b], then a
    /// freshness successor at height 2 also by `a`. Returns the vault with
    /// height-2 held, plus the keys and the trusted set.
    fn two_admin_chain() -> (
        tempfile::TempDir,
        Vault,
        SigningKey,
        SigningKey,
        DeviceEpoch,
        std::collections::HashSet<[u8; 32]>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(&dir);
        let a = key(1);
        let b = key(2);
        // The vault's own device is a third key; include it so its "own
        // key" check never interferes with these chain tests.
        let own = v.device_identity().unwrap().verifying_key.to_bytes();
        let mut devices = sorted2(pubof(&a), pubof(&b));
        devices.push(own);
        devices.sort();
        let mut admins = sorted2(pubof(&a), pubof(&b));
        let mut labels: Vec<([u8; 32], String)> = devices
            .iter()
            .map(|pk| {
                (
                    *pk,
                    if *pk == pubof(&a) {
                        "a".into()
                    } else if *pk == pubof(&b) {
                        "b".into()
                    } else {
                        "me".into()
                    },
                )
            })
            .collect();
        labels.sort_by_key(|(pk, _)| *pk);
        let mut g = DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: devices.clone(),
            admins: admins.clone(),
            labels: labels.clone(),
            flags: 0,
            op_counter: 1,
            signer_pub: pubof(&a),
            sig: vec![],
        };
        g.sig = a.sign(&epoch_signing_bytes(CAP, &g)).to_vec();
        let trusted = std::collections::HashSet::from([pubof(&a), pubof(&b), own]);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &g, &trusted).unwrap(),
            EpochApply::AcceptedGenesis
        );
        let f = freshness(&g, &a);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &f, &trusted).unwrap(),
            EpochApply::AcceptedSuccessor
        );
        (dir, v, a, b, g, trusted)
    }

    #[test]
    fn stranger_challenger_is_rejected_not_parked() {
        let (_dir, v, a, _b, _g, trusted) = two_admin_chain();
        // A key nobody trusts signs a same-height epoch listing itself.
        let stranger = key(0xEE);
        let mut fake = freshness(&v.epoch_state().unwrap().current.unwrap(), &a);
        resign(&mut fake, &stranger);
        assert!(matches!(
            v.apply_pulled_epoch(CAP, &fake, &trusted).unwrap(),
            EpochApply::Rejected(_)
        ));
        assert!(
            v.epoch_state().unwrap().fork.is_none(),
            "a stranger must never reach the fork screen"
        );
        // And the chain still advances: a legitimate next epoch applies.
        let nxt = freshness(&v.epoch_state().unwrap().current.unwrap(), &a);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &nxt, &trusted).unwrap(),
            EpochApply::AcceptedSuccessor
        );
    }

    #[test]
    fn challenger_violating_rule4_is_rejected_not_parked() {
        // Fixture: a is the sole admin, b a member (rule-4 applies to b).
        let dir = tempfile::tempdir().unwrap();
        let v2 = test_vault(&dir);
        let a = key(1);
        let b = key(2);
        let own = v2.device_identity().unwrap().verifying_key.to_bytes();
        let mut devices = sorted2(pubof(&a), pubof(&b));
        devices.push(own);
        devices.sort();
        let mut labels: Vec<([u8; 32], String)> = devices
            .iter()
            .map(|pk| {
                (
                    *pk,
                    if *pk == pubof(&a) {
                        "a".into()
                    } else if *pk == pubof(&b) {
                        "b".into()
                    } else {
                        "me".into()
                    },
                )
            })
            .collect();
        labels.sort_by_key(|(pk, _)| *pk);
        let mut g = DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices,
            admins: vec![pubof(&a)], // only a is admin; b is a member
            labels,
            flags: 0,
            op_counter: 1,
            signer_pub: pubof(&a),
            sig: vec![],
        };
        g.sig = a.sign(&epoch_signing_bytes(CAP, &g)).to_vec();
        let trusted = std::collections::HashSet::from([pubof(&a), pubof(&b), own]);
        v2.apply_pulled_epoch(CAP, &g, &trusted).unwrap();
        let f = freshness(&g, &a);
        v2.apply_pulled_epoch(CAP, &f, &trusted).unwrap();

        // Challenger at height 2 signed by b (in the predecessor's
        // devices) that removes the admin — a rule-4 violation.
        let mut evil = freshness(&g, &b);
        evil.devices.retain(|d| *d != pubof(&a));
        evil.admins.retain(|d| *d != pubof(&a));
        evil.labels.retain(|(pk, _)| *pk != pubof(&a));
        evil.admins = vec![pubof(&b)];
        resign(&mut evil, &b);
        assert!(matches!(
            v2.apply_pulled_epoch(CAP, &evil, &trusted).unwrap(),
            EpochApply::Rejected(_)
        ));
        assert!(v2.epoch_state().unwrap().fork.is_none());
    }

    #[test]
    fn genuine_fork_between_two_admins_parks_and_both_choices_install() {
        let (_dir, v, a, b, g, trusted) = two_admin_chain();
        // Held: height 2 by a (already applied). Challenger at height 2 by
        // b — a valid successor of the SAME predecessor (g), changing only
        // b's own label... but a label change needs admin authority, and b
        // IS an admin in g, so it validates.
        let mut challenger = freshness(&g, &b);
        challenger
            .labels
            .iter_mut()
            .for_each(|(_, n)| *n = "b's rename".into());
        challenger.sig = b.sign(&epoch_signing_bytes(CAP, &challenger)).to_vec();
        assert_eq!(
            v.apply_pulled_epoch(CAP, &challenger, &trusted).unwrap(),
            EpochApply::Parked
        );
        let fork = v.epoch_state().unwrap().fork.unwrap();
        assert_eq!(
            device_epoch_hash(CAP, &fork.challenger),
            device_epoch_hash(CAP, &challenger)
        );

        // KeepHeld: state unchanged, fork cleared, audit written.
        v.resolve_epoch_fork(ForkChoice::KeepHeld).unwrap();
        assert!(v.epoch_state().unwrap().fork.is_none());
        assert_eq!(v.epoch_state().unwrap().current.unwrap().epoch_id, 2);
        // Park the same fork again and take the challenger: it installs,
        // and the chain window restarts (a further same-height challenger
        // now has no held predecessor to validate against → rejected).
        assert_eq!(
            v.apply_pulled_epoch(CAP, &challenger, &trusted).unwrap(),
            EpochApply::Parked
        );
        v.resolve_epoch_fork(ForkChoice::TakeChallenger).unwrap();
        let state = v.epoch_state().unwrap();
        assert_eq!(
            state.current_hash.unwrap(),
            device_epoch_hash(CAP, &challenger)
        );
        let mut second = freshness(&g, &a);
        second
            .labels
            .iter_mut()
            .for_each(|(_, n)| *n = "a strikes back".into());
        second.sig = a.sign(&epoch_signing_bytes(CAP, &second)).to_vec();
        assert!(matches!(
            v.apply_pulled_epoch(CAP, &second, &trusted).unwrap(),
            EpochApply::Rejected(_)
        ));
    }

    #[test]
    fn next_height_non_extending_successor_is_ignored_not_parked() {
        let (_dir, v, a, _b, _g, trusted) = two_admin_chain();
        // Claims height 3 but names a parent we do not hold.
        let mut bogus = freshness(&v.epoch_state().unwrap().current.unwrap(), &a);
        bogus.predecessor_hash = [0x77; 32];
        bogus.sig = a.sign(&epoch_signing_bytes(CAP, &bogus)).to_vec();
        assert_eq!(
            v.apply_pulled_epoch(CAP, &bogus, &trusted).unwrap(),
            EpochApply::IgnoredStale
        );
        assert!(v.epoch_state().unwrap().fork.is_none());
    }

    #[test]
    fn genesis_trust_anchor() {
        // A self-signed stranger genesis is rejected.
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(&dir);
        let stranger = key(0x77);
        let g = genesis(&stranger, &key(0x78));
        assert!(matches!(
            v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap(),
            EpochApply::Rejected(_)
        ));
        assert!(v.epoch_state().unwrap().current.is_none());

        // A genesis from a trusted device that ADDS an unknown device is
        // rejected.
        let id = v.device_identity().unwrap();
        let own = id.verifying_key.to_bytes();
        let unknown = key(0x42);
        let mut adds = own_genesis(&v);
        adds.devices.push(pubof(&unknown));
        adds.devices.sort();
        adds.labels.push(label(pubof(&unknown), "mystery"));
        adds.labels.sort_by_key(|(pk, _)| *pk);
        adds.sig = id.sign(&epoch_signing_bytes(CAP, &adds)).to_vec();
        assert!(matches!(
            v.apply_pulled_epoch(CAP, &adds, &trusted_of(&v)).unwrap(),
            EpochApply::Rejected(_)
        ));
        assert!(v.epoch_state().unwrap().current.is_none());

        // The same genesis IS accepted once the walk authorized that
        // device (the pairing case: the new device joined first).
        let trusted = std::collections::HashSet::from([own, pubof(&unknown)]);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &adds, &trusted).unwrap(),
            EpochApply::AcceptedGenesis
        );
    }

    /// The pin for gate arm 2 (Patrick, re-landing condition): the
    /// signer-trust rule must bite on its own. A genesis signed by a
    /// device that is neither walk-authorized nor the pinned founder —
    /// whose set contains only devices the client DOES trust plus the
    /// signer itself, so the "no strangers" check alone passes — is
    /// rejected at BOTH check sites:
    #[test]
    fn untrusted_signer_genesis_is_rejected_at_both_sites() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(&dir);
        let id = v.device_identity().unwrap();
        let own = id.verifying_key.to_bytes();
        let stranger = key(0x99);

        // Site 1: the pull path. Genesis signed by the stranger, devices
        // = [own, stranger] — every device is trusted or the signer, so
        // only the signer rule can refuse it.
        let mut g = DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices: sorted2(own, pubof(&stranger)),
            admins: vec![pubof(&stranger)],
            labels: sorted2_labels(own, pubof(&stranger), "this phone", "server's pick"),
            flags: 0,
            op_counter: 1,
            signer_pub: pubof(&stranger),
            sig: vec![],
        };
        g.sig = stranger.sign(&epoch_signing_bytes(CAP, &g)).to_vec();
        assert_eq!(
            v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap(),
            EpochApply::Rejected("genesis signer is not a trusted device".to_string()),
            "a genesis signed by a stranger must not be pinned"
        );
        assert!(v.epoch_state().unwrap().current.is_none());

        // Accept the legitimate genesis first (signed by our own device),
        // then site 2: the challenger path. A same-height challenger
        // genesis signed by the stranger — same shape — must be rejected,
        // never parked.
        let good = own_genesis(&v);
        assert_eq!(
            v.apply_pulled_epoch(CAP, &good, &trusted_of(&v)).unwrap(),
            EpochApply::AcceptedGenesis
        );
        assert_eq!(
            v.apply_pulled_epoch(CAP, &g, &trusted_of(&v)).unwrap(),
            EpochApply::Rejected("genesis signer is not a trusted device".to_string()),
            "a stranger-signed challenger must never reach the fork screen"
        );
        assert!(v.epoch_state().unwrap().fork.is_none());
    }
}
