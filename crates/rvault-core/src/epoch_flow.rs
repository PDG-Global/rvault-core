// SPDX-License-Identifier: AGPL-3.0-or-later
//! R1+R2 device-set epochs — signing and flows (spec §5.5–§5.9;
//! implementation step E3, on top of E2's validation).
//!
//! - **Build-time authority** (§5.5): every builder refuses to produce an
//!   epoch the calling device has no authority for — the same table as
//!   validation, enforced before anything is signed. A no-op/freshness
//!   epoch may be signed by any trusted device; adds, admin changes and
//!   renames are admin-only; removals are admin-only except the signer's
//!   own; emptying the admin set is refused outright.
//! - **Genesis** (§5.8): [`Vault::epoch_genesis_candidates`] returns the
//!   walk-derived device list with provenance for the confirmation
//!   ceremony; [`Vault::epoch_genesis_build`] refuses any admin set that
//!   is not exactly the migrating device plus explicit ticks.
//! - **Commit-then-upload** (§5.7): the flow pins the epoch locally FIRST
//!   (E2's accept path moves the control-blob pointer), records it as
//!   pending, and only then uploads. A crash between pin and upload loses
//!   nothing — the pending record survives and the next sync re-attempts.
//!   If the server rejects the upload as stale (another admin landed
//!   first), the flow adopts their epoch **validated normally** and
//!   rebuilds on top — and the pending removal stays in force locally
//!   throughout: the device being removed is never trusted in between
//!   (see [`Vault::epoch_effective_trusted`]).
//! - **Dual-write** (§5.9): a confirmed removal epoch also writes the
//!   tombstone record(s) pre-epoch clients still prune on — until an
//!   explicit marker flow ([`Vault::epoch_build_end_dual_write`]) ends the
//!   window. The marker is only ever set by that explicit flow.

use crate::epoch::{self, EpochApply};
use crate::error::{Error, Result};
use crate::sync::{SyncClient, META_SYNC_CAPABILITY, META_SYNC_SERVER_URL};
use crate::vault::Vault;
use rvault_proto::{
    device_epoch_hash, epoch_signing_bytes, DeviceEpoch, Record, EPOCH_FLAG_ENDS_DUAL_WRITE,
    EPOCH_ITEM_ID, EPOCH_ITEM_TYPE_TAG,
};
use std::collections::HashSet;

// The pending-upload state lives in `epoch` (E2's core) so the pull path
// can read it for the §5.7 override; re-exported here for flow callers.
pub use crate::epoch::{load_pending_upload, PendingUpload, META_EPOCH_UPLOAD_PENDING};

/// One row of the genesis ceremony's confirmation list (§5.8): a
/// walk-derived device and who authorized it.
#[derive(Clone, Debug)]
pub struct GenesisCandidate {
    pub device_pub: [u8; 32],
    /// The device that authorized this one into the walk (equal to
    /// `device_pub` for the founder, which anchors the chain).
    pub authorized_by: [u8; 32],
    /// True for the pinned founder (the walk's anchor).
    pub is_founder: bool,
    /// True for the device running the ceremony (pre-ticked admin, §5.8).
    pub is_self: bool,
    /// Best-effort "last seen" (unix seconds): the newest record this
    /// device has written to the bucket, computed live from the server's
    /// record list at ceremony time. `None` when it has never written.
    /// Display-only — like labels, it is server-provided text and the
    /// fingerprint next to it is the identity.
    pub last_seen_unix: Option<i64>,
}

/// The outcome of one upload-flush pass ([`Vault::flush_pending_epoch_upload`]).
#[derive(Clone, Debug, PartialEq, Eq)]
/// The result of [`Vault::backfill_epoch_chain`] (E4).
enum Backfill {
    /// The server head now covers everything before the pending epoch.
    Done,
    /// The epochs API is absent; the caller falls back to records.
    OldServer,
    /// Stopped at the first refusal or a fork; retry on the next sync.
    RetryLater(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochFlush {
    /// No pending upload.
    NothingPending,
    /// The server confirmed the epoch (and any dual-write tombstones were
    /// written, best-effort).
    Confirmed,
    /// Not confirmed yet (network error, or a stale rejection after the
    /// bounded rebase attempts). The pending record stands; the next flush
    /// retries.
    RetryLater(String),
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Label hygiene (Thomas, E3 design): labels are display text chosen by
/// whoever has authority — a malicious one could carry control or
/// bidi-override characters to spoof another device's identity on
/// trust-decision screens. Reject them here, at the same boundary as the
/// length cap (E2's `validate_structure` calls this too).
pub fn label_characters_clean(name: &str) -> bool {
    !name.chars().any(|c| {
        c.is_control()
            || ('\u{202A}'..='\u{202E}').contains(&c) // LRE RLE PDF LRO RLO
            || ('\u{2066}'..='\u{2069}').contains(&c) // LRI RLI FSI PDI
    })
}

/// Build the wire record carrying `epoch`, wrapper-signed by this vault's
/// identity (spec §5.2: reserved tag + stable item id, version =
/// op_counter, SEAL_NONE, epoch-0 key id).
fn epoch_record(
    cap: &str,
    epoch: &DeviceEpoch,
    identity: &ratchet_crypto::IdentityKey,
) -> Result<Record> {
    let mut rec = Record {
        item_id: EPOCH_ITEM_ID.to_string(),
        item_type_tag: EPOCH_ITEM_TYPE_TAG,
        version: epoch.op_counter,
        seal_format: crate::item::SEAL_NONE,
        key_id: rvault_proto::EPOCH0_KEY_ID,
        nonce: [0u8; 12],
        ct: bincode::serialize(epoch).map_err(|e| Error::Storage(e.to_string()))?,
        updated_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0),
        device_pub: identity.verifying_key.to_bytes(),
        sig: vec![],
        seq: 0, // server-authoritative
    };
    rec.sig = identity
        .sign(&rvault_proto::record_signing_bytes(cap, &rec))
        .to_vec();
    Ok(rec)
}

impl Vault {
    /// The pending epoch upload, if one stands (for "revocation pending —
    /// will retry" UX).
    pub fn epoch_pending_upload(&self) -> Result<Option<PendingUpload>> {
        crate::epoch::load_pending_upload(self.store())
    }

    /// The locally-effective trusted device set: the held epoch's devices
    /// minus any devices whose removal epoch is still pending upload
    /// (§5.7's commit-then-upload rule — the revoker never trusts the
    /// target again, including across a stale-upload rebase where the
    /// server's newer epoch still lists it). `None` when no epoch is held
    /// (admission is walk-based until cutover).
    pub fn epoch_effective_trusted(&self) -> Result<Option<HashSet<[u8; 32]>>> {
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        let Some(held) = epoch::load_current(self.store(), &cap)? else {
            return Ok(None);
        };
        let mut set: HashSet<[u8; 32]> = held.devices.iter().copied().collect();
        if let Some(pending) = self.epoch_pending_upload()? {
            for r in &pending.removals {
                set.remove(r);
            }
        }
        Ok(Some(set))
    }

    // ---------- genesis (§5.8) ----------

    /// The genesis ceremony's confirmation list: every walk-derived
    /// trusted device with provenance (who authorized it), founder and
    /// self marked. The ceremony confirms each device individually and
    /// ticks admins; nothing is silently retained or promoted.
    pub async fn epoch_genesis_candidates(
        &self,
        server_url: &str,
    ) -> Result<Vec<GenesisCandidate>> {
        self.require_control_ok()?;
        let client = SyncClient::new(server_url);
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .ok_or_else(|| Error::Sync("epoch genesis: no sync bucket".into()))?;
        let founder = self.sync_founder_pub()?;
        let entries = client.list_devices(&cap).await?;
        let trusted = crate::sync::verified_authorized_devices(
            &cap,
            &founder.ok_or_else(|| Error::Sync("epoch genesis: no founder pinned".into()))?,
            &entries,
        );
        let own = self.device_identity()?.verifying_key.to_bytes();
        // Best-effort last-seen per device: the newest record it wrote
        // (server-provided timestamps, display-only).
        let mut last_seen: std::collections::HashMap<[u8; 32], i64> =
            std::collections::HashMap::new();
        if let Ok(records) = client.list_records(&cap, 0).await {
            for r in records {
                if r.item_type_tag == rvault_proto::EPOCH_ITEM_TYPE_TAG {
                    continue; // the epoch record's writer is flow business
                }
                let e = last_seen.entry(r.device_pub).or_insert(0);
                *e = (*e).max(r.updated_at);
            }
        }
        let seen = |pk: &[u8; 32]| last_seen.get(pk).map(|ms| ms / 1000).filter(|s| *s > 0);
        let mut out: Vec<GenesisCandidate> = entries
            .iter()
            .filter(|e| trusted.contains(&e.device_pub))
            .map(|e| GenesisCandidate {
                device_pub: e.device_pub,
                authorized_by: e.authorized_by,
                is_founder: Some(e.device_pub) == founder,
                is_self: e.device_pub == own,
                last_seen_unix: seen(&e.device_pub),
            })
            .collect();
        // The founder anchors the walk but may have no entry of its own.
        if let Some(f) = founder {
            if !out.iter().any(|c| c.device_pub == f) {
                out.push(GenesisCandidate {
                    device_pub: f,
                    authorized_by: f,
                    is_founder: true,
                    is_self: f == own,
                    last_seen_unix: seen(&f),
                });
            }
        }
        out.sort_by_key(|c| c.device_pub);
        Ok(out)
    }

    /// The display view of any epoch's labels: every entry opens, or
    /// shows "Unnamed device" — the code next to it is the identity;
    /// the trust screen is never blocked on a label.
    pub fn epoch_labels_display(&self, epoch: &DeviceEpoch) -> Result<Vec<([u8; 32], String)>> {
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .ok_or_else(|| Error::Crypto("epoch labels: no sync bucket".into()))?;
        Ok(crate::epoch_label::labels_display(
            self.keyring(),
            &cap,
            &epoch.labels,
        ))
    }

    /// Build (but do not yet commit) the genesis epoch from the ceremony's
    /// choices (§5.8): `confirmed` is exactly the devices the user
    /// confirmed, with the label each gets; `admins` is exactly the ticked
    /// admins — which must include the migrating device (it is pre-ticked;
    /// the ceremony cannot untick it) and nothing unconfirmed.
    pub fn epoch_genesis_build(
        &self,
        confirmed: Vec<([u8; 32], String)>,
        admins: Vec<[u8; 32]>,
    ) -> Result<DeviceEpoch> {
        self.require_control_ok()?;
        let own = self.device_identity()?.verifying_key.to_bytes();
        if admins.is_empty() || !admins.contains(&own) {
            return Err(Error::Crypto(
                "epoch genesis: the migrating device must be an admin".into(),
            ));
        }
        let confirmed_keys: Vec<[u8; 32]> = confirmed.iter().map(|(pk, _)| *pk).collect();
        if !confirmed_keys.contains(&own) {
            return Err(Error::Crypto(
                "epoch genesis: the migrating device must be in the set".into(),
            ));
        }
        if !admins.iter().all(|a| confirmed_keys.contains(a)) {
            return Err(Error::Crypto(
                "epoch genesis: admins must be confirmed devices".into(),
            ));
        }
        let mut devices = confirmed_keys;
        devices.sort();
        let mut admins = admins;
        admins.sort();
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .ok_or_else(|| Error::Crypto("epoch genesis: no sync bucket".into()))?;
        let mut labels: Vec<([u8; 32], rvault_proto::SealedLabel)> = confirmed
            .iter()
            .map(|(pk, name)| {
                crate::epoch_label::seal_label(self.keyring(), &cap, pk, name).map(|s| (*pk, s))
            })
            .collect::<Result<_>>()?;
        labels.sort_by_key(|(pk, _)| *pk);
        let mut epoch = DeviceEpoch {
            epoch_id: 1,
            predecessor_hash: [0u8; 32],
            devices,
            admins,
            labels,
            flags: 0,
            op_counter: 1,
            signer_pub: own,
            sig: vec![],
        };
        self.sign_epoch(&mut epoch)?;
        Ok(epoch)
    }

    // ---------- mutation builders (§5.5 build-time authority) ----------

    /// Build a successor epoch removing `targets` (§5.5: an admin may
    /// remove anyone; a non-admin may remove only itself). The resulting
    /// epoch is validated structurally before it is signed — the builder
    /// never produces an epoch validation would reject.
    pub fn epoch_build_removal(&self, targets: &[[u8; 32]]) -> Result<DeviceEpoch> {
        let (cap, held, own) = self.held_and_own()?;
        let is_admin = held.admins.contains(&own);
        if !is_admin && targets != [own] {
            return Err(Error::Crypto(
                "epoch: a non-admin may only remove itself".into(),
            ));
        }
        if targets.is_empty() || !targets.iter().all(|t| held.devices.contains(t)) {
            return Err(Error::Crypto(
                "epoch: removal targets must be current devices".into(),
            ));
        }
        let mut next = self.successor_shell(&cap, &held, own)?;
        next.devices.retain(|d| !targets.contains(d));
        next.admins.retain(|d| !targets.contains(d));
        next.labels.retain(|(pk, _)| !targets.contains(pk));
        self.finish_build(&cap, next)
    }

    /// Build a successor epoch renaming one device (admin-only — §5.5:
    /// labels are what users read on trust screens).
    pub fn epoch_build_rename(&self, target: &[u8; 32], new_label: &str) -> Result<DeviceEpoch> {
        let (cap, held, own) = self.held_and_own()?;
        self.require_admin(&held, own, "rename a device")?;
        if !held.devices.contains(target) {
            return Err(Error::Crypto("epoch: rename target is not a device".into()));
        }
        let mut next = self.successor_shell(&cap, &held, own)?;
        for (pk, sealed) in &mut next.labels {
            if pk == target {
                *sealed = crate::epoch_label::seal_label(self.keyring(), &cap, target, new_label)?;
            }
        }
        self.finish_build(&cap, next)
    }

    /// Build a successor epoch adding a device with its label (admin-only,
    /// §5.5 — otherwise a stolen non-admin enrolls an ally: R1 again).
    pub fn epoch_build_add(&self, new_pub: &[u8; 32], label: &str) -> Result<DeviceEpoch> {
        let (cap, held, own) = self.held_and_own()?;
        self.require_admin(&held, own, "add a device")?;
        if held.devices.contains(new_pub) {
            return Err(Error::Crypto("epoch: device already in the set".into()));
        }
        let mut next = self.successor_shell(&cap, &held, own)?;
        next.devices.push(*new_pub);
        next.devices.sort();
        next.labels.push((
            *new_pub,
            crate::epoch_label::seal_label(self.keyring(), &cap, new_pub, label)?,
        ));
        next.labels.sort_by_key(|(pk, _)| *pk);
        self.finish_build(&cap, next)
    }

    /// Build the explicit marker epoch that ends the tombstone dual-write
    /// window (§5.9, settled decision 4 — admin-only, and ONLY ever
    /// produced by this flow; normal epochs never gain the flag).
    pub fn epoch_build_end_dual_write(&self) -> Result<DeviceEpoch> {
        let (cap, held, own) = self.held_and_own()?;
        self.require_admin(&held, own, "end the dual-write window")?;
        let mut next = self.successor_shell(&cap, &held, own)?;
        next.flags |= EPOCH_FLAG_ENDS_DUAL_WRITE;
        self.finish_build(&cap, next)
    }

    // ---------- commit-then-upload (§5.7) ----------

    /// Pin a built epoch locally and mark it pending upload. This is the
    /// commit in commit-then-upload: after it returns, the epoch is held
    /// (the control-blob pointer moved), and the pending record survives
    /// crashes and reopens. Upload happens in
    /// [`Vault::flush_pending_epoch_upload`] — call it right after this,
    /// and every sync retries while the pending record stands.
    ///
    /// Both trust-deciding inputs are derived INSIDE (review fix): the
    /// pending removals are `held.devices \ epoch.devices` computed here
    /// (point 5's "never trusted again" cannot be weakened by a caller),
    /// and the genesis trust check runs against the same walk-verified
    /// set the pull path uses, computed from the server — never a
    /// caller-supplied set.
    pub fn pin_pending_epoch(&self, epoch: &DeviceEpoch) -> Result<EpochApply> {
        self.require_control_ok()?;
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        let held = epoch::load_current(self.store(), &cap)?;
        let removals: Vec<[u8; 32]> = match &held {
            Some(h) => h
                .devices
                .iter()
                .filter(|d| !epoch.devices.contains(d))
                .copied()
                .collect(),
            None => Vec::new(),
        };
        // Genesis needs the walk-derived trust set; successors never
        // consult it (their trust chains through the held epoch).
        let trusted = if held.is_none() {
            let server_url = self
                .store()
                .get_meta(META_SYNC_SERVER_URL)?
                .map(|v| String::from_utf8_lossy(&v).into_owned())
                .ok_or_else(|| Error::Sync("epoch pin: no sync server configured".into()))?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| Error::Sync(format!("failed to start pin runtime: {e}")))?;
            let client = SyncClient::new(server_url);
            rt.block_on(self.walk_trusted_set(&client, &cap))?
        } else {
            HashSet::new()
        };
        // The built epoch must pass the same validation a pulled one
        // would — the builder and the validator must never disagree.
        let outcome = self.apply_pulled_epoch(&cap, epoch, &trusted)?;
        match outcome {
            EpochApply::AcceptedGenesis | EpochApply::AcceptedSuccessor => {
                let pending = PendingUpload {
                    epoch: epoch.clone(),
                    removals,
                    first_attempt_unix: now_unix(),
                };
                self.store().put_meta(
                    META_EPOCH_UPLOAD_PENDING,
                    &bincode::serialize(&pending).map_err(|e| Error::Storage(e.to_string()))?,
                )?;
                Ok(outcome)
            }
            other => Err(Error::Crypto(format!(
                "epoch: built epoch did not validate: {other:?}"
            ))),
        }
    }

    /// Attempt the pending epoch upload once (with the stale-rejection
    /// rebase). Called by the flows after pinning and by every sync while
    /// a pending record stands.
    pub fn flush_pending_epoch_upload(&self) -> Result<EpochFlush> {
        let server_url = self
            .store()
            .get_meta(META_SYNC_SERVER_URL)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .ok_or_else(|| Error::Sync("epoch flush: no sync server configured".into()))?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Sync(format!("failed to start flush runtime: {e}")))?;
        rt.block_on(self.flush_pending_epoch_upload_async(&server_url))
    }

    /// Backfill accepted predecessors the server is missing (E4).
    /// Returns `Done` when the server head now covers everything before
    /// `pending` (including when there was nothing to backfill);
    /// `OldServer` when the epochs API is absent (the caller falls back);
    /// `RetryLater` when a refusal or fork stops this flush — the next
    /// sync retries, per Thomas's stop-at-first-refusal rule.
    async fn backfill_epoch_chain(
        &self,
        cap: &str,
        client: &SyncClient,
        pending_epoch: &DeviceEpoch,
    ) -> Result<Backfill> {
        let Some(server_epochs) = client.epochs_all(cap, 0).await? else {
            return Ok(Backfill::OldServer);
        };
        // Paged fetch: `.last()` here is the server's TRUE head even past
        // the first 100 rows — a fork check against a mid-page row would
        // park a head that is actually just older history.
        let server_head = server_epochs.last().map(|e| e.epoch_id).unwrap_or(0);
        let chain = crate::epoch::history_chain(self.store())?;
        if chain.is_empty() {
            return Ok(Backfill::Done);
        }
        // History is local state and is treated as alterable: a row that
        // fails verification means the integrity screen (Tampered), not a
        // generic sync error.
        if let Err(e) = crate::epoch::verify_history(cap, &chain) {
            tracing::warn!("epoch: history verification failed: {e}");
            return Err(Error::ControlTampered);
        }
        if server_head > 0 {
            // Fork rule: the server's head must be an entry in our
            // history (a chain we accepted). A head we never accepted is
            // a fork — park it, never backfill over it.
            let Some(head_row) = server_epochs.last() else {
                return Ok(Backfill::Done);
            };
            let head_hash = rvault_proto::device_epoch_hash(cap, head_row);
            let accepted = chain
                .iter()
                .any(|e| rvault_proto::device_epoch_hash(cap, e) == head_hash);
            if !accepted {
                let walk = self.walk_trusted_set(client, cap).await?;
                return match self.park_server_fork(cap, head_row, &walk)? {
                    crate::epoch::EpochApply::Rejected(why) => Ok(Backfill::RetryLater(format!(
                        "server head epoch rejected: {why}"
                    ))),
                    crate::epoch::EpochApply::Parked | crate::epoch::EpochApply::ForkUnresolved => {
                        Ok(Backfill::RetryLater(
                            "server holds an epoch we never accepted; fork parked".into(),
                        ))
                    }
                    other => Ok(Backfill::RetryLater(format!(
                        "server head not in our history; not parked ({other:?})"
                    ))),
                };
            }
        }
        // Upload from head+1 onward, oldest first, stopping at the first
        // refusal (the next sync retries).
        for e in chain
            .iter()
            .filter(|e| e.epoch_id > server_head && e.epoch_id < pending_epoch.epoch_id)
        {
            match client.put_epoch(cap, e).await {
                Ok(crate::sync::EpochPutReply::Applied) => {}
                Ok(crate::sync::EpochPutReply::Unsupported) => return Ok(Backfill::OldServer),
                Ok(crate::sync::EpochPutReply::Conflict(their_head)) => {
                    // The server's head conflicts with what we hold: a
                    // genuine competition parks as a fork (§5.4 — also
                    // behind our held height, where the pull path would
                    // only call it stale), and nothing more uploads this
                    // flush.
                    let walk = self.walk_trusted_set(client, cap).await?;
                    return match self.park_server_fork(cap, &their_head, &walk)? {
                        crate::epoch::EpochApply::Rejected(why) => Ok(Backfill::RetryLater(
                            format!("server head epoch rejected: {why}"),
                        )),
                        crate::epoch::EpochApply::Parked
                        | crate::epoch::EpochApply::ForkUnresolved => Ok(Backfill::RetryLater(
                            "server holds a competing epoch; fork parked".into(),
                        )),
                        _ => Ok(Backfill::RetryLater(
                            "backfill lost the successor race; retry next sync".into(),
                        )),
                    };
                }
                Err(e) => return Ok(Backfill::RetryLater(e.to_string())),
            }
        }
        Ok(Backfill::Done)
    }

    pub(crate) async fn flush_pending_epoch_upload_async(
        &self,
        server_url: &str,
    ) -> Result<EpochFlush> {
        let Some(pending) = self.epoch_pending_upload()? else {
            return Ok(EpochFlush::NothingPending);
        };
        // A parked fork blocks all set-changing operations (§5.4) — the
        // upload waits for the user's resolution.
        if epoch::load_fork(self.store())?.is_some() {
            return Ok(EpochFlush::RetryLater("fork unresolved".into()));
        }
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .ok_or_else(|| Error::Sync("epoch flush: no sync capability".into()))?;
        let client = SyncClient::new(server_url);
        let identity = self.device_identity()?;

        // Endpoint-first (E4): a server with the epochs API validates
        // and commits the epoch transactionally. 404 means an OLD server
        // — and nothing else — so it is the only condition that sends us
        // down the legacy record path, and we remember it. Once the
        // epochs API has answered (here or on a gap-heal) we stop
        // falling back at all.
        let mut use_endpoint = !self
            .store()
            .get_meta(crate::sync::META_EPOCH_ENDPOINT)?
            .map(|v| v == b"0")
            .unwrap_or(false);
        // Backfill (E4, Thomas's rules): the server may be missing
        // accepted predecessors (pin → crash → a new pending replaced
        // the unflushed one). Upload from the server's head onward,
        // oldest first — only when the head IS in our history; otherwise
        // the server holds a chain we never accepted, which is a fork to
        // park, not a gap to fill. Every row is re-verified before it is
        // sent; history is local state and is treated as alterable.
        if use_endpoint {
            match self
                .backfill_epoch_chain(&cap, &client, &pending.epoch)
                .await
            {
                Ok(Backfill::Done) => {}
                Ok(Backfill::OldServer) => {
                    let _ = self
                        .store()
                        .put_meta(crate::sync::META_EPOCH_ENDPOINT, b"0");
                    use_endpoint = false;
                }
                Ok(Backfill::RetryLater(why)) => return Ok(EpochFlush::RetryLater(why)),
                Err(e) => return Err(e),
            }
        }
        let mut current = pending;
        for attempt in 0..3 {
            if use_endpoint {
                match client.put_epoch(&cap, &current.epoch).await {
                    Ok(crate::sync::EpochPutReply::Applied) => {
                        let _ = self
                            .store()
                            .put_meta(crate::sync::META_EPOCH_ENDPOINT, b"1");
                        return self.confirm_pending_upload(&cap, &client, &current).await;
                    }
                    Ok(crate::sync::EpochPutReply::Unsupported) => {
                        let _ = self
                            .store()
                            .put_meta(crate::sync::META_EPOCH_ENDPOINT, b"0");
                        use_endpoint = false;
                        // Fall through to the legacy record path below.
                    }
                    Ok(crate::sync::EpochPutReply::Conflict(their_epoch)) => {
                        // The server's current head arrived with the 409:
                        // rebase straight from it, no extra fetch.
                        current = match self
                            .rebase_pending_upload(&cap, &client, &current, Some(their_epoch))
                            .await?
                        {
                            Some(rebased) => rebased,
                            None => {
                                return Ok(EpochFlush::RetryLater(
                                    "could not adopt the server's newer epoch".into(),
                                ))
                            }
                        };
                        let _ = attempt;
                        continue;
                    }
                    Err(e) => return Ok(EpochFlush::RetryLater(e.to_string())),
                }
            }
            let rec = epoch_record(&cap, &current.epoch, &identity)?;
            match client.put_record(&cap, &rec).await {
                Ok(true) => {
                    return self.confirm_pending_upload(&cap, &client, &current).await;
                }
                Ok(false) => {
                    // Stale: someone else's epoch landed first. Adopt it
                    // validated normally, then rebuild ours on top — the
                    // pending removals stay excluded the whole time.
                    current = match self
                        .rebase_pending_upload(&cap, &client, &current, None)
                        .await?
                    {
                        Some(rebased) => rebased,
                        None => {
                            return Ok(EpochFlush::RetryLater(
                                "could not adopt the server's newer epoch".into(),
                            ))
                        }
                    };
                    let _ = attempt;
                }
                Err(e) => return Ok(EpochFlush::RetryLater(e.to_string())),
            }
        }
        Ok(EpochFlush::RetryLater(
            "kept losing the successor race; will retry on the next sync".into(),
        ))
    }

    /// The stale-rejection rebase: pull the server's current epoch, accept
    /// it through the normal (fully validated) path, then rebuild the
    /// pending change on top of it. The pending removals stay in force
    /// throughout — they are subtracted again in the rebuild and never
    /// re-enter [`Vault::epoch_effective_trusted`].
    async fn rebase_pending_upload(
        &self,
        cap: &str,
        client: &SyncClient,
        pending: &PendingUpload,
        head_from_conflict: Option<DeviceEpoch>,
    ) -> Result<Option<PendingUpload>> {
        // The server's current epoch: the 409 body when the endpoint
        // answered (E4), else the legacy record row.
        let their_epoch: DeviceEpoch = match head_from_conflict {
            Some(e) => e,
            None => {
                let records = client.list_records(cap, 0).await.unwrap_or_default();
                let Some(their_rec) = records
                    .iter()
                    .filter(|r| {
                        r.item_type_tag == EPOCH_ITEM_TYPE_TAG && r.item_id == EPOCH_ITEM_ID
                    })
                    .max_by_key(|r| r.version)
                else {
                    return Ok(None);
                };
                match bincode::deserialize(&their_rec.ct) {
                    Ok(e) => e,
                    Err(_) => return Ok(None),
                }
            }
        };
        // Adopt theirs through the normal path (validates structure,
        // signature, chain and authority; parks as a fork if it truly
        // competes — in which case the upload waits for the user).
        let walk = self.walk_trusted_set(client, cap).await?;
        match self.apply_pulled_epoch_for_flow(&their_epoch, &walk)? {
            EpochApply::AcceptedSuccessor
            | EpochApply::AcceptedGenesis
            | EpochApply::Noop
            | EpochApply::AcceptedRemovingUs => {}
            EpochApply::Parked | EpochApply::ForkUnresolved => {
                return Ok(None); // user must resolve first
            }
            EpochApply::Rejected(_) | EpochApply::IgnoredStale => return Ok(None),
        }
        // Rebuild our change on top of their head: same removals, applied
        // to THEIR set.
        let held = epoch::load_current(self.store(), cap)?
            .ok_or_else(|| Error::Crypto("epoch rebase: no held epoch after adopt".into()))?;
        let own = identity_pub(self)?;
        let mut next = self.successor_shell(cap, &held, own)?;
        next.devices.retain(|d| !pending.removals.contains(d));
        next.admins.retain(|d| !pending.removals.contains(d));
        next.labels.retain(|(pk, _)| !pending.removals.contains(pk));
        let rebuilt = self.finish_build(cap, next)?;
        // Pin the rebuild (accept), keeping the pending record pointing at
        // the new attempt. The removals never left force: they are not in
        // the rebuild, and the pending record never stopped subtracting
        // them from the effective set.
        self.apply_pulled_epoch_for_flow(&rebuilt, &walk)?;
        let updated = PendingUpload {
            epoch: rebuilt,
            removals: pending.removals.clone(),
            first_attempt_unix: pending.first_attempt_unix,
        };
        self.store().put_meta(
            META_EPOCH_UPLOAD_PENDING,
            &bincode::serialize(&updated).map_err(|e| Error::Storage(e.to_string()))?,
        )?;
        Ok(Some(updated))
    }

    /// The upload confirmed: clear the pending record and audit. The §5.9
    /// tombstone dual-write is GONE (E5 cutover, the maintainer's decision —
    /// the fleet is all-current, so no pre-epoch client exists to prune
    /// on it, and the server refuses 0xFF writes post-genesis): the epoch
    /// is the only device-state mechanism. The marker-epoch flow
    /// ([`Vault::epoch_build_end_dual_write`]) stays as the spec'd path
    /// should a field fleet ever need a gentler transition.
    async fn confirm_pending_upload(
        &self,
        cap: &str,
        client: &SyncClient,
        pending: &PendingUpload,
    ) -> Result<EpochFlush> {
        let _ = (cap, client, pending);
        self.store().delete_meta(META_EPOCH_UPLOAD_PENDING)?;
        Ok(EpochFlush::Confirmed)
    }

    // ---------- flow internals ----------

    /// The walk-verified trusted set, for genesis acceptance and rebase
    /// adoption (the same computation the pull path uses).
    async fn walk_trusted_set(&self, client: &SyncClient, cap: &str) -> Result<HashSet<[u8; 32]>> {
        let Some(founder) = self.sync_founder_pub()? else {
            return Ok(HashSet::new());
        };
        let entries = client.list_devices(cap).await?;
        Ok(crate::sync::verified_authorized_devices(
            cap, &founder, &entries,
        ))
    }

    /// Accept a locally-built or rebase-adopted epoch through the E2
    /// validation path (builder and validator never disagree).
    fn apply_pulled_epoch_for_flow(
        &self,
        epoch: &DeviceEpoch,
        trusted: &HashSet<[u8; 32]>,
    ) -> Result<EpochApply> {
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        self.apply_pulled_epoch(&cap, epoch, trusted)
    }

    fn held_and_own(&self) -> Result<(String, DeviceEpoch, [u8; 32])> {
        self.require_control_ok()?;
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .ok_or_else(|| Error::Crypto("epoch: no sync bucket".into()))?;
        let held = epoch::load_current(self.store(), &cap)?
            .ok_or_else(|| Error::Crypto("epoch: no epoch held (genesis first)".into()))?;
        let own = identity_pub(self)?;
        if !held.devices.contains(&own) {
            return Err(Error::Crypto(
                "epoch: this device is not in the held epoch's set".into(),
            ));
        }
        Ok((cap, held, own))
    }

    /// R6 (Thomas's review): refuse a pairing INVITE early when this
    /// device could never complete the ceremony — post-genesis, pairing
    /// adds a device via an epoch, and adds are admin-only. Better learned
    /// at `pair invite` than at `pair approve`.
    pub(crate) fn epoch_require_admin_for_pairing(&self) -> Result<()> {
        if self.epoch_effective_trusted()?.is_some() {
            let (_cap, held, own) = self.held_and_own()?;
            self.require_admin(&held, own, "pair new devices")?;
        }
        Ok(())
    }

    fn require_admin(&self, held: &DeviceEpoch, own: [u8; 32], what: &str) -> Result<()> {
        if !held.admins.contains(&own) {
            return Err(Error::NotAdmin(what.to_string()));
        }
        Ok(())
    }

    /// The successor skeleton: next id, hash link to held, sets and flags
    /// carried forward, unsigned.
    fn successor_shell(&self, cap: &str, held: &DeviceEpoch, own: [u8; 32]) -> Result<DeviceEpoch> {
        Ok(DeviceEpoch {
            epoch_id: held.epoch_id + 1,
            predecessor_hash: device_epoch_hash(cap, held),
            devices: held.devices.clone(),
            admins: held.admins.clone(),
            labels: held.labels.clone(),
            flags: held.flags,
            op_counter: held.op_counter + 1,
            signer_pub: own,
            sig: vec![],
        })
    }

    /// Sign, then structurally validate the final epoch: the builder
    /// never emits an epoch validation would reject (the accept path
    /// re-validates too, including the signature itself).
    fn finish_build(&self, cap: &str, mut epoch: DeviceEpoch) -> Result<DeviceEpoch> {
        self.sign_epoch(&mut epoch)?;
        epoch::validate_structure(&epoch)
            .map_err(|e| Error::Crypto(format!("epoch: built epoch invalid: {e}")))?;
        let _ = cap;
        Ok(epoch)
    }

    fn sign_epoch(&self, epoch: &mut DeviceEpoch) -> Result<()> {
        let identity = self.device_identity()?;
        epoch.signer_pub = identity.verifying_key.to_bytes();
        let cap = self
            .store()
            .get_meta(META_SYNC_CAPABILITY)?
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        epoch.sig = identity.sign(&epoch_signing_bytes(&cap, epoch)).to_vec();
        Ok(())
    }
}

fn identity_pub(v: &Vault) -> Result<[u8; 32]> {
    Ok(v.device_identity()?.verifying_key.to_bytes())
}
