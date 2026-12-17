// SPDX-License-Identifier: AGPL-3.0-or-later
//! Server-side epoch enforcement (R1/R2 E4, spec §5.3).
//!
//! Until a bucket has an epoch head the server authorizes writes from
//! its devices table, exactly as before E4. Once a genesis lands, the
//! materialized device set of the LATEST epoch is the authorization
//! source: a revoked device is refused on its next write — including
//! record writes, pairing deposits and queue deposits — without waiting
//! for any client. (Reads still work for it, until key rotation; the
//! threat model states this.)
//!
//! Every epoch write is validated with exactly the pure functions in
//! [`rvault_proto`] the client uses — this crate never depends on
//! rvault-core. Chain validation is against the STORED head only (never
//! a client-supplied predecessor), and the authorization check, epoch
//! row insert, head pointer move and the legacy `0xFE` record row all
//! commit in ONE transaction, so two competing successors cannot both
//! land and a crash cannot leave the pointer ahead of the row.
//!
//! Retry semantics: re-PUTting the identical epoch is idempotent
//! (AlreadyCurrent → 200); a DIFFERENT epoch at the head's own id is a
//! conflict answered with the current head blob, which is exactly what
//! the client's stale-upload rebase (AutoRebasedOverPending) needs.

use rusqlite::{params, Connection, OptionalExtension};
use rvault_proto::{
    authorize_device_bytes, validate_genesis, validate_successor, DeviceEpoch, EpochReject,
    MAX_EPOCH_BLOB_BYTES,
};
use std::collections::HashSet;

use crate::store::{now_unix, ServerError};

/// The outcome of a validated epoch write.
#[derive(Debug)]
pub enum PutEpochOutcome {
    /// The epoch validated and is now the head.
    Applied,
    /// The identical epoch already is the head (a retry) — idempotent 200.
    AlreadyCurrent,
    /// A different epoch claims the head's own id. Carries the current
    /// head blob for the client's rebase flow.
    Conflict(Vec<u8>),
}

/// The walk's three faces: the verified-authorized set, the self-authorized
/// ROOTS (the un-revocable trust anchors), and each device's row op_counter
/// (the counter at which it was authorized — the baseline a tombstone's
/// counter must beat to be "fresh for that signer", Thomas's R3 rule 4).
fn walk_details(
    conn: &Connection,
    cap: &str,
) -> Result<
    (
        HashSet<[u8; 32]>,
        HashSet<[u8; 32]>,
        std::collections::HashMap<[u8; 32], u64>,
    ),
    ServerError,
> {
    let mut stmt = conn.prepare(
        "SELECT device_pub, authorized_by, auth_sig, op_counter FROM devices WHERE cap = ?1",
    )?;
    let rows: Vec<([u8; 32], [u8; 32], Vec<u8>, u64)> = stmt
        .query_map(params![cap], |r| {
            Ok((
                <[u8; 32]>::try_from(r.get::<_, Vec<u8>>(0)?.as_slice()).unwrap_or([0u8; 32]),
                <[u8; 32]>::try_from(r.get::<_, Vec<u8>>(1)?.as_slice()).unwrap_or([0u8; 32]),
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)? as u64,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut trusted: HashSet<[u8; 32]> = HashSet::new();
    let mut roots: HashSet<[u8; 32]> = HashSet::new();
    for (dev, auth, _, _) in &rows {
        if dev == auth {
            trusted.insert(*dev);
            roots.insert(*dev);
        }
    }
    let mut remaining: Vec<&([u8; 32], [u8; 32], Vec<u8>, u64)> = rows.iter().collect();
    loop {
        let mut admitted = false;
        remaining.retain(|(dev, auth, sig, counter)| {
            if trusted.contains(dev) {
                return false;
            }
            if !trusted.contains(auth) {
                return true;
            }
            let signing_bytes = authorize_device_bytes(cap, dev, *counter);
            let verified = (|| {
                use ratchet_crypto::Verifier;
                let vk = ed25519_dalek::VerifyingKey::from_bytes(auth).ok()?;
                let sig = ed25519_dalek::Signature::try_from(sig.as_slice()).ok()?;
                vk.verify(&signing_bytes, &sig).ok()
            })()
            .is_some();
            if verified {
                trusted.insert(*dev);
                admitted = true;
            }
            false
        });
        if !admitted {
            break;
        }
    }
    let counters = rows.iter().map(|(d, _, _, c)| (*d, *c)).collect();
    Ok((trusted, roots, counters))
}

/// The genesis anchor (E4 rule 1, hardened by E5's R3 fix): the
/// walk-authorized set minus every device with a VERIFIED tombstone.
///
/// A tombstone counts only if ALL of Thomas's four admission rules hold:
/// the record is intrinsically valid ([`rvault_proto::verify_tombstone_against`]
/// — bucket-bound signature, id→target binding, revoker names itself,
/// target not a walk root, op_counter != 0); the SIGNER is in the
/// walk-authorized set; and the op_counter is FRESH for that signer
/// (strictly above the counter its own device row was authorized at, so a
/// replayed pre-authorization tombstone earns nothing). Before E5,
/// `tombstoned_set` trusted any row whose id matched — any authorized
/// device could lock an honest one out of genesis (THREAT.md R3).
///
/// Deliberate divergence from the client's ascending-counter honoring
/// (`tombstone::honor_tombstones` condition 7): admission here is a
/// per-tombstone set decision, so MUTUAL revocation (A tombstones B and B
/// tombstones A) excludes BOTH, deterministically — never order-dependent.
/// That fails closed (a lockout an admin epoch can repair), never open.
fn genesis_anchor(conn: &Connection, cap: &str) -> Result<HashSet<[u8; 32]>, ServerError> {
    let (walk, roots, counters) = walk_details(conn, cap)?;
    let mut anchor = walk.clone();
    let mut stmt = conn.prepare(concat!(
        "SELECT item_id, item_type_tag, version, seal_format, nonce, ct, updated_at, ",
        "device_pub, sig, seq, key_id FROM records ",
        "WHERE cap = ?1 AND item_type_tag = 255 AND item_id LIKE '__rvault_tombstone__:%'",
    ))?;
    let rows = stmt
        .query_map(params![cap], |r| Ok(crate::store::row_to_record(r)?))?
        .collect::<Result<Vec<_>, _>>()?;
    for rec in &rows {
        let Some(claim) = rvault_proto::verify_tombstone_against(rec, cap, &roots) else {
            continue;
        };
        // The signer check reads the ORIGINAL walk, never the shrinking
        // anchor: pruning as we go would make the answer depend on row
        // order (a tombstoned signer's own tombstone would stop counting),
        // which is exactly the non-determinism Thomas ruled out for
        // mutual revocation.
        if !walk.contains(&claim.revoker) {
            continue; // signer not in the walk-authorized set
        }
        let fresh = counters
            .get(&claim.revoker)
            .map(|c| claim.op_counter > *c)
            .unwrap_or(false);
        if !fresh {
            continue; // replayed or pre-authorization counter
        }
        anchor.remove(&claim.revoked);
    }
    Ok(anchor)
}

/// Does this bucket have an epoch head (i.e. is it post-genesis)? Used
/// by the record-write path to refuse tombstone records once the epoch
/// log is the only device-state mechanism (E5 cutover).
pub(crate) fn has_epoch_head_tx(conn: &Connection, cap: &str) -> Result<bool, ServerError> {
    let head: Option<i64> = conn
        .query_row(
            "SELECT head_epoch_id FROM epoch_heads WHERE cap = ?1",
            params![cap],
            |r| r.get(0),
        )
        .optional()?;
    Ok(head.is_some())
}

/// Deserialize a stored epoch blob.
fn parse_epoch(blob: &[u8]) -> Result<DeviceEpoch, ServerError> {
    bincode::deserialize(blob)
        .map_err(|_| ServerError::Storage("epoch: malformed stored blob".into()))
}

/// The bucket's epoch head: `(epoch_id, blob)`, if a genesis has landed.
pub fn epoch_head_tx(conn: &Connection, cap: &str) -> Result<Option<(u64, Vec<u8>)>, ServerError> {
    let head: Option<i64> = conn
        .query_row(
            "SELECT head_epoch_id FROM epoch_heads WHERE cap = ?1",
            params![cap],
            |r| r.get(0),
        )
        .optional()?;
    let Some(head_id) = head else {
        return Ok(None);
    };
    let blob: Vec<u8> = conn.query_row(
        "SELECT blob FROM epochs WHERE cap = ?1 AND epoch_id = ?2",
        params![cap, head_id],
        |r| r.get(0),
    )?;
    Ok(Some((head_id as u64, blob)))
}

/// Whether `device_pub` may write to `cap`'s bucket under the epoch
/// rules: post-genesis, the materialized set of the LATEST epoch; before
/// genesis, the devices table (unchanged from before E4). Takes the
/// connection so [`put_epoch_tx`] checks it inside its transaction.
pub fn is_authorized_tx(
    conn: &Connection,
    cap: &str,
    device_pub: &[u8; 32],
) -> Result<bool, ServerError> {
    if let Some((_, blob)) = epoch_head_tx(conn, cap)? {
        let head = parse_epoch(&blob)?;
        return Ok(head.devices.contains(device_pub));
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM devices WHERE cap = ?1 AND device_pub = ?2",
        params![cap, device_pub.to_vec()],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// Validate and commit `epoch` for `cap`'s bucket in one transaction
/// (E4): the signer's authorization, chain validation against the STORED
/// head, the epoch row, the head pointer move, and the legacy `0xFE`
/// record row all land or none do.
pub fn put_epoch_tx(
    conn: &Connection,
    cap: &str,
    epoch: &DeviceEpoch,
) -> Result<PutEpochOutcome, ServerError> {
    let blob =
        bincode::serialize(epoch).map_err(|_| ServerError::Storage("epoch: serialize".into()))?;
    if blob.len() > MAX_EPOCH_BLOB_BYTES {
        return Err(ServerError::EpochRejected(EpochReject::TooManyDevices));
    }
    let head = epoch_head_tx(conn, cap)?;
    if let Some((head_id, head_blob)) = &head {
        if epoch.epoch_id == *head_id {
            // Retry/conflict detection comes first: a retry was
            // authorized when it landed, and a same-id challenger gets
            // the current head for its rebase — neither is a new write
            // to authorize.
            return Ok(
                if bincode::serialize(epoch)
                    .map_err(|_| ServerError::Storage("epoch: serialize".into()))?
                    == *head_blob
                {
                    PutEpochOutcome::AlreadyCurrent
                } else {
                    PutEpochOutcome::Conflict(head_blob.clone())
                },
            );
        }
    }
    // Bootstrap (E4 rollout): a bucket whose only epoch is the legacy
    // 0xFE record row — written pre-E4 or through the record fallback —
    // has no head row yet. Adopt that row as the head (it is the
    // last-writer-wins state pre-E4 semantics already accepted; E5's
    // cutover re-validates the chain) so the newcomer validates as a
    // successor instead of being mistaken for a genesis.
    let mut head = head;
    if head.is_none() {
        let legacy: Option<(Vec<u8>,)> = conn
            .query_row(
                "SELECT ct FROM records WHERE cap = ?1 AND item_id = ?2 AND item_type_tag = 254",
                params![cap, rvault_proto::EPOCH_ITEM_ID],
                |r| Ok((r.get::<_, Vec<u8>>(0)?,)),
            )
            .optional()?;
        if let Some((ct,)) = legacy {
            if let Ok(legacy_epoch) = parse_epoch(&ct) {
                // The legacy row was a plain LWW record, writable by any
                // then-authorized device — it must EARN the head:
                // structure and signature must verify, and the signer
                // must be in the server's walk minus tombstoned devices
                // (a forged row otherwise locks every honest device out
                // on the first E4 write). A row at id 1 must additionally
                // pass the full genesis anchor. Anything failing is
                // simply not adopted: no head, so an honest upload
                // becomes the genesis.
                let earns_head = rvault_proto::validate_unlinked(cap, &legacy_epoch).is_ok() && {
                    let anchor = genesis_anchor(conn, cap)?;
                    anchor.contains(&legacy_epoch.signer_pub)
                        && legacy_epoch.devices.iter().all(|d| anchor.contains(d))
                        && (legacy_epoch.epoch_id != 1
                            || (legacy_epoch.predecessor_hash == [0u8; 32]
                                && legacy_epoch
                                    .admins
                                    .iter()
                                    .all(|a| legacy_epoch.devices.contains(a))))
                };
                if earns_head {
                    conn.execute(
                        "INSERT INTO epochs (cap, epoch_id, blob, created_at) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(cap, epoch_id) DO NOTHING",
                        params![cap, legacy_epoch.epoch_id as i64, ct.clone(), now_unix()],
                    )?;
                    conn.execute(
                        "INSERT INTO epoch_heads (cap, head_epoch_id) VALUES (?1, ?2)
                         ON CONFLICT(cap) DO UPDATE SET head_epoch_id = excluded.head_epoch_id",
                        params![cap, legacy_epoch.epoch_id as i64],
                    )?;
                    head = Some((legacy_epoch.epoch_id, ct));
                }
            }
        }
        if let Some((head_id, head_blob)) = &head {
            if epoch.epoch_id == *head_id {
                return Ok(
                    if bincode::serialize(epoch)
                        .map_err(|_| ServerError::Storage("epoch: serialize".into()))?
                        == *head_blob
                    {
                        PutEpochOutcome::AlreadyCurrent
                    } else {
                        PutEpochOutcome::Conflict(head_blob.clone())
                    },
                );
            }
        }
    }
    if let Some((head_id, _)) = &head {
        if epoch.epoch_id < *head_id {
            // Gap-fill: a predecessor the server's epochs table never
            // stored (the legacy record row only ever carried the
            // LATEST epoch). Accept it only when a stored epoch
            // certifies it as the direct predecessor — the stored
            // successor is signed and already accepted, and its
            // predecessor_hash commits to exactly this row. No anchor,
            // no pointer move, no authorization: the chain is the
            // authority here.
            rvault_proto::validate_unlinked(cap, epoch).map_err(ServerError::EpochRejected)?;
            let cert_blob: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT blob FROM epochs WHERE cap = ?1 AND epoch_id = ?2",
                    params![cap, epoch.epoch_id as i64 + 1],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(cert_blob) = cert_blob else {
                return Err(ServerError::EpochRejected(
                    EpochReject::PredecessorHashMismatch,
                ));
            };
            let certifier = parse_epoch(&cert_blob)?;
            if certifier.predecessor_hash != rvault_proto::device_epoch_hash(cap, epoch) {
                return Err(ServerError::EpochRejected(
                    EpochReject::PredecessorHashMismatch,
                ));
            }
            conn.execute(
                "INSERT INTO epochs (cap, epoch_id, blob, created_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(cap, epoch_id) DO NOTHING",
                params![cap, epoch.epoch_id as i64, blob, now_unix()],
            )?;
            return Ok(PutEpochOutcome::Applied);
        }
    }
    // Authorization of the signer is part of the same transaction as the
    // write (Thomas's E4 rule 5): pre-genesis it means the devices-table
    // walk; post-genesis, membership of the current head's set.
    if !is_authorized_tx(conn, cap, &epoch.signer_pub)? {
        return Err(ServerError::Forbidden);
    }
    match head {
        None => {
            // Genesis: validate, then anchor against the server's OWN
            // verified walk minus tombstoned devices — never a
            // client-supplied trust set (a blind anchor would be a bucket
            // DoS: a stranger could pin any genesis and lock the founder
            // out).
            validate_genesis(cap, epoch).map_err(ServerError::EpochRejected)?;
            let anchor = genesis_anchor(conn, cap)?;

            if !anchor.contains(&epoch.signer_pub) {
                return Err(ServerError::EpochRejected(EpochReject::SignerNotTrusted));
            }
            if !epoch.devices.iter().all(|d| anchor.contains(d)) {
                return Err(ServerError::EpochRejected(EpochReject::AuthorityViolation));
            }
        }
        Some((_, head_blob)) => {
            let head = parse_epoch(&head_blob)?;
            validate_successor(cap, &head, epoch).map_err(ServerError::EpochRejected)?;
        }
    }
    conn.execute(
        "INSERT INTO epochs (cap, epoch_id, blob, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![cap, epoch.epoch_id as i64, blob, now_unix()],
    )?;
    conn.execute(
        "INSERT INTO epoch_heads (cap, head_epoch_id) VALUES (?1, ?2)
         ON CONFLICT(cap) DO UPDATE SET head_epoch_id = excluded.head_epoch_id",
        params![cap, epoch.epoch_id as i64],
    )?;
    // The legacy 0xFE record row stays in lockstep so pre-E4 clients and
    // the pull path keep reading it (E5 removes this).
    conn.execute(
        "INSERT INTO records (cap, item_id, version, item_type_tag, seal_format, key_id, nonce, ct, updated_at, device_pub, sig, seq)
         VALUES (?1, ?2, ?3, 254, 0, X'00000000000000000000000000000000', ?4, ?5, ?6, ?7, ?8,
                COALESCE((SELECT MAX(seq) FROM records WHERE cap = ?1), 0) + 1)
         ON CONFLICT(cap, item_id) DO UPDATE SET
            version = excluded.version,
            item_type_tag = excluded.item_type_tag,
            seal_format = excluded.seal_format,
            key_id = excluded.key_id,
            nonce = excluded.nonce,
            ct = excluded.ct,
            updated_at = excluded.updated_at,
            device_pub = excluded.device_pub,
            sig = excluded.sig,
            seq = excluded.seq
         WHERE excluded.version > records.version",
        params![
            cap,
            rvault_proto::EPOCH_ITEM_ID,
            epoch.op_counter as i64,
            vec![0u8; 12],
            blob.clone(),
            now_unix() * 1000,
            epoch.signer_pub.to_vec(),
            epoch.sig.clone(),
        ],
    )?;
    Ok(PutEpochOutcome::Applied)
}

/// Epochs after `after` (exclusive), ascending, at most `limit` — the
/// gap-healing read (`GET /epochs?after=N`).
pub fn epochs_after_tx(
    conn: &Connection,
    cap: &str,
    after: u64,
    limit: usize,
) -> Result<Vec<(u64, Vec<u8>)>, ServerError> {
    let mut stmt = conn.prepare(
        "SELECT epoch_id, blob FROM epochs WHERE cap = ?1 AND epoch_id > ?2 ORDER BY epoch_id LIMIT ?3",
    )?;
    let rows = stmt
        .query_map(
            params![cap, after.min(i64::MAX as u64) as i64, limit as i64],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(test)]
#[path = "epoch_tests.rs"]
mod tests;
