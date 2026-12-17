// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests for server-side epoch enforcement (E4). These exercise the
//! store-level transaction directly — the app-level routes have their
//! own tests in `app.rs`.

use super::*;
use crate::store::{BlobStore, SqliteStore};
use ed25519_dalek::{Signer, SigningKey};
use rvault_proto::{
    device_epoch_hash, epoch_signing_bytes, Capability, SealedLabel, MAX_EPOCH_DEVICES,
};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn pubof(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}

fn label(pk: [u8; 32], tag: u8) -> ([u8; 32], SealedLabel) {
    (
        pk,
        SealedLabel {
            key_tag: [tag; 4],
            nonce: [tag + 1; 12],
            ct: [tag + 2; 80],
        },
    )
}

fn mk_epoch(
    cap: &str,
    id: u64,
    pred: Option<&DeviceEpoch>,
    devices: Vec<[u8; 32]>,
    admins: Vec<[u8; 32]>,
    signer: &SigningKey,
) -> DeviceEpoch {
    let mut e = DeviceEpoch {
        epoch_id: id,
        predecessor_hash: pred.map(|p| device_epoch_hash(cap, p)).unwrap_or([0u8; 32]),
        devices,
        admins,
        labels: Vec::new(),
        flags: 0,
        op_counter: id,
        signer_pub: pubof(signer),
        sig: vec![],
    };
    e.labels = e
        .devices
        .iter()
        .enumerate()
        .map(|(i, pk)| label(*pk, (i % 200) as u8))
        .collect();
    e.sig = signer.sign(&epoch_signing_bytes(cap, &e)).to_vec();
    e
}

fn open_store() -> (tempfile::TempDir, SqliteStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("t.db")).unwrap();
    (dir, store)
}

fn bucket_with_founder(store: &SqliteStore, founder: &SigningKey) -> Capability {
    let sig = founder.sign(b"test bucket create");
    store.create_bucket(pubof(founder), &sig.to_vec()).unwrap()
}

#[test]
fn genesis_lands_and_head_moves() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let g = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    let outcome = store.put_epoch_checked(&cap, &g).unwrap();
    assert!(matches!(outcome, PutEpochOutcome::Applied));
    let (head_id, blob) = store.epoch_head(&cap).unwrap().unwrap();
    assert_eq!(head_id, 1);
    let head: DeviceEpoch = bincode::deserialize(&blob).unwrap();
    assert_eq!(
        device_epoch_hash(&cap.0, &head),
        device_epoch_hash(&cap.0, &g)
    );
    // The legacy 0xFE record row exists so pre-E4 clients still pull it.
    let recs = store.list_records(&cap, 0).unwrap();
    assert!(recs
        .iter()
        .any(|r| r.item_type_tag == rvault_proto::EPOCH_ITEM_TYPE_TAG));
}

#[test]
fn idempotent_retry_and_conflict_carries_the_head() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let g = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    store.put_epoch_checked(&cap, &g).unwrap();
    // Identical retry: idempotent.
    assert!(matches!(
        store.put_epoch_checked(&cap, &g).unwrap(),
        PutEpochOutcome::AlreadyCurrent
    ));
    // A DIFFERENT epoch at the same id: conflict carrying the head blob.
    let stranger = key(2);
    let mut rogue = g.clone();
    rogue.devices.push(pubof(&stranger));
    rogue.devices.sort();
    rogue.labels.push(label(pubof(&stranger), 9));
    rogue.labels.sort_by_key(|(pk, _)| *pk);
    rogue.admins = vec![pubof(&founder), pubof(&stranger)];
    rogue.admins.sort();
    rogue.signer_pub = pubof(&stranger);
    rogue.sig = stranger.sign(&epoch_signing_bytes(&cap.0, &rogue)).to_vec();
    match store.put_epoch_checked(&cap, &rogue).unwrap() {
        PutEpochOutcome::Conflict(head_blob) => {
            let head: DeviceEpoch = bincode::deserialize(&head_blob).unwrap();
            assert_eq!(
                device_epoch_hash(&cap.0, &head),
                device_epoch_hash(&cap.0, &g)
            );
        }
        other => panic!("expected conflict, got {other:?}"),
    }
}

#[test]
fn successor_validates_against_the_stored_head_and_moves_the_pointer() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let g = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    store.put_epoch_checked(&cap, &g).unwrap();
    let e2 = mk_epoch(
        &cap.0,
        2,
        Some(&g),
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    assert!(matches!(
        store.put_epoch_checked(&cap, &e2).unwrap(),
        PutEpochOutcome::Applied
    ));
    assert_eq!(store.epoch_head(&cap).unwrap().unwrap().0, 2);
    // Gap-heal read returns the full chain.
    let after = store.epochs_after(&cap, 0, 100).unwrap();
    assert_eq!(after.len(), 2);
    assert_eq!(after[0].0, 1);
    assert_eq!(after[1].0, 2);
}

#[test]
fn a_successor_with_a_forged_link_is_rejected() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let g = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    store.put_epoch_checked(&cap, &g).unwrap();
    let mut forged = mk_epoch(
        &cap.0,
        2,
        Some(&g),
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    forged.predecessor_hash = [9u8; 32];
    forged.sig = founder.sign(&epoch_signing_bytes(&cap.0, &forged)).to_vec();
    assert!(matches!(
        store.put_epoch_checked(&cap, &forged),
        Err(ServerError::EpochRejected(
            EpochReject::PredecessorHashMismatch
        ))
    ));
}

fn add_walk_device(
    store: &SqliteStore,
    cap: &Capability,
    authorizer: &SigningKey,
    device: &SigningKey,
    counter: u64,
) {
    // A properly-signed walk row (the walk re-verifies auth_sig, so a
    // fixture cannot cheat the way `register_fixture_devices` does).
    let dev = pubof(device);
    let sig = authorizer
        .sign(&rvault_proto::authorize_device_bytes(&cap.0, &dev, counter))
        .to_vec();
    store.with_conn(|conn| {
        conn.execute(
            "INSERT INTO devices (cap, device_pub, authorized_by, auth_sig, op_counter)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![cap.0, dev, pubof(authorizer), sig.clone(), counter as i64],
        )
        .unwrap();
    });
}

fn mk_tombstone(
    cap: &str,
    signer: &SigningKey,
    target: &[u8; 32],
    counter: u64,
) -> rvault_proto::Record {
    let payload = rvault_proto::RevocationTombstone {
        revoked_device_pub: *target,
        revoked_by_pub: pubof(signer),
        op_counter: counter,
    };
    let mut rec = rvault_proto::Record {
        item_id: rvault_proto::tombstone_item_id(target),
        item_type_tag: rvault_proto::TOMBSTONE_ITEM_TYPE_TAG,
        version: counter,
        seal_format: 0, // SEAL_NONE: a tombstone's ct is plaintext bincode
        key_id: rvault_proto::EPOCH0_KEY_ID,
        nonce: [0u8; 12],
        ct: bincode::serialize(&payload).unwrap(),
        updated_at: 1000,
        device_pub: pubof(signer),
        sig: vec![],
        seq: 0,
    };
    rec.sig = signer
        .sign(&rvault_proto::record_signing_bytes(cap, &rec))
        .to_vec();
    rec
}

fn anchor_of(store: &SqliteStore, cap: &Capability) -> std::collections::HashSet<[u8; 32]> {
    store.with_conn(|conn| genesis_anchor(conn, &cap.0).unwrap())
}

#[test]
fn a_verified_tombstone_prunes_the_genesis_anchor() {
    // The R3 fix's positive arm: a properly signed, walk-signed,
    // fresh-counter tombstone against a non-founder DOES prune.
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let b = key(2);
    let c = key(3);
    add_walk_device(&store, &cap, &founder, &b, 1);
    add_walk_device(&store, &cap, &founder, &c, 2);
    store
        .put_record(&cap, &mk_tombstone(&cap.0, &b, &pubof(&c), 3))
        .unwrap();
    let anchor = anchor_of(&store, &cap);
    assert!(anchor.contains(&pubof(&founder)));
    assert!(anchor.contains(&pubof(&b)));
    assert!(
        !anchor.contains(&pubof(&c)),
        "a verified tombstone prunes its target"
    );
}

#[test]
fn a_forged_tombstone_never_prunes_the_genesis_anchor() {
    // Thomas's R3 arm 1: invalid signature over the bucket-bound bytes.
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let b = key(2);
    let c = key(3);
    add_walk_device(&store, &cap, &founder, &b, 1);
    add_walk_device(&store, &cap, &founder, &c, 2);
    let mut rec = mk_tombstone(&cap.0, &b, &pubof(&c), 3);
    rec.ct = {
        // a DIFFERENT payload than the signature covers
        let forged = rvault_proto::RevocationTombstone {
            revoked_device_pub: pubof(&c),
            revoked_by_pub: pubof(&b),
            op_counter: 4,
        };
        bincode::serialize(&forged).unwrap()
    };
    store.put_record(&cap, &rec).unwrap();
    assert!(anchor_of(&store, &cap).contains(&pubof(&c)));
}

#[test]
fn a_tombstone_from_a_non_walk_signer_never_prunes() {
    // Thomas's R3 arm 2: well-signed, but the signer is a stranger.
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let stranger = key(9);
    let c = key(3);
    add_walk_device(&store, &cap, &founder, &c, 1);
    store
        .put_record(&cap, &mk_tombstone(&cap.0, &stranger, &pubof(&c), 2))
        .unwrap();
    assert!(anchor_of(&store, &cap).contains(&pubof(&c)));
}

#[test]
fn a_tombstone_of_the_founder_never_prunes() {
    // Thomas's R3 arm 3: the trust anchor is un-revocable, even by a
    // walk device with a fresh counter.
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let b = key(2);
    add_walk_device(&store, &cap, &founder, &b, 1);
    store
        .put_record(&cap, &mk_tombstone(&cap.0, &b, &pubof(&founder), 2))
        .unwrap();
    assert!(anchor_of(&store, &cap).contains(&pubof(&founder)));
}

#[test]
fn a_replayed_tombstone_counter_never_prunes() {
    // Thomas's R3 arm 4: the counter must be FRESH for the signer —
    // above the counter its own device row was authorized at.
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let b = key(2);
    let c = key(3);
    add_walk_device(&store, &cap, &founder, &b, 5);
    add_walk_device(&store, &cap, &founder, &c, 6);
    // b was authorized at counter 5: a tombstone at 5 (or below) is a
    // replay from before b's current authorization and earns nothing.
    store
        .put_record(&cap, &mk_tombstone(&cap.0, &b, &pubof(&c), 5))
        .unwrap();
    assert!(anchor_of(&store, &cap).contains(&pubof(&c)));
}

#[test]
fn mutual_revocation_excludes_both_sides_deterministically() {
    // Thomas's mutual-revocation rule: A tombstones B and B tombstones A
    // — BOTH are excluded, and the answer must not depend on evaluation
    // order (the admission is a per-tombstone set decision, pinned here
    // by reading the anchor twice).
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let a = key(2);
    let b = key(3);
    add_walk_device(&store, &cap, &founder, &a, 1);
    add_walk_device(&store, &cap, &founder, &b, 2);
    store
        .put_record(&cap, &mk_tombstone(&cap.0, &a, &pubof(&b), 3))
        .unwrap();
    store
        .put_record(&cap, &mk_tombstone(&cap.0, &b, &pubof(&a), 4))
        .unwrap();
    let first = anchor_of(&store, &cap);
    let second = anchor_of(&store, &cap);
    assert_eq!(first, second, "the anchor is order-independent");
    assert!(!first.contains(&pubof(&a)));
    assert!(!first.contains(&pubof(&b)));
    assert!(first.contains(&pubof(&founder)));
}

#[test]
fn a_tombstone_record_is_refused_post_genesis() {
    // E5 cutover: post-genesis the epoch log is the only device-state
    // mechanism — 0xFF record writes are refused inside the write
    // transaction. Pre-genesis a legacy bucket still accepts them.
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let b = key(2);
    add_walk_device(&store, &cap, &founder, &b, 1);

    // Pre-genesis: accepted. (Target a stranger, so the tombstone does
    // not prune b out of the genesis anchor below.)
    let stranger = key(9);
    assert!(store
        .put_record_checked(&cap, &mk_tombstone(&cap.0, &founder, &pubof(&stranger), 2))
        .unwrap());

    // Genesis lands: the bucket is post-genesis now.
    let mut devs = vec![pubof(&founder), pubof(&b)];
    devs.sort();
    let g = mk_epoch(&cap.0, 1, None, devs, vec![pubof(&founder)], &founder);
    store.put_epoch_checked(&cap, &g).unwrap();

    // Post-genesis: refused (and the refusal is Forbidden, not a silent
    // no-op — a custom client must see it).
    let fresh = mk_tombstone(&cap.0, &founder, &pubof(&b), 3);
    assert!(matches!(
        store.put_record_checked(&cap, &fresh),
        Err(ServerError::Forbidden)
    ));
}

#[test]
fn an_unauthorized_signer_cannot_write_an_epoch() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let stranger = key(2);
    let g = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&stranger)],
        vec![pubof(&stranger)],
        &stranger,
    );
    assert!(matches!(
        store.put_epoch_checked(&cap, &g),
        Err(ServerError::Forbidden)
    ));
}

#[test]
fn a_forged_legacy_row_is_never_adopted_as_the_head() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);

    // Pre-E4 legacy write: the 0xFE row was a plain LWW record, and a
    // compromised-but-not-yet-revoked device could have written a forged
    // epoch into it (its own key set, not in the server's walk).
    let forger = key(9);
    let forged = mk_epoch(
        &cap.0,
        7,
        None,
        vec![pubof(&forger)],
        vec![pubof(&forger)],
        &forger,
    );
    let forged_blob = bincode::serialize(&forged).unwrap();
    store
        .put_record(
            &cap,
            &rvault_proto::Record {
                item_id: "__rvault_epoch__".to_string(),
                item_type_tag: 254,
                version: 1,
                seal_format: 1,
                key_id: [0u8; 16],
                nonce: [0u8; 12],
                ct: forged_blob.clone(),
                updated_at: 1000,
                device_pub: pubof(&forger),
                sig: vec![0u8; 64],
                seq: 0,
            },
        )
        .unwrap();

    // The honest founder's genesis must land anyway: the forged row
    // earns nothing (its signer is not in the walk-authorized set), so
    // there is no head to conflict with.
    let honest = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    assert!(matches!(
        store.put_epoch_checked(&cap, &honest).unwrap(),
        PutEpochOutcome::Applied
    ));
    let (head_id, head) = store.epoch_head(&cap).unwrap().unwrap();
    assert_eq!(head_id, 1);
    assert_eq!(head, bincode::serialize(&honest).unwrap());
    // And the forger authorizes nothing.
    assert!(!store.is_authorized(&cap, &pubof(&forger)).unwrap());
}

#[test]
fn a_well_signed_legacy_row_from_a_stranger_still_earns_nothing() {
    // Gate pin (Patrick's arm 1): the legacy-adoption check
    // `anchor.contains(&legacy_epoch.signer_pub)` is a SECOND layer —
    // `a_forged_legacy_row_is_never_adopted_as_the_head` is caught by
    // the devices-in-walk clause, so this fixture is built to pass
    // every clause EXCEPT the signer check: a VALID signature over a
    // well-formed epoch whose DEVICES are all in the walk, but whose
    // signer is a stranger. If the signer clause regresses, the
    // stranger's row becomes the head and authorizes its own rewrites.
    let (_dir, store) = open_store();
    let founder = key(1);
    let stranger = key(9);
    let cap = bucket_with_founder(&store, &founder);
    let rogue = mk_epoch(
        &cap.0,
        3,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &stranger,
    );
    store
        .put_record(
            &cap,
            &rvault_proto::Record {
                item_id: "__rvault_epoch__".to_string(),
                item_type_tag: 254,
                version: 1,
                seal_format: 1,
                key_id: [0u8; 16],
                nonce: [0u8; 12],
                ct: bincode::serialize(&rogue).unwrap(),
                updated_at: 1000,
                device_pub: pubof(&stranger),
                sig: vec![0u8; 64],
                seq: 0,
            },
        )
        .unwrap();

    let honest = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    assert!(matches!(
        store.put_epoch_checked(&cap, &honest).unwrap(),
        PutEpochOutcome::Applied
    ));
    let (head_id, head) = store.epoch_head(&cap).unwrap().unwrap();
    assert_eq!(head_id, 1);
    assert_eq!(
        head,
        bincode::serialize(&honest).unwrap(),
        "the stranger-signed legacy row must not become the head"
    );
}

#[test]
fn gap_fill_requires_the_stored_successor_to_certify_exactly_this_row() {
    // Gate pin (Patrick's arm 2): with a stored successor at n+1, a
    // write to n is accepted ONLY when the successor's predecessor_hash
    // commits to exactly this blob. The mismatch arm is a second layer:
    // `a_successor_with_a_forged_link_is_rejected` is caught by the
    // missing-certifier branch, so this fixture stores a REAL certifier
    // and then presents a DIFFERENT epoch for the slot it certifies.
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let e1 = mk_epoch(
        &cap.0,
        1,
        None,
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    let e2 = mk_epoch(
        &cap.0,
        2,
        Some(&e1),
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    // Bootstrap: the legacy row carries e2, so the head is 2 with epoch
    // 1 never stored — exactly the pre-E4 shape a gap-fill heals.
    store
        .put_record(
            &cap,
            &rvault_proto::Record {
                item_id: "__rvault_epoch__".to_string(),
                item_type_tag: 254,
                version: 1,
                seal_format: 1,
                key_id: [0u8; 16],
                nonce: [0u8; 12],
                ct: bincode::serialize(&e2).unwrap(),
                updated_at: 1000,
                device_pub: pubof(&founder),
                sig: vec![0u8; 64],
                seq: 0,
            },
        )
        .unwrap();

    // A different epoch for slot 1 (the founder signing a mutated set —
    // valid signature, wrong content): the stored successor does NOT
    // certify it.
    let mut fake_e1 = e1.clone();
    fake_e1.flags = 1; // EPOCH_FLAG_ENDS_DUAL_WRITE — content differs, sig still valid? re-sign:
    fake_e1.sig = founder
        .sign(&rvault_proto::epoch_signing_bytes(&cap.0, &fake_e1))
        .to_vec();
    let err = store.put_epoch_checked(&cap, &fake_e1).unwrap_err();
    assert!(
        matches!(
            err,
            ServerError::EpochRejected(rvault_proto::EpochReject::PredecessorHashMismatch)
        ),
        "expected PredecessorHashMismatch, got {err:?}"
    );
    // And NOTHING was inserted: the rejection rolls back the whole
    // transaction (bootstrap adoption included), so the epochs table is
    // still empty and no head exists (Thomas: this hash check is the
    // whole check on the gap-fill path — a regression here would let a
    // cap holder insert arbitrary well-formed epochs below the head,
    // then served to every client through GET /epochs).
    assert!(store.epochs_after(&cap, 0, 10).unwrap().is_empty());
    assert!(store.epoch_head(&cap).unwrap().is_none());
    // The row the successor DOES certify is accepted (the positive arm —
    // the gap-fill path itself still works).
    assert!(matches!(
        store.put_epoch_checked(&cap, &e1).unwrap(),
        PutEpochOutcome::Applied
    ));
    let (_, head) = store.epoch_head(&cap).unwrap().unwrap();
    assert_eq!(
        head,
        bincode::serialize(&e2).unwrap(),
        "gap-fill never moves the head"
    );
    let rows = store.epochs_after(&cap, 0, 10).unwrap();
    assert_eq!(
        rows.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![1, 2],
        "the certified row is stored below the unmoved head"
    );
}

#[test]
fn writes_are_authorized_inside_their_own_transaction() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let member = key(2);
    let cap = bucket_with_founder(&store, &founder);
    // The genesis anchor is the server's walk: the member must be a
    // properly authorized device before the genesis that names it.
    let entry = rvault_proto::DeviceEntry {
        device_pub: pubof(&member),
        authorized_by: pubof(&founder),
        auth_sig: founder
            .sign(&rvault_proto::authorize_device_bytes(
                &cap.0,
                &pubof(&member),
                1,
            ))
            .to_vec(),
        op_counter: 1,
    };
    store.add_device(&cap, &entry).unwrap();
    let mut device_set = vec![pubof(&founder), pubof(&member)];
    device_set.sort();
    let g = mk_epoch(&cap.0, 1, None, device_set, vec![pubof(&founder)], &founder);
    assert!(matches!(
        store.put_epoch_checked(&cap, &g).unwrap(),
        PutEpochOutcome::Applied
    ));
    let rec = |pk: [u8; 32]| rvault_proto::Record {
        item_id: "item-x".to_string(),
        item_type_tag: 1,
        version: 1,
        seal_format: 2,
        key_id: [0u8; 16],
        nonce: [7u8; 12],
        ct: vec![1, 2, 3],
        updated_at: 1_725_000_000,
        device_pub: pk,
        sig: vec![0u8; 64],
        seq: 0,
    };
    // A device in the materialized set writes fine.
    assert!(store
        .put_record_checked(&cap, &rec(pubof(&member)))
        .unwrap());
    // Remove the member via a successor epoch.
    let e2 = mk_epoch(
        &cap.0,
        2,
        Some(&g),
        vec![pubof(&founder)],
        vec![pubof(&founder)],
        &founder,
    );
    assert!(matches!(
        store.put_epoch_checked(&cap, &e2).unwrap(),
        PutEpochOutcome::Applied
    ));
    // The removed device's write is refused FROM INSIDE the write's own
    // transaction (the app layer's pre-check is only a fast path): the
    // store method itself returns Forbidden.
    let err = store
        .put_record_checked(&cap, &rec(pubof(&member)))
        .unwrap_err();
    assert!(matches!(err, ServerError::Forbidden));
}

#[test]
fn genesis_must_anchor_in_the_servers_walk_minus_tombstones() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    // A genesis smuggling in a stranger the server never authorized:
    // rejected at the anchor check, not merely at signature time.
    let stranger = key(2);
    let mut devices = vec![pubof(&founder), pubof(&stranger)];
    devices.sort();
    let g = mk_epoch(&cap.0, 1, None, devices, vec![pubof(&founder)], &founder);
    assert!(matches!(
        store.put_epoch_checked(&cap, &g),
        Err(ServerError::EpochRejected(EpochReject::AuthorityViolation))
    ));
}

#[test]
fn post_genesis_authorization_reads_the_materialized_set() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let second = key(2);
    // Pre-genesis: only the founder is authorized.
    assert!(store.is_authorized(&cap, &pubof(&founder)).unwrap());
    assert!(!store.is_authorized(&cap, &pubof(&second)).unwrap());
    // Genesis admits the second device; the founder leaves (self-removal
    // is impossible in genesis, so founder stays — instead: founder +
    // second; then successor removes founder).
    let mut devices = vec![pubof(&founder), pubof(&second)];
    devices.sort();
    // The second device needs a devices-table entry to pass the anchor
    // walk: have the founder authorize it first.
    let entry = rvault_proto::DeviceEntry {
        device_pub: pubof(&second),
        authorized_by: pubof(&founder),
        auth_sig: founder
            .sign(&rvault_proto::authorize_device_bytes(
                &cap.0,
                &pubof(&second),
                1,
            ))
            .to_vec(),
        op_counter: 1,
    };
    store.add_device(&cap, &entry).unwrap();
    let g = mk_epoch(
        &cap.0,
        1,
        None,
        devices.clone(),
        vec![pubof(&founder)],
        &founder,
    );
    store.put_epoch_checked(&cap, &g).unwrap();
    // Post-genesis: the materialized set decides — both are in.
    assert!(store.is_authorized(&cap, &pubof(&founder)).unwrap());
    assert!(store.is_authorized(&cap, &pubof(&second)).unwrap());
    // Successor removes the founder (the founder self-removes — the one
    // allowed non-admin set change... the founder IS the admin here, so
    // an admin removal).
    let e2 = mk_epoch(
        &cap.0,
        2,
        Some(&g),
        vec![pubof(&second)],
        vec![pubof(&second)],
        &founder,
    );
    store.put_epoch_checked(&cap, &e2).unwrap();
    // The removed founder is refused immediately; the survivor writes.
    assert!(!store.is_authorized(&cap, &pubof(&founder)).unwrap());
    assert!(store.is_authorized(&cap, &pubof(&second)).unwrap());
}

#[test]
fn the_device_count_cap_is_enforced() {
    let (_dir, store) = open_store();
    let founder = key(1);
    let cap = bucket_with_founder(&store, &founder);
    let mut devices: Vec<[u8; 32]> = (0..MAX_EPOCH_DEVICES)
        .map(|i| {
            let mut d = [0u8; 32];
            d[..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            d
        })
        .collect();
    devices[0] = pubof(&founder);
    devices.sort();
    let mut e = mk_epoch(&cap.0, 1, None, devices, vec![pubof(&founder)], &founder);
    // 257 devices: rejected structurally before the anchor check.
    e.devices.push([0xFF; 32]);
    e.devices.sort();
    e.labels = e
        .devices
        .iter()
        .enumerate()
        .map(|(i, pk)| label(*pk, (i % 250) as u8))
        .collect();
    e.sig = founder.sign(&epoch_signing_bytes(&cap.0, &e)).to_vec();
    assert!(matches!(
        store.put_epoch_checked(&cap, &e),
        Err(ServerError::EpochRejected(EpochReject::TooManyDevices))
    ));
}
