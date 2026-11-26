# rvault sub-project F — Key-rotation-on-compromise

> Public protocol specification, imported 2026-11-26 from the rvault design
> archive. Section numbering and content are as originally written; file names
> of referenced specs have been updated to this repository's `docs/specs/`
> layout. Any section describing the old internal monorepo layout (e.g. a
> top-level `rvault/` directory) refers to the pre-split layout — in this
> repository the Rust workspace is at the root.

**Closes:** the standing deferred gap from E (`docs/specs/ratchet-stream.md` §9): a revoked
device still knows the current vault key.

**Goal:** let the vault owner generate a fresh vault key (a new *key identity*), re-seal all items
under it, and distribute it to the remaining authorized devices over the existing E ratchet
sessions — so a revoked/compromised device is locked out of all data written *after* the rotation.

## 1. Scope & honest limits

Approved scope (user, 2026-09-07):
- **Trigger:** explicit `rvault key rotate` (standalone) + `rvault device revoke <pub> --rotate`
  (revoke-then-rotate convenience). Revoke alone does NOT rotate.
- **Delivery to other devices:** ratchet-session envelope (reuse E's per-pair sessions + relay
  queue). Session-less peers re-pair to receive the new key.
- **Concurrency:** correct under concurrent rotations (no consensus) — both keys retained, no data
  loss.

**Honest limit (state in THREAT.md, shapes the design):** rotation protects data sealed *after*
it. It does NOT claw back what the revoked device already synced — that device already held the
plaintext under the old key. Rotation contains a breach *going forward*; the user should also
change the actual account secrets the compromised device saw. Do NOT imply rotation "locks the
device out of everything."

**Zero-knowledge preserved:** the new vault key is delivered only over ratchet-encrypted envelopes
(or re-pairing's X3DH transfer) — it NEVER touches the server, which continues to relay only
opaque ciphertext. `rvault-server` is unchanged by F (no new endpoint needed — envelopes ride the
existing E queue).

## 2. Key identity model (the core new concept)

A bare incrementing epoch would let two devices rotating concurrently collide (both pick epoch
n+1 with different keys → records at the "same epoch" sealed under different keys, mutually
unopenable). Instead:

- Every vault key has a **random 16-byte `key_id`**.
- A device keeps a **wrapped-keys map** `key_id → wrapped VaultKey`, each wrapped under THIS
  device's master password (Argon2id, existing `VaultKey::wrap` params). A device retains every
  key_id it has ever held (needed to open older, not-yet-re-sealed records). Rotations are rare, so
  the map is tiny.
- A monotonic **rotation counter** (`u64`) + the rotating **device pubkey** name which key_id is
  "current for new writes"; ties break by device pubkey. Concurrent rotations produce distinct
  key_ids; both propagate and are retained; new writes converge to the higher-`(counter, pubkey)`
  key. No collision, no data loss.
- Existing pre-F items use a fixed sentinel **epoch-0 key_id** (e.g. all-zero) whose key is the
  current single VaultKey — a clean forward migration.

**Meta keys (local, in the encrypted vault DB):**
- `META_WRAPPED_KEYS` — JSON `{ key_id_hex: WrappedKey }` (replaces the single `META_WRAPPED_KEY`;
  migrate the existing wrapped key in under the epoch-0 key_id on first F open).
- `META_CURRENT_KEY_ID` — the key_id new writes seal under.
- `META_ROTATION_COUNTER` — u64, highest rotation counter seen (LWW for "current").
- `META_ROTATION_IN_PROGRESS` — resumability marker (see §5): the target key_id + a re-seal cursor.

## 3. Seal / wire changes

- `SealedItem` and the `Record` wire type gain **`key_id: [u8; 16]`**.
- The AEAD AAD binds `key_id` (extend `aad_v2` → a `v3` that appends `key_id`, or bind it in a new
  seal-format; existing v2/v1 records read as epoch-0 key_id). `record_signing_bytes` includes
  `key_id` (a new field in the canonical bytes — a format bump, guarded by tests, exactly like the
  seal_format field already there).
- **`open` selects the VaultKey by the record/item's `key_id`** from the wrapped-keys map. A
  record whose key_id the device has no key for is **skipped** (non-fatal — it's waiting for the
  rotation envelope or a re-pair), mirroring E's non-blocking ethos. Never a hard error, never a
  wrong-key decrypt attempt.

## 4. Envelope delivery reuses E

The E ratchet plaintext (today `bincode(Record)`) becomes a tagged enum:

```
enum DeltaPayload {
    Record(Record),
    KeyRotation(KeyEnvelope),   // { key_id: [u8;16], vault_key: [u8;32], counter: u64, rotated_by: [u8;32] }
}
```

- **Send:** on rotation, for each E ratchet-session peer, ratchet-encrypt
  `DeltaPayload::KeyRotation(env)` and deposit it in that peer's relay queue (same
  `queue_deposit`, same authorized-recipient gate). One envelope per peer (O(session peers)).
- **Receive:** `apply_one_delta` matches the payload: a `Record` is verified+applied as today
  (E3); a `KeyRotation` is INSTALLED — the receiver re-wraps `vault_key` under ITS own master
  password, adds `key_id → wrapped` to its map, and if `counter` (with the `rotated_by` tiebreak)
  exceeds its `META_ROTATION_COUNTER`, adopts `key_id` as `META_CURRENT_KEY_ID`. It then re-seals
  its local items under the new key going forward (or lazily on next write; see §5).
- **Authenticity of the envelope:** the ratchet session proves it came from the paired peer; but
  the KeyEnvelope must additionally be trustworthy to install a *vault key*. Bind it: the envelope
  carries `rotated_by` and is only installed if `rotated_by` is a currently-**authorized**
  (founder-anchored, non-revoked — E4 trust set) device. A revoked device's envelope is ignored.
  (The vault key itself is a shared secret; the check prevents a since-revoked session peer from
  injecting a bogus key. Consider also signing the envelope with the rotator's device key over
  domain-separated bytes — the plan (F3) confirms whether the ratchet-auth + authorized-sender
  check suffices or an explicit signature is warranted.)
- Session-less peers never receive an envelope → they **re-pair** (`rvault pair`), which transfers
  the *current* key via the existing blind X3DH vault-key transfer (C2) — extend that transfer to
  carry the current `key_id` + `counter` so the re-paired device joins at the right key.

## 5. Rotation flow (resumable) — `rvault key rotate`

1. **Prepare:** generate `VK'` + random `key_id'`; `counter' = META_ROTATION_COUNTER + 1`. Add
   `key_id' → wrap(VK', master_pw)` to the map; set `META_ROTATION_IN_PROGRESS = {key_id', counter', cursor: 0}`.
   (Do NOT yet flip `META_CURRENT_KEY_ID` — flip it only after local re-seal completes, so a crash
   mid-rotation leaves the vault readable under the old key.)
2. **Re-seal migration (resumable):** iterate local items in id order from the cursor; for each,
   `open` under its current key_id, `seal` under `VK'`/`key_id'` (bump version, set
   `updated_at`), store, and `put_record` the new version to the server; advance the cursor. This
   mirrors the existing v1→v2 re-seal migration. Resumable: a crash resumes from the cursor.
3. **Commit:** set `META_CURRENT_KEY_ID = key_id'`, `META_ROTATION_COUNTER = counter'`, clear
   `META_ROTATION_IN_PROGRESS`.
4. **Distribute:** for each ratchet-session peer, deposit a `KeyRotation` envelope (§4). Non-fatal
   on failure (the peer re-pairs or receives it on a later rotation/sync).

`rvault device revoke <pub> --rotate` = the existing `revoke_device` (writes the E4 tombstone +
deletes that peer's session) followed by `key rotate`. Because the revoked peer's session is
deleted first, it is NOT in the envelope recipient set — it never gets `VK'`.

**Old keys retention/cleanup:** keep old key_ids as long as any record still references them.
Once every item has been re-sealed to `key_id'` across all devices (all records at the new key_id),
old keys MAY be dropped — deferred as a minor cleanup (retaining a handful of 32-byte keys is
harmless; dropping them is a future optimization, not required for correctness).

## 6. Revoked-device outcome

After `revoke --rotate`: (a) E4 tombstone → the revoked device's record/delta writes are rejected
by honest peers; (b) its ratchet session is deleted and it is not an authorized recipient → it
never gets `VK'`; (c) new records are sealed under `key_id'` → the revoked device (holding only the
old key) cannot open them. It retains the old key and any data it already synced (§1 honest limit).

## 7. Concurrency / ordering

- Two devices rotating concurrently → two distinct `key_id`s, each with its own `counter` (both may
  be `base+1`). Both envelopes propagate; every device retains both keys; records under either are
  openable. "Current for new writes" is the higher `(counter, rotated_by)` — LWW, deterministic on
  every device, so they converge. No data is lost; at worst a few items get re-sealed twice as the
  two rotations settle.
- A record's `key_id` is authoritative for *how to open it*; the counter only decides *what new
  writes use*. This decoupling is what makes concurrency safe without consensus.

## 8. Error handling / edge cases

- **Interrupted rotation:** `META_ROTATION_IN_PROGRESS` + cursor make it resumable; the vault stays
  readable under the old current key until the commit step flips it.
- **Missing key on open:** skip the record (waiting for envelope/re-pair); never fatal, never a
  wrong-key attempt.
- **Envelope from a since-revoked peer:** ignored (authorized-sender check, §4).
- **Master-password mismatch across devices:** each device wraps keys under ITS OWN master
  password, so devices need not share a master password (they never did) — the envelope carries the
  raw `VK'` over the forward-secret channel; the receiver re-wraps locally.
- **Re-pair after rotation:** the X3DH transfer carries the current key_id + counter so the joiner
  starts current.

## 9. Storage / proto / CLI changes (summary)

- `rvault-proto`: `Record` gains `key_id: [u8;16]`; `record_signing_bytes` includes it; `KeyEnvelope`
  type + the `DeltaPayload` enum (wraps the E delta plaintext).
- `rvault-core`: `SealedItem.key_id` + `aad` binding + multi-key `open`; wrapped-keys map + current
  key_id + rotation counter meta (migrate the existing single wrapped key in as epoch-0);
  `Vault::rotate_key` (resumable re-seal + distribute); `apply_one_delta` handles `KeyRotation`;
  re-pair X3DH transfer carries key_id+counter.
- `rvault-cli`: `rvault key rotate`; `rvault device revoke <pub> --rotate`.
- `rvault-server`: **unchanged** (envelopes ride the existing queue; records already opaque).
- `THREAT.md`: key-rotation now implemented; the honest forward-only limit; concurrent-rotation
  behavior.

## 10. Out of scope (documented)

- **Old-key garbage collection** (drop superseded key_ids once no record references them) — minor
  future cleanup; retaining keys is harmless.
- **Automatic rotation on every revoke** — explicit trigger only (user choice).
- **Forcing session-less devices to rotate** — they re-pair; no push mechanism for peers without a
  session (the E mesh gap).
- **Reclaiming past data from a revoked device** — impossible by construction (§1).

## 11. Build order (each its own reviewed task: implement → code-quality + security review → fix)

- **F1 — key_id in seal + proto + multi-key open + wrapped-keys map + migration.** `SealedItem`/
  `Record` gain `key_id`; AAD + `record_signing_bytes` bind it; `open` selects VK by key_id; the
  single `META_WRAPPED_KEY` migrates into `META_WRAPPED_KEYS` under the epoch-0 key_id; current-key
  + counter meta. Deliverable: existing vaults open unchanged (epoch-0), records round-trip with a
  key_id, a record with an unknown key_id is skipped not fatal. Gate: `cargo test --workspace`.
- **F2 — `rvault key rotate` (local).** Resumable re-seal migration under a fresh key_id + push new
  record versions + commit. Deliverable: after rotate, all local items are at the new key_id and
  the vault opens; an interrupted rotate resumes.
- **F3 — envelope delivery over E.** `DeltaPayload` enum; send `KeyRotation` to each session peer;
  install-on-receive (re-wrap under own master pw, adopt if higher counter); authorized-sender
  check. Deliverable: a remaining paired device receives the envelope on sync and can open the new
  records; a revoked device cannot; concurrent-rotation keeps both keys.
- **F4 — `revoke --rotate` + re-pair carries current key + THREAT.md.** Wire the revoke+rotate
  convenience; extend the X3DH re-pair transfer to carry key_id+counter; refresh THREAT.md to F
  (implemented, honest forward-only limit, concurrency). Deliverable: full compromise-response flow;
  docs accurate.

## 12. Testing strategy

- key_id round-trip; existing (epoch-0) vault opens unchanged; unknown-key_id record skipped.
- Rotate: all items re-sealed to new key_id; interrupted-then-resumed rotation converges; new
  records unopenable without the new key.
- Envelope: paired peer receives + installs + opens new records; revoked peer (post-tombstone,
  session deleted) never receives it and cannot open new records; envelope from a since-revoked
  sender ignored.
- Concurrency: two concurrent rotations → both key_ids retained, no data loss, deterministic
  current-key convergence.
- Re-pair after rotation delivers the current key.
- ZK: server DB / queue hold no key material; nothing secret logged.
- `cargo test --workspace` green (F changes cross crates — the workspace gate is mandatory).
