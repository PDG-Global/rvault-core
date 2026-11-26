# rvault sub-project E — Pragmatic forward-secret delta stream + revocation tombstones

> Public protocol specification, imported 2026-11-26 from the rvault design
> archive. Section numbering and content are as originally written; file names
> of referenced specs have been updated to this repository's `docs/specs/`
> layout. Any section describing the old internal monorepo layout (e.g. a
> top-level `rvault/` directory) refers to the pre-split layout — in this
> repository the Rust workspace is at the root.

**Supersedes:** the full-WS-mesh variant in `docs/specs/sync-pairing.md` §7 for what
rvault actually builds.

**Goal:** add a forward-secret delta channel *layered on top of* the existing signed-record
store, plus server-independent device revocation, without a WebSocket, without a full pairwise
session mesh, and without vault-key rotation (all three deliberately out of scope — see §9).

## 1. Scope & principle

Approved scope (user, 2026-09-06):
- **Pragmatic pull-queue**, not a real-time WebSocket relay.
- **Per-pair ratchet sessions only** (each device-pair that performed X3DH at pairing), **not** a
  full mesh. A device-pair with no session simply uses ordinary record sync.
- **Revocation tombstones** (server-independent revocation) — yes.
- **Vault-key rotation on compromise** — deferred (documented follow-on).

**Load-bearing principle — the queue can never block convergence.** The signed-record store
(the existing §6 mechanism) remains the single durable source of truth. Every delta pushed
through the ratchet queue is *also* an ordinary signed record in that store. The queue is a pure
optimization / forward-secrecy channel: if a delta is missed, undecryptable, out-of-order beyond
`MAX_SKIP`, or a session doesn't exist, the device still converges via normal record pull. This
keeps E strictly additive and low-risk: a bug in the ratchet path degrades to "same as today,"
never to divergence or data loss.

**Zero-knowledge boundary is unchanged.** The server relays opaque ratchet ciphertext exactly as
it relays opaque record ciphertext and opaque pairing payloads. `rvault-server` still depends only
on `rvault-proto` (+ `ratchet-crypto` for Ed25519 verify), never on `rvault-core`.

## 2. Relationship to the existing record sync (§6)

| Aspect | Record store (§6, exists) | Ratchet delta queue (E, new) |
|---|---|---|
| Role | Durable source of truth, bootstrap, catch-up | Forward-secret real-time-ish delta transport |
| Payload | `SealedItem` ct under the vault key (AEAD) | The signed `Record` bytes, ratchet-encrypted to one peer |
| Server sees | Opaque ct + sig + version + seq | Opaque ratchet ciphertext + recipient pub + seq |
| On failure | — | Fall back to record pull (non-fatal) |
| Ordering | Server seq cursor | Per-recipient queue seq cursor |

A delta is redundant with a record write. E adds it because the ratchet transport is
forward-secret: an attacker who later compromises a device's *current* vault key cannot decrypt
past deltas whose ratchet message keys were already consumed and deleted (subject to the CLI
persistence caveat in §3.3).

## 3. Ratchet session lifecycle (rvault-core)

### 3.1 Establishment (extends pairing)

Today `pair_approve`/`pair_finish` compute the X3DH shared secret `S`, use it for the SAS and the
blind vault-key transfer, then **zeroize and discard it**. E changes this: after the SAS is
confirmed and the pairing completes, both sides initialize a `DoubleRatchet` seeded from `S`:
- inviter (A) → `DoubleRatchet::init_alice(S, [0u8;32])` (the `_server_public_key` param is unused
  legacy from the vendored rvpn code; pass zeros),
- joiner (B) → `DoubleRatchet::init_bob(S)`,
and persist the session locally, keyed by the peer's device pubkey (§3.2). This is the only place
sessions are created in E (no mesh bootstrap): a device holds a session exactly with each peer it
directly paired with.

**Consequence (intended):** in an N-device vault where devices paired in a chain
(F→A, A→B, …), B has a session only with A, not with F. B↔F deltas therefore use record sync.
This is the accepted "no full mesh" tradeoff; it never harms convergence (§1).

### 3.2 Persistence — new local store table

rvault is a CLI: every command is a fresh process, so the ratchet state must round-trip to disk
between invocations. Add a local (client-side, in the encrypted vault DB) table:

```
ratchet_sessions(
    peer_device_pub BLOB PRIMARY KEY,   -- the peer this session talks to
    sealed_state    BLOB NOT NULL,      -- the serialized DoubleRatchet, AEAD-sealed under the vault key
    updated_at      INTEGER NOT NULL
)
```

After every `encrypt`/`decrypt` that mutates ratchet state, re-seal and atomically rewrite the row
(same atomic-write discipline as the rest of rvault-core). Reads unseal into a live
`DoubleRatchet`. An unreadable/undecryptable session row is **dropped** (logged), and that peer
falls back to record sync until the pair re-pairs — never a hard error.

### 3.3 Serializing the vendored `DoubleRatchet` (E1 subtask — NOT free)

`ratchet_crypto::DoubleRatchet` derives only `Zeroize`/`ZeroizeOnDrop`; it is **not**
serde-serializable, and its fields include an `EphemeralKey` DH private key and a non-serde
`LruCache` of skipped message keys. E1 must add a **controlled, explicit** serialization to our
*vendored copy* (`crates/ratchet-crypto/src/ratchet.rs`) — e.g. `export_state()/import_state()`
producing/consuming a byte blob that captures: `root_key`, `sending_chain_key`,
`receiving_chain_key`, `send/recv_message_number`, `previous_chain_length`, the current DH keypair
**private** bytes, `remote_dh_key`/`previous_remote_dh_key`, and the `skipped_keys` map flattened to
a `Vec<((Vec<u8>,u32),[u8;32])>`. (We modify our vendored copy only — **rvpn is never touched**.)
This is security-sensitive code and gets its own security review. The `EphemeralKey` type needs a
way to export/reimport its private scalar; if it has none, add one in the vendored copy.

**Honest forward-secrecy caveat (document in THREAT.md).** Because a CLI persists chain keys to
disk between invocations (a live daemon would keep them in memory only), the sealed session blob
contains material that can decrypt *future* deltas on that chain. Sealing it under the vault key
means it's exactly as protected as the vault itself — an attacker with the vault key already reads
the vault. What the ratchet still buys: message keys for already-received messages are popped and
deleted, so *past* consumed deltas are not recoverable from the persisted state; and deltas are
forward-secret against a *network/TLS* compromise. This is a genuine but bounded FS property — do
not overclaim it.

## 4. Server relay queue (rvault-server + rvault-proto)

New blind endpoints, mirroring the existing pairing-deposit pattern (opaque, authenticated writes,
capability reads, TTL + per-recipient cap + GC):

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/v1/bucket/{cap}/queue/{recipient_pub}` | sender device sig | Deposit one opaque ratchet-encrypted delta for `recipient_pub` |
| GET | `/v1/bucket/{cap}/queue/{self_pub}?since={seq}` | capability + proof | Fetch this device's pending deltas after `seq` |

- **Write auth:** Ed25519 signature by an **authorized** sender device over canonical,
  capability-bound, domain-separated signing bytes (new prefix, e.g. `rvault-queue-deposit-v1`),
  verified before storage — same shape as record/pairing writes. The server rejects deposits from
  unauthorized/revoked devices.
- **Storage:** new blind table `queue(cap, recipient_pub, seq, ct, sender_pub, sig, created_at)`
  with a server-assigned per-recipient monotonic `seq` (reuse the record-seq idiom). Opaque `ct`.
- **Read:** possessing `{cap}` + a freshness proof (mirror the pairing-fetch proof). Returns
  deltas with `seq > since`; the client advances a per-peer queue cursor. Deltas are **not**
  delete-on-read (a device may re-pull); they expire by TTL.
- **Lifecycle:** `queue_ttl_secs` (config, default e.g. 604800 = 7 days — long enough for an
  offline device to catch up, short enough to bound disk) + `max_queue_per_recipient` cap +
  fold GC into the existing 60s sweep (`gc_expired_queue`), exactly like pairing GC. Per-bucket
  queue bytes also count toward abuse bounds (mirror the record/pairing caps philosophy).

## 5. Delta flow (rvault-core, at `sync`)

**Enqueue (after the existing record push):** for each locally-changed record since the last
delta-cursor, and for each peer device with a live session, ratchet-`encrypt` the signed `Record`
bytes and `POST` to that peer's queue. Advance a per-peer "delta-sent" cursor. (Encrypt once per
peer — O(N_sessions) per change; N small.)

**Pull + apply (after the existing record pull):** `GET` this device's queue since its cursor;
for each delta: ratchet-`decrypt` → the plaintext *is* a signed `Record` → run it through the
**exact same** verify-then-apply path as a §6 record pull (verify signature + founder-anchored
authorization chain + version/LWW merge). Advance the queue cursor **only** after successful
verify+apply, mirroring the record-cursor discipline. Any decrypt/verify/order failure: log,
skip that delta, and rely on the record pull (which already ran or will run) for convergence — the
queue cursor still advances past a permanently-undecryptable delta after the record store has
delivered the same item, so a poison delta can't wedge the queue forever (detail nailed in the
E3 plan).

Because the plaintext is a fully signed record re-verified against the founder chain, a malicious
server that tampers with queued ciphertext achieves nothing beyond what it can already do to
records: the forged/garbled delta fails ratchet-auth or record-auth and is dropped.

## 6. Revocation tombstones (rvault-core + proto + server)

**Problem being closed (standing residual from C1/C2 THREAT.md):** a malicious server can keep
serving a *stale-but-valid* `DeviceEntry` for a device the owner revoked, so revocation currently
depends on the server actually removing the entry.

**Design:** a **signed revocation tombstone** — a durable, replicated record every device honors
independently of the server:
- When an authorized device revokes a peer (existing `rvault device revoke`), it writes a tombstone
  `{ revoked_device_pub, revoked_by_pub, op_counter, sig }` where `sig` covers domain-separated,
  capability-bound bytes (`rvault-revoke-tombstone-v1`) and `op_counter` is the strict successor of
  the bucket's device-mutation counter (reuse the existing anti-replay counter machinery).
- Tombstones are stored durably — the cleanest home is the existing **record store** as a reserved
  item-type/record so they ride the same signed, seq-cursored, founder-verified sync every device
  already performs (no new fetch path, and the server can't selectively withhold them without also
  breaking record sync it's already trusted to relay). (Plan E4 confirms record-store-as-tombstone
  vs a dedicated endpoint; record store is the leading choice.)
- **Honoring:** on sync, each device verifies each tombstone chains to the founder and its
  `op_counter` is fresh, then **locally** removes the revoked device from its trusted authorized
  set (used by `verified_authorized_devices`) and **ends any ratchet session** with it. This is
  server-independent: even if the server still serves the revoked `DeviceEntry`, every honest
  device drops it. A revoked device's subsequent record/queue writes are rejected by peers because
  it's no longer in their locally-computed authorized set.
- Tombstones are monotonic (never un-revoke). Re-adding a device after revocation is a *new*
  authorization at a higher counter (out of scope to optimize here; a revoked pubkey staying
  revoked is the safe default).

## 7. Security model notes (delta over the existing model)

- **Full server compromise:** additionally sees opaque ratchet-relay queue ciphertext + recipient
  pubkeys + queue seqs. Cannot decrypt. Can withhold/reorder/delete queued deltas → recipients
  converge via record store anyway (availability only). **New gain for the owner:** revocation
  tombstones mean the server can no longer make a revoked device look authorized to honest devices.
- **Compromised persisted session blob (needs the vault key to unseal):** an attacker who already
  has the vault key gains the ability to decrypt future deltas on that chain — but with the vault
  key they already read the vault, so no *additional* plaintext exposure. Past consumed deltas'
  keys are deleted. See §3.3 caveat.
- **Compromised/revoked device:** revocation tombstones stop its authorized writes on every honest
  device without server cooperation. Vault-key rotation (so it can no longer read *new* data it
  syncs before anyone revokes it) remains **deferred** (§9) — a revoked-but-previously-trusted
  device still knows the current vault key until rotation ships.
- **Forward secrecy is transport-scoped and CLI-bounded** — restate the honest note: payloads are
  under the shared long-lived vault key; the ratchet protects the *delta transport* and only to the
  extent chain keys are not sitting sealed on disk (§3.3).

## 8. Storage / proto / config changes (summary)

- `rvault-proto`: `QueueDelta` wire type; `queue_deposit_bytes` / `queue_fetch_bytes` canonical
  signing bytes (new domain prefixes); `RevocationTombstone` wire type + `revoke_tombstone_bytes`.
- `rvault-server`: `queue` table + the two endpoints + `gc_expired_queue` (folded into the 60s
  sweep); `[queue]` config (`queue_ttl_secs`, `max_queue_per_recipient`) with validation; blind,
  ZK-preserving, redacted logging.
- `rvault-core`: `ratchet_sessions` local table; pairing persists sessions; `sync` enqueues/pulls
  deltas with record-sync fallback; tombstone write on revoke + honor-on-sync; per-peer delta and
  queue cursors in meta.
- `ratchet-crypto` (vendored copy only): controlled `export_state`/`import_state` for
  `DoubleRatchet` (+ `EphemeralKey` private export if needed).

## 9. Explicitly OUT of scope (documented, deferred)

- **Vault-key rotation on compromise** — re-encrypt all records under a new VK + redistribute via
  pairing. Deferred (heavy; its own future sub-project). Until then, revocation stops *writes* and
  *future authorization*, not a revoked device's knowledge of the *current* VK.
- **Full pairwise session mesh** — session-less pairs use record sync.
- **WebSocket / real-time push** — pull-on-sync only.
- **Global cross-bucket disk watermark** — unchanged from C3 (per-recipient queue caps only).

## 10. Build order (each its own reviewed task; implement → code-quality + security review → fix)

- **E1 — Ratchet session store + serialization + pairing persistence.** Vendored-ratchet
  `export_state`/`import_state` (+ EphemeralKey private export) with its own security review; local
  `ratchet_sessions` table sealed under the vault key; pairing initializes + persists sessions.
  Deliverable: a paired device-pair holds a persistent, reloadable ratchet session. Tests: state
  survives serialize→seal→reload→encrypt/decrypt across simulated separate processes.
- **E2 — Server relay-queue endpoints + storage + GC.** `queue` table, POST/GET endpoints (sig
  verify → authz → seq assign), `[queue]` config, `gc_expired_queue` folded into the sweep, caps.
  Deliverable: blind queue relays opaque deltas; ZK verified (queue DB 0 plaintext).
- **E3 — Delta enqueue/pull/apply wired into `sync` with record-sync fallback.** Per-peer cursors;
  verify-as-record before apply; non-fatal failures. Deliverable: 2-device delta round-trip matches
  record-sync result; session-less pair still converges; poison delta can't wedge the queue.
- **E4 — Revocation tombstones.** Wire type + signing bytes; write-on-revoke; honor-on-sync
  (prune trust set + end sessions); server-independent. Deliverable: a third device honors a
  revocation even when the server keeps serving the revoked DeviceEntry; revoked device's writes
  rejected by peers. THREAT.md refreshed to E (FS caveats + revocation-now-server-independent +
  key-rotation still deferred).

## 11. Testing strategy (cross-cutting)

- Ratchet persistence: serialize→seal→reload→continue the chain across process boundaries; skipped
  /out-of-order within `MAX_SKIP`; corrupt session row → dropped, falls back.
- Delta path: enqueue→relay→pull→ratchet-decrypt→verify-as-record→apply equals the record-only
  result; undecryptable/forged delta dropped, convergence preserved; queue cursor can't wedge.
- Revocation: tombstone signed+fresh; honored server-independently by a non-revoking third device;
  replay/stale tombstone rejected (strict-successor counter); revoked device's writes rejected.
- Zero-knowledge: server queue DB contains no plaintext, no vault key, no capability in logs.
- Whole-branch: `cargo test --workspace` green (E changes cross crates — the workspace gate is
  mandatory, per the C3 regression lesson).
