# rvault threat model (current state: F)

This is a short, honest snapshot of what rvault's sync design protects
against today, what it deliberately exposes, and what is not built yet.
It describes the system as implemented, not as aspired to — update it
alongside the code it describes.

## Current gaps (R-series hardening)

**Bottom line: rvault is not yet recommended as your only password
manager. Keep another copy of your passwords until these are closed.**

The R-series is the hardening program from the security baseline review.
Status as of 26 November 2026:

**Done**

- **R5 — control-metadata integrity.** The rotation cursor (current key
  id and counter), the founder pin, the sync target (server URL and
  capability) and the accepted-epoch pointer (id and hash) are covered
  by a MAC'd control blob whose key derives from the KWK, with an
  anti-rollback version floor. A vault whose control metadata was
  changed outside rvault opens as **Tampered**: read and export only —
  sync, pairing, key changes, entry edits and biometric enable are all
  refused until the vault is exported and re-created.
- **R9 — encrypted export (KDBX) and password change.** A vault can be
  exported to an encrypted file and re-imported, and the master password
  can be changed (biometric unlock keeps working across the change).
- **R11 — biometric secret.** The platform apps' biometric unlock stores
  a 32-byte random **secret** the vault key is wrapped under — never the
  master password itself (device-verified 26 November).

**Partial**

- **R1/R2 — device-set epochs** (signed, hash-chained full-set device
  epochs replacing the authorization-chain walk + revocation tombstones
  + persisted known-device set). The wire format, client validation,
  the signing flows, server enforcement (E4) and the tombstone cutover
  (E5) have all landed: the server enforces epochs post-genesis, the
  client's admission set is the validated epoch set once one is held,
  and tombstones remain only on the pre-genesis legacy path (and as the
  verified genesis anchor — see R3).

**Open**

- ~~**R3 — backdated revocations.**~~ **Closed (E5).** Two layers.
  Post-genesis the tombstone path is retired: the client's admission set
  is the validated epoch set (a backdated revocation cannot be
  expressed — epochs are exact-successor and signed), and the server
  refuses tombstone records outright. At genesis, the server's anchor
  now admits a tombstone only if it is cryptographically verified:
  bucket-bound signature, the signer in the walk-authorized set, the
  target not a walk root, and the op_counter fresh for that signer —
  the rule lives in rvault-proto so client and server share it, and
  mutual revocation excludes both sides deterministically. (The
  maintainer's fix-or-accept call: fix.)
- **Freshness on first contact (standing residual).** A malicious server
  can withhold the newest state from a brand-new device's first sync,
  exactly as today; fork detection catches it only after the device
  talks to an honest peer.
- **R4 — revocation-upload window. Mitigated (E4/E5).** The revoker
  pins its epoch locally before upload, and once the epoch lands the
  server refuses the target's record writes inside the write
  transaction. The window is shrunk to **the revoker's epoch-upload
  latency**: before the epoch lands, the removed device can still write.
  Residual accepted.
- **R6 — pairing hardening. Closed (R6 PR-A + PR-B).** PR-A: the X3DH
  hygiene layer (verify-before-DH, identity-as-prekey refusal, constant-time
  low-order/zero-output checks, both Ed25519 identities bound into the
  shared-secret derivation in fixed initiator-then-responder order — a
  wire-visible change to `S`, so no build was tagged between PR-A and
  PR-B). PR-B: the ceremony — code1 carries no capability and no bundle,
  only the ZRTP-ordered commitment; the exchange runs through the
  server's pairbox; the SAS is four words; the capability moves only
  after both sides confirm. See "Device authorization chains & pairing"
  below.

**E4 note (under R3) — resolved in E5.** The genesis anchor no longer
trusts id-matched tombstone rows; it admits only verified ones (see the
R3 entry above). The old `tombstoned_set` behaviour is gone.

**E4 — the server enforces epochs.** The sync server keeps an
append-only `epochs` table per bucket with a compare-and-swap head
pointer, and validates every epoch write in one transaction with the
same pure functions the client uses (rvault-proto; the server never
depends on rvault-core): structure, signature, chain link against the
STORED head, authority, and the signer's authorization. Genesis anchors
in the server's own verified device walk minus its stored tombstones —
never a client-supplied trust set. An identical retry is idempotent; a
different epoch at the head's id is answered 409 with the current head,
which is the client rebase flow's input; a predecessor the table never
stored is accepted only when a stored successor's hash certifies it
(gap-fill — the chain is the authority there). Once a genesis has
landed, authorization for every write — records, pairing and queue
deposits — reads the materialized device set of the LATEST epoch, and
direct device-list mutations are refused (`409 epoch_required`): **E4
stops WRITES by revoked devices immediately; their READS persist until
key rotation, exactly as before** — a revoked device holding the
capability can still pull what the bucket serves. Clients write
endpoint-first (`PUT /epoch`) and heal chain gaps both directions:
down via `GET /epochs`, up via the accepted-epoch history every client
keeps and re-verifies before re-sending; a 404 means an old server and
is remembered, with the record path as fallback.

**Epoch labels are sealed** (the E3-follow-up wire change, "option C":
random nonce + carry-forward). A device's label in a `DeviceEpoch` is
`key_tag[4] ‖ nonce[12] ‖ ct[80]` — the padded label
(`len[1] ‖ label[len] ‖ zeros`, canonical) under AEAD with a dedicated
label key HKDF-derived from the vault key (`info = "rvault epoch label v1"`),
AAD = SHA-256(capability) ‖ device pubkey. The server and epoch
validation see only opaque fixed-size bytes; the authority rules
(including rule-4 "labels otherwise identical") compare sealed bytes,
and unchanged labels are carried forward verbatim, never re-encrypted,
so a re-seal cannot self-authorize. The label key rotates with the
vault key; old label keys stay in the keyring like envelopes, so
mixed-key epochs open. A label that fails to open displays as
"Unnamed device" — the code is the identity and the trust screen is
never blocked on a label. Client-side rules moved off the wire with
sealing: 1..=63 UTF-8 bytes and the control/bidi-override ban are
enforced at seal and at open, and decryption rejects non-canonical
padding so a label has exactly one valid encoding.

Further standing residuals, stated not hidden: a **not-yet-revoked
compromised device** keeps the same power it has today until it is
revoked; **whole-file restore rollback on CLI-only vaults** (no secure
enclave — MAC + version floor only; the platform apps' enclave rollback
counter protects them); and rotation's **forward-only** limit (see "Key
rotation"). One dependency advisory is **accepted, not fixed**:
RUSTSEC-2026-0620 in curve25519-dalek (an arithmetic bug in its
AVX-512 backend: scalar multiplication by an attacker-chosen point can
give wrong results — for ed25519, at worst a valid signature is
rejected). The backend is only compiled on nightly toolchains and is
picked at runtime on CPUs with avx512ifma/avx512vl; every build is
stable (CI-enforced), and a workflow guard fails if build configuration
sets `target-cpu` or the backend cfg. The ignore is recorded
with this reason in `.cargo/audit.toml`; the upgrade that removes
the need for it is tracked in
[rvault-core#3](https://github.com/PDG-Global/rvault-core/issues/3).

*Numbering note: the epoch work items (E1–E4) are a new series. The
older "E4" label elsewhere in this document meant the tombstone
revocation work, now referred to by name.*

## Zero-knowledge storage

The sync server (`rvault-server`) stores only ciphertext and opaque
metadata: sealed item blobs (`ct` + nonce), item id (a random UUID),
item type tag, version counter, update timestamp, device Ed25519 public
keys, and signatures. `rvault-server` has no dependency on `rvault-core`
and no vault-key material ever crosses the wire or touches the server —
it cannot decrypt anything it stores, by construction, not just by
policy.

The vault key itself never leaves the device. It is generated locally,
used to seal every item and to wrap the per-device sync signing
identity, and is itself wrapped at rest by a key derived from the
master password via Argon2id (pinned above the OWASP floor: 64 MiB,
t=3, p=1 — see `vault_key.rs`). Losing the master password (with no
surviving unlocked device or export) loses the vault key permanently;
there is no server-side or vendor-side recovery path.

## Sync trust model

Every write is signed by the originating device's per-device Ed25519
identity (generated once, wrapped under the vault key, never stored or
transmitted in cleartext). The server verifies the signature and the
signing device's authorization in the target bucket before accepting a
write, and enforces version-monotonicity per item atomically at the
storage layer (stale/equal versions are rejected with 409, not
silently dropped or reordered).

The client does not extend that same trust back toward the server.
Every record `rvault-core` pulls is independently re-verified before
being applied locally: the signature must be valid, and the signing
key must belong to the set of devices this client can *independently
verify* chain back to the bucket's founding device — a local,
server-independent trust anchor pinned once at bucket-create time (or
during pairing — see "Device authorization chains & pairing" below)
and never overwritten by anything the server returns
(`rvault-core::sync::META_SYNC_FOUNDER_PUB`). Under C1 this trusted set
was always exactly one device (this vault's own key, since sync was
single-device-only); as of C2 it is computed by walking the
founder-anchored authorization chain (`verified_authorized_devices`) to
a fixed point, so it naturally covers any number of devices, however
many pairing hops deep each one joined.

The server's `GET /devices` list is never consulted to decide what to
trust on pull, specifically because it is server-controlled data; a
compromised or malicious server could otherwise mint its own keypair,
add a matching self-signed `DeviceEntry`, sign a plausible-looking
record with it, and have the client apply an unwitnessed forgery — its
fabricated entry's `authorized_by` can never be shown to chain back to
the locally-pinned founder, so it is silently excluded from the
trusted set rather than admitted. The local pull cursor only advances
past a record's (server-assigned) sequence number after both the
authorization-chain check and the signature check pass, so even a
single malicious record in a response cannot permanently wedge the
cursor.

Net effect: a malicious or compromised server can withhold records,
serve stale data, refuse writes, or reorder/omit devices in its `GET
/devices` response, but it cannot read vault contents, forge a record
the client will apply, get an unauthorized key into the trusted set,
corrupt a local item, or permanently break future sync for the vault.

## Device authorization chains & pairing (C2)

Adding a second (or Nth) device to a vault happens by X3DH pairing
(`rvault-core::pair`). R6 reshaped the ceremony:

1. **code1** (the invite) carries only the server URL, A's identity,
   the founder pin, a random session token, the ceremony version byte,
   and `commit_A` — a ZRTP-ordered SHA-256 commitment to the X3DH
   ephemeral A *will* reveal. No capability, no X3DH bundle.
2. B posts its public X3DH values (identity, ephemeral) to the
   server's **pairbox** — a keyed, one-write mailbox addressed by
   `SHA-256(token)`, so the raw token never crosses the wire — signed
   by B. Only then does A publish its **reveal** (its bundle + the
   commitment nonce) to the same pairbox. B verifies the reveal against
   `commit_A` *before* any DH; a mismatch aborts the ceremony and burns
   B's join slot — no retry on the same code.
3. Both sides derive the X3DH shared secret and display a **four-word
   SAS** (EFF short wordlist, ~41 bits, rejection-sampled over the
   transcript digest, which binds both sides' full public values).
4. Only after BOTH the user taps Match on A *and* B's signed `match`
   confirmation (over the transcript digest) lands does A (5) sign the
   add-device authorization (epoch-native post-genesis, device-chain
   pre-genesis) and (6) deposit the vault key **and the capability** —
   inside the AEAD plaintext, bound by AAD to B's identity, the token,
   and the transcript. B fetches the deposit with a proof-of-key gated
   on being the join's writer.

The server relays only opaque, signed, X3DH-encrypted bytes; it never
sees the vault key, the capability, the raw token, or the SAS.

The invite code is carried directly between the user's own two devices
over a channel the user trusts is authentic (typed, scanned, read
aloud, ...). That transfer, plus the SAS comparison, is the actual
authentication boundary; the SAS catches transcription errors, a
substituted invite, and a pairbox-tampering relay (one guess per
ceremony), but not an attacker who can intercept and rewrite the
out-of-band code *and* present convincing words on both sides. See
`rvault-core::pair`'s module docs for the precise, narrower claim.

**Pairbox denial-of-service, accepted.** A stranger who sees code1
before B uses it could race B's join (the one-write rule then 409s B's
real join) or post junk into other slots — burning that ceremony. The
attacker gains nothing else: they cannot complete the ceremony (the
deposit is gated on B's signed match and the AEAD key), and a raced
ceremony is loudly unusable rather than silently weakened. Mitigations:
the pairbox is addressable only by `SHA-256(token)` (offline guessing
is infeasible), slots expire with the 10-minute ceremony TTL, a global
slot cap bounds memory, and the global per-IP rate limit applies. The
user-facing remedy is to generate a fresh invite.

**Burns stick (R6 review).** A burn is not "free the slot" — any slot
delete (a Don't match, a commitment mismatch, a cancel on either side)
tombstones the whole ceremony hash server-side until the pairing TTL
sweeps it: no slot under a burned hash accepts a write again. On the
client a burned ceremony state is terminal (the `Burned` phase / flag
refuses every later step), and both cancel entry points
(`pair_cancel_invite`, `pair_cancel_join`) are idempotent best-effort
burns that become no-ops once the ceremony has succeeded (A's deposit
committed / B's deposit fetched), so an `onDisappear` after success can
never undo anything. Conflicts on pairbox writes are typed aborts
(`PairingConflict`), not booleans a caller can ignore — a squatted join
slot is the clearest sign of interception. The database holds only a
keyed derivative of the slot hash, never the raw value, so a database
copy alone cannot be replayed against the live server. The typed errors
map to distinct FFI codes (`-18` WAITING, `-20` BURNED, `-21` CONFLICT,
`-22` NOT_ADMIN) so apps match on codes, never on strings.

Every device's authorization chain — however many pairing hops deep it
joined — is verified back to the same locally-pinned trust anchor: the
bucket's REAL founding device, propagated transitively through each
invite (`PairingInvite::founder_pub`), not reset to each device's
immediate inviter. (An earlier revision of this code pinned the
immediate inviter instead, which under-connected a device paired more
than one hop from the founder — it would fail closed rather than admit
a forgery, but would silently miss the founder's own records. Fixed
before release.)

Device-add/-revoke operations are freshness-checked via a strict-
successor `op_counter` (each new attestation must be exactly one
greater than the highest counter the client has independently verified
so far), which is what makes a stale attestation (e.g. one for a
device that both existed and was later revoked) distinguishable from
the current state — **as long as the server honestly serves the full,
current device list**. See "Device revocation boundary" below for the
remaining gap when the server itself is malicious.

## Device revocation boundary — server-independent since the tombstone work

C2 verifies each device's *authorization* by checking that its `auth_sig`
chains back to a locally-pinned founding device key, rather than trusting
the server's `GET /devices` list outright. That closed forgery (a
malicious server cannot inject a device that was never really authorized)
but left a gap: it did not make *revocation* independent of the server. A
malicious server could simply keep re-serving a device's original, still
cryptographically-valid add-time `DeviceEntry` after that device had been
revoked, and chain verification — which only checked "does this
attestation chain to the founder," not "has it since been superseded" —
would admit it anyway.

**The tombstone work closes that gap with signed revocation tombstones.** When a device
revokes a peer, it does two things: the existing server-side
`DELETE /devices` (unchanged), *and* it writes a durable **tombstone
record** — an ordinary signed `Record` carrying a reserved
`item_type_tag` (`0xFF`) and a stable `item_id`
(`__rvault_tombstone__:<revoked_hex>`) whose `ct` is the unsealed bincode
of a `RevocationTombstone { revoked_device_pub, revoked_by_pub,
op_counter }`. Because it is an ordinary record, it rides the same
founder-verified, seq-cursored `/records` sync every device already runs;
a malicious server cannot withhold it without also breaking the record
sync it is trusted to relay. The tombstone carries **no secret** (it names
public device keys — information a `DeviceEntry` already exposes), so it is
deliberately not vault-key-sealed: every honoring device must be able to
act on it.

**Single signature.** A tombstone's authenticity is the enclosing
`Record.sig` (Ed25519 over `record_signing_bytes`) — the same signature the
pull path already verifies — with no redundant inner signature. A tombstone
is honored only if: the record signature verifies; the inner
`revoked_by_pub` equals `record.device_pub` (the revoker names itself, so no
third party can be forged in); the target is **not** the founder; the
`op_counter` is fresh (`!= 0`, and monotonic per revoked device); the
revoker is eligible (below); and the revoker is not itself already revoked.
Honoring prunes the revoked key out of the *shared* founder-anchored
authorized-device set that gates **both** record and ratchet-delta writers
(so a revoked device's records AND its forward-secret deltas are rejected by
every honest peer), and deletes any local ratchet session with the revoked
peer.

**Revoker eligibility — server-independent for any revoker the peer has
ever seen.** The revocation is honored server-independently not just for the
locally-pinned founder but for **any device the honoring vault has ever
independently verified as founder-authorized.** Each sync unions the
current founder-verified device set into a monotonically-growing,
locally-persisted "known devices" set, and a revoker is eligible if it is in
that set. This closes an asymmetry a naive design would leave open: if
eligibility were checked only against the *current* server-served device
list, a malicious server could defeat a **non-founder** device's revocation
by simply withholding the revoker's own `DeviceEntry` from a peer (the
revoker vanishes from the current set, so its tombstone is rejected). With
the persisted known set, once a peer has seen the revoker authorized, later
suppression of that revoker cannot un-stick its revocations. Tombstones are
processed in ascending `op_counter` (chronological) order, applying each as
it goes, so a since-revoked (e.g. compromised) device cannot sign
*newly-honored* tombstones even while it is still in the known set.

**Honest residual (bootstrap caveat).** A brand-new device that has *never*
seen the revoker authorized — while the server simultaneously withholds the
revoker's entry — has no independent basis to trust that revoker yet, so it
will not honor that revoker's tombstone on its first sync. This is the
standard first-sync bootstrap dependence on the server's initial device
snapshot; it is *not* an un-revocation (nothing gets re-admitted), only a
delay until the device independently learns the revoker was authorized.

**Server-independence & monotonicity.** Honored tombstones are persisted
locally (keyed by revoked device, keeping the highest `op_counter` seen), so
a revocation stays in force even if the server later stops serving the
tombstone or keeps serving the revoked `DeviceEntry`. A replayed or stale
tombstone (`op_counter <=` the one already honored) is ignored, and the
tombstone `Record.version = op_counter` makes the server's own LWW upsert
treat a replayed older tombstone as a no-op. The founder / local trust
anchor is **un-revocable** by construction. Re-adding a device after
revocation is out of scope (once revoked, stays revoked). Both the persisted
revoked set and known set fail *open* on a corrupt local blob (treated as
empty) — a deliberate anti-wedge choice that self-heals, since honoring
re-reads every tombstone record from seq 0 each sync; failing closed would
instead let one corrupt byte wedge sync.

**Residual (addressed by F — see "Key rotation" below):** revocation on
its own does not re-key the vault, so a revoked (possibly compromised)
device that already read the vault key retains whatever plaintext it saw
up to revocation. F adds explicit key rotation (`key rotate`, and
`device revoke --rotate` to revoke-then-rotate in one step) to re-key
going forward. Rotation is **forward-only**: it protects data written
*after* it, and does not claw back what a compromised device already
synced under the old key (change the actual account secrets it saw as
well).

## Accepted metadata exposure

The server necessarily observes: how many items a bucket holds, each
item's random UUID and type tag, its version counter and update
timestamps, the set of authorized device public keys and how many
there are, and the timing/frequency of sync calls. None of this is
secret-bearing on its own, but it is real metadata leakage and should
be described as such, not hidden behind "zero-knowledge."

## Transport security (C3)

TLS is now terminated in-process, selected by `[tls] mode`:

- `static` — an operator-provided PEM certificate + key. The key's on-disk
  permissions are the operator's responsibility (the server reads but never
  chmods it); the deploy docs call this out.
- `acme` — an automatically obtained and renewed Let's Encrypt certificate
  via the TLS-ALPN-01 challenge on the same listener. The ACME cache
  directory (account key + issued key) is force-`0700`'d in-process.
- `plain` — plain HTTP, for loopback or behind a trusted TLS-terminating
  reverse proxy. Because the bucket capability is a bearer credential
  carried in the URL, binding `plain` to a non-loopback address emits a loud
  startup warning (it is a warning, not a hard error, so the
  legitimate-reverse-proxy deployment still works).

The payloads themselves were always end-to-end encrypted, so even `plain`
mode never exposed vault *contents*; what C3 adds is protection for the
URL-borne capability on untrusted networks.

Handshake- and HTTP-layer denial-of-service is bounded on the TLS serve
paths: a TLS handshake timeout, an in-flight-handshake concurrency cap
(excess connections are dropped, not queued), and an HTTP request-header
read timeout — together bounding both handshake-stage and HTTP-stage
slowloris. (The `plain` path serves via `axum::serve` and is deliberately
left without the header-read timeout, on the assumption it runs on loopback
or behind a proxy that imposes its own; this is documented at that call
site.)

## Abuse controls (C3)

The server enforces per-IP GCRA rate limiting (`governor`) with a separate,
much stricter quota for the one unauthenticated endpoint, bucket creation
(`POST /v1/bucket`). The limiter keys on client IP only — never on a
capability or ciphertext — and denials log only the matched route pattern,
never the IP or path. IPv6 clients are keyed at their /64 prefix (an ISP
routinely routes a whole /64 to one customer, so keying the full /128 would
let an attacker mint unbounded distinct keys and evade the quota), while
IPv4 and IPv4-mapped-IPv6 addresses are kept distinct at their full /32.
`X-Forwarded-For` is consulted only when the operator explicitly opts in
(`trust_forwarded_for`), since it is client-spoofable otherwise.

Pairing deposits have a TTL (default 600s), a per-bucket pending-deposit
cap, and a background GC sweep, bounding undelivered-invite accumulation.

Deployment is hardened: a non-root systemd unit with only
`CAP_NET_BIND_SERVICE`, `UMask=0077`, and `0700` key-material directories;
the container image likewise runs non-root.

**Per-bucket record growth — bounded.** An authorized device of a bucket —
including an attacker who created *their own* bucket through the
rate-limited create path — can no longer `PUT` an unbounded number of
records (each ≤ 2 MiB): `put_record_checked` enforces a configurable
per-bucket record-count cap (default 100,000 distinct `item_id`s) and a
per-bucket total-ciphertext-byte cap (default 268,435,456 bytes / 256 MiB,
summed across every record in the bucket), both checked in the same
Mutex-held SQL transaction as the version check and upsert (TOCTOU-safe,
mirroring the pairing-deposit cap). A write that would exceed either cap is
rejected with `507 Insufficient Storage`, leaking neither the cap nor
current usage to the client. Both are configurable via `[limits]` in
`server.toml` (`max_records_per_bucket`, `max_bucket_ct_bytes`); the loader
rejects `0` for either, since that would silently fail every write.
**Honest residual:** there is still no global, cross-bucket disk watermark
— a single IP can create many buckets (bounded only by the per-IP and
bucket-creation rate limits) and fill each one up to its own per-bucket
cap, so total disk consumption is bounded by
`buckets_created × max_bucket_ct_bytes`, not by a single ceiling. A global
disk-watermark check remains a recommended follow-up. Distributed/botnet
floods also remain out of scope for per-IP controls, which by construction
only see one address at a time; operators should still bound the database
volume at the OS/container level as defense in depth.

## Forward-secret delta channel (E)

On top of the durable record store, devices that have completed pairing
also exchange edits over a **forward-secret ratchet stream**: each local
change is additionally encrypted with a per-peer Double Ratchet
(`ratchet-crypto`, our vendored copy) and deposited as an opaque
`QueueDelta` into the recipient's server-relayed queue. The server is a
blind relay here exactly as it is for records and pairing payloads — it
holds no ratchet state and cannot decrypt `ct`.

**The queue can never block convergence, and never widens trust.** Every
delta is also a signed record in the store; any ratchet failure (no
session, decrypt failure, out-of-order beyond `MAX_SKIP`, poison delta)
degrades silently to ordinary record sync. A delta's plaintext is a full,
independently re-verified signed `Record` — it goes through the *same*
founder-anchored authorization + signature checks as a directly-pulled
record (and the same tombstone pruning, per the tombstone work), so a session peer cannot
smuggle in an unauthorized or revoked-device record, and a malicious
server tampering with queue ciphertext achieves nothing beyond what it can
already do to records.

**Forward-secrecy caveats (spec §3.3 / §7).** Forward secrecy here is
*transport-scoped*, not absolute at rest: the CLI is a stateless process,
so between invocations each ratchet session's chain state (DH private key,
root/chain keys, cached message keys) is persisted — sealed under the
vault key — in the local store. An attacker who obtains both the vault key
and that at-rest ratchet state can therefore recompute keystream for
messages that state still covers; forward secrecy protects primarily
against passive capture of the on-the-wire/on-the-relay ciphertext, and
against a peer whose *future* ratchet steps have advanced past the
compromised state. **Session rollback is an accepted residual:** because
every message uses a fresh random per-message nonce (never a
counter-derived one), reloading an older saved session state cannot cause
keystream/nonce reuse — the worst case is re-processing or dropping a
delta, which the durable record store re-delivers, not a two-time-pad
break. Deltas also carry a server-side TTL and the queue is drained by a
monotonic cursor that advances past even undecryptable entries, so a
poison delta cannot wedge the channel.

## Key rotation (F)

rvault can now **rotate the vault key**, closing the residual left open by
revocation alone. Two entry points: `rvault key rotate` (rotate on demand),
and `rvault device revoke <pub> --rotate` (revoke a device *and* immediately
rotate, the compromise-response path). Rotation re-generates a fresh vault
key, re-seals every item under it (bumping each item's version so the
re-sealed record wins LWW when it syncs), and re-wraps the at-rest artifacts
sealed under the old key (the device identity, ratchet sessions) so the vault
stays openable throughout.

**Key-wrapping-key (KWK) model.** Every vault key this device has ever held —
the epoch-0 key plus every rotation's key — is wrapped at rest under a single
**KWK**, itself derived from the master password via Argon2id (same cost floor
as the vault-key wrap) and unwrapped once at open. The master password is
**not retained** in the running process: rotation and receiving a peer's
rotated key both operate on the KWK alone, never a stored password. Past keys
are deliberately retained (never deleted) so any item or artifact sealed under
an earlier key always opens under *some* held key — rotation is resumable and
crash-safe (mint-and-re-seal is idempotent; the new key is persisted before
any item is re-sealed under it, and `current` flips only after every artifact
is re-sealed).

**The vault key still never touches the server.** Rotation is zero-knowledge
exactly as everything else is: the new key is generated locally and never
crosses the wire in the clear. Syncing a rotation pushes only the re-sealed
(opaque, higher-version) records; the new key itself is distributed to peer
devices **re-encrypted per device** over the same forward-secret Double
Ratchet queue the delta channel already uses (a signed `KeyEnvelope` deposited
into each session peer's relay queue). `rvault-server` is unchanged and holds
no key material — it blind-relays the envelope ciphertext like any other
queue entry.

**Install gate — a revoked or unauthorized device cannot inject a key.** A
received `KeyEnvelope` is installed only if it passes the same
founder-anchored authorization the record path enforces, plus a signature
bound to the key itself: the envelope carries `rotated_by` (the rotating
device's pubkey) and an Ed25519 signature over
`(cap, key_id, counter, rotated_by, commitment(vault_key))` — the `cap` is bound
length-prefixed first (the same cross-bucket anti-replay term every `rvault-*`
signing-bytes builder uses), and it is installed
only if the signature verifies, `rotated_by` is in the honoring device's
founder-verified authorized set, the ratchet **sender equals `rotated_by`**
(a peer cannot forward someone else's signed envelope as if it were its own),
and the `key_id` is write-once (an existing `key_id` is never overwritten with
different key bytes — defeating a key-substitution swap). A **since-revoked**
peer's envelope is rejected even if a malicious server resurrects its
`DeviceEntry`, because tombstone pruning removes it from the authorized set;
and it cannot launder a *legitimate* rotator's signature, because the
sender-equals-`rotated_by` bind ties the envelope to the peer that actually
sent it over the ratchet.

**Revoke-then-rotate — a revoked device never receives the new key.** The
guarantee that a revoked device cannot obtain the rotated key rests on an
**authorized-set filter on key-envelope distribution**, not on session
bookkeeping: a rotation key envelope is only ever deposited to a device that is
in the honoring vault's currently-authorized, non-revoked, founder-anchored set
(the same set the record/install path uses), and the resolver **fails closed**
(no envelope is sent that sync if the set can't be resolved). `device revoke
--rotate` additionally revokes *first* — writing the tombstone and tearing down
the local ratchet session with the target before it rotates and distributes —
but that session teardown is a best-effort optimization, not the security
boundary. Even if the local session-delete failed (DB lock/IO) and the revoked
device's session lingered, the authorized-set filter still excludes it: the key
envelope is simply never sent to a peer that isn't currently authorized. The
revoked device can still pull the re-sealed (opaque) records but never receives
the key, so it cannot open anything written after the rotation. Remaining
authorized devices with intact sessions install the new key on their next sync.
(RECORD deltas are not filtered this way — a delta's plaintext is a full signed
record, re-verified on receipt, so it cannot widen trust — but the KEY ENVELOPE
is the crown jewel and is gated.)

**Concurrent rotations converge.** Each rotation mints a **random 16-byte
`key_id`** and advances a per-vault **LWW counter**; `current` is chosen by
`(counter, rotated_by)` (the Ed25519 pubkey breaking an equal-counter tie),
deterministically across devices. Two devices that rotate concurrently each
install the other's key (all keys retained) and converge on the same current
key regardless of arrival order. The counter is **bounded** by
`MAX_ROTATION_COUNTER` (≈4.29e9, far below `u64::MAX`): `rotate_key` refuses to
rotate at/above it and uses a saturating increment, and the install gate drops
any envelope whose `counter` reaches it, so the stored counter can never be
driven near `u64::MAX` — an authorized-but-malicious peer cannot plant a
ceiling counter that would later make an honest rotation's increment wrap to 0
and lose the LWW, wedging `current` on the attacker's key.

**Session-less peers re-pair — and now join at the current key.** A device
with no live ratchet session to the rotator (e.g. one that never paired a
forward-secret channel, or whose session lapsed) will not receive the envelope
and must **re-pair**. Re-pairing now transfers the inviter's **current** key
together with its `key_id` and `counter` (a `PairedKey` sealed to the X3DH
shared secret, opaque to the server), so a device joining after N rotations
lands directly on the current key and opens current records immediately — it
is not stranded at epoch-0.

**Honest forward-only limit.** Rotation protects data written *after* it. It
does **not** retroactively re-key what a compromised device already read: a
revoked device keeps whatever plaintext it synced under the old key. The
`--rotate` flow tells the user this explicitly and advises also changing the
actual account secrets (passwords, tokens) the compromised device could see —
rvault re-keys its own storage, it cannot rotate third-party credentials for
you.

## Deferred — not yet implemented

- **Multi-device trust chains — done as of C2; server-independent
  revocation — done as the tombstone work; key rotation — done as of F.** A per-bucket
  sequence cursor, founder-anchored device-attestation chain verification
  on pull (`verified_authorized_devices`), and strict-successor
  `op_counter` replay-freshness checks on device add/revoke are all
  implemented; the tombstone work adds signed revocation **tombstones**; and F adds
  **key rotation** (`key rotate` / `device revoke --rotate`) with
  per-device envelope distribution over the ratchet queue and an
  authorized-and-signed install gate (see "Key rotation" above). Rotation
  is forward-only — it re-keys storage going forward but does not claw back
  plaintext a compromised device already read. Re-authorizing a device
  after revocation remains out of scope (once revoked, stays revoked).
- **Recovery.** If the master password and every device/export holding
  the vault key are lost, the vault is unrecoverable. There is no
  server-assisted or social recovery mechanism.
