# rvault — R1–R6 Revocation, Key-Meta Integrity & Pairing Hardening — Design Spec

> Public protocol specification, imported 2026-11-26 from the rvault design
> archive. Section numbering and content are as originally written; file names
> of referenced specs have been updated to this repository's `docs/specs/`
> layout. Any section describing the old internal monorepo layout (e.g. a
> top-level `rvault/` directory) refers to the pre-split layout — in this
> repository the Rust workspace is at the root.

**Depends on:** sub-project F (key rotation, shipped) for the KWK keyring this
design builds on; **R9 (KDBX export) as a hard prerequisite for the epoch
mechanism** — see §3.
**Parent spec:** `docs/specs/design.md` (§6
server, §7 sync phases); `docs/specs/sync-pairing.md`
(§4 server API, §5 pairing).
**Code anchors:** verified against the tree at `origin/main` (state F,
matching `THREAT.md`). Line numbers cite that tree and will drift —
function names are the stable references.

---

## 1. Overview & Scope

This spec fixes findings **R1, R2, R4, R5 and R6** of the security baseline
review. It is a design spec for review **before any code**; no implementation
is included. Three mechanisms, one dependency:

1. **R5 (+ trust-anchor tamper):** one MAC'd **control blob** covering all
   control metadata (current key id, rotation counter, founder pin, device
   sets), MAC-key derived from the KWK, with an anti-rollback version floor
   and platform secure-enclave rollback counters (§4).
2. **R1 + R2:** **device-set epochs** — signed, hash-chained, full-set
   replacement for today's authorization-chain walk + revocation tombstones +
   persisted known-device set (§5). This subsumes R1 (revocation/enrollment
   gaps), R2 (founder special-casing and un-revocability), and closes **R4**
   (revocation-upload window — the revoker pins its epoch locally before
   uploading, and the server checks record writes against the epoch, §5.7).
3. **R6:** **pairing ceremony hardening** — ZRTP-ordered commitment over the
   X3DH transcript, capability removed from the invite code, word-based SAS,
   and the X3DH hygiene fixes from the baseline (§6).
4. **Dependency (ordering constraint):** R9 encrypted export (KDBX) **must
   ship before epochs go live** (§3), because epochs make
   lost-all-admin-set recovery unrecoverable-by-design, and the export is the
   only remaining recovery story.

R3 is **not addressed** by this design; §5.10 states the residual that
inherits R3's bound. THREAT.md is updated as a follow-up of the
implementation sub-projects, not here.

## 2. Problem Statement (baseline findings, code-verified)

### R1 — Revocation & enrollment authority is flat

Today **any** authorized device can authorize any new device, and any
authorized device can revoke any other. There is no admin/non-admin
distinction anywhere in the code:

- Server: `add_device` admits any `entry` whose `authorized_by` passes
  `is_authorized` (`rvault-server/src/app.rs:347-366`); `remove_device` the
  same, minus self-revoke (`app.rs:391-414`). Authorization is a row-exists
  check against the mutable `devices` table (`store.rs:770-778`).
- Client: the trust set is computed by walking `authorized_by` chains to the
  pinned founder (`verified_authorized_devices`, `rvault-core/src/sync.rs:657`).
- Pairing: the inviter authorizes B with its own signature
  (`pair_approve_async`, `rvault-core/src/pair.rs:1016-1054`) — again, any
  paired device can invite.

Consequence: a stolen *non-admin* (in any real-world sense) phone can enroll
an attacker's device = R1 again. The server's mutable row list can also drift
from what any client independently verified (server-side `DELETE` has no
founder concept at all — the server cannot distinguish the founder from any
other row).

### R2 — The founder is a hard-coded, un-revocable special case

- The founder pin lives in **unsealed vault meta**
  (`META_SYNC_FOUNDER_PUB`, `sync.rs:185`), written via the plaintext
  `Store::put_meta` (`rvault-core/src/store.rs:47`).
- Tombstones targeting the founder are explicitly rejected
  (`verify_tombstone`, `rvault-core/src/tombstone.rs:216-218`) — the trust
  anchor is un-revocable *by construction*, so a compromised founder key is
  permanent. There is no founder-transfer story.

### R4 — Revocation has an upload window

Revocation today is a server-side `DELETE` plus a tombstone record; between
"decided" and "uploaded and confirmed", the revoker itself keeps trusting the
removed device, and a dropped upload silently leaves it trusted (THREAT.md's
E4 flow has no local commit-then-upload ordering). The revoked device also
keeps full read (capability) and, until every honest peer applies the
tombstone, write acceptance.

### R5 — Control metadata is unauthenticated local state

The following are all stored unsealed (no MAC, no signature) via
`Store::put_meta` (`store.rs:47-63`):

- `META_CURRENT_KEY_ID`, `META_ROTATION_COUNTER`, `META_CURRENT_ROTATED_BY`
  (`rvault-core/src/keyring.rs:51-55`, read back at `keyring.rs:159-162`) —
  the rotation LWW cursor. Tampering with these locally rewinds which key is
  "current" or poisons the `(counter, rotated_by)` LWW.
- `META_SYNC_FOUNDER_PUB` (founder pin, `sync.rs:185`) — repointing it
  re-anchors the whole trust walk to an attacker-chosen key.
- `META_KNOWN_DEVICES` / `META_REVOKED_DEVICES`
  (`tombstone.rs:109,118`) — the revocation and eligibility sets; tampering
  re-admits revoked devices. (Both sets are replaced by epochs, §5, but the
  blob §4 must authenticate whatever control state remains.)
- `META_SYNC_CAPABILITY` / `META_SYNC_SERVER_URL` (`sync.rs`, written in
  `ensure_bucket`, `sync.rs:815-865`) — repointing sends sync to an
  attacker-controlled bucket. (Integrity protection for these is desirable;
  confidentiality is explicitly not the goal of the blob.)

Baseline scenario: an attacker holding the **epoch-0 vault key** (e.g. from a
device revoked before a rotation) must not be able to forge control-meta
authentication in the *revert* scenario (rewind rotation counter / current
key id to the epoch they can decrypt under). A MAC keyed by the vault key
would be forgeable in exactly that scenario — hence the KWK anchor, §4.

### R6 — Pairing ceremony weaknesses

Verified against `rvault-core/src/pair.rs` and `rvault/crates/ratchet-crypto/src/x3dh.rs`:

- **Capability in the invite code.** The full serialized
  `PairingInvite` — including `capability`, the bucket's read bearer
  credential — is base32-encoded into code1 and crosses the out-of-band
  channel (`pair.rs:160-229`, field at `pair.rs:161`, `encode` at
  `pair.rs:226-229`). The module doc justifies it ("grants no more access
  than B already needs", `pair.rs:148-158`), but the code1 string **is** a
  live bucket capability the moment it is generated.
- **No commitment.** A publishes its X3DH bundle in the invite; B answers
  with its full X3DH material (`PairingJoin`, `pair.rs:392-432`); A has
  committed to nothing before seeing B's values (`pair_sas_for_join`,
  `pair.rs:961-976`, is explicitly "without committing anything"). An active
  attacker relaying a *relayed* ceremony can substitute A's bundle, grind the
  6-digit SAS against B's response, and forward a chosen join — the adaptive
  relay/grinding attack the module's own docs acknowledge is out of scope
  (`pair.rs:30-45`).
- **Short, narrow SAS.** 6 digits (`SAS_MODULUS`, `pair.rs:670-671`), derived
  as `HKDF(shared_secret, "rvault-pairing-sas-v1" ‖ a_id_pub ‖ b_id_pub ‖
  counter_le)` (`pairing_sas`, `pair.rs:709-724`). Founder key, capability
  and server URL are **not** in the SAS input — substituting any of them
  leaves the SAS unchanged.
- **X3DH hygiene (baseline):** the initiator's `agree` never verifies the
  bundle's `prekey_signature` (`x3dh.rs:228-280`; the signature is *created*
  at `x3dh.rs:429-447` but never checked), and `x25519_diffie_hellman`
  (`x3dh.rs:484-488`) performs raw X25519 with **no low-order / all-zero
  (contributory) check**.

## 3. Dependency & Ordering — R9 export is a hard prerequisite

The epoch design (§5) makes **lost-all-admins = vault dead by construction**
(§5.8). The recovery story is then identical to a lost master password:
re-import from an encrypted export. That makes **R9 (encrypted KDBX export)
a hard prerequisite** — not a nice-to-have:

| Order | Ship | Why this order |
|---|---|---|
| 1 | R9 export (if not already landed) | Sole recovery path once epochs are live; also the recovery path for the R5 blob migration window. |
| 2 | R5 control blob + anti-rollback floor + R6 pairing hardening, **as one sub-project** | Independent of epochs; shrinks the tamper surface immediately. The blob's version floor and the password-wrap version floor land together, so `latest_epoch_id`/`latest_epoch_hash` never exist unauthenticated, and there is exactly one "supported versions" story to maintain (settled, §9). |
| 3 | R1+R2 epochs + R4 revocation flow (+ server enforcement, UI) | Only after 1 and 2. Tombstone path kept until cutover completes (§5.9). |

## 4. R5 — One MAC'd Control Blob

### 4.1 Contents

One meta value (`META_CONTROL_BLOB`) authenticating a canonical
serialization of:

- `current_key_id` (16B), `rotation_counter` (u64 LE), `current_rotated_by`
  (32B) — today's `keyring.rs:51-55` trio;
- `founder_pub` (32B) — the local trust anchor (`sync.rs:185`);
- `sync_capability` (length-prefixed), `sync_server_url`
  (length-prefixed) — repointing targets;
- `latest_epoch_id` (u64 LE) + `latest_epoch_hash` (32B) — the locally
  accepted epoch pointer (§5); this is what makes epoch rollback tamper-
  evident on disk;
- a format `blob_version` byte.

The legacy `META_KNOWN_DEVICES` / `META_REVOKED_DEVICES` do **not** go in the
blob — epochs supersede them (§5); until cutover they stay governed by
today's fail-open self-healing behavior (`tombstone.rs:288-317`).

### 4.2 MAC key and construction

- **MAC key:** `HKDF(salt = ∅, ikm = KWK, info = "rvault-control-meta-mac-v1",
  L = 32)`. The KWK is unwrapped once at open and **never leaves the device**
  (`keyring.rs:1-13`); it is *not* the vault key. Precedent for HKDF
  domain-separation off the KWK/vault key already exists
  (`KEY_UNDER_KWK_AAD`, `keyring.rs:78`; `pairing_invite_state_wrap_key`,
  `pair.rs:847-858`).
- **Why not a MAC under the vault key:** an attacker holding the epoch-0
  vault key (revoked pre-rotation device, vault-key leak) must not be able to
  forge control-meta authentication — and a vault-key-MAC is forgeable in
  exactly the revert scenario R5 exists to close. The KWK is derived from the
  master password locally and has never been on any other device.
- **MAC:** HMAC-SHA256 over the canonical serialization of the blob
  contents — defined normatively, with a test vector, in §4.6.
  **Settled (§9): MAC, not AEAD** — the
  founder pin and capability id gain little from at-rest confidentiality on a
  device whose items are already vault-key sealed, and a MAC keeps the blob
  nonceless and cheap to verify on every unlock.

### 4.3 Verification points and the anti-rollback floor

The blob is verified **on unlock** (immediately after `Keyring::load`), and
on every read of an authenticated field. Failure modes:

- **Wrong master password** — unchanged: Argon2id unwrap fails first.
- **MAC mismatch with correct password** = tampering (or a non-migrated
  downgrade attempt): **fail closed for control operations** (no sync, no
  pairing, no rotation) with an explicit "vault control data failed
  integrity check" screen that says what happened in plain words, blocks sync
  and pairing, and leads straight to **Export** — the user's only safe next
  step (§8). This is the R5 boundary and must not degrade to a warning.
- **Blob deletion is tamper, not migration.** A local attacker must not be
  able to `rm` the blob and silently revert the vault to unprotected meta.
  Therefore the version floor: `META_CONTROL_BLOB_VERSION` is a separate,
  tiny meta key recording that this vault has been blob-protected (and at
  which format version), written once when the blob is first written, and
  bumped on format changes. It deliberately lives **outside** the blob —
  deleting the blob must leave the floor standing, or the check would be
  circular. Concretely:
  - Pre-floor vaults (no floor meta): current behavior + loud warning on
    unlock and first sync ("control data unauthenticated — open and re-save
    with a current build").
  - Once the floor exists, **every newer build treats blob-absence as
    tamper**: fail closed, exactly like a MAC mismatch. The migration window
    closes by shipping a build that writes the floor, never by silently
    tolerating absence.
  - The floor and the password-wrap version floor land as one sub-project
    (§3), so there is exactly one "supported versions" story. An attacker
    who deletes *both* the blob and the floor is presenting a
    pre-floor vault: that case is additionally caught on platform apps by
    the enclave rollback counter (§4.4 — the enclave still remembers the
    counters), and remains the documented CLI residual (§4.4, §5.10).
    Belt-and-braces self-heal on the happy path mirrors
    `keyring.rs:138-149`.

### 4.4 Whole-file rollback protection

The MAC cannot detect an attacker **restoring an older, validly MAC'd copy**
of the vault file (e.g. from before a rotation or revocation) — the R5
revert done by file copy. Mitigation:

- On platforms with a secure enclave (macOS Keychain, iOS Keychain, Android
  Keystore), the app additionally stores the **latest
  `rotation_counter` + `latest_epoch_hash`** there, tagged to the vault, and
  **refuses to open** a vault file whose blob counters are older than the
  enclave-held values. Deleting the enclave entry never lowers the floor
  (enclave entries are recreated at or above the current blob value on every
  unlock).
- **CLI residual:** a headless CLI vault has no enclave; it relies on the MAC
  plus the version floor, and file-restore rollback remains a stated residual
  for CLI-only vaults (§5.10). Documented in THREAT.md at implementation
  time.

### 4.5 Migration

- Existing vaults gain the blob on **unlock + rewrite**: after a successful
  `Keyring::load`, serialize the current (unsealed) meta values, MAC, and
  `put_meta` the blob. Mirrors the F legacy-migration pattern
  (`keyring.rs:130-191`): write the blob **last**, as the commit marker;
  crash-safe and idempotent.
- The individual legacy meta keys stay written during the transition (the
  blob is additive); a later release may stop writing them once the floor
  guarantees every supported build reads the blob.

### 4.6 Canonical form (normative) and test vector

The encoding is load-bearing in two places (the control blob here, the
pairing transcript in §5.2) and will be implemented by more than one
client, so it is defined byte-exactly here rather than by example.

- **Field order is fixed**, exactly the §4.1 order:
  `current_key_id` | `rotation_counter` | `current_rotated_by` |
  `founder_pub` | `sync_capability` | `sync_server_url` |
  `latest_epoch_id` | `latest_epoch_hash` | `blob_version`.
- **Fixed-width byte strings** (key id 16B, `current_rotated_by` 32B,
  `founder_pub` 32B, `latest_epoch_hash` 32B) are written raw, no length
  prefix. **Integers** are fixed-width little-endian (`rotation_counter`
  u64, `latest_epoch_id` u64, `blob_version` u8).
- **Variable-length fields** (`sync_capability`, `sync_server_url`) are a
  u32-LE byte length followed by the bytes. **Absent and empty are the
  same encoding**: length 0, zero bytes. An implementation MUST NOT
  distinguish "field not set" from "field set to empty" — that
  distinction is exactly the class of disagreement that surfaces as a MAC
  mismatch, i.e. as tampering, between two correct-looking clients.
- No padding, no field tags, no trailing data. Total length is determined
  by the field rules above.

**Test vector** (any implementation of §4.2 + §4.6 must reproduce):

```
KWK          = 606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
MAC key      = HKDF(salt = 32 zero bytes, ikm = KWK,
                    info = "rvault-control-meta-mac-v1", L = 32)
             = 3bc1f2c5383bc983c253c6b5e583e85d7f33a6063050e6453291cbc8c4e31825
current_key_id      = 000102030405060708090a0b0c0d0e0f
rotation_counter    = 1
current_rotated_by  = 101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
founder_pub         = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
sync_capability     = "sync:all"
sync_server_url     = "https://sync.example.com"
latest_epoch_id     = 7
latest_epoch_hash   = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
blob_version        = 1
blob bytes (169)    = 000102030405060708090a0b0c0d0e0f
                      0100000000000000
                      101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
                      202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
                      0800000073796e633a616c6c
                      1800000068747470733a2f2f73796e632e6578616d706c652e636f6d
                      0700000000000000
                      404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
                      01
HMAC-SHA256         = 4878d0e59a480b7ddca0c810cd90048f124e0ff348f243672090b1522c69c41d
```

(The blob hex is line-broken per field group for readability above;
concatenate the groups. The HMAC over the concatenated 169 bytes is the
conformance check.)

### 4.7 KWK rotation re-MACs the blob

The MAC key derives from the KWK, so anything that rotates the KWK —
today that is `change_password` (`vault.rs:560`) — must re-MAC the blob
under the new key **in the same guarded transaction as the keyring
re-wrap**, and the blob write is the last write in that transaction: the
commit marker, same ordering argument as the migration path (§4.5).

`change_password` already runs all crypto before opening the transaction
and takes `BEGIN IMMEDIATE`; the blob re-MAC joins that pattern: the new
MAC key is derived and the blob re-serialized and re-MAC'd **before** the
transaction opens, then `tx.put_meta(META_CONTROL_BLOB, ...)` lands after
the keyring writes. Because the transaction is atomic there is no
interleaving that wedges the vault: crash before commit leaves the old
password, old KWK wrap and old blob intact (they verify together); crash
after commit leaves the new set (which also verifies together). The
failure mode this rules out is the worst kind of false positive — a
legitimate password change leaving the blob MAC'd under the old KWK, so
the next unlock reads as tampering and fails closed on a vault the user
themselves just changed (§4.3).

Regression test (§10): change the password on a blob-protected vault,
then unlock with the new password — the blob must verify; also assert the
injected pre-commit failure leaves the old password AND the old blob
working (byte-for-byte old world, mirroring the existing
`inject_pre_commit_failure` seam).

## 5. R1 + R2 — Device-Set Epochs

### 5.1 The mechanism

(Residual to keep in view while reading this section, spelled out in
§5.10: a compromised *current* signer is not made worse by epochs, but it
is not made better either.)


One signed object per device-set state — the **epoch**:

```
DeviceEpoch {
    epoch_id:         u64,          // == predecessor.op_counter + 1 (exact successor)
    predecessor_hash: [u8; 32],     // SHA-256 over the canonical signed bytes
                                    //   of the predecessor epoch (genesis: 0^32)
    devices:          Vec<[u8; 32]>,// FULL trusted-device set (Ed25519 pubs, sorted)
    admins:           Vec<[u8; 32]>,// admin subset of devices (sorted)
    labels:           Vec<([u8; 32], String)>, // human-readable device name per
                                    //   device, sorted by pubkey, length-prefixed
    op_counter:       u64,          // == epoch_id; the shared per-bucket device
                                    //   mutation counter, carried for continuity
                                    //   with today's exact-successor rule
    signer_pub:       [u8; 32],     // Ed25519 pubkey of the signing device
    sig:              [u8; 64],     // Ed25519 over epoch_signing_bytes(cap, epoch)
}
```

- **Admission rule:** a device is trusted iff it is present in the latest
  valid epoch the client holds. No chain walk, no tombstones, no known-set.
- **Revocation** = sign a new epoch omitting the revoked device(s). Anything
  a revoked device added drops out unless the revoker re-includes it —
  **cascading by construction** (the set is full and self-contained).
- **Device names are signed.** `labels` is part of the epoch and of
  `epoch_signing_bytes`, so the "who signed this epoch" UI (§8) never renders
  an attacker- or server-supplied display string. A name is chosen at pairing
  (the invitee proposes, the inviting user confirms/edits) and can be changed
  later **only** by an admin-signed epoch. The `ik:1:<base32>` pin remains
  available as secondary text.
- **Hash chain payoffs:** (a) *fork detection* — two devices comparing their
  latest epoch hashes prove the server served divergent views; (b) *stale
  epochs are provably stale* — once any honest peer has seen a descendant, an
  epoch that doesn't extend the held chain can never be promoted silently.

### 5.2 Wire format

- Epochs ride the **existing signed-record sync** exactly like E4 tombstones:
  an ordinary `Record` with a **new reserved `item_type_tag` (`0xFE`)** —
  `0xFF` is taken by tombstones (`tombstone.rs:96`) — a single stable
  `item_id` (`"__rvault_epoch__"`, one row per bucket), `version =
  op_counter`, `ct = bincode(DeviceEpoch)`, `seal_format = SEAL_NONE`,
  `key_id = EPOCH0_KEY_ID` (payload is public keys only — no secret; mirrors
  the tombstone's unsealed rationale, `tombstone.rs:131-168`). The enclosing
  `Record.sig` is the epoch signature's transport; **the epoch's inner
  `sig` over `epoch_signing_bytes` is what clients verify** (the record
  wrapper is verified too, but the epoch must stand alone for hash-chaining).
- `version = op_counter` is load-bearing: the server's existing LWW upsert
  makes a **replayed stale epoch a server-side no-op** (an older `version`
  under the same `item_id` loses), so replay protection needs no new
  machinery — but it gets a regression test anyway (§11).
- **Old clients ignore it:** `item_type_from_tag` maps only known item tags
  and returns `None` for `0xFE` (`rvault-core/src/item.rs:47-52`), so a
  pre-epoch build treats an epoch record as an unrecognized record and
  rejects it — never applies it as an item. The dual-write transition
  depends on this; it is an explicit test (§11).
- `epoch_signing_bytes(cap, epoch)`: domain prefix
  `b"rvault-device-epoch-v1"`, then length-prefixed `cap` (the cross-bucket
  anti-replay term every `rvault-*` signing-bytes builder uses, cf.
  `record_signing_bytes`, `rvault-proto/src/lib.rs:302-334`), then fixed-width
  fields in declared order (`epoch_id`, `predecessor_hash`, length-prefixed
  sorted `devices`, length-prefixed sorted `admins`, length-prefixed
  `labels`, `op_counter`) — `op_counter`/`epoch_id` last as the fixed-width
  trailing field, same injectivity rule as `authorize_device_bytes`
  (`lib.rs:355-364`).
- New in `rvault-proto`: `DeviceEpoch` struct, `EPOCH_ITEM_TYPE_TAG`,
  `EPOCH_ITEM_ID`, `epoch_signing_bytes`, and a
  `device_epoch_hash(epoch) -> [u8;32]` helper (SHA-256 over
  `epoch_signing_bytes` with the `sig` field empty — i.e. the signed-bytes
  image).

### 5.3 Epoch validation (client, on pull)

An epoch E with predecessor P (the latest valid epoch the client holds) is
accepted iff:

1. `epoch_sig` verifies over `epoch_signing_bytes(cap, E)` under
   `signer_pub`, and `signer_pub ∈ P.devices`;
2. `E.op_counter == P.op_counter + 1` (**exact successor** — same rule and
   same rationale as today's server counter, §5.11);
3. `E.predecessor_hash == device_epoch_hash(P)`;
4. **Authority.** If `E.devices != P.devices` or `E.admins != P.admins` **or
   `E.labels != P.labels`**, then `signer_pub ∈ P.admins` — **with exactly one
   exception, stated identically here, in the server (§5.11), and in the
   tests (§11):** a non-admin signer may remove **only itself**, i.e. the
   epoch is honored iff `E.admins == P.admins` **and**
   `E.devices == P.devices \ {signer_pub}` **and `E.labels == P.labels \
   {signer_pub's entry}`** (the signer's own label leaves with the device —
   a self-removal that kept its own label entry would violate rule 5's
   one-label-per-device, and requiring unchanged labels would make every
   genuine self-removal unverifiable).
   Any other change by a non-admin is rejected — a label-only rename is a
   change (labels are what users read in fork, transfer and pairing prompts;
   a stolen device must not rename the real ones before the owner decides
   what to revoke). (This is the single source of truth for the exception;
   the three copies must not drift.)
5. `E.admins ⊆ E.devices`; **`E.admins` is non-empty** — an epoch that
   would leave zero admins is rejected outright (one signed epoch must never
   be able to strand the vault with no signing authority left; the last-admin
   UX in §8 exists to keep a legitimate user from needing this rule to fire);
   both sorted, no duplicates; `labels` sorted by pubkey, one label per
   device, each length-prefixed;
6. the local device's own key `∈ E.devices`, else the epoch **removes this
   device** → apply locally (drop sync identity use, keep data readable).

On acceptance: the epoch (its hash) is pinned in the **control blob** (§4),
which is what makes a later on-disk rewind of "which epoch do I hold"
tamper-evident.

### 5.4 Concurrent epochs and forks — user-resolved only

- The client accepts the **highest `epoch_id` that extends the epoch it
  already holds** (predecessor_hash match). On an honest server two
  conflicting `epoch_id+1`s cannot both persist — the exact-successor rule
  plus the 409 already serialise mutations — **so a client that sees two
  different epochs at the same id is looking at a malicious server or a
  compromised signer.**
- Therefore a fork is a **security event, not a merge prompt**: the client
  parks the competing epoch, blocks all set-changing operations, and surfaces
  "your sync server or one of your devices may be compromised" with both
  branches shown — signer device name (from the signed `labels`, §5.1), full
  device lists with the diff highlighted, epoch ids.
- **Only the user resolves a fork.** Once a client has seen both branches,
  no arriving epoch — including an `epoch_id+2` that extends one of them —
  silently advances it: an n+2 only advances a client that **never saw the
  competing branch**. The user's choice is recorded locally as an audit entry
  (chosen epoch hash, rejected epoch hash, both signers, timestamp).
- While a fork is unresolved, item sync may continue against the held epoch,
  but pairing approvals, revokes, and admin changes are blocked.

### 5.5 Signing authority (the R1 closure)

| Operation | Who may sign |
|---|---|
| No-op / freshness epoch (sets unchanged) | any trusted device |
| Admin-set change (`admins` differs) | **an existing admin only** |
| Adding a device (`devices` grows) | **an existing admin only** (otherwise a stolen non-admin phone enrolls an ally = R1 again) |
| Removing device(s) (`devices` shrinks) | an existing admin; **a non-admin device may sign only the removal of itself** (exact wording in §5.3 rule 4) |
| Editing a device label | an existing admin (enforced by rule 4's `labels` trigger — a label-only epoch is a change) |
| Emptying the admin set | **never valid** — rejected by rule 5 regardless of signer |
| Founder transfer (§5.6) | admin-signed, plus explicit local user confirmation |

There is **no founder special case** beyond genesis: the founder is simply
the initial admin. Founder revocation is an ordinary admin-signed epoch
omitting the founder. Server-side and client-side enforcement of this table
is identical (server gates the mutation endpoints, §5.11; clients re-validate
on pull, §5.3).

### 5.6 Founder transfer

"Founder transfer" = an admin-signed epoch naming a new root/admin set. On
**any** admin-set change, every client pins the new epoch hash in its control
blob only after **explicit user confirmation** showing: old admin set, new
admin set, and the signing device (by signed label, §5.1). This replaces
today's permanent, confirmation-free founder pin (`sync.rs:815-865`).

### 5.7 Revocation flow — commit-then-upload (closes R4)

1. The revoker **pins the new epoch in its own control blob first** (§4),
   before the epoch is uploaded anywhere. From that moment the revoker treats
   the removed device as untrusted — no deltas, no key envelopes, no pairing
   payloads to it — regardless of what the server or the target does.
2. It then uploads the epoch and **retries until the server confirms** (with
   backoff; a failure surfaces as "revocation pending — will retry", never as
   "revoked"). Only server confirmation makes the revocation durable for
   other devices; the local pin makes it immediate for this one.
3. A revoked device **holds the bucket capability and can still read
   ciphertext** (the known read residual — rotation F is the mitigation, as
   today) and can still push resealed-under-old-key records — but the server
   refuses record writes from any key not in the current epoch's `devices`
   (§5.11), so its writes stop landing the moment the epoch lands. Tests in
   §11.

### 5.8 Lost-all-admins recovery, and the genesis ceremony

**The vault is dead; re-import from an export.** Same recovery story as a
lost master password (parent spec §8). The UI must say this plainly at the
moment the last admin leaves the set ("after this, no device can authorize,
revoke, or add — make sure you have an encrypted export"). This is why R9
lands first (§3).

**Genesis is an explicit ceremony, not a default** (settled, §9): on the
admin device performing migration, the app shows the walk-derived trusted
device list (`verified_authorized_devices`, `sync.rs:657`) **with names and
who added each device**, and the user:

- confirms **each** device individually (nothing is silently retained — the
  list is the walk result shown in full);
- **ticks the admins** — nothing is pre-ticked except the device performing
  the migration; the app recommends at least two admins and keeps a
  persistent, dismissible warning while only one admin exists (§8);
- **unrecognized devices are left out** — anything the user does not confirm
  is excluded from the genesis epoch, which is itself a revocation and rides
  the §5.7 flow.

Nothing is removed silently, nothing is promoted silently. The genesis epoch
is then signed and uploaded like any other, and the bucket is epoch-governed
from that point (§5.9).

### 5.9 Migration from tombstones — the cutover story

1. **Adds are cut off at genesis; removals dual-write.** Once a bucket has a
   genesis epoch, the server **refuses old-style `add_device`** (walk-based
   adds are dead — a pre-epoch client's add gets a 409-class refusal telling
   it to upgrade), because pre-epoch clients still trust the walk and a
   stolen device could otherwise enroll an ally those clients accept — the R1
   window must not linger (settled, §9). **Removals stay dual-written** (epoch
   + tombstone) for one transition window, because pre-epoch clients still
   need tombstones to prune.
2. **Old clients ignore epochs safely** via the `0xFE` → `None` mapping
   (`item.rs:47-52`) — an explicit test (§11).
3. **Dual-write ends with a marker epoch.** An admin-signed **"epoch-only"
   marker epoch** (a normal epoch carrying a flag the server validates)
   tells the server the bucket no longer accepts tombstone-era removals;
   from then on the epoch log is the only device-state mechanism. Signed, so
   the server cannot fake it (settled, §9).
4. **Decommission.** After the marker: `tombstone.rs`,
   `META_KNOWN_DEVICES`/`META_REVOKED_DEVICES`, and the chain walk are
   deleted from the admission path. The persisted-known-set suppression
   asymmetry (`tombstone.rs:43-57`) disappears with them — the epoch is
   self-contained.

### 5.10 Honest residuals

- **Server withholding from a genuinely fresh first-sync device** — a
  malicious server can withhold the newest epoch from a brand-new device's
  first sync, exactly as today (R3's bound). Not a regression; the epoch
  design does not widen it. Fork detection (§5.1) catches it *after* the
  device talks to any honest peer, and the §5.4 fork alert covers the case
  where two peers compare.
- **Not-yet-revoked compromised device** can sign a self-serving epoch
  (including re-adding itself if it is still in the set and — if it is an
  admin — changing the admin set). Same power as today's revoke model (a
  trusted-but-malicious device can revoke others today); not a regression.
  The fork surface (§5.4) is the mitigation, and it requires the UI to show
  **who signed an epoch** (§8).
- **Whole-file restore rollback on CLI-only vaults** — no secure enclave;
  MAC + version floor only (§4.4). Platform apps are protected.
- A compromised **admin** remains the worst case, as with any
  admin-mediated design; rotation (F) still covers key compromise.

### 5.11 Server enforcement (`rvault-server`)

- `add_device` / `remove_device` stop being row mutations authorized by
  "signer row exists". They now require a **signed epoch** and validate it
  against the server's materialized latest epoch: signature, exact-successor
  counter, predecessor hash, and the §5.5 authority table **with the §5.3
  rule-4 exception in the identical wording**. The mutable `devices` table
  becomes a **materialized view** of the latest valid epoch (kept for
  `GET /devices` compatibility during rollout), never an independent
  authority — no row-list drift.
- `is_authorized` — and therefore the **record-write path** (`put_record`
  gates on it, `app.rs:296-322`) — consults the epoch's `devices` set, so a
  revoked device's record writes are refused from the moment the epoch
  lands (test, §11). Same for pairing-deposit and queue-deposit sender
  checks (`app.rs:443,521`).
- **Old-style adds are refused once a genesis epoch exists** (§5.9); the
  409-class response doubles as the upgrade nudge for pre-epoch clients.
- The exact-successor rule is today's, moved, not reinvented:
  `add_device_checked` / `remove_device_checked` (`store.rs:717-768`) already
  enforce exact successor + single shared per-bucket counter with baseline 0;
  epochs inherit the counter (`op_counter`) and its 409-on-stale behavior.
- The self-revoke prohibition (`app.rs:402-404`) is **replaced** by the epoch
  authority table (self-removal is allowed, admin-only otherwise) — today the
  server *forbids* self-revoke while the tombstone path *allows*
  any-device revokes; the epoch table is the single consistent rule.

### 5.12 Considered alternative: per-add lineage attestation (rejected)

The original suggestion (per-add signed lineage attestations strengthening
the existing walk) was considered and **rejected in favor of epochs**:
epochs are one mechanism instead of three (walk + tombstones + known-set),
the full-set snapshot is independently auditable (a user can read exactly
which devices are trusted at any point in history), fork detection and
provable staleness fall out of the hash chain for free, and founder transfer
falls out of the admin-set rule with no extra ceremony. Trade-off accepted:
each epoch is O(set size) and revocation of many devices is one signature,
not one tombstone each.

## 6. R6 — Pairing Ceremony Hardening

### 6.1 ZRTP-ordered commitment (the actual relay fix)

The commitment follows the ZRTP order — **commit to the hash, reveal after
the peer is committed**. A commitment published *beside* the value it
commits to hides nothing and leaves the relay free to choose its last
contribution after seeing both sides.

1. **code1 (A → B, out of band):** carries `server_url`, `a_identity_pub`,
   `founder_pub`, `token`, `created_at`, and **only**
   `commit_A = SHA-256(commit_bytes("rvault-pair-commit-v1", cap-free,
   server_url, a_identity_pub, founder_pub, token, a_x3dh_bundle_bytes,
   r_A))` — **the bundle itself is NOT in code1** (fresh random `r_A`, 16B).
   All inputs use the canonical length-prefixed, domain-separated encoding of
   the `*_signing_bytes` builders (§6.4 note) — variable-length fields like
   `server_url` are length-prefixed so the encoding is unambiguous.
2. **B sends its public values:** `PairingJoin` (`b_identity_pub`,
   `b_identity_x25519_pub`, `b_ephemeral_pub`, echoed `token`) plus
   `commit_B` is **dropped entirely** — B's values travel in the join and B
   gets no commitment; the ZRTP order makes that unnecessary. B cannot
   compute `S` yet (it has a hash of A's bundle, not the bundle).
3. **A reveals:** after receiving B's join, A publishes the
   **actual `a_x3dh_bundle`** (and `r_A`) through the **pairing mailbox**
   (§6.5) — automatic, no second user-transferred code.
4. **B checks:** B hashes the revealed bundle against `commit_A` (over the
   exact canonical encoding) and aborts the ceremony on mismatch. Only then
   does B compute `S`. **The attacker — who had to fix its join toward A
   before learning A's bundle — gets exactly one guess at the SAS.**
5. **Both compare the SAS** (§6.3); only on Match does A authorize B and
   deposit the vault key + capability (§6.2).

Dropping `commit_B` and the second reveal round also removes the relay's
control of final-verification timing: A's reveal is the last
attacker-influenceable message, and it cannot be chosen in response to B's
public values because the SAS comparison happens after B has checked the
bundle hash.

**The reveal round is server-mediated and opaque.** code2 and the reveal
travel through the server's pairing mailbox automatically (§6.5): the
server relays bytes it cannot read. The user's whole ceremony is: **scan
code1 once, compare words, tap Match** — no code is ever typed by hand and
no extra code is moved between devices.

**Why the prekey-signature check (§6.4) and the commitment are one unit:**
the bundle's `prekey_signature` verifies under the Ed25519 identity key
*carried in the same bundle*, so by itself it proves nothing against an
active relay that substituted the whole bundle. It is safe **only because
the commitment binds the entire bundle (including that Ed25519 key) before B
acts on it** — any future "optimization" that narrows the commitment to a
subset of the bundle (e.g. only the signed prekey) silently orphans the
prekey-signature check. This sentence is part of the design; do not separate
them.

### 6.2 Capability leaves the invite code — and is bound into the deposit

- `PairingInvite` drops `capability` (`pair.rs:161`). Code1 carries only the
  §6.1 fields — **no bearer credential**. A code1 photographed off a screen,
  pasted into a chat, or left in shell scrollback is pairing metadata that
  expires with the ceremony, never a live bucket capability.
- The capability is transferred **only after the SAS check passes**, inside
  the existing `/pair` deposit, encrypted under the X3DH shared secret
  alongside the `PairedKey` (`pair.rs:1056-1087`): the deposit plaintext
  becomes `{ PairedKey, capability }`, and the deposit AEAD's **AAD is
  extended to bind the capability** (alongside the existing cap-of-record,
  recipient, and token terms, `pairing_vaultkey_aad`, `pair.rs:734-744`), so
  a capability can never be decrypted into a ceremony other than the one
  whose SAS was compared. B learns the capability by decrypting it in
  `pair_finish` (`pair.rs:1151+`), never from any code.
- **The capability is NOT a SAS input** (settled, §9): B cannot compute a
  SAS over a value it has not received. The SAS binds `founder_pub`,
  `server_url`, and the transcript digest instead (§6.3); the capability's
  integrity ride is the deposit AEAD + the SAS-checked ceremony that
  preceded it.

### 6.3 SAS: word-based, settled

- **Format (settled, §9):** **4 words drawn from the EFF short wordlist
  (1,296 words ≈ 41 bits), English only for v1.** Both devices show the
  words large; the user taps **Match** or **Don't match**. **The SAS is
  never typed.** The CLI prints the same words. Words are compared across
  two screens or read aloud far more reliably than 8–10 digits; with the
  §6.1 commitment in place the SAS is a final integrity check, not the
  anti-grinding boundary, so 41 bits is ample.
- **Derivation:** same rejection-sampling construction as today
  (`SAS_REJECTION_CEILING`, `pair.rs:672-677`), widened to the wordlist
  modulus, over `HKDF(shared_secret, "rvault-pairing-sas-v2" ‖ a_id_pub ‖
  b_id_pub ‖ founder_pub ‖ server_url ‖ transcript_digest ‖ counter_le)`.
  Bumping the info prefix to `-v2` keeps old and new SAS values
  cryptographically unrelated. **`transcript_digest`** is the SHA-256 of the
  exact committed X3DH transcript (A's revealed bundle bytes + B's join
  values + token), so any substitution of either side's public material
  changes the words. **No capability in the input** (§6.2).
- Binding `founder_pub`/`server_url` into the SAS closes the gap where
  substituting either today leaves the displayed code untouched.

### 6.4 X3DH hygiene (baseline items)

- **Verify the prekey signature:** `X3DHInitiator::agree`
  (`x3dh.rs:228-280`) must verify `bundle.prekey_signature` over
  `bundle.signed_prekey` under the bundle's Ed25519 identity key **before**
  any DH; failure aborts the ceremony. The signature is already generated
  (`x3dh.rs:429-447`) — this is a verification-side fix only. Load-bearing
  caveat: **§6.1's final paragraph** — this check is sound only because the
  commitment binds the whole bundle first.
- **Bind identity keys into the shared secret:** fold both Ed25519 identity
  pubs into the HKDF info of `derive_shared_secret` (`x3dh.rs:491-496`)
  (domain-separated info string, rvault-specific — the vendored
  `"R-VPN-v1 X3DH"` info is rvpn's and must not be repurposed), so a
  substituted identity key changes `S` itself, not just the SAS.
- **Reject low-order points:** `x25519_diffie_hellman` (`x3dh.rs:484-488`)
  must reject an all-zero DH output (contributory check) on every DH; also
  reject the low-order public points at input parsing. Failure aborts the
  ceremony.
- **Canonical encodings:** all new ceremony inputs (commitment, SAS,
  deposit-AAD extension) use the established length-prefixed,
  domain-prefixed encoding of the `rvault-proto` `*_signing_bytes` builders
  (`lib.rs:302-334`), specified once — raw `‖` concatenation of
  variable-length fields is forbidden.
- **Vendoring note:** these are vendored-crate changes; per the vendoring
  policy the same fix must be proposed back through the rvpn re-sync process,
  and the rvault PR must carry the upstream-coordination note in its
  description (rvpn PR #13 landed the skipped-key fix — **one coordinated
  re-sync** carries both, not two ad-hoc copies).

### 6.5 UX

- **Ceremony shape:** QR code for code1 (scan in person). **code2 and the
  reveal travel automatically through the server pairing mailbox** — the
  server relays opaque bytes (the mailbox already exists for the deposit;
  code2/reveal payloads join it, encrypted where they carry ceremony
  material, so the server cannot read or alter them without failing the
  ceremony). The user scans once, compares four words, taps **Match**.
  Until QR lands, **no Copy buttons for code1** (selectable only) — the
  clipboard markings are for passwords/usernames, not pairing material
  (symmetric for both codes so there are no exceptions to
  reason about).
- **Device identity:** everywhere an epoch is shown, the signer and members
  render by their **signed label** (§5.1), with the `ik:1:` pin as secondary
  text — never a server-supplied name, never raw hex by default.
- **Words + Match:** per §6.3 — large words on both devices, Match /
  Don't-match buttons, never typed.

## 7. Threat-Model Deltas (vs `THREAT.md`)

| Attacker capability | Today | After this spec |
|---|---|---|
| Holds epoch-0 vault key (pre-rotation revocation) | Local control meta is unprotected — can rewind rotation state if local access exists | Control blob MAC is KWK-keyed — unforgeable without the master password (§4) |
| Local disk tampering with meta | Undetected (no integrity on meta) | Detected on unlock; fail closed for control ops (§4.3) |
| Deletes `META_CONTROL_BLOB` to downgrade | (pre-spec: n/a) | Blob-absence past the version floor = tamper, fail closed (§4.3) |
| Restores an older valid vault file | Undetected | Enclave-held rollback counter refuses to open older blobs on platform apps; CLI residual stated (§4.4) |
| Stolen non-admin device | Can authorize an ally (= R1) and revoke others | Can write item records until revoked; **cannot** add devices, change admin set, or remove anyone but itself (§5.5) |
| Compromised founder key | Permanent: founder un-revocable, pin unauthenticated | Founder revocable via admin epoch; pin integrity MAC'd; transfer is an explicit confirmed admin epoch (§5.5, §5.6) |
| Revocation upload dropped / raced (R4) | Revoker keeps trusting the removed device; writes keep landing | Revoker pins its epoch locally before upload and never trusts the target again; server refuses the target's record writes once the epoch lands (§5.7) |
| Active relay on a *relayed* pairing | 6-digit SAS grindable offline; capability crosses OOB in code1 | ZRTP-ordered commitment gives the relay one SAS guess; capability moves behind the SAS-checked, AAD-bound deposit; words are the comparison UX (§6) |
| Malicious server, device-list drift | Server rows are authoritative for writes; clients re-verify via walk+tombstones+known-set (three mechanisms, one suppression asymmetry) | One mechanism; server rows are a materialized view of the signed epoch; forks are user-resolved security alerts (§5) |
| Forks (malicious server / compromised signer) | (n/a today — no epochs) | No silent auto-resolution; user-resolved, audited, "Remove both" shortcut for the common two-removal case (§5.4, §8) |

Residuals not closed (stated, not hidden): §5.10 (fresh-first-sync withholding
inherits R3's bound; not-yet-revoked compromised signer; CLI file-restore
rollback), F's forward-only rotation limit (unchanged), endpoint compromise
while unlocked (out of scope per parent spec).

## 8. UX & Conflict States

- **Fork (concurrent epochs):** a security alert, not a merge prompt —
  "your sync server or one of your devices may be compromised." Both
  branches side by side: signer (signed label), device lists with the diff
  highlighted, epoch ids. The common case is two simultaneous removals:
  when **both branches only remove devices**, the primary action is one tap,
  **Remove both** (an admin signs an epoch removing the union), with
  side-by-side picking as the fallback. Plain wording throughout ("Two of
  your devices changed the device list at the same time."). The resolution —
  chosen hash, rejected hash, both signers, timestamp — is recorded locally
  as an audit entry. Set-changing operations stay blocked until resolved.
- **Genesis ceremony (§5.8):** the walk-derived device list with names and
  who added each; per-device confirmation (nothing silently retained);
  admin checkboxes with **nothing pre-ticked except the migrating device**;
  a recommendation of at least two admins; **unrecognized devices are left
  out** (with the explicit "this removes them" wording). A persistent,
  dismissible warning banner exists whenever the admin set has size one.
- **Admin-set changes / founder transfer (§5.6):** review-and-confirm
  screen — old set, new set, signing device — mandatory before the new epoch
  is pinned.
- **Every epoch application is reviewable:** the client keeps an epoch
  history (signer label, devices added/removed, label changes) and surfaces
  "device X added by device Y" style entries.
- **Last admin leaving:** hard-stop confirmation with the export warning
  (§5.8).
- **Self-removal:** allowed for non-admins; if the device is the vault's last
  device, the usual "your other devices will keep syncing; this vault stops"
  wording, plus the export nudge.
- **Tamper / integrity-failure state (§4.3):** plain-words screen — what
  failed, that sync and pairing are blocked — leading **straight to Export**,
  the user's only safe next step.
- **Un-migrated vault (pre-floor):** unlock-time warning (§4.3).

## 9. Settled Decisions

(Omitted from the public import: internal review provenance. The settled outcomes are reflected in the normative sections above.)

## 10. Test-Plan Outline (design level)

**Control blob (§4):**
- **Canonical-form conformance:** the §4.6 test vector — fixed inputs → the
  exact 169 blob bytes → the exact HMAC. Any implementation passes or it
  is not speaking this encoding. Cross-check: a second implementation
  (e.g. the pairing side, which shares the encoding per §5.2) reproduces
  the same vector.
- **KWK rotation (§4.7):** password change on a blob-protected vault →
  unlock with the new password verifies the blob; injected pre-commit
  failure → old password AND old blob both still work.
- Absent-vs-empty variable fields MAC identically (both encode as
  length 0).

**Epochs (client + server):**
- Validation: accept valid successor; reject wrong signature, non-signer,
  non-member signer, skipped counter, wrong predecessor hash, unsorted/duplicate
  lists, admins ⊄ devices, labels unsorted/mismatched/missing.
- **Authority exception, one wording, three places:** client
  validation, server handler, and tests all state: non-admin signer honored
  iff `E.admins == P.admins && E.devices == P.devices \ {signer_pub}` **and
  `E.labels == P.labels \ {signer_pub's entry}`** (the signer's label leaves
  with it).
  Tests: non-admin self-removal accepted; non-admin removing another
  rejected; non-admin adding rejected; non-admin admin-set change rejected;
  **non-admin label-only rename rejected**; **epoch leaving zero admins
  rejected, including a sole admin removing itself**.
- **Forks:** two n+1 branches → parked, set-ops blocked, user
  alert surfaced; an n+2 on either branch does **not** advance a client that
  saw both; a client that never saw the competing branch follows the n+2;
  user resolution recorded as an audit entry; "Remove both" path signs an
  epoch removing the union.
- Rollback: stale epoch replay rejected client-side; **stale epoch replay is
  a server-side LWW no-op** (`version = op_counter`, same `item_id`);
  control-blob rewind of the held epoch hash detected (MAC failure).
- **Old-client interop:** `item_type_from_tag(0xFE) == None` — an epoch
  record is never applied as an item by a pre-epoch build; dual-write honored
  by old clients (tombstone prunes) while new clients use the epoch.
- Migration/genesis: walk-derived set == shown genesis list; genesis ceremony
  omits unconfirmed devices (≡ revocation via §5.7); **old-style add refused
  post-genesis**; marker epoch ends dual-write.
- Revocation flow (R4): revoker pins locally before upload (assert no deltas
  / envelopes to target between pin and confirm); upload retry until server
  confirm; **revoked device's record write refused** by the server post-epoch
  (`put_record` 403 path, plus pairing/queue deposit sender checks).
- Labels: a tampered or server-relabeled name fails the epoch signature.

**Control blob:**
- MAC verify on unlock; per-field tamper (key id, counter, rotated_by,
  founder, capability, epoch pointer) detected; forge attempt with the
  epoch-0 **vault key** fails (the R5 scenario); migration idempotent and
  crash-safe; **blob deletion past the floor fails closed** (the
  lock-that-rm-cannot-pick test); **enclave rollback counter refuses an
  older valid blob** (platform path; CLI absence documented).

**Pairing:**
- **Commitment:** code1 decodes to a hash with **no bundle in
  it**; a relay that tries to change its join after the reveal is rejected
  (one-guess property: two SAS values match only with the genuine
  transcript); reveal-before-SAS ordering enforced (approve cannot run
  before B's hash check); **commit_B absent from the protocol** (assert no
  field, no second reveal round).
- Capability absent from code1 (assert decode contains no capability field);
  deposit carries it encrypted with the capability **in the AEAD AAD**; B
  obtains it only post-SAS; **capability not in SAS inputs** (SAS unchanged
  by capability substitution).
- SAS: new input coverage (founder/serverURL/transcript) — substitution of
  each changes the words; unbiasedness preserved at the wordlist modulus;
  words render identically on CLI and apps.
- X3DH: prekey-signature verification (valid accepts, tampered rejects);
  low-order point rejection on initiator and responder paths; identity-key
  binding (substituted identity changes S); **commitment-coverage guard:**
  test that the commitment input includes the whole bundle (catches a future
  narrowing "optimization" that would orphan the prekey-sig check).
- UX: no Copy affordance for code1 in apps (manual test); Match/Don't-match
  buttons, SAS never typed.

**Integration:** end-to-end multi-device scenarios from the existing
`rvault-core` sync tests (add → revoke → fork → user-resolve → rotate) run
under the epoch model; THREAT.md's "server-independent revocation" claims are
re-pointed at epochs when the code lands.

## 11. References (code anchors)

| Claim | Reference (state F) |
|---|---|
| Founder pin (unsealed meta) | `rvault-core/src/sync.rs:185` (`META_SYNC_FOUNDER_PUB`), pinned at `sync.rs:834-859`; stored via `rvault-core/src/store.rs:47` (`put_meta`, plaintext) |
| Trust walk | `sync.rs:657` (`verified_authorized_devices`) |
| Known/revoked sets (unsealed, fail-open) | `rvault-core/src/tombstone.rs:109,118,288-317`; unioned at `sync.rs:1015-1030`; honored at `sync.rs:1046-1054` |
| Tombstone rules (founder un-revocable) | `tombstone.rs:96` (tag `0xFF`), `:193-228` (`verify_tombstone`), `:216-218` (founder rejection) |
| Old clients ignore unknown tags | `rvault-core/src/item.rs:47-52` (`item_type_from_tag`: only tag 1 maps; `0xFE` → `None`) |
| Add/revoke attestation + counter | `rvault-proto/src/lib.rs:355-404` (`authorize/revoke_device_bytes`); client `sync.rs:441-496`; server handlers `rvault-server/src/app.rs:347-414`; **exact-successor enforced in the store layer** `rvault-server/src/store.rs:717-768`; `is_authorized` `store.rs:770-778`; record-write gate `app.rs:296-322`; deposit sender checks `app.rs:443,521` |
| Rotation meta trio (unsealed) | `rvault-core/src/keyring.rs:47-55` (constants), `:159-162` (reads); KWK model `:1-13`; KWK domain-separation precedent `:78` |
| Invite carries capability | `rvault-core/src/pair.rs:160-229` (`PairingInvite.capability` `:161`, `encode` `:226-229`) |
| SAS today | `pair.rs:670-677` (6-digit, rejection sampling), `:709-724` (`pairing_sas`, inputs omit founder/cap/URL) |
| No-commitment flow | `pair.rs:961-976` (`pair_sas_for_join`, "without committing anything"), `:1001-1113` (`pair_approve`) |
| Deposit AAD shape | `pair.rs:734-744` (`pairing_vaultkey_aad`: cap, recipient, token) |
| X3DH hygiene gaps | `ratchet-crypto/src/x3dh.rs:228-280` (no prekey-sig verify in `agree`), `:429-447` (sig created), `:484-488` (no low-order check) |
| Wrap-version floor | **does not exist at state F** — `META_CONTROL_BLOB_VERSION` and the password-wrap version floor are introduced by this work (§3, §4.3) |
| THREAT.md as-implemented claims | `THREAT.md` (state F) |
