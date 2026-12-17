# rvault — Multi-Device Sync + X3DH Pairing + Double-Ratchet Stream (sub-project CD) — Design Spec

> **Superseded.** The shipped pairing ceremony (R6) uses a four-word
> SAS, the pairbox and tombstone burns — see THREAT.md and
> crates/rvault-core/src/pair.rs. This spec describes the pre-R6 flow
> and is kept for history.

> Public protocol specification, imported 2026-11-26 from the rvault design
> archive. Section numbering and content are as originally written; file names
> of referenced specs have been updated to this repository's `docs/specs/`
> layout. Any section describing the old internal monorepo layout (e.g. a
> top-level `rvault/` directory) refers to the pre-split layout — in this
> repository the Rust workspace is at the root.

**Depends on:** Phase 1a (local vault), sub-project A (import+TOTP), sub-project B (item_type-in-AEAD).
**Parent spec:** `docs/specs/design.md` (§6 server, §7 sync phases).

---

## 1. Overview & Scope

CD makes rvault multi-device while staying zero-knowledge and self-hostable. It merges what the parent spec called Phase-2 (pairing) and Phase-3 (ratchet sync) plus the self-hostable server, per the user's decision to do the full thing now. Scope:

1. **Blind sync server** (`rvault-server`, axum) — an anonymous, capability-addressed bucket holding signed ciphertext item-records. SQLite behind a `BlobStore` trait. Never able to decrypt.
2. **Signed record sync** — devices push/pull the already-encrypted `SealedItem` records; writes are Ed25519-signed by an authorized device key.
3. **X3DH device pairing** (existing-device-invites) — reuses rvpn's X3DH to pair a new device with an existing one and transfer the vault key; the new device's key is authorized into the bucket.
4. **Double-ratchet sync stream** — per-device-pair forward-secret sessions (rvpn `DoubleRatchet`) carry real-time deltas.
5. **Deployment** — `rvault-server` binary + TOML config + Dockerfile + `install.sh` + systemd unit + built-in rustls/ACME TLS, mirroring `rvpn/deploy`.
6. **CLI** — `rvault pair invite|join`, `rvault sync`, server config.

### 1.1 Honest design decision to reconfirm at review (the ratchet-stream)

The item records are E2E-encrypted **at rest under the long-lived vault key**, which every paired device shares, and the transport is TLS. So:
- **X3DH pairing (item 3)** is clearly valuable — it's how a new device is authorized and receives the vault key without the server ever seeing it, and without moving an export file around.
- **Signed record sync (item 2)** is clearly valuable — it's the actual multi-device sync, zero-knowledge.
- **The double-ratchet sync stream (item 4)** adds *forward secrecy on the delta transport*, but the payload is under the shared long-lived vault key and TLS already protects the wire. Its marginal benefit is defense-in-depth, at Signal-class multi-device complexity (pairwise session mesh, per-recipient queues, ordering). **Recommendation: build items 1–3 + 5 first as sub-project C (a complete, useful, zero-knowledge multi-device milestone), and treat the ratchet stream (item 4) as a focused follow-on (sub-project E).** This spec fully specifies item 4 so it can be built now if you still want it — but the phased plan lets you stop after C3 with a shippable product. **Decision point: keep item 4 in this sub-project, or split it to E?**

## 2. Threat Model additions (beyond Phase 1a)

- **Full server compromise:** attacker gets all stored ciphertext records, device public keys, bucket capability→pubkey mappings, and ratchet-relay queues (ciphertext). Cannot decrypt vault contents or the vault key. Can withhold/reorder/delete (availability + is a limited DoS), and learns metadata (item count, ids, timestamps, device count, sync frequency).
- **Network attacker (TLS intact):** sees nothing but sizes/timing. TLS break → still only ciphertext; from the ratchet stream, deltas are additionally forward-secret.
- **Malicious/compromised paired device:** has the vault key → can read/modify the vault. Out of scope to defend the *contents*, but device **revocation** (removing its authorization) must stop it from making further *authorized writes* and future key material must not flow to it.
- **Pairing MITM:** an attacker between invite and join must not be able to insert themselves as a device or learn the vault key. The pairing code must authenticate the X3DH exchange (short-authentication-string / fingerprint confirmation).
- **Bucket-capability leak:** the read capability is a bearer secret; anyone with it can read (still-encrypted) records and metadata. Treated as sensitive; transferred only inside the device mesh / export.

## 3. Device Identity & Bucket Model

- **Device identity:** each device generates an `IdentityKey` (Ed25519, from rvpn `ratchet_crypto`) at first run, stored in the vault meta (wrapped by the vault key or the local unlock key). Used to sign server writes and to authenticate X3DH pairing. TOFU-pinned via `identity_pin.rs` (`ik:1:<base32>`).
- **Bucket:** created by the first device. Identified by a high-entropy **capability id** (read bearer). Holds:
  - the set of **authorized device public keys** (Ed25519), each entry signed by an already-authorized device (the first device self-authorizes at creation),
  - the **item records** (`{ item_id, version, seal_format, nonce, ct, sig, updated_at }`),
  - (ratchet stream) per-recipient-device **relay queues**.
- **Vault key ↔ bucket:** the vault key never touches the server. It reaches new devices only via X3DH pairing (§5). The bucket capability + server URL live in vault meta and in the encrypted export.

## 4. Server API (`rvault-server`, axum, v1)

`BlobStore` trait (SQLite impl now): buckets, device pubkeys, item records, relay queues. All item payloads opaque.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/v1/bucket` | none | Create bucket; body = first device pubkey + self-signature; returns capability id |
| GET | `/v1/bucket/{cap}/records?since={version}` | capability | List changed records since a version cursor |
| PUT | `/v1/bucket/{cap}/records/{item_id}` | device sig | Upsert a record (signed by an authorized device); server verifies sig against authorized set + rejects stale version |
| GET | `/v1/bucket/{cap}/devices` | capability | List authorized device pubkeys (+ their authorizing signatures) |
| POST | `/v1/bucket/{cap}/devices` | device sig | Add a device pubkey (must be signed by an existing authorized device — the pairing approval) |
| DELETE | `/v1/bucket/{cap}/devices/{pubkey}` | device sig | Revoke a device (signed by another authorized device) |
| POST | `/v1/bucket/{cap}/pair/{recipient_pub}` | device sig | Deposit a pairing payload (X3DH-encrypted vault key) for a joining device to fetch |
| GET | `/v1/bucket/{cap}/pair/{self_pub}` | capability+proof | Fetch a pending pairing payload addressed to me |
| WS | `/v1/bucket/{cap}/stream` | capability+device-auth | Real-time: push signed records / ratchet messages; receive others' |

- **Read auth** = possessing `{cap}`. **Write auth** = a valid Ed25519 signature by a device in the bucket's authorized set over a canonical request (method+path+body-hash+timestamp), replay-guarded by a monotonic per-device counter or timestamp window.
- **Server verifies signatures and version monotonicity; never decrypts.** Rejects writes from unauthorized/revoked keys.
- Rate-limited by IP + capability; capability ids high-entropy (≥256-bit) to resist enumeration.

## 5. X3DH Pairing + Vault-Key Transfer (existing-device-invites)

Uses rvpn `ratchet_crypto::x3dh` (`X3DHInitiator`, `X3DHResponder`, `X3DHPublicBundle`) + `IdentityKey`.

Flow (device A already paired/authorized; device B joining):
1. **A: `rvault pair invite`** → A generates a fresh X3DH prekey bundle + a random one-time pairing token. It prints a **pairing code** encoding: bucket capability, server URL, A's identity pubkey, A's X3DH public bundle, the pairing token, and a short **fingerprint/SAS** of A's identity for out-of-band confirmation.
2. **B: `rvault pair join <code>`** → B parses the code, does X3DH against A's bundle → shared secret `S`. B generates its own device `IdentityKey`. B posts its device pubkey + a pairing request (its X3DH ephemeral, authenticated) — either directly to A over the WS stream or deposited via `POST /pair`.
3. **SAS confirmation:** both A and B display a short authentication string derived from `S` (+ both identity keys). The user confirms they match on both devices (defeats pairing MITM). Only on confirmation does A proceed.
4. **A authorizes + transfers:** A signs B's device pubkey into the bucket authorized set (`POST /devices`), and encrypts the **vault key** (and bucket capability if not already in the code) to `S` (AEAD), depositing it via `POST /pair/{B_pub}`.
5. **B completes:** B fetches the pairing payload, decrypts with `S`, obtains the vault key, stores it (locally wrapped by B's master password/biometric), and **bootstraps** by pulling all current records (`GET /records`) and opening them under the vault key.
6. Both devices now share the vault key + bucket; ongoing sync in §6/§7.

Security: the vault key is only ever encrypted to the X3DH-derived `S` (never to the server); SAS confirmation authenticates the exchange; the pairing token is one-time and short-lived; B's authorization requires A's signature (server can't self-authorize a device).

## 6. Signed Record Sync (the core multi-device mechanism)

- The bucket's **item records are the source of truth.** A record = `{ item_id, version, seal_format, nonce, ct, updated_at, sig }` where `ct` is the existing `SealedItem` ciphertext (unchanged; already AEAD under the vault key with item_type/version bound per sub-project B), and `sig` is the writing device's Ed25519 signature over the record.
- **`rvault sync`:** (a) PUT locally-changed records (signed); (b) GET `/records?since=<cursor>` and merge remote changes into the local store; advance the cursor.
- **Conflict:** per-item monotonic `version` + **last-writer-wins** by `(version, updated_at, device_pub)` tiebreak. Because rvault is currently add-mostly (unique UUIDs; no edit command yet), true conflicts are rare; when an edit flow exists, upgrade to **conflict-copies** (keep both, mark for user reconciliation) — designed-for now, implemented later.
- **New device bootstrap:** after pairing, GET all records and open them (the migration/`open_with_format` already handles formats).
- Zero-knowledge: server stores/serves opaque `ct` + signatures + versions only.

## 7. Double-Ratchet Sync Stream (item 4 — build now or defer to E)

- **Session establishment:** the X3DH shared secret `S` from pairing seeds a `DoubleRatchet` session (rvpn `DoubleRatchet::init_alice`/`init_bob`) between each device pair. Sessions persisted (encrypted under the vault/local key) on both devices.
- **Delta propagation (pairwise fan-out):** when a device changes an item, it encrypts the delta (the new signed record, or a compact op) once per peer via that peer's ratchet session, and the server relays it into each recipient's queue / over the WS stream. Recipients ratchet-decrypt and apply. For N personal devices this is O(N) messages per change (N small); no group-sender-key scheme needed at this scale.
- **Relationship to §6:** the signed record store (§6) remains the durable source of truth and bootstrap/catch-up path; the ratchet stream is the **forward-secret real-time delta channel** layered on top (defense-in-depth). If a device is offline, it catches up via §6 on next `sync`; the ratchet session handles skipped messages (rvpn ratchet already supports skipped-key caching, MAX_SKIP=1000).
- **Revocation:** removing a device stops accepting its signed writes (§4) and ends its ratchet sessions; remaining devices should rotate to a new vault key if the revoked device was compromised (**key rotation = re-encrypt all records under a new VK, distribute via pairing** — heavy; specify as a follow-on within E).
- **Honest note (repeat of §1.1):** the payloads are under the shared long-lived VK, so the ratchet stream's forward secrecy applies to the transport, not the stored data. Recommended to defer to sub-project E.

## 8. Storage (`BlobStore` trait, SQLite now)

```
trait BlobStore {
    fn create_bucket(&self, first_device_pub, self_sig) -> Result<Capability>;
    fn list_records(&self, cap, since: u64) -> Result<Vec<Record>>;
    fn put_record(&self, cap, item_id, record, device_sig) -> Result<()>;   // verifies sig + version
    fn list_devices(&self, cap) -> Result<Vec<DeviceEntry>>;
    fn add_device(&self, cap, new_pub, authorizing_sig) -> Result<()>;
    fn remove_device(&self, cap, pubkey, authorizing_sig) -> Result<()>;
    fn put_pairing(&self, cap, recipient_pub, payload) -> Result<()>;
    fn take_pairing(&self, cap, self_pub) -> Result<Option<PairingPayload>>;
    // stream/queue methods for the ratchet channel (item 4)
}
```
SQLite impl (bundled, zero-setup). Postgres later behind the same trait.

## 9. Deployment (full, mirrors rvpn/deploy)

- `rvault-server` binary configured via CLI flags + `server.toml` (bind addr, storage path/url, TLS mode, rate limits).
- **TLS:** built-in rustls with `rustls-acme` (Let's Encrypt) for `:443`, OR a provided cert/key, OR plain HTTP behind a reverse proxy (payloads are E2E-encrypted regardless).
- `deploy/`: `Dockerfile`, `install.sh`, `systemd/rvault-server.service`, `setup` docs. Server setup is CLI-driven (no web UI), matching the project's "everything via CLI" rule.

## 10. CLI surface (new)

- `rvault sync [--server URL]` — push/pull records against the configured bucket; first run creates the bucket + registers this device.
- `rvault pair invite` — print a pairing code (existing device).
- `rvault pair join <code>` — join from a new device; SAS confirm; receive vault key; bootstrap.
- `rvault pair approve` / SAS confirm prompts as needed.
- `rvault device list|revoke <pubkey>` — manage authorized devices.
- `rvault-server` — the server binary (separate).
- Server URL + bucket capability stored in vault meta.

## 11. Phased Build Order (each phase = its own plan, shipped + reviewed)

- **C1 — Server + record sync (single device):** `rvault-server` (axum, SQLite `BlobStore`), bucket create + signed record PUT/GET, device identity keys, `rvault sync`. Deliverable: encrypted server-backed backup + restore (restore via export). Fully useful alone.
- **C2 — X3DH pairing + vault-key transfer:** `rvault pair invite/join`, SAS, device authorization, bootstrap. Deliverable: seamless multi-device (no export shuffling).
- **C3 — Deployment:** Dockerfile, install.sh, systemd, ACME TLS, config. Deliverable: production self-host.
- **E (recommended split) — Double-ratchet sync stream:** WS relay, pairwise ratchet sessions, forward-secret deltas, revocation + key rotation. Build now only if you keep item 4 in scope per §1.1.

## 12. Open Questions / Risks

- **§1.1 decision:** ratchet-stream in this sub-project (adds C-phase after C3), or split to E? (Recommend split.)
- **Replay/signature canonicalization:** exact signed-request format + replay window/counter — nail down in C1's plan.
- **Key rotation on revocation** is genuinely hard (re-encrypt + redistribute); scope it to E.
- **Conflict-copies** deferred until an item-edit flow exists (rvault is add-mostly today).
- **SAS/fingerprint UX** for a CLI (text comparison) vs QR in future apps.
- New dependencies for the server (axum, tower, sqlx or rusqlite, rustls-acme) — security review each; wire `cargo deny` into CI (already on backlog).
