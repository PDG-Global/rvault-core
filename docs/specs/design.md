# rvault — Design Spec

> Public protocol specification, imported 2026-11-26 from the rvault design
> archive. Section numbering and content are as originally written; file names
> of referenced specs have been updated to this repository's `docs/specs/`
> layout. Any section describing the old internal monorepo layout (e.g. a
> top-level `rvault/` directory) refers to the pre-split layout — in this
> repository the Rust workspace is at the root.

---

## 1. Overview

rvault is a self-hostable, open-source, zero-knowledge password manager that
reuses the cryptographic core of the sibling `rvpn` project (X3DH + Double
Ratchet + ChaCha20-Poly1305). It is **accountless**: there is no email, no
login, no central identity. A user's devices form an encrypted mesh; the server
is an anonymous blind store of ciphertext. Every component is configured via
CLI — there is **no web interface** anywhere in the product.

The system comprises a single Rust API backend, a Rust CLI, a shared Rust core
exposed to native apps (macOS, iOS, Android) over FFI, and thin browser
extensions (Chrome MV3, Safari) that talk to the desktop app via native
messaging.

## 2. Goals & Non-Goals

### Goals
- **Zero-knowledge.** The server can never decrypt vault contents, even if fully
  compromised. It stores only ciphertext, device public keys, and version
  numbers.
- **No third-party dependency.** Self-hostable via a single Rust binary +
  bundled installer. The user owns the whole stack.
- **Accountless.** No email/login. Identity is the device mesh; the server bucket
  is anonymous and capability-addressed.
- **Reuse rvpn's crypto** via a `ratchet-crypto` crate **vendored (copied) into
  the rvault workspace**. Per user directive, the rvpn repo is never modified;
  the copy is kept in sync manually. (Supersedes the earlier "shared crate both
  depend on" approach — decoupling the repos was chosen over DRY.)
- **CLI-first.** Client and server are fully operable and configurable from the
  command line. The CLI is the Phase-1 proving ground.
- **Cross-platform** via a shared Rust core: macOS, iOS, Android, plus browser
  extensions.

### Non-Goals
- **No web interface.** No web admin panel, no browser-based vault UI, no hosted
  management console. Docs are in-repo markdown only.
- **No password-recovery service.** Zero-knowledge means lost master password +
  no other device + no export = permanent loss. This is a deliberate, documented
  cost.
- **No server-side account/identity/billing** in the core product.
- Phase 1 does not build the native apps or extensions — it proves the core, CLI,
  and server end-to-end.

## 3. Threat Model

- **Server compromise (full):** attacker obtains all stored ciphertext, device
  public keys, item ids, and change timestamps. Cannot decrypt any vault
  content. Cannot forge writes (writes are Ed25519-signed by authorized device
  keys). Can delete/withhold data (availability, not confidentiality).
- **Network attacker:** TLS protects transport; contents are already E2E
  encrypted, so a TLS break still yields only ciphertext. From Phase 3, sync
  deltas additionally have forward secrecy via the double ratchet.
- **Stolen/lost device:** vault is encrypted at rest under a key wrapped by
  Argon2id(master password) and/or a biometric-held wrapping key. Useless without
  the master password/biometric.
- **Known metadata exposure (accepted, documented):** the server learns item
  *count*, item *ids*, and *change timestamps* — never contents. Standard for
  this product class.

### Out of scope
- Endpoint compromise while unlocked (malware on an unlocked device can read the
  vault — true of all password managers).
- Rubber-hose / coercion.

## 4. Cryptographic Design

Reuses rvpn primitives via the extracted `ratchet-crypto` crate:
X25519 (`x25519-dalek`), Ed25519 (`ed25519-dalek`), X3DH key agreement, Double
Ratchet, ChaCha20-Poly1305 AEAD (`chacha20poly1305`), HKDF-SHA256. Adds
**Argon2id** (`argon2`) for password-based local unlock. Key hygiene via
`zeroize`/`ZeroizeOnDrop` and constant-time comparison via `subtle` — same as
rvpn.

### 4.1 Key Hierarchy

```
Vault Key (VK)          random 256-bit, generated once on the first device.
                        NEVER derived from the master password. Replicated across
                        the device mesh ONLY via X3DH-authenticated pairing.
   └─ AEAD-encrypts each vault item (ChaCha20-Poly1305, per-item random nonce).

Device Identity Key     Ed25519, one per device. Signs server writes; authenticates
                        X3DH pairing. TOFU-pinned (reuses rvpn `identity_pin.rs`,
                        format `ik:1:<base32>`).

Local Unlock Key (LUK)  Argon2id(master password, per-device salt). Wraps THIS
                        device's stored copy of VK. Optional biometric path: the
                        wrapping key is held in the Secure Enclave / Android
                        Keystore.
```

Rationale: at-rest secrecy comes from VK (long-lived, so passwords stay
decryptable forever); the ratchet/X3DH secure *pairing* and (Phase 3) the *sync
stream*, never the at-rest data. Forward secrecy and "keep old passwords
forever" are in direct tension for data at rest — so the ratchet is deliberately
kept off the at-rest path.

## 5. Data Model & Local Storage

- **Vault** = a set of independently-encrypted **Items** (per-item records, not
  one monolithic blob) → enables delta sync and per-item conflict resolution.
- **Item** = `{ id: uuid, type, version: u64, modified_at, ciphertext }`.
  Plaintext fields live *inside* `ciphertext` (AEAD under VK). Server sees only
  the envelope.
- **Item types (Phase-scoped, all designed now):**
  - **Login** — title, username, password, urls[], notes; **TOTP** seed
    (`otpauth://`) with rolling-code generation.
  - **Secure Note** — title, markdown body, custom hidden key→value fields
    (API keys, recovery codes, env vars).
  - **Passkey (WebAuthn/FIDO2)** — stored credential (rp id, user handle, private
    key, counter). The app/extension acts as an authenticator.
- **Local storage** = the same encrypted item records in a local SQLite file.
  They are already AEAD-encrypted under VK, so no SQLCipher is needed; VK exists
  in memory only while unlocked.

## 6. Server (`rvault-server`)

Rust **axum** service. Storage behind a `BlobStore` trait: **SQLite** (default,
embedded) or **Postgres**. Shipped as a Docker image and a bundled installer
(see §10). **Configured entirely via CLI flags + a TOML config file — no web
admin UI.**

### 6.1 API (v1)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/v1/bucket` | none | Create anonymous bucket; register first device pubkey; returns high-entropy capability id |
| `GET` | `/v1/bucket/{id}/items?since={v}` | capability id | List changed item records |
| `PUT` | `/v1/bucket/{id}/items/{item_id}` | device signature | Upsert a ciphertext record |
| `POST` | `/v1/bucket/{id}/devices` | device signature | Add authorized device pubkey (pairing approval) |
| `DELETE` | `/v1/bucket/{id}/devices/{pubkey}` | device signature | Revoke device (Phase 3) |
| `WS` | `/v1/bucket/{id}/watch` | capability id | Optional change push (Phase 2+) |

### 6.2 Auth model (accountless)
- **Read** = possession of the bucket **capability id** (high-entropy bearer
  token, never guessable).
- **Write** = an **Ed25519 signature** over the request by a device key already
  authorized in the bucket, plus the capability id.
- The server verifies signatures and stores ciphertext. It **cannot decrypt**.
- Rate-limited by IP; capability ids are long enough to resist enumeration.

## 7. Sync Protocol & Phases

Maps to the agreed **B-phased** direction:

- **Phase 1 — single device + blind sync.** Push/pull encrypted records under a
  bucket. Per-item monotonic `version` with last-writer-wins; conflicting writes
  preserved as conflict copies. Encrypted export/import for backup/recovery.
- **Phase 2 — X3DH QR pairing.** A new device scans a QR from an existing device,
  performs X3DH authenticated key agreement, and receives VK + bucket capability
  over that channel. The existing device signs the new device's pubkey into the
  bucket's authorized set. Approve-from-device UX; server never sees VK.
- **Phase 3 — double-ratchet sync stream.** Sync deltas flow through per-device-
  pair forward-secret Double Ratchet sessions relayed by the (still blind)
  server; adds device revocation and robust multi-device conflict handling.
  **Honest scoping note:** this is essentially Signal's multi-device sync
  (per-pair session state, ordering, message queueing) and is the genuinely hard
  part — correctly sequenced last.

## 8. Recovery

Accountless, so recovery is:
1. **Another paired device** already holding VK, or
2. An **encrypted export file** the user stored (Argon2id-wrapped).

There is no server-side recovery. Setup flow strongly nudges the user to pair a
second device and/or create an export before storing real secrets.

## 9. Repository & Workspace Layout (mirrors rvpn)

```
rvault/
├── rvault/                       # cargo workspace (resolver=2, workspace deps/version inheritance)
│   ├── crates/
│   │   ├── ratchet-crypto        # vendored copy of rvpn crypto (X3DH/ratchet/AEAD)
│   │   ├── rvault-core           # vault model, item types, sync client, crypto glue
│   │   ├── rvault-ffi            # C FFI (staticlib/cdylib/lib) + cbindgen header  [excluded from default-members]
│   │   ├── rvault-cli            # binary `rvault`
│   │   └── rvault-server         # binary `rvault-server` (axum)
│   ├── deploy/                    # install.sh, systemd unit, Dockerfile (mirrors rvpn/deploy)
│   └── Cargo.toml
├── rvault-macos/                 # SwiftUI + C FFI + native-messaging host + AutoFill provider
├── rvault-ios/                   # SwiftUI + C FFI + AutoFill / Passkey provider
├── rvault-android/               # native Kotlin (Compose) + JNI + Autofill / Credential Manager
├── rvault-ext/                   # Chrome (MV3) + Safari web extensions (thin TS UI)
└── docs/                         # in-repo markdown specs & docs (NO hosted web app)
```

**Vendored crypto:** rvpn's `crypto/` module is **copied** into an in-workspace
`ratchet-crypto` crate (`rvault/rvault/crates/ratchet-crypto`). The rvpn repo is
**not modified**; each vendored file carries a provenance header and is
re-synced by hand. (Chosen over a shared crate to keep the two repos fully
decoupled.)

## 10. Components

### 10.1 `rvault-core`
Clean, FFI-friendly API surface: `unlock`, item CRUD, `generate_password`,
`totp_code`, `pair` (create/consume QR payload), `sync`, `export`/`import`.
Dependency-light (crypto + storage + serde). Holds VK in memory only while
unlocked; zeroizes on lock/drop.

### 10.2 `rvault-ffi`
Hand-written C FFI (`#[no_mangle] extern "C"`), header generated via `cbindgen`,
mirroring `rvpn-mobile`. `crate-type = ["staticlib", "cdylib", "lib"]`, excluded
from `default-members`, versioned separately for app-store lockstep. Apple
bridging header for iOS/macOS; Android consumes the same core via **JNI**
(`Java_...` entry points + `System.loadLibrary`, mirroring rvpn's JNI FFI).
All apps are fully native — no cross-platform UI toolkit.

### 10.3 `rvault-cli` (`rvault`)
Full client from the terminal; the Phase-1 end-to-end proving ground:
`init`, `unlock`, `add`, `get`, `list`, `generate`, `totp`, `pair`, `sync`,
`export`, `import`. Also drives **server setup** (config scaffolding, bucket
inspection for self-hosters).

### 10.4 `rvault-server`
See §6. Configured via CLI flags + TOML. Bundled installer under `deploy/`
(`install.sh`, systemd unit, Dockerfile) mirroring rvpn — server setup is a CLI
experience, not a web one.

### 10.5 Native apps
- **macOS / iOS** — SwiftUI over C FFI. **AutoFill Credential Provider** extension
  for OS-level autofill; **passkeys** via Apple `ASCredentialProvider`
  (iOS 17 / macOS 14+). The macOS app additionally hosts the **native-messaging
  host** for the browser extensions.
- **Android** — fully native **Kotlin (Jetpack Compose)** over the Rust core via
  **JNI**; **Autofill Framework** + **Credential Manager** (passkey provider). No
  Flutter / cross-platform toolkit.

### 10.6 Browser extensions (`rvault-ext`)
Thin Chrome MV3 / Safari web-extension UI. All crypto/vault access is via
**native messaging** to the installed desktop app, which holds the unlocked
vault in the Rust core. **Keys never enter the browser process.**
**Honest constraint:** third-party passkey *provisioning* inside a Chrome
extension is still limited; native credential-provider APIs (Apple/Android) are
the strong passkey path, so browser passkey support will trail native.

## 11. Conventions & Testing (mirror rvpn)

- Edition 2021, `rust-version` pinned, workspace-inherited versions/deps,
  `resolver = "2"`.
- **Zero-warning release build enforced before commit** (`cargo build
  --release`); `cargo fmt --check` and `cargo clippy` gates.
- AGPL-3.0 dual-commercial, SPDX headers on all source files, © PDG Global
  Limited.
- Spec-driven docs under `docs/`.
- **Testing:** crypto known-answer tests + cross-device integration tests + a
  fuzzed record/envelope parser; `rvault-server` integration tests via
  `cargo test`; CLI end-to-end tests against an in-process server.

## 12. Phased Roadmap

1. **Phase 1** — Extract `ratchet-crypto`; build `rvault-core`, `rvault-cli`,
   `rvault-server`; single-device zero-knowledge vault with blind sync +
   export/import. Fully usable from the terminal.
2. **Phase 2** — X3DH QR device pairing; native apps (macOS/iOS/Android) over
   FFI; browser extensions via native messaging; AutoFill providers.
3. **Phase 3** — Double-ratchet sync stream; device revocation; robust
   multi-device conflict resolution; passkey coverage where platform APIs allow.

## 13. Open Risks

- **Phase 3 multi-device ratchet sync** is the hardest part (Signal-class). Keep
  it isolated behind the Phase-1/2 sync interface so it can be built and tested
  independently.
- **Passkeys in browser extensions** are constrained by current browser APIs;
  design the passkey store so native providers work fully and the extension can
  adopt provisioning as APIs mature.
- **Capability-id security** for accountless buckets: must be high-entropy and
  transmitted only over TLS + within the device mesh; document handling rules.
