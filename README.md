# rvault

rvault is a zero-knowledge password manager: your vault is encrypted on
your device, and the sync server stores only ciphertext and opaque
metadata. It cannot read your passwords — by construction, not by policy.

This repository contains everything except per-user configuration:

- **`crates/`** — the Rust workspace:
  - `rvault-core` — vault format, crypto, sync client, pairing, key rotation
  - `rvault-server` — the sync server (blind relay; holds no key material)
  - `rvault-cli` — command-line client
  - `rvault-ffi` — C/JNI bindings used by the apps
  - `rvault-proto`, `rvault-import`, `ratchet-crypto` — wire types, import
    formats, and the forward-secret ratchet
- **`apps/`** — the iOS and macOS apps and the shared `RvaultKit` Swift package
- **`deploy/`** — self-hosting: systemd unit, Dockerfile, FFI build scripts
- **`docs/specs/`** — protocol specifications
- **`THREAT.md`** — the honest, current threat model

## Read this first

rvault is under active hardening. [THREAT.md](THREAT.md) states plainly
what is protected today, what is deliberately exposed, and what is not
built yet — including the **Current gaps** section near the top. Until
those gaps close, **rvault is not recommended as your only password
manager; keep another copy of your passwords.**

## Building

Requires Rust 1.89 or newer.

```sh
cargo build --workspace          # everything
cargo build --release -p rvault-cli -p rvault-server
cargo test --workspace           # the full suite
```

The app frameworks are built by the scripts in `deploy/ffi/` (Apple
XCFramework and Android JNI). The apps in `apps/ios` and `apps/macos` use
XcodeGen: set your own Apple development team ID in `project.yml`, run
`xcodegen`, then build in Xcode. See `apps/README.md` and
`deploy/ffi/README.md`.

## Self-hosting the sync server

`deploy/` contains a hardened non-root systemd unit
(`install-systemd.sh`, `systemd/`) and a minimal non-root container image
(`Dockerfile`). TLS is terminated in-process with three modes — `static`
(your certificate), `acme` (automatic Let's Encrypt), or `plain`
(loopback / behind your own TLS proxy). See `deploy/README.md` and
`deploy/server.toml.example`.

You do not have to run your own server to use rvault, and running your own
does not change the security model: the server is a blind relay either way.

## Security

- Threat model and known limitations: [THREAT.md](THREAT.md)
- Reporting a vulnerability: [SECURITY.md](SECURITY.md) — **not** via
  public issues

## License

Dual-licensed:

- **AGPL-3.0** for open-source use — see [LICENSE](LICENSE). Every source
  file carries an `SPDX-License-Identifier: AGPL-3.0-or-later` header.
- **Commercial license** for proprietary use — see
  [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
