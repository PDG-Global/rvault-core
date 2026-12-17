<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# RvaultKit

A Swift Package shared by the rvault macOS app (sub-project H, `apps/macos/`)
and the rvault iOS app (sub-project I, `apps/ios/`). It is the *only* Swift
code in either app that touches the vendored Rust FFI C ABI
(`RvaultFFI.xcframework`, `../RvaultFFI.xcframework/` relative to this
package) — everything above it (SwiftUI views, view models, AutoFill
extensions) goes through `RvaultKit`'s async/await, `Codable`-model surface
instead of raw C calls.

## Layout

- `Package.swift` — declares the `RvaultKit` library product, the
  `.binaryTarget` for `RvaultFFI.xcframework`, the thin `CRvaultFFI` C target
  (module map + a tiny C shim) that Swift imports the FFI headers through,
  and the `RvaultKitTests` test target. Supports both `.macOS(.v15)` and
  `.iOS(.v18)` (`platforms:` in `Package.swift`) — this is what lets both
  apps consume the same package unmodified.
- `Sources/CRvaultFFI/` — the C shim/module map bridging the xcframework's
  headers into Swift.
- `Sources/RvaultKit/`:
  - `Vault.swift` — the `Vault` actor: open/close, item CRUD, TOTP, sync,
    device management, key rotation — the FFI handle's owner and the only
    place `rvault_free`/handle lifetime is managed.
  - `Pairing.swift` — `PairInvite` (device-A invite: `code1`, `sas(code2:)`,
    `approve(code2:)`) and `PairJoin` (device-B join: `join(code1:)`,
    `code2`, `sas`, `finish(masterPassword:)`), an actor.
  - `Models.swift` / `Models+Sync.swift` — `Codable` value types
    (`ItemSummary`, `ItemDetail`, `NewLogin`, `TotpState`, `SyncReport`,
    `DeviceEntry`) mirroring the FFI's JSON payloads.
  - `RvaultError.swift` — typed error mapping from FFI error codes (e.g.
    `RVAULT_ERR_SYNC`).
  - `Secret.swift` — pasteboard copy-with-auto-clear (`Secret
    .copyToPasteboard(clearAfter:)`), platform-split between
    `UIPasteboard` (iOS) and `NSPasteboard` (macOS) — the one place in this
    package with a `#if os(...)` branch.
  - `KeychainStore.swift` — biometric-gated Keychain storage for the master
    password (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` +
    `.biometryCurrentSet`, never `.synchronizable`), shared-Keychain-group
    aware; `KeychainStore.rvaultDefault` is the production default
    (`net.rvault.app.shared`) both apps' AutoFill extensions reuse rather
    than re-declaring the access-group string.
  - `VaultLocation.swift` — App-Group container + on-disk vault path
    resolution (`containerURL(appGroup:)`, `vaultURL(appGroup:)`,
    `vaultExists`), with an unsigned-local-dev fallback to
    `~/Library/Application Support/rvault/` when no App Group entitlement
    is provisioned. `VaultLocation.rvaultAppGroup` is the production
    default (`group.net.rvault.app`).
  - `CredentialMatch.swift` — `AuthenticationServices`-free host/credential
    matching (`hostMatches`, `strictMatchingHosts`, `singleMatch`) used by
    both platforms' AutoFill extensions; dot-anchored and fail-closed
    (`singleMatch` returns `nil`, never a guess, on zero or ambiguous
    matches) so it stays unit-testable without importing `AuthenticationServices`.
- `Tests/RvaultKitTests/` — headless `swift test` coverage: vault lifecycle
  (`VaultCoreTests`), pairing handle-lifetime discipline
  (`PairingLifetimeTests`), sync + pairing round-trips
  (`SyncPairingRoundTripTests`), and the AutoFill matching logic
  (`CredentialMatchTests`).

## Building and testing

```
swift test                    # headless unit tests (fastest local gate)
swift test --sanitize=address # catches FFI handle double-free/use-after-free
```

Run the Address Sanitizer variant at least once after touching any
pairing/handle-lifetime code — it is the gate that has caught real
double-free/use-after-free regressions in this package. Both `apps/macos`
and `apps/ios` also run `swift test` as the first step of their own
`make test`/`make build` gates, since a regression here would break both
platforms simultaneously.

This package is not built standalone into either app; it is consumed as a
local Swift Package dependency (`packages: RvaultKit: path: ../RvaultKit`
in each platform's `project.yml`) and only makes sense alongside
`../RvaultFFI.xcframework/`, which is not part of this package's own
source tree (vendored separately, refreshed via `make xcframework` in
`apps/macos` or `apps/ios`).

## Security model

RvaultKit is the zero-knowledge boundary for both apps: it only ever
handles ciphertext-adjacent structures and the decrypted values the FFI
hands back for display/copy on an already-unlocked `Vault`; it never logs a
secret (master password, vault key, SAS, pairing code, decrypted item
field, or TOTP code) and never persists one outside the biometric-gated
Keychain item written by `KeychainStore`. See `apps/macos/README.md` and
`apps/ios/README.md` for the platform-level security model and
manual-verification runbooks built on top of this package.
