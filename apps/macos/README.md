<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# rvault macOS App (Sub-project H)

A native macOS 15+ menu-bar password manager built on the rvault G FFI
(`RvaultFFI.xcframework`), with system Password AutoFill, Touch ID
unlock/auto-lock, and the full zero-knowledge feature set (local vault,
device pairing with SAS verification, sync, key rotation).

## Layout

- `../RvaultKit/` — Swift Package (shared with the iOS app, sub-project I);
  the only code touching the C ABI (`Vault` actor, pairing, sync, device
  management, key rotation). Headless-testable: `cd ../RvaultKit && swift
  test`.
- `RvaultApp/` — `MenuBarExtra` app: lock/unlock session, onboarding,
  item list/copy/TOTP/add-login, pairing/devices/settings windows.
- `RvaultAutoFill/` — `ASCredentialProviderExtension`: system Password
  AutoFill support for Safari and other apps.
- `project.yml` — XcodeGen source of truth; `Rvault.xcodeproj` is generated,
  never committed.
- `../RvaultFFI.xcframework/` — built from the Rust FFI crate (G) by
  `make xcframework` from either app directory (not committed;
  gitignored),
  refreshed via `make xcframework`.

## Prerequisites

- Xcode 26.x (Swift 6 language mode, macOS 15 deployment target).
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).
- A Rust toolchain with the Apple targets needed by
  `deploy/ffi/build-apple.sh` (macOS + iOS device/simulator) —
  `RvaultFFI.xcframework` is not committed, so `make xcframework`
  always runs at least once.

## Building and testing

```
cd apps/macos
make xcframework   # rebuild RvaultFFI.xcframework from the Rust crate (idempotent; skip if already fresh)
make generate       # xcodegen generate → Rvault.xcodeproj
make build           # generate + xcodebuild build (app + extension), unsigned
make test             # swift test (RvaultKit) + the unsigned xcodebuild build
make open              # generate + open Rvault.xcodeproj in Xcode
```

Equivalent raw commands (what `make test`/`make build` run under the hood):

```
cd apps/RvaultKit && swift test
cd apps/macos && xcodegen generate && xcodebuild build \
  -project Rvault.xcodeproj -scheme RvaultApp \
  -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO
```

`RvaultKit`'s test suite is the substantive headless gate (`Vault`
lifecycle, item CRUD, pairing handle-lifetime discipline, sync round-trip);
`xcodebuild build` compile-verifies the SwiftUI app and the AutoFill
extension, their Info.plists/entitlements, and that both link `RvaultKit`
and the xcframework. Everything else (menu-bar UI, Touch ID prompts,
sleep/lock timing, real Safari AutoFill) can only be exercised in a running,
signed app session — see the manual-verification runbook below.

Run RvaultKit's tests under Address Sanitizer at least once after touching
any pairing/handle-lifetime code (this is the gate that catches
handle double-free/use-after-free regressions):

```
cd apps/RvaultKit && swift test --sanitize=address
```

## Signing and notarization (manual steps for a distributable build)

Unsigned (`CODE_SIGNING_ALLOWED=NO`) builds are sufficient for local
development and for the headless gate above, but **App Group sharing,
shared-Keychain Touch ID, and Safari AutoFill only work in a properly
signed build** (see the provisioning caveat below). To produce a
distributable, notarized build:

1. **Apple Developer account + Team ID.** You need an active Apple
   Developer Program membership and its Team ID.
2. **Provision the App Group and Keychain-sharing capability.** In the
   Apple Developer portal, under your Team ID:
   - Register (or confirm) the App Group `group.net.rvault.app`.
   - Create/update App IDs for both `net.rvault.app.macos` (the app) and
     `net.rvault.app.macos.autofill` (the extension) with the App Groups
     capability enabled and that group checked, and with the Keychain
     Sharing capability enabled for the shared access group
     `net.rvault.app.shared`.
   - Regenerate/download provisioning profiles (or let Xcode's automatic
     signing manage them once the capabilities exist on the portal side).
3. **Set the Team ID and sign.** Either set `DEVELOPMENT_TEAM` in Xcode's
   Signing & Capabilities tab for both targets, or pass it on the command
   line:
   ```
   xcodebuild build -project Rvault.xcodeproj -scheme RvaultApp \
     -destination 'platform=macOS' \
     DEVELOPMENT_TEAM=YOUR_TEAM_ID \
     CODE_SIGN_IDENTITY="Developer ID Application"
   ```
4. **Harden and codesign for notarization.** After `xcodebuild` produces
   `RvaultApp.app` (with `RvaultAutoFill.appex` embedded), re-sign with the
   hardened runtime explicitly if your pipeline needs a separate signing
   pass (Xcode's own build usually already applies this when
   `CODE_SIGN_IDENTITY` is a Developer ID identity):
   ```
   codesign --force --deep --options runtime \
     --sign "Developer ID Application: Your Org (TEAMID)" \
     RvaultApp.app
   ```
5. **Submit for notarization** (requires an app-specific password or
   API key configured with `notarytool` beforehand):
   ```
   ditto -c -k --keepParent RvaultApp.app RvaultApp.zip
   xcrun notarytool submit RvaultApp.zip \
     --team-id YOUR_TEAM_ID --apple-id you@example.com \
     --password @keychain:AC_PASSWORD --wait
   ```
6. **Staple the ticket** so the app opens offline without a Gatekeeper
   network check:
   ```
   xcrun stapler staple RvaultApp.app
   ```

### App Group + shared-Keychain provisioning caveat (read this before filing an AutoFill bug)

Both `com.apple.security.application-groups` (`group.net.rvault.app`)
and `keychain-access-groups`
(`$(AppIdentifierPrefix)net.rvault.app.shared`) are declared in both
targets' entitlements, but **the OS only actually grants them when the app
is signed with a real Apple Team ID and those exact capabilities are
provisioned for that Team ID in the Developer portal** (step 2 above).
Local, unsigned (`CODE_SIGNING_ALLOWED=NO`) development builds cannot get a
real App Group container or a real shared Keychain access group — there is
no Team ID to scope them to. To keep local dev usable anyway:

- `VaultLocation.containerURL(appGroup:)` / `VaultLocation.vaultURL(appGroup:)`
  (`../RvaultKit/Sources/RvaultKit/VaultLocation.swift` — shared with iOS)
  fall back to `~/Library/Application Support/rvault/` whenever
  `FileManager.containerURL(forSecurityApplicationGroupIdentifier:)` returns
  `nil`.
- `KeychainStore.rvaultDefault` (`../RvaultKit/Sources/RvaultKit/
  KeychainStore.swift` — shared with iOS) falls back to the app's own
  unscoped (app-local) Keychain access group whenever a save/load/delete
  against the shared group fails with `errSecMissingEntitlement`.

These fallbacks make `RvaultApp` on its own fully usable unsigned. But
**`RvaultApp` and `RvaultAutoFill` are two separate processes/bundle IDs**,
and this Application-Support fallback path is not guaranteed to resolve to
the same directory for both of them in an unsigned build — so **AutoFill
and cross-process vault sharing only work correctly in a properly signed
build** with the App Group and Keychain-sharing capability actually
provisioned end to end. Do not expect Safari AutoFill, or a Touch-ID
password saved by the app to be visible to the extension, to work in an
unsigned local build; that is expected, not a bug.

## Security model

- **Zero-knowledge.** The server (and any intermediary) never sees
  plaintext vault contents or the master password; all encryption/decryption
  happens client-side via the vendored rvault/rvpn crypto behind the FFI.
  RvaultKit only ever sees ciphertext-adjacent structures and the decrypted
  values the FFI hands back for display/copy.
- **Master password in the Keychain is opt-in only.** It is written to the
  shared-Keychain item only after a successful manual unlock and an
  explicit user action (the Settings Touch ID toggle / onboarding
  affordance) — never automatically. The item is access-controlled with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` plus
  `SecAccessControl(.biometryCurrentSet)` (falling back to `.userPresence`
  if no biometry is enrolled), so retrieving it requires Touch ID/device
  passcode even though the item lives in the OS Keychain. It is never
  `kSecAttrSynchronizable` (never iCloud-Keychain-synced). "Disable Touch
  ID" in Settings deletes the item outright.
  RvaultKit / password bytes are otherwise handled as `Data`/`[UInt8]`
  and are never held in a `String` or logged.
- **Auto-lock.** The vault locks (and the in-memory `Vault` handle is
  `close()`d, which frees + zeroizes the Rust-side key material) on an idle
  timer (default 5 min, configurable), on app resign-active, and on system
  sleep — the sleep path specifically blocks (bounded, ≤2.5 s) the
  `NSWorkspace.willSleepNotification` observer on the close actually
  completing, so the process cannot suspend mid-close with key material
  still resident.
  Clipboard copies of passwords/TOTP codes auto-clear after a configurable
  delay (default 30 s) if the clipboard still holds the copied value.
- **The AutoFill extension has no network entitlement.** Its entitlements
  file omits `com.apple.security.network.client` entirely (present in the
  app's entitlements, absent from the extension's) — it can only read the
  local vault from the shared App Group container; it never syncs and makes
  zero network attempts.

## Manual-verification runbook

The paths below can only be exercised in a real, running app session
(menu-bar UI, Touch ID prompts, sleep/lock timing, a live second device,
real Safari) and are recorded here as numbered steps with expected results,
rather than silently skipped by the headless gate. Steps marked
**[signed build required]** cannot be verified in a local
`CODE_SIGNING_ALLOWED=NO` build — see the provisioning caveat above.

1. **Create vault.** Launch `RvaultApp`, choose "Create Vault", set a master
   password.
   *Expected:* the menu bar shows the unlocked item list (empty).
2. **Quit/relaunch → locked.** Quit the app (or `killall RvaultApp`) and
   relaunch.
   *Expected:* the menu bar item shows `UnlockView` (locked state), not
   onboarding — confirms the on-disk vault is detected and the app doesn't
   re-offer "Create Vault".
3. **Touch ID unlock.** In Settings, enable the Touch ID toggle (enter the
   master password when prompted via a `SecureField`, not plaintext). Lock
   the vault (menu → "Lock Now" or wait for auto-lock) and click "Unlock
   with Touch ID" in `UnlockView`.
   *Expected:* the system Touch ID (or device-passcode) prompt appears; a
   correct biometric unlocks, an incorrect/cancelled one fails gracefully
   back to the manual-password field.
4. **Idle auto-lock.** With the vault unlocked, set a short auto-lock
   interval in Settings (e.g. a few seconds, for a manual test build) and
   leave the app idle.
   *Expected:* it transitions back to locked on its own once the timer
   fires; interacting with search/copy resets the timer (no lock while
   actively in use).
5. **Lock on resign-active / sleep.** With the vault unlocked, switch to
   another app or put the Mac to sleep, then return.
   *Expected:* the vault is locked on return.
6. **Add a login.** Use the "+" button to add a login (title/username/
   password/URL, optionally a TOTP secret).
   *Expected:* it appears in the list; the search field filters by
   title/username/URL.
7. **Copy password / username.** Copy a password.
   *Expected:* the pasteboard receives it and it auto-clears after the
   configured delay (default 30 s) if not overwritten first. Copy a
   username: it lands on the pasteboard plainly, with no auto-clear.
8. **TOTP.** For an item with a real `otpauth://` TOTP secret, view its
   badge.
   *Expected:* a live, grouped 6-digit code that changes every ~30 s, with
   a seconds-remaining ring animating down; tapping it copies the code
   (which then auto-clears).
9. **Two-machine pairing with SAS compare.** On device A: unlock, sync at
   least once (Settings → set server URL → "Sync Now"), open "Pair a
   Device" (menu bar → Vault → "Pair a Device…"), start an invite, read
   `code1` to device B out loud/out-of-band. On device B: use onboarding's
   "Pair with a Device", enter `code1`, get its SAS. Enter device B's
   `code2` into device A's invite view.
   *Expected:* the SAS strings displayed on A and B match character for
   character; only after confirming that out-of-band should you approve on
   A ("SAS Matches — Approve"); device B's join then succeeds and the new
   vault ends up unlocked with the shared data synced.
10. **Devices window / revoke / rotate.** Open "Devices…" (menu bar → Vault
    → "Devices…").
    *Expected:* the current device is marked "This device" with no Revoke
    buttons; a second paired device shows "Revoke" and "Revoke & Rotate"
    behind a native SwiftUI confirmation alert; the list refreshes after
    each action; "Rotate Key Now" prompts via `.alert`, then runs key
    rotation + sync if a server URL is set.
11. **Settings persistence.** Set a server URL, an auto-lock interval, and
    a clipboard-clear delay in Settings; quit and relaunch.
    *Expected:* all three persist across relaunch, and the auto-lock/
    clipboard timings actually change observed behavior (steps 4 and 7).
12. **Safari AutoFill. [signed build required]** Build and sign
    `RvaultApp.app` with a real `DEVELOPMENT_TEAM` and the App Group +
    Keychain-sharing capability actually provisioned; run it once; create
    or unlock a vault and opt in to Touch ID. In System Settings → General
    → Login Items & Extensions (or Passwords → Password Options on newer
    macOS), enable "rvault" as an AutoFill provider. In Safari, visit a
    site whose saved login's `url` matches, and focus the username/password
    field.
    *Expected:* the key-icon AutoFill suggestion offers rvault; selecting
    it either fills silently (if a fresh biometric context lets
    `provideCredentialWithoutUserInteraction` succeed) or presents the
    rvault sheet (Touch ID button + manual-password fallback); cancelling
    Touch ID falls through to the manual-password field rather than
    crashing/hanging; a site with two saved logins shows a pick list with
    both; and no network entitlement prompt is ever shown for
    `RvaultAutoFill` (it makes zero network attempts).
13. **App Group / shared Keychain across processes. [signed build
    required]** With the same signed build as step 12, confirm the vault
    the app shows and the vault AutoFill reads from are the same file
    (e.g. add an item in the app, then see it offered by AutoFill without
    relaunching anything) — this is the real shared-container behavior the
    unsigned-build fallbacks (see the provisioning caveat above) cannot
    exercise.

## Known gaps / backlog

- **No in-place edit or delete of items.** The G FFI currently exposes
  `add_login` only; there is no `rvault_update_login` / `rvault_delete_item`
  ABI yet. The app can create and list/copy/TOTP items but not edit or
  remove them — this needs a future FFI increment in the G crate before a
  macOS "Edit"/"Delete" UI can be built.
- **`ASCredentialIdentityStore` is not populated.** `RvaultApp` never calls
  `ASCredentialIdentityStore.shared.saveCredentialIdentities(...)` when
  items change, so macOS has no registered identities for this provider.
  The QuickType-bar single-identity paths
  (`provideCredentialWithoutUserInteraction(for:)` /
  `prepareInterfaceToProvideCredential(for:)`) are implemented and correct
  but effectively inert until that registration call is added; only the
  user-initiated full pick list (`prepareCredentialList(for:)`) fires today.
- **App-Group→Application-Support fallback diverges across processes in
  unsigned dev builds.** `RvaultApp` and `RvaultAutoFill` are separate
  processes/bundle IDs; the unsigned-build Application-Support fallback
  path is not guaranteed to resolve to the same directory for both. This is
  a signed-build correctness requirement, not a logic bug — see the
  provisioning caveat above.
- **TOTP badge ring assumes a fixed 30 s period.** `TotpState` doesn't
  currently expose the actual OTP period, so the countdown ring is cosmetic
  for any non-standard-period secret; the code and seconds-remaining values
  themselves come straight from the FFI and are correct regardless.
- **The menu bar "Vault" command-menu entries aren't unlock-gated.**
  "Pair a Device…" and "Devices…" (`RvaultApp/Sources/RvaultAppMain.swift`)
  always open their windows regardless of `VaultSession.state`; the window
  content itself shows a locked placeholder rather than the app refusing to
  open the window. Functionally safe (no vault data is exposed while
  locked) but a UX rough edge — a future task could grey out / gate the
  menu items directly.
- Other out-of-scope-for-v1 items carried from the design spec: AutoFill
  passkey support and a "save new credential" flow, menu-bar quick-add from
  the current Safari page, and Shortcuts/AppIntents ("copy password for
  X").
