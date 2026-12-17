<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# rvault iOS App (Sub-project I)

A native, universal (iPhone + iPad) SwiftUI password manager built on the
same `RvaultKit` package as the macOS app (sub-project H), with Face
ID/Touch ID unlock, scenePhase-driven auto-lock, and pair-in onboarding via
QR-scanned invite codes, and an `ASCredentialProviderViewController` AutoFill
extension (Task 7) sharing the same vault via the App Group container and
Keychain item.

This README covers the app
shell (session lifecycle, lock/unlock, onboarding), the unlocked item
browser (list/search, item detail, copy username/password, live TOTP,
add-login), two-device pairing (QR invite + SAS approve, both directions),
device management (revoke/revoke+rotate/rotate-key), the Settings screen
(server URL, auto-lock, clipboard delay, Face ID opt-in), and the AutoFill
extension (interactive pick list + strict non-interactive QuickType-bar
fill) — the full feature set of sub-project I.

## Layout

- `../RvaultKit/` — Swift Package shared with the macOS app; the only code
  touching the C ABI (`Vault` actor, pairing, sync, device management, key
  rotation, `KeychainStore`, `VaultLocation`). Headless-testable:
  `cd ../RvaultKit && swift test`.
- `RvaultApp/Sources/`:
  - `RvaultIOSApp.swift` — `@main` entry point; owns the one `VaultSession`
    and drives locking off `@Environment(\.scenePhase)`.
  - `VaultSession.swift` — the lock/unlock state machine
    (`.empty`/`.locked`/`.unlocked(Vault)`) and the idle auto-lock timer.
    It owns the one `Vault` handle for the app target, but it is not the
    only call site into `RvaultKit`: `Items/ItemsModel.swift`,
    `Items/TOTPView.swift`, and `Items/AddLoginView.swift` also call
    methods on the unlocked `Vault` directly (list/get/add/TOTP), scoped to
    the item-browser feature area.
  - `RootView.swift` — top-level view, switching on `VaultSession.state`.
  - `Unlock/UnlockView.swift` — Face ID/Touch ID + manual-password unlock.
  - `Onboarding/OnboardingView.swift` — create-vault OR pair-in (QR scan or
    manual code entry, SAS out-of-band compare, gated approve).
  - `Onboarding/QRScannerView.swift` — VisionKit `DataScannerViewController`
    wrapper for scanning a pairing `code1` QR code, with a manual-entry
    fallback when scanning is unsupported or camera permission is denied.
  - `Items/ItemListView.swift` — the unlocked-vault `NavigationSplitView`:
    searchable, selectable item list (sidebar) + detail pane, "Add Login"
    sheet and Lock action in the toolbar.
  - `Items/ItemsModel.swift` — `@Observable` list state (`list()`, search
    filter) and the copy-username/copy-password actions (fetch-on-demand
    via `vault.get(id:)`, never retained).
  - `Items/ItemDetailView.swift` — one item's fields, copy buttons, and the
    `TOTPView` when the item has a TOTP secret.
  - `Items/TOTPView.swift` — live-polling TOTP code (`vault.totpNow`, ~1s
    cycle) with a countdown ring sized from the item's actual period
    (parsed from its `otpauth://` URI), not a hardcoded 30 seconds.
  - `Items/AddLoginView.swift` — add-login form with password generation
    (`Vault.generatePassword(length:)`).
  - `Pairing/PairingModel.swift` / `Pairing/InviteView.swift` — device-A
    side of the R6 ceremony: `vault.pairInvite()`, show `code1` only as a
    QR (`PairingQRCode`, plus RvaultKit's `Code1FallbackView` on request),
    poll `invite.pollJoin()` until device B joins, show the four words
    (`PairingWordsView`), and after Match poll `invite.approve()` until B's
    signed match arrives. Don't Match, closing the sheet or leaving the
    foreground mid-ceremony cancels (burns) it. Surfaces `RVAULT_ERR_SYNC`
    with a pointer to Settings' "Sync Now".
  - `Devices/DevicesView.swift` — `vault.deviceList()` (marking `is_self`),
    per-device Revoke / Revoke & Rotate (`deviceRevoke(pub:rotate:
    serverURL:)`), and a standalone "Rotate Key Now" (`keyRotate()` + sync);
    every destructive action requires an explicit `.alert` confirmation.
  - `Settings/AppSettings.swift` — `UserDefaults`-backed `serverURL` and
    `clipboardClearSeconds` (default 30s, clamped [5, 300]).
  - `Settings/SettingsView.swift` — server URL (prefilled from
    `vault.syncServerURL()`) + "Sync Now", auto-lock seconds
    (`session.autoLockSeconds`), clipboard delay, and the Face ID opt-in
    toggle (captures the master password via `SecureField` →
    `session.enableBiometric([UInt8])`, zeroed right after; disable calls
    `KeychainStore.rvaultDefault.delete()`).
- `RvaultAutoFill/` — `ASCredentialProviderViewController` AutoFill
  extension target (Task 7), NO network entitlement:
  - `Sources/CredentialProviderViewController.swift` — the three
    `ASCredentialProviderViewController` entry points:
    `provideCredentialWithoutUserInteraction(for:)` (QuickType-bar fill —
    `KeychainStore.loadPasswordNoPrompt()`, never prompts biometrics, then
    `RvaultKit.singleMatch` STRICT; nil/ambiguous/locked →
    `cancelRequest(.userInteractionRequired)`, never auto-fills a doubtful
    match), `prepareCredentialList(for:)` (interactive pick list — unlock
    UI → `list()` → `strictMatchingHosts` ranking with a show-all fallback
    so a human can still pick by hand → `get(id:)` on selection →
    `completeRequest`), and `prepareInterfaceToProvideCredential(for:)`
    (unlock UI for one specific requested identity). Every path opens,
    fetches at most one `ItemDetail`, and closes (`Vault.close()`) the
    vault before returning, with no decrypted secret retained beyond the
    `ASPasswordCredential` handoff.
  - `Sources/AutoFillUnlockView.swift` — the SwiftUI unlock + pick-list UI
    (Face ID/Touch ID first via `KeychainStore.loadPassword()`, manual
    master password fallback), and the `ASCredentialServiceIdentifier` →
    plain-host-string mapping (`rvaultHost`) that lets the
    `RvaultKit.hostMatches`/`strictMatchingHosts`/`singleMatch` matching
    logic stay `AuthenticationServices`-free and unit-testable.
  - Mirrors the shipped macOS `RvaultAutoFill` target's security decisions
    exactly (AppKit/NSHostingController → UIKit/UIHostingController is the
    only substantive difference); reuses `KeychainStore.rvaultDefault` /
    `VaultLocation.rvaultAppGroup` rather than re-declaring the App-Group/
    Keychain-service strings in this target.
- `project.yml` — XcodeGen source of truth; `RvaultIOS.xcodeproj` is
  generated, never committed.
- `../RvaultFFI.xcframework/` — built from the Rust FFI crate (G) by
  `make xcframework` from either app directory (not committed;
  gitignored), shared with macOS.

## Prerequisites

- Xcode 26.x (Swift 6 language mode, iOS 18 deployment target).
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).
- A Rust toolchain with the Apple iOS targets, for building
  `RvaultFFI.xcframework` from source (it is not committed to the repo).
- **An Apple-Silicon (arm64) Mac.** `RvaultFFI.xcframework`'s
  iOS-Simulator slice is arm64-only (built via `aarch64-apple-ios-sim`;
  Intel simulator hosts are not built). `project.yml` sets
  `EXCLUDED_ARCHS[sdk=iphonesimulator*] = x86_64` to keep Xcode from trying
  to link a slice that doesn't exist, but that means **an Intel Mac cannot
  build or run `RvaultApp`/`RvaultAutoFill` in the iOS Simulator at all** —
  you'll need Apple Silicon (or a physical iOS device, which always uses
  the arm64 device slice regardless of host architecture) to work on this
  app. Device builds and the `RvaultKit` package's own `swift test` are
  unaffected on Intel.

## Building and testing

```
cd apps/ios
make xcframework   # rebuild RvaultFFI.xcframework from the Rust crate (idempotent; skip if already fresh)
make generate       # xcodegen generate → RvaultIOS.xcodeproj
make build           # generate + xcodebuild build (app + extension), unsigned, iOS Simulator
make test             # swift test (RvaultKit) + the unsigned xcodebuild build
make open              # generate + open RvaultIOS.xcodeproj in Xcode
```

Equivalent raw commands (what `make test`/`make build` run under the hood):

```
cd apps/RvaultKit && swift test
cd apps/ios && xcodegen generate && xcodebuild build \
  -project RvaultIOS.xcodeproj -scheme RvaultApp \
  -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO
```

Run RvaultKit's tests under Address Sanitizer at least once after touching
any pairing/handle-lifetime code (this is the gate that catches handle
double-free/use-after-free regressions — RvaultKit is shared with macOS, so
this also protects the macOS app):

```
cd apps/RvaultKit && swift test --sanitize=address
```

`RvaultKit`'s test suite is the substantive headless gate; `xcodebuild
build` compile-verifies the SwiftUI app and the AutoFill extension, their
Info.plists/entitlements, and that both link `RvaultKit` and the
xcframework's iOS-simulator slice (arm64 only — Intel simulator builds are
excluded, see `project.yml`), and that `RvaultApp.app/PlugIns/
RvaultAutoFill.appex` is embedded. Everything else (Face ID prompts, camera
QR scanning, scenePhase-triggered lock timing on a real device, real
second-device pairing, and — see below — real AutoFill in Safari/other
apps) can only be exercised in a running, signed app session on a physical
device — see the manual-verification steps below.

**AutoFill needs a signed device build to verify for real.** The
`xcodebuild` gate above only proves the extension compiles, links, and gets
embedded with the right Info.plist/entitlements (including the "no
network" check below) — it cannot exercise the actual AutoFill UX (Safari's
QuickType bar, the credential-provider picker in another app's login
field, or a real biometric prompt from `AutoFillUnlockView`), all of which
require enabling the "rvault" AutoFill provider in iOS Settings →
Passwords → Password Options on a real, code-signed device build. This is
recorded as manual-verification step 17 below, not silently skipped.

`grep -A2 'application-groups\|keychain-access-groups' RvaultAutoFill/Resources/RvaultAutoFill.entitlements`
confirms the App Group + Keychain-sharing entitlements; there is no
`com.apple.security.network.client`/`.server` key anywhere in that file —
the extension has no network entitlement at all.

## Signing, device install, and TestFlight

Unsigned (`CODE_SIGNING_ALLOWED=NO`) builds via `make build`/`make test` are
sufficient for local development and the headless gate above, but — exactly
as on macOS — **App Group sharing, shared-Keychain Face ID/Touch ID, camera
access for QR scanning, and real AutoFill only work in a properly signed
build installed on a device or through TestFlight.**

1. **Apple Developer account + Team ID.** Signing uses Team `29DD449V42`
   with automatic signing (`CODE_SIGN_STYLE: Automatic` in `project.yml`);
   Xcode manages provisioning profiles once the capabilities below exist on
   the portal for that team.
2. **Provision the App Group and Keychain-sharing capability** (same
   App Group as macOS, shared across both platforms) for both iOS App IDs:
   - App Group `group.net.rvault.app`.
   - App ID `net.rvault.app.ios` (the app) and `net.rvault.app.ios.autofill`
     (the AutoFill extension), each with the App Groups capability enabled
     and that group checked, and Keychain Sharing enabled for the access
     group `net.rvault.app.shared`.
3. **Open in Xcode and select a development team.** `make open` (or
   `xcodegen generate && open RvaultIOS.xcodeproj`), then in each target's
   Signing & Capabilities tab confirm Team `29DD449V42` is selected and
   automatic signing resolves without errors (it will prompt to register a
   new device the first time you connect one).
4. **Install on a physical device.** Connect an iPhone/iPad over
   USB/network, select it as the run destination, and Run (⌘R) from Xcode.
   The device must be registered to the team (automatic signing does this
   the first time, or add it manually in the Developer portal).
5. **Enable the AutoFill provider on-device**, required before manual step
   17 below: iOS Settings → Passwords → Password Options (or General →
   AutoFill & Passwords on newer iOS) → toggle "rvault" on.
6. **TestFlight distribution** (for testers without a direct Xcode
   connection): archive (`Product → Archive` in Xcode, or `xcodebuild
   archive` with the same signing settings), upload via Xcode Organizer or
   `xcrun altool`/`notarytool`-style App Store Connect upload, then add
   internal/external testers in App Store Connect. The AutoFill extension
   is embedded in the same archive/build and ships automatically with the
   app — no separate TestFlight entry is needed for it.

## Security model

- **Zero-knowledge.** RvaultKit only ever sees ciphertext-adjacent
  structures and the decrypted values the FFI hands back for display/copy;
  the server never sees plaintext vault contents or the master password.
- **The master password is never logged, and never touches `UserDefaults`
  or the App-Group container in cleartext.** Every UI call site that reads
  a password from a `SecureField` copies it into a `[UInt8]` and zeroes
  that buffer (`Array.zeroize()`) in a `defer` immediately after the
  RvaultKit call returns, win or lose — see `VaultSession.swift`,
  `Unlock/UnlockView.swift`, and `Onboarding/OnboardingView.swift`. Storing
  it in the Keychain for Face ID/Touch ID unlock (`KeychainStore.rvaultDefault`)
  is opt-in only (the Settings screen's Face ID toggle calls
  `VaultSession.enableBiometric`) and biometric-gated
  (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + `.biometryCurrentSet`,
  never `kSecAttrSynchronizable`).
- **The pairing SAS is shown verbatim** (`OnboardingView`'s `confirmSAS`
  step) — no truncation/reformatting that could make a mismatch look like a
  match — and approval ("Codes Match") is a separate, explicit user action,
  never automatic.
- **QR-scanned data is not logged.** `QRScannerView` never prints/logs the
  scanned payload or any `DataScannerViewController` error (some OS
  versions' scanning-unavailable errors can echo back scan-session state).
- **Auto-lock.** `VaultSession.lock()` awaits `Vault.close()` (which frees +
  zeroizes the Rust-side key material) before returning, so both triggers —
  the idle timer (`autoLockSeconds`, default 300s) and
  `RvaultIOSApp`'s `scenePhase == .background` handler — guarantee the
  vault is actually closed, not just marked closed, before the app can be
  suspended or before the idle-timer caller moves on. Unlike macOS's
  `NSWorkspace.willSleepNotification` path, there's no synchronous-observer
  deadline being raced here: iOS gives a backgrounding app a short
  (several-second) execution window after `scenePhase` flips, which is
  ample for this fast, local FFI call.
- **No decrypted item secret is ever logged or retained.** `ItemsModel`
  (`Items/ItemsModel.swift`) stores only `[ItemSummary]` (title/username/
  URL/has_totp — no password field exists on that type) and the search
  string; `copyPassword`/`copyUsername` fetch the full `ItemDetail` via
  `vault.get(id:)` inside the function body only, hand the relevant field
  straight to `Secret.copyToPasteboard`, and let it fall out of scope on
  return. `Items/TOTPView.swift` holds only the current 6-digit code (and
  the item's non-secret `period`, parsed once from its otpauth URI) in
  `@State`, overwritten every ~1s poll; nothing accumulates. Every copy
  path (`ItemsModel.copyPassword`/`copyUsername`, `TOTPView`'s copy button)
  clears the pasteboard after `AppSettings.clipboardClearSeconds`
  (`Settings/AppSettings.swift`, default 30s, clamped [5, 300]) via
  `Secret.copyToPasteboard(clearAfter:)`.
- **TOTP ring never assumes a 30-second period.** `TOTPView` derives the
  ring's denominator from the item's actual `otpauth://` `period` query
  parameter (fetched once via a single `vault.get(id:)`, then discarded —
  only the non-secret `Int` survives); if no period can be derived, the
  ring simply isn't drawn rather than risking a wrong assumption (avoiding
  the cosmetic issue the macOS app's original `TOTPBadge` had).
- **`session.touch()` on unlocked-UI activity.** Wired on search-text
  change and list-selection change (`ItemListView`), item-detail appear and
  every copy button (`ItemDetailView`), the "Add Login" toolbar button
  (`ItemListView`), and the TOTP copy button (`TOTPView`) — so the idle
  auto-lock timer keeps resetting while the user is actually interacting
  with the unlocked item browser, not just while the app is foreground.

### Pairing, devices, and settings

- **The pairing SAS is shown verbatim on the device-A (invite) side too.**
  `Pairing/InviteView.swift`'s `.sasReady` step displays `PairingModel`'s
  `sas` in a monospaced, `.textSelection(.enabled)` `Text` with no
  truncation/reformatting — the same treatment `OnboardingView`'s device-B
  side already had. Approval ("SAS Matches — Approve") is a distinct button
  from the SAS display, never invoked automatically by `computeSAS`.
- **Master-password buffer for Face ID opt-in is zeroed in place, not in a
  copy.** `Settings/SettingsView.swift`'s `FaceIDEnablePrompt.confirm()`
  builds `var pw = Array(entered.utf8)`, hands it to `onConfirm` — which
  flows synchronously all the way down through `SettingsView.enableFaceID`
  → `VaultSession.enableBiometric` → `KeychainStore.save` — and only then
  calls `pw.zeroize()` on its own (now uniquely-referenced-again) copy.
  Zeroing a *separate* copy inside `enableFaceID` instead would risk
  Swift's copy-on-write cloning a fresh buffer to mutate while the buffer
  that actually held the secret goes unzeroed; the code carries a comment
  explaining why the zero has to happen at that specific call site.
- **Destructive device actions are gated behind `.alert` confirmation.**
  `Devices/DevicesView.swift`'s Revoke, Revoke & Rotate, and Rotate Key Now
  all set `DevicesModel.pendingAction` first; the actual
  `deviceRevoke`/`keyRotate` FFI call only runs from the alert's confirm
  button (`DevicesModel.perform`), never from the row/toolbar button
  directly.
- **`RVAULT_ERR_SYNC` is surfaced with actionable guidance, not a raw error
  code.** `PairingModel.startInvite()` catches `RvaultError.code(-11, _)`
  specifically and tells the user to set a server URL and use Settings'
  "Sync Now" before retrying pairing.
- **`session.touch()` wired through the new interactive surfaces.** The
  invite code2 field, the Devices sheet's destructive actions, and every
  Settings control (server URL edits, auto-lock stepper, clipboard stepper,
  Face ID toggle) all call `session.touch()` on interaction.

## Manual-verification runbook

This is the consolidated runbook (Task 8), superseding the per-task notes
that used to be scattered across earlier revisions of this file. The steps
below need a running app — most need a real, signed device build, since the
Simulator has no camera (QR scanning) and enrolling/testing Face ID/Touch ID
in Simulator (via Features → Face ID/Touch ID → Enrolled, then "Matching
Face"/"Non-matching Face") only approximates the real biometric prompt.
Every step is recorded here with an expected result, never silently
skipped; steps tagged **[signed device build]** cannot be done with a local
`CODE_SIGNING_ALLOWED=NO` build — see "Signing, device install, and
TestFlight" above.

1. **Create vault.** Launch the app on first install (no vault yet).
   *Expected:* `OnboardingView` (Create Vault tab selected by default); set
   and confirm a master password; the app transitions straight to the
   `.unlocked` item browser (`ItemListView`, empty state: "No items yet.").
2. **Relaunch → locked (not onboarding).** Force-quit and relaunch the app
   after step 1.
   *Expected:* `UnlockView`, not `OnboardingView` — confirms the on-disk
   vault is detected (`VaultLocation.vaultExists`) and the app doesn't
   re-offer "Create Vault".
3. **Background → locked.** With the vault unlocked, send the app to the
   background (Home button/swipe-up, or Simulator's Device → Lock Screen).
   *Expected:* by the time the app is foregrounded again, `RootView` shows
   `UnlockView` (locked), not the unlocked item browser — confirms
   `scenePhase == .background` locked it (and awaited `Vault.close()`)
   before/while backgrounded, not just eventually via the idle timer.
4. **Idle auto-lock.** With the vault unlocked, wait past
   `VaultSession.autoLockSeconds` (Settings' auto-lock stepper; default
   300s) without any activity.
   *Expected:* the app transitions to `UnlockView` on its own. Then,
   separately, temporarily shorten the auto-lock interval in Settings and
   interact with the item browser (search, select an item, copy, tap Add
   Login) just before the timer would fire.
   *Expected:* each interaction (`session.touch()`) pushes the auto-lock
   deadline back out; the app should not lock while under active use.
5. **Manual-password unlock.** On `UnlockView`, type the master password
   and either tap "Unlock" or hit return.
   *Expected:* correct password unlocks; incorrect password shows
   "Incorrect password." and the field stays enabled for another attempt.
6. **Face ID/Touch ID unlock. [signed device build; Face ID enrolled;
   requires step 16 done first]** With the master password saved to the
   Keychain (step 16), lock the vault and tap "Unlock with Face ID"/"Unlock
   with Touch ID" on `UnlockView`.
   *Expected:* the system Face ID/Touch ID prompt appears (label/icon
   matching `LAContext.biometryType`); success unlocks, a failed/cancelled
   attempt falls back to the manual-password field without crashing.
7. **Add login.** With the vault unlocked, tap the toolbar "+" (Add Login),
   fill in Title/Username, tap "Generate" for the password (or type one),
   optionally fill URL/Notes/TOTP URI, tap "Save".
   *Expected:* the sheet dismisses and the new item appears immediately in
   the sidebar list (`ItemsModel.reload()` ran after the save).
8. **List + search.** With more than one item in the vault, pull down the
   sidebar to reveal the search field (`.searchable`) and type a substring
   of a title/username/URL.
   *Expected:* the list filters live, case-insensitively, to matching
   items; clearing the search restores the full list; a query matching
   nothing shows "No matches." instead of an empty list.
9. **Item detail + copy username/password.** Tap an item in the sidebar,
   then tap "Copy Username" and "Copy Password" in the detail pane.
   *Expected:* each copy places the value on the pasteboard (paste into
   Notes or a text field to confirm) and the pasteboard clears itself after
   `AppSettings.clipboardClearSeconds` (default 30s) elapses — pasting
   again after that window should yield nothing/stale content.
10. **Live TOTP.** Add (or select) an item whose TOTP URI includes a
    `period` parameter (e.g. `otpauth://totp/Test?secret=...&period=30`).
    *Expected:* `TOTPView` shows a 6-digit code that changes on its
    contained interval, a countdown ring that visibly drains over that same
    interval (not a hardcoded 30s if the URI specifies otherwise — try
    `period=60` to confirm the ring's pace actually follows it), and
    tapping the copy button copies the current code with the same
    clipboard-clear behavior as step 9. For a TOTP URI with no `period`
    param, confirm the code+seconds-remaining text still appears but no
    ring is drawn (rather than a ring assuming 30s).
11. **Two-device QR pairing + SAS compare. [signed device builds; two
    devices]** On device A (already has a vault): open the toolbar's
    "More" menu → "Pair a Device" → "Start Invite" (shows `code1` as a QR
    code + selectable text). On device B (fresh install): `OnboardingView`
    → "Pair with a Device" → "Scan QR Code", point the camera at device A's
    QR code (or type `code1` manually — the sheet falls back to manual
    entry if scanning is unsupported or camera permission is denied).
    *Expected:* device B's `QRScannerView` recognizes the code and
    immediately joins (`PairJoin.join(code1:)`) without requiring retyping,
    landing on the `.confirmSAS` screen, which shows both the computed SAS
    *and* device B's own `code2` (as a QR code + selectable monospaced
    text) with an instruction to enter/scan it on device A. Back on device
    A: scan that QR (or paste the text) into the "Other device's code"
    field and tap Continue.
    *Expected:* both devices now display the identical SAS string, shown
    verbatim (full, monospaced, no truncation, no reformatting that could
    make a mismatch look like a match) on both screens.
12. **Gated approve + finish pairing.** Continuing step 11: only after
    visually comparing the SAS on both screens, tap "SAS Matches —
    Approve" on device A (a distinct button from the SAS display — nothing
    auto-approves), then on device B tap "Codes Match" (equally distinct
    from viewing the SAS), set a local master password, and tap "Finish
    Pairing".
    *Expected:* approval never fires without the explicit tap on either
    side; device B transitions to its own `.unlocked` item browser seeded
    from the paired vault; device A's Devices screen (step 13) now lists
    device B.
13. **Devices: list, revoke, revoke+rotate, rotate-key-now.** [Revoke/
    Revoke & Rotate need a paired second device from step 11/12; "Rotate
    Key Now" and the self-row can be verified solo.] Open "More" →
    "Devices".
    *Expected:* the current device is marked "This device" with no
    Revoke/Revoke & Rotate buttons; a paired second device shows both
    buttons, each behind a distinct `.alert` (title matches the action,
    "Cancel" dismisses without effect, the destructive button is red/
    `.destructive`-styled); after confirming, the device disappears from
    the list (revoke) or disappears and a "Key rotated." note appears
    (revoke+rotate); "Rotate Key Now" in its own section similarly prompts
    an `.alert` before calling `keyRotate()` + a follow-up sync, then shows
    "Key rotated."
14. **Settings: server URL, auto-lock, clipboard delay.** Open "More" →
    "Settings". Change the server URL and tap "Sync Now"; adjust the
    auto-lock and clipboard steppers.
    *Expected:* the server URL field prefills from `vault.syncServerURL()`
    if the vault already has one; "Sync Now" reports pushed/pulled counts
    or a failure message; the auto-lock stepper's label updates live and a
    subsequent idle period (step 4) honors the new value; the clipboard
    stepper's label updates live and a subsequent copy (step 9/10) clears
    after the new delay, not the old one.
15. **`RVAULT_ERR_SYNC` guidance.** With no server URL set, start a pair
    invite (step 11) from a fresh vault that has never synced.
    *Expected:* a message telling you to set a server URL and use
    Settings' "Sync Now" before retrying, not a raw error code.
16. **Face ID opt-in toggle. [signed device build; Face ID enrolled]**
    In Settings, enable "Use Face ID to unlock": a sheet prompts for the
    master password; enter it and tap "Enable".
    *Expected:* the toggle turns on, `KeychainStore.rvaultDefault
    .hasStoredPassword()` becomes true, and a subsequent lock (step 3/4)
    shows "Unlock with Face ID" on `UnlockView` (this unblocks step 6).
    Cancelling the password sheet leaves the toggle off. Then disable the
    toggle.
    *Expected:* `KeychainStore.rvaultDefault.delete()` runs, the toggle
    turns off, and `hasStoredPassword()` becomes false — a subsequent lock
    no longer offers Face ID unlock.
17. **AutoFill: interactive pick, non-interactive QuickType-bar fill,
    fail-closed ambiguity. [signed device build]** Enable "rvault" under
    iOS Settings → Passwords → Password Options (see "Signing, device
    install, and TestFlight" above). With the vault unlocked at least once
    so the master password is in the Keychain (step 16):
    - Open Safari/an app with a login field for a site whose host has
      exactly one stored item with a matching URL. *Expected:* the
      QuickType bar above the keyboard offers the credential directly
      (`provideCredentialWithoutUserInteraction`), filling it with no
      extension UI and no biometric prompt.
    - Tap the key icon in the QuickType bar (or a field with no unique
      match) to get the full picker. *Expected:* `AutoFillUnlockView`
      appears (Face ID/Touch ID first, manual password fallback), then the
      pick list — filtered to strict host matches, or the full list if
      none strictly match — tapping an item fills it and dismisses.
    - Repeat the QuickType-bar case (no tap) for a host with either zero
      or more-than-one strictly-matching stored item (ambiguous).
      *Expected:* nothing is auto-filled; iOS falls back to showing its own
      "no matches"/generic prompt rather than the extension silently
      filling the wrong credential — confirming `singleMatch`'s fail-closed
      nil return actually reaches the system as `cancelRequest(
      .userInteractionRequired)`, not a wrong guess.

## Known gaps / backlog

- **No edit/delete item UI yet.** `ItemDetailView` is read-only plus copy/
  TOTP; `RvaultKit`'s FFI edit/delete surface (tracked in the Phase-1b
  backlog) isn't wired into any UI in this sub-project yet.
- **The pairing `code2` gap that pre-existed in both apps was fixed on
  iOS only.** Before this was fixed, device A had no way to obtain device
  B's `code2` (needed for `invite.sas(code2:)`/`invite.approve(code2:)`),
  so the pairing ceremony could never complete end-to-end on either
  platform. `OnboardingView`'s `.confirmSAS` step now surfaces `join.code2`
  (QR + selectable text) on iOS, mirroring device A's `InviteView`. **The
  macOS app (`apps/macos/RvaultApp/Sources/Onboarding/OnboardingView.swift`)
  has the identical gap and was intentionally NOT fixed here** — that was
  out of scope for this iOS sub-project; it needs a separate macOS fix.
- **`ASCredentialIdentityStore` is not populated on iOS**, matching the
  same known gap on macOS: neither app calls
  `ASCredentialIdentityStore.shared.saveCredentialIdentities(...)` when
  items change, so the QuickType-bar single-identity paths are implemented
  and correct but only reachable via the interactive picker
  (`prepareCredentialList(for:)`) until that registration call is added.
- **QR scanning, Face ID, and AutoFill are all un-exercisable in the iOS
  Simulator** (no camera; biometric enrollment is only approximate; the
  system AutoFill picker doesn't invoke third-party credential providers in
  Simulator) — every step above marked **[signed device build]** needs a
  real device to actually verify.
