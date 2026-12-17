// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation

/// Non-secret app preferences persisted in `UserDefaults.standard`. Extended
/// by Task 6 with `serverURL` (Task 5 added only `clipboardClearSeconds`,
/// which the item copy paths — `ItemsModel`, `TOTPView` — need) and paired
/// with the actual `SettingsView` UI (mirroring the macOS app's
/// `AppSettings` + `SettingsView` split).
///
/// Nothing stored here is secret — the master password itself never
/// touches `UserDefaults` (see `KeychainStore`, which is biometric-gated
/// Keychain storage instead).
///
/// `@MainActor`-isolated because `UserDefaults` isn't `Sendable`; every
/// caller (SwiftUI view bodies/models) is already on `MainActor`, so this
/// adds no extra hopping.
@MainActor
enum AppSettings {
    private static let defaults = UserDefaults.standard
    private static let serverURLKey = "rvault.settings.serverURL"
    private static let clipboardClearSecondsKey = "rvault.settings.clipboardClearSeconds"

    /// The last-configured sync server URL. Purely a UI convenience
    /// (prefill) — `SettingsView` re-syncs this from the vault's own record
    /// (`vault.syncServerURL()`) whenever a live vault is available, since
    /// that can be more current (e.g. right after a pair-in that inherited
    /// a server URL from the inviting device).
    static var serverURL: String {
        get { defaults.string(forKey: serverURLKey) ?? "" }
        set { defaults.set(newValue, forKey: serverURLKey) }
    }

    /// Seconds before the clipboard is cleared after copying a password or
    /// TOTP code. Defaults to 30 (the value the copy paths used before this
    /// setting existed) until the user changes it; always clamped to
    /// [5, 300] regardless of what's stored, so a stray/corrupt default
    /// can't produce a clipboard that never clears or clears instantly.
    static var clipboardClearSeconds: TimeInterval {
        get {
            let stored = defaults.double(forKey: clipboardClearSecondsKey)
            let effective = stored > 0 ? stored : 30
            return min(300, max(5, effective))
        }
        set { defaults.set(min(300, max(5, newValue)), forKey: clipboardClearSecondsKey) }
    }
}
