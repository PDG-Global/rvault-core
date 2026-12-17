// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Security
import os.log

/// The Keychain operations `BiometricManager` needs. `KeychainStore` is the
/// production implementation; tests supply an in-memory double.
public protocol BiometricSecretStoring: Sendable {
    func save(secret: [UInt8]) throws
    func loadSecret() async throws -> [UInt8]?
    func loadSecretNoPrompt() async throws -> [UInt8]?
    func hasItem() -> Bool
    func delete() throws
}

extension KeychainStore: BiometricSecretStoring {}

/// Orchestrates the R11 biometric flows over the vault (which holds the
/// wrap) and the Keychain (which holds only a random 32-byte secret). The
/// master password is only ever passed THROUGH to the FFI; it is never
/// written anywhere. Shared by the macOS/iOS apps and both AutoFill
/// extensions so the ordering rules live in one place:
///
/// - the Keychain write happens only AFTER the FFI call that creates the
///   wrap succeeds, and is undone (wrap removed) if the write fails;
/// - turning off removes both halves, needing no password;
/// - the pre-R11 password-holding item is deleted unconditionally.
public struct BiometricManager: Sendable {
    public static let secretLength = 32
    private static let migrationPendingKey = "rvault.biometric.legacyMigrationPending"

    public enum Outcome: Equatable, Sendable {
        /// Nothing to report; unlock/change looks the same as always.
        case unchanged
        /// Biometric unlock was turned off and the person must be told.
        case turnedOff
    }

    private let store: BiometricSecretStoring
    private let legacy: BiometricSecretStoring
    // `UserDefaults` is documented thread-safe; holds only the non-secret
    // "an old item was found" flag.
    nonisolated(unsafe) private let defaults: UserDefaults

    public init(store: BiometricSecretStoring, legacy: BiometricSecretStoring, defaults: UserDefaults) {
        self.store = store
        self.legacy = legacy
        self.defaults = defaults
    }

    /// The production wiring: shared Keychain items, flag in the App Group
    /// defaults (so an extension that purges first doesn't lose it).
    public static let shared = BiometricManager(
        store: KeychainStore.rvaultDefault,
        legacy: KeychainStore.rvaultLegacyPassword,
        defaults: UserDefaults(suiteName: VaultLocation.rvaultAppGroup) ?? .standard
    )

    public var isEnabled: Bool { store.hasItem() }

    // MARK: - Upgrade (R11 existing installs)

    /// Deletes the old item that held the raw master password, wherever it
    /// lives, regardless of whether biometrics will be re-enabled. Call on
    /// every launch of the app and of each extension; idempotent. If an old
    /// item was found, remembers (non-secret flag) that biometrics were on
    /// so the next password unlock can re-enable them with the new scheme.
    /// Returns false if an old item is still present afterwards.
    @discardableResult
    public func purgeLegacyPasswordItem() -> Bool {
        guard legacy.hasItem() else { return true }
        defaults.set(true, forKey: Self.migrationPendingKey)
        try? legacy.delete()
        let gone = !legacy.hasItem()
        if !gone {
            Logger(subsystem: "net.rvault.app", category: "BiometricManager")
                .notice("old master-password Keychain item could not be deleted; will retry next launch")
        }
        return gone
    }

    /// Call right after a successful PASSWORD unlock (the password is in
    /// hand). If the upgrade left biometrics pending, re-enable them under
    /// the new scheme; on failure turn them off and report it.
    public func migrateIfNeeded(vault: Vault, masterPassword pw: [UInt8]) async -> Outcome {
        purgeLegacyPasswordItem()
        guard defaults.bool(forKey: Self.migrationPendingKey) else { return .unchanged }
        defaults.removeObject(forKey: Self.migrationPendingKey)
        do {
            try await enable(vault: vault, masterPassword: pw)
            return .unchanged
        } catch {
            await forceOff(vault: vault)
            return .turnedOff
        }
    }

    // MARK: - Enable / disable

    /// Turns biometric unlock on: a fresh random secret is sealed into the
    /// vault file (FFI re-verifies `masterPassword`), and ONLY THEN stored in
    /// the Keychain. If the Keychain write fails the wrap is removed again,
    /// so no half-enabled state is left behind.
    public func enable(vault: Vault, masterPassword pw: [UInt8]) async throws {
        var secret = try Self.randomSecret()
        defer { secret.zeroize() }
        try await vault.enableBiometric(currentPassword: pw, secret: secret)
        do {
            try store.save(secret: secret)
        } catch {
            try? store.delete()
            try? await vault.disableBiometric()
            throw error
        }
    }

    /// Turns biometric unlock off: removes the wrap and the Keychain item,
    /// with no password. Both removals are always attempted.
    public func disable(vault: Vault) async throws {
        var firstError: Error?
        do { try await vault.disableBiometric() } catch { firstError = error }
        do { try store.delete() } catch { firstError = firstError ?? error }
        if let firstError { throw firstError }
    }

    private func forceOff(vault: Vault) async {
        try? store.delete()
        try? await vault.disableBiometric()
    }

    // MARK: - Password change

    /// Changes the master password and, in the same action, re-establishes
    /// biometric unlock if it was on (the KWK rotated, so the old wrap is
    /// dead): a fresh wrap in the vault file and a fresh random secret in the
    /// Keychain. If that fails biometrics are turned off, the old item is
    /// deleted, and `.turnedOff` is returned for the caller to announce.
    /// Throws (nothing changed) if the core rejects the change.
    public func changePassword(vault: Vault, currentPassword: [UInt8], newPassword: [UInt8]) async throws -> Outcome {
        let wasOn = store.hasItem()
        try await vault.changePassword(currentPassword: currentPassword, newPassword: newPassword, replaceKeychainSecret: true)
        // The old secret is dead either way; never leave it behind.
        try? store.delete()
        guard wasOn else { return .unchanged }
        do {
            try await enable(vault: vault, masterPassword: newPassword)
            return .unchanged
        } catch {
            await forceOff(vault: vault)
            return .turnedOff
        }
    }

    // MARK: - Unlock

    /// Opens the vault with the Keychain secret (shows the biometric prompt).
    /// Returns nil if biometrics aren't set up. A secret the vault rejects
    /// (stale wrap, e.g. password changed elsewhere) is deleted so the UI
    /// stops offering a dead button, and the error is rethrown.
    public func openVault(at path: URL) async throws -> Vault? {
        try await open(path: path, load: { try await store.loadSecret() })
    }

    /// As `openVault`, but never shows UI (AutoFill's no-interaction path).
    public func openVaultNoPrompt(at path: URL) async throws -> Vault? {
        try await open(path: path, load: { try await store.loadSecretNoPrompt() })
    }

    private func open(path: URL, load: () async throws -> [UInt8]?) async throws -> Vault? {
        guard var secret = try await load() else { return nil }
        defer { secret.zeroize() }
        #if DEBUG
        // Issue #6 device evidence (Thomas): the Keychain holds the random
        // secret (`secretLength` bytes), never the master password, so its
        // length is the same whatever the password. Logs the byte count
        // only, never the value. Debug builds only; remove with the
        // kdf-timing log once #6 closes.
        Logger(subsystem: "net.rvault", category: "kdf-timing")
            .notice("biometric unlock keychain_secret_bytes=\(secret.count, privacy: .public)")
        #endif
        do {
            return try await Vault.openBiometric(path: path, secret: secret)
        } catch let e as RvaultError where e.isBadPassword {
            try? store.delete()
            throw e
        }
    }

    // MARK: - Randomness

    static func randomSecret() throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: secretLength)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard rc == errSecSuccess else { throw KeychainStore.KeychainError.osStatus(rc) }
        return bytes
    }
}

extension Array where Element == UInt8 {
    /// Best-effort zeroing of a buffer this call site owns exclusively.
    mutating func zeroize() {
        for i in indices { self[i] = 0 }
    }
}
