// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Security
import LocalAuthentication
import os.log

/// Shared, biometric-gated storage for the random 32-byte secret that, with
/// the wrap stored in the vault file, lets Touch ID/Face ID unlock the vault
/// (finding R11). The master password itself is NEVER stored: the Keychain
/// holds only this secret, so neither the Keychain item nor the vault file
/// opens anything alone. Cross-platform (macOS + iOS): `Security`/
/// `LocalAuthentication` have the same API surface on both.
///
/// The same type also addresses the pre-R11 item that held the raw master
/// password (`rvaultLegacyPassword`), which is only ever probed and deleted,
/// and a small non-biometric item for the shared unlock-backoff counter
/// (`rvaultBackoffState`).
///
/// This is always an *opt-in convenience*, never a requirement: on an
/// unsigned local dev build the `keychain-access-groups` entitlement isn't
/// actually provisioned by a real Apple Team ID, so writes/reads scoped to
/// the shared access group fail with `errSecMissingEntitlement`. In that
/// case we degrade to the app's own private (non-shared) Keychain access
/// group rather than throwing — the app still runs and Touch ID still works
/// locally, it just won't be visible to the AutoFill extension until the app
/// is properly signed with the App Group + Keychain group provisioned.
public struct KeychainStore: Sendable {
    /// Identifies which Keychain item / access group a `KeychainStore`
    /// instance reads and writes. Each platform target configures this once
    /// (see `rvaultDefault` for the one production value, shared by macOS
    /// and iOS since both use the same Keychain-sharing App Group).
    public struct Config: Sendable {
        public let service: String
        public let account: String
        public let sharedGroupSuffix: String
        /// Biometric items are gated by a `.biometryCurrentSet` access
        /// control. Plain items (non-secret state) are not.
        public let biometricGated: Bool

        public init(service: String, account: String = "master", sharedGroupSuffix: String, biometricGated: Bool = true) {
            self.service = service
            self.account = account
            self.sharedGroupSuffix = sharedGroupSuffix
            self.biometricGated = biometricGated
        }
    }

    /// Result of reading a plain (non-biometric) item.
    public enum PlainRead: Equatable, Sendable {
        case absent
        case value(Data)
        /// A read error (could be transient; the item may well exist).
        case unreadable
        /// The item is gone although it is known to have existed.
        case vanished
    }

    public enum KeychainError: Error, Equatable, Sendable {
        case osStatus(OSStatus)
        case accessControlUnavailable
    }

    /// The one production configuration for the biometric secret: rvault's
    /// real Keychain service + shared access-group suffix, identical across
    /// macOS and iOS. Deliberately a different service from the pre-R11
    /// password item so the two can never be confused.
    public static let rvaultDefault = KeychainStore(
        config: Config(service: "net.rvault.app.biometric-secret", account: "secret", sharedGroupSuffix: "net.rvault.app.shared")
    )

    /// The pre-R11 item that held the raw master password. Never written
    /// any more; probed and deleted on first launch after upgrade.
    public static let rvaultLegacyPassword = KeychainStore(
        config: Config(service: "net.rvault.app.masterpassword", account: "master", sharedGroupSuffix: "net.rvault.app.shared")
    )

    /// Shared unlock-backoff counter (non-secret, no biometric gate).
    public static let rvaultBackoffState = KeychainStore(
        config: Config(service: "net.rvault.app.unlock-backoff", account: "state", sharedGroupSuffix: "net.rvault.app.shared", biometricGated: false)
    )

    private let config: Config
    private let log = Logger(subsystem: "net.rvault.app", category: "KeychainStore")

    public init(config: Config) {
        self.config = config
    }

    /// Resolves the shared access group at runtime as
    /// `"<AppIdentifierPrefix><sharedGroupSuffix>"` using the
    /// standard "bundle seed ID" probe (there is no public API that returns
    /// the team-ID prefix directly). Returns nil if it can't be determined,
    /// in which case callers fall back to the app's default (unscoped)
    /// Keychain access group.
    private func sharedAccessGroup() -> String? {
        guard let prefix = Self.appIdentifierPrefix() else { return nil }
        return "\(prefix)\(config.sharedGroupSuffix)"
    }

    private static func appIdentifierPrefix() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "bundleSeedID",
            kSecReturnAttributes as String: true,
        ]
        var result: AnyObject?
        var status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            status = SecItemAdd(query as CFDictionary, &result)
        }
        guard status == errSecSuccess,
              let dict = result as? [String: Any],
              let accessGroup = dict[kSecAttrAccessGroup as String] as? String,
              let prefix = accessGroup.split(separator: ".").first
        else { return nil }
        return String(prefix)
    }

    /// `.biometryCurrentSet` only: a new biometric enrolment invalidates the
    /// item, and the fallback is the master password, never the device
    /// passcode (no `.devicePasscode`/`.userPresence`). If the access control
    /// can't be created (e.g. no biometry enrolled) saving fails rather than
    /// weakening the protection.
    private static func makeAccessControl() -> SecAccessControl? {
        SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil
        )
    }

    /// Runs `op` against the shared access group first; if that fails
    /// because the entitlement isn't provisioned (unsigned/dev build),
    /// retries once against the app's default (unscoped) access group.
    private func withAccessGroupFallback(
        _ makeQuery: (_ group: String?) -> [String: Any],
        _ op: (CFDictionary) -> OSStatus
    ) -> OSStatus {
        let group = sharedAccessGroup()
        let status = op(makeQuery(group) as CFDictionary)
        if status == errSecMissingEntitlement, group != nil {
            log.notice("shared Keychain access group unavailable (unsigned/dev build?) — degrading to app-local Keychain item")
            return op(makeQuery(nil) as CFDictionary)
        }
        return status
    }

    /// Stores the biometric secret bytes. Never logs the value; the caller's
    /// copy is the caller's responsibility to zero. The item is
    /// this-device-only and never synchronizable.
    public func save(secret: [UInt8]) throws {
        // Best-effort idempotency: clear any previous item first.
        try? delete()

        guard let access = Self.makeAccessControl() else { throw KeychainError.accessControlUnavailable }
        var data = Data(secret)
        defer { data.resetBytes(in: 0..<data.count) }

        func baseQuery(_ group: String?) -> [String: Any] {
            var q: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: config.service,
                kSecAttrAccount as String: config.account,
                kSecAttrAccessControl as String: access,
                kSecAttrSynchronizable as String: false,
                kSecValueData as String: data,
            ]
            if let group { q[kSecAttrAccessGroup as String] = group }
            return q
        }

        let status = withAccessGroupFallback(baseQuery) { SecItemAdd($0, nil) }
        guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
    }

    /// Stores non-secret state in a plain (non-biometric) item that survives
    /// a device reboot-and-first-unlock. Used for the shared unlock-backoff
    /// counter only.
    public func writePlain(_ bytes: Data) throws {
        try? delete()
        func baseQuery(_ group: String?) -> [String: Any] {
            var q: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: config.service,
                kSecAttrAccount as String: config.account,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecAttrSynchronizable as String: false,
                kSecValueData as String: bytes,
            ]
            if let group { q[kSecAttrAccessGroup as String] = group }
            return q
        }
        let status = withAccessGroupFallback(baseQuery) { SecItemAdd($0, nil) }
        guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
    }

    public func readPlain() -> PlainRead {
        func baseQuery(_ group: String?) -> [String: Any] {
            var q: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: config.service,
                kSecAttrAccount as String: config.account,
                kSecReturnData as String: true,
            ]
            if let group { q[kSecAttrAccessGroup as String] = group }
            return q
        }
        var item: AnyObject?
        let status = withAccessGroupFallback(baseQuery) { q in SecItemCopyMatching(q, &item) }
        switch status {
        case errSecSuccess:
            if let data = item as? Data { return .value(data) }
            return .unreadable
        case errSecItemNotFound: return .absent
        default: return .unreadable
        }
    }

    /// Fetches the biometric secret, triggering the biometric prompt
    /// configured on the item's access-control object.
    /// Runs off the calling thread since `SecItemCopyMatching` blocks for
    /// the length of the prompt. Returns nil if no item is stored.
    public func loadSecret() async throws -> [UInt8]? {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<[UInt8]?, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    cont.resume(returning: try self.loadSecretSync())
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    private func loadSecretSync() throws -> [UInt8]? {
        let context = LAContext()
        context.localizedReason = "Unlock your rvault vault"
        // No device-passcode fallback: the fallback is the master password.
        context.localizedFallbackTitle = ""
        func baseQuery(_ group: String?) -> [String: Any] {
            var q: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: config.service,
                kSecAttrAccount as String: config.account,
                kSecReturnData as String: true,
                kSecUseAuthenticationContext as String: context,
            ]
            if let group { q[kSecAttrAccessGroup as String] = group }
            return q
        }
        var item: AnyObject?
        let status = withAccessGroupFallback(baseQuery) { q in
            SecItemCopyMatching(q, &item)
        }
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainError.osStatus(status)
        }
        return [UInt8](data)
    }

    /// Fetches the biometric secret ONLY if the system can satisfy the read
    /// without presenting any biometric/passcode UI (e.g. an LAContext
    /// evaluation is still fresh/reusable). Used by the AutoFill extension's
    /// `provideCredentialWithoutUserInteraction`, which is contractually
    /// forbidden from showing UI. Returns `nil` — never throws for this —
    /// whenever interaction would be required, including "no item stored"
    /// and "biometric evaluation needed"; callers should uniformly fall
    /// back to requesting interactive UI in that case.
    public func loadSecretNoPrompt() async throws -> [UInt8]? {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<[UInt8]?, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                let context = LAContext()
                context.interactionNotAllowed = true
                func baseQuery(_ group: String?) -> [String: Any] {
                    var q: [String: Any] = [
                        kSecClass as String: kSecClassGenericPassword,
                        kSecAttrService as String: self.config.service,
                        kSecAttrAccount as String: self.config.account,
                        kSecReturnData as String: true,
                        kSecUseAuthenticationContext as String: context,
                    ]
                    if let group { q[kSecAttrAccessGroup as String] = group }
                    return q
                }
                var item: AnyObject?
                let status = self.withAccessGroupFallback(baseQuery) { q in SecItemCopyMatching(q, &item) }
                switch status {
                case errSecSuccess:
                    guard let data = item as? Data else {
                        cont.resume(returning: nil)
                        return
                    }
                    cont.resume(returning: [UInt8](data))
                case errSecItemNotFound, errSecInteractionNotAllowed:
                    cont.resume(returning: nil)
                default:
                    cont.resume(throwing: KeychainError.osStatus(status))
                }
            }
        }
    }

    /// Returns whether this item is currently stored, without triggering
    /// the biometric prompt.
    public func hasItem() -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        func baseQuery(_ group: String?) -> [String: Any] {
            var q: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: config.service,
                kSecAttrAccount as String: config.account,
                kSecReturnData as String: false,
                kSecUseAuthenticationContext as String: context,
            ]
            if let group { q[kSecAttrAccessGroup as String] = group }
            return q
        }
        var item: AnyObject?
        let status = withAccessGroupFallback(baseQuery) { q in SecItemCopyMatching(q, &item) }
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// Deletes from BOTH the shared access group and the app-local
    /// (unscoped) group, best-effort. `save()` only ever writes to one of
    /// the two (whichever `withAccessGroupFallback` picks at the time), but
    /// which one that is can change across the app's lifetime — e.g. a
    /// dev-build item saved to the local group before the shared App
    /// Group/Keychain group was provisioned, then the app gets re-signed.
    /// Deleting only the "current" group would orphan the other; deleting
    /// both here closes that window.
    public func delete() throws {
        func query(_ group: String?) -> [String: Any] {
            var q: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: config.service,
                kSecAttrAccount as String: config.account,
                kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            ]
            if let group { q[kSecAttrAccessGroup as String] = group }
            return q
        }
        func isIgnorable(_ status: OSStatus) -> Bool {
            status == errSecSuccess || status == errSecItemNotFound || status == errSecMissingEntitlement
        }
        var statuses = [SecItemDelete(query(nil) as CFDictionary)]
        if let group = sharedAccessGroup() {
            statuses.append(SecItemDelete(query(group) as CFDictionary))
        }
        if let failure = statuses.first(where: { !isIgnorable($0) }) {
            throw KeychainError.osStatus(failure)
        }
    }
}
