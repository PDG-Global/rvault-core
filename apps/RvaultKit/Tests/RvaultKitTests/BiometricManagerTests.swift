// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

/// In-memory stand-in for the Keychain. Records every secret ever saved so
/// tests can assert none of them is (or contains) the master password.
final class MemorySecretStore: BiometricSecretStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var item: [UInt8]?
    private var _everSaved: [[UInt8]] = []
    var failSaves = false
    var everSaved: [[UInt8]] { lock.withLock { _everSaved } }
    var current: [UInt8]? { lock.withLock { item } }
    func seed(_ bytes: [UInt8]) { lock.withLock { item = bytes } }
    func save(secret: [UInt8]) throws {
        try lock.withLock {
            if failSaves { throw KeychainStore.KeychainError.osStatus(-34018) }
            item = secret; _everSaved.append(secret)
        }
    }
    func loadSecret() async throws -> [UInt8]? { current }
    func loadSecretNoPrompt() async throws -> [UInt8]? { current }
    func hasItem() -> Bool { current != nil }
    func delete() throws { lock.withLock { item = nil } }
}

final class BiometricManagerTests: XCTestCase {
    let pw = Array("correct horse battery staple".utf8)
    let newPw = Array("a brand new passphrase 42".utf8)

    func makeVault() async throws -> (Vault, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let path = dir.appendingPathComponent("v.db")
        return (try await Vault.create(path: path, masterPassword: pw), path)
    }

    func makeManager(_ store: MemorySecretStore, _ legacy: MemorySecretStore = MemorySecretStore()) -> BiometricManager {
        let suite = "rvault.test.\(UUID().uuidString)"
        return BiometricManager(store: store, legacy: legacy, defaults: UserDefaults(suiteName: suite)!)
    }

    /// The R11 invariant: nothing stored equals, or contains, the password.
    func assertNeverStoresPassword(_ store: MemorySecretStore, _ passwords: [[UInt8]], file: StaticString = #filePath, line: UInt = #line) {
        for saved in store.everSaved {
            XCTAssertEqual(saved.count, BiometricManager.secretLength, file: file, line: line)
            for p in passwords {
                XCTAssertNotEqual(saved, p, file: file, line: line)
                XCTAssertNil(Data(saved).range(of: Data(p)), file: file, line: line)
            }
        }
    }

    func testEnableStoresOnlyRandomSecretAndOpensVault() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        try await mgr.enable(vault: vault, masterPassword: pw)
        XCTAssertEqual(store.current?.count, 32)
        assertNeverStoresPassword(store, [pw])
        let reopened = try await mgr.openVault(at: path)
        XCTAssertNotNil(reopened)
        await reopened?.close(); await vault.close()
    }

    func testEnableWithWrongPasswordLeavesNothingInKeychain() async throws {
        let (vault, _) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        do { try await mgr.enable(vault: vault, masterPassword: Array("wrong wrong wrong".utf8)); XCTFail() }
        catch let e as RvaultError { XCTAssertTrue(e.isBadPassword) }
        XCTAssertFalse(store.hasItem())
        XCTAssertTrue(store.everSaved.isEmpty)
        await vault.close()
    }

    func testKeychainFailureRollsBackTheWrap() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        store.failSaves = true
        do { try await mgr.enable(vault: vault, masterPassword: pw); XCTFail() } catch {}
        XCTAssertFalse(store.hasItem())
        // A later enable still works, and no stale wrap broke anything.
        store.failSaves = false
        try await mgr.enable(vault: vault, masterPassword: pw)
        let reopened = try await mgr.openVault(at: path)
        XCTAssertNotNil(reopened)
        await reopened?.close(); await vault.close()
    }

    func testDisableRemovesWrapAndKeychainItemWithoutPassword() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        try await mgr.enable(vault: vault, masterPassword: pw)
        let secret = try XCTUnwrap(store.current)
        try await mgr.disable(vault: vault)
        XCTAssertFalse(store.hasItem())
        do { _ = try await Vault.openBiometric(path: path, secret: secret); XCTFail("wrap should be gone") }
        catch let e as RvaultError { XCTAssertTrue(e.isBadPassword) }
        await vault.close()
    }

    func testChangePasswordReEnablesWithFreshSecretAndExtensionPathUnlocks() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        try await mgr.enable(vault: vault, masterPassword: pw)
        let oldSecret = try XCTUnwrap(store.current)

        let outcome = try await mgr.changePassword(vault: vault, currentPassword: pw, newPassword: newPw)
        XCTAssertEqual(outcome, .unchanged)
        let fresh = try XCTUnwrap(store.current)
        XCTAssertNotEqual(fresh, oldSecret)
        assertNeverStoresPassword(store, [pw, newPw])

        // Extension path (no prompt) unlocks with the new item...
        let viaExtension = try await mgr.openVaultNoPrompt(at: path)
        XCTAssertNotNil(viaExtension)
        await viaExtension?.close()
        // ...the old secret is dead, and the new password opens it.
        do { _ = try await Vault.openBiometric(path: path, secret: oldSecret); XCTFail() } catch {}
        let byPassword = try await Vault.open(path: path, masterPassword: newPw)
        await byPassword.close(); await vault.close()
    }

    func testChangePasswordKeychainFailureTurnsBiometricsOffAndLeavesNoSecret() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        try await mgr.enable(vault: vault, masterPassword: pw)
        store.failSaves = true
        let outcome = try await mgr.changePassword(vault: vault, currentPassword: pw, newPassword: newPw)
        XCTAssertEqual(outcome, .turnedOff)
        XCTAssertFalse(store.hasItem())
        let none = try await mgr.openVault(at: path)
        XCTAssertNil(none)
        // The password change itself stuck.
        let v = try await Vault.open(path: path, masterPassword: newPw)
        await v.close(); await vault.close()
    }

    func testChangePasswordRejectedLeavesBiometricsUntouched() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        try await mgr.enable(vault: vault, masterPassword: pw)
        let secret = try XCTUnwrap(store.current)
        do { _ = try await mgr.changePassword(vault: vault, currentPassword: Array("nope nope nope nope".utf8), newPassword: newPw); XCTFail() } catch {}
        XCTAssertEqual(store.current, secret)
        let v = try await mgr.openVault(at: path)
        XCTAssertNotNil(v)
        await v?.close(); await vault.close()
    }

    func testChangePasswordWithBiometricsOffStaysOff() async throws {
        let (vault, _) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        let outcome = try await mgr.changePassword(vault: vault, currentPassword: pw, newPassword: newPw)
        XCTAssertEqual(outcome, .unchanged)
        XCTAssertFalse(store.hasItem())
        await vault.close()
    }

    func testStaleSecretIsDeletedWhenVaultRejectsIt() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        store.seed([UInt8](repeating: 7, count: 32))
        do { _ = try await mgr.openVault(at: path); XCTFail() }
        catch let e as RvaultError { XCTAssertTrue(e.isBadPassword) }
        XCTAssertFalse(store.hasItem())
        await vault.close()
    }

    // MARK: - Upgrade from the password-holding item

    func testLegacyItemDeletedOnLaunchEvenWithoutUnlock() {
        let legacy = MemorySecretStore()
        legacy.seed(pw)   // old scheme: the item WAS the master password
        let mgr = makeManager(MemorySecretStore(), legacy)
        XCTAssertTrue(mgr.purgeLegacyPasswordItem())
        XCTAssertFalse(legacy.hasItem())
    }

    func testUpgradeReEnablesBiometricsOnFirstPasswordUnlock() async throws {
        let (vault, path) = try await makeVault()
        let store = MemorySecretStore(), legacy = MemorySecretStore()
        legacy.seed(pw)
        let mgr = makeManager(store, legacy)
        mgr.purgeLegacyPasswordItem()                    // launch
        XCTAssertFalse(store.hasItem())                  // nothing until the password is typed
        let outcome = await mgr.migrateIfNeeded(vault: vault, masterPassword: pw)
        XCTAssertEqual(outcome, .unchanged)
        XCTAssertFalse(legacy.hasItem())
        assertNeverStoresPassword(store, [pw])
        let v = try await mgr.openVault(at: path)
        XCTAssertNotNil(v)
        // Only once: a second unlock doesn't re-enable.
        try await mgr.disable(vault: vault)
        _ = await mgr.migrateIfNeeded(vault: vault, masterPassword: pw)
        XCTAssertFalse(store.hasItem())
        await v?.close(); await vault.close()
    }

    func testUpgradeFailureTurnsBiometricsOffAndLegacyStillGone() async throws {
        let (vault, _) = try await makeVault()
        let store = MemorySecretStore(), legacy = MemorySecretStore()
        legacy.seed(pw)
        store.failSaves = true
        let mgr = makeManager(store, legacy)
        let outcome = await mgr.migrateIfNeeded(vault: vault, masterPassword: pw)
        XCTAssertEqual(outcome, .turnedOff)
        XCTAssertFalse(legacy.hasItem())
        XCTAssertFalse(store.hasItem())
        await vault.close()
    }

    func testNoMigrationWhenBiometricsWereNeverOn() async throws {
        let (vault, _) = try await makeVault()
        let store = MemorySecretStore(), mgr = makeManager(store)
        let outcome = await mgr.migrateIfNeeded(vault: vault, masterPassword: pw)
        XCTAssertEqual(outcome, .unchanged)
        XCTAssertFalse(store.hasItem())
        await vault.close()
    }

    func testVaultChangedErrorIsRecognised() {
        XCTAssertTrue(RvaultError.code(-14, message: "vault changed, reopen").isVaultChanged)
        XCTAssertFalse(RvaultError.code(-7, message: "storage error: vault changed, reopen").isVaultChanged)
        XCTAssertFalse(RvaultError.code(-4, message: "vault changed, reopen").isVaultChanged)
    }
}
