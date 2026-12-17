// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

@MainActor
final class R9FlowTests: XCTestCase {
    let pw = "correct horse battery staple"

    func makeVault() async throws -> (Vault, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let path = dir.appendingPathComponent("v.db")
        return (try await Vault.create(path: path, masterPassword: Array(pw.utf8)), path)
    }

    func manager() -> BiometricManager {
        BiometricManager(store: MemorySecretStore(), legacy: MemorySecretStore(),
                         defaults: UserDefaults(suiteName: "rvault.test.\(UUID().uuidString)")!)
    }

    func testStrengthHint() {
        XCTAssertEqual(PasswordPolicy.strength(ofPassphrase: "short"), .short)
        XCTAssertEqual(PasswordPolicy.strength(ofPassphrase: "abcdefghijkl"), .ok)
        XCTAssertEqual(PasswordPolicy.strength(ofPassphrase: "abcdefghijklmnopqrst"), .strong)
        XCTAssertEqual(PasswordPolicy.strength(ofPassphrase: "a b c d e f g h"), .strong)
        XCTAssertEqual(PasswordPolicy.strength(ofPassphrase: "four word pass phrase"), .strong)
        XCTAssertEqual(PasswordPolicy.strength(ofPassphrase: "two words only"), .ok)
    }

    func testChangePasswordValidationMessages() {
        let m = ChangePasswordModel(biometrics: manager(), onVaultChanged: {})
        m.current = pw; m.newPassword = "short"; m.confirm = "short"
        XCTAssertEqual(m.newError, "Use at least 12 characters.")
        XCTAssertFalse(m.canSubmit)
        m.newPassword = pw; m.confirm = pw
        XCTAssertEqual(m.newError, "Choose a password you haven't used here.")
        m.newPassword = "a perfectly new password"; m.confirm = "different one entirely"
        XCTAssertEqual(m.confirmError, "The passwords don't match.")
        XCTAssertFalse(m.canSubmit)
        m.confirm = m.newPassword
        XCTAssertTrue(m.canSubmit)
    }

    func testChangePasswordWrongCurrentAndSuccess() async throws {
        let (vault, path) = try await makeVault()
        let m = ChangePasswordModel(biometrics: manager(), onVaultChanged: {})
        m.current = "not the password at all"; m.newPassword = "a perfectly new password"; m.confirm = m.newPassword
        await m.submit(vault: vault)
        XCTAssertEqual(m.currentError, "That's not your current password.")
        XCTAssertEqual(m.current, "")
        XCTAssertEqual(m.phase, .form)

        m.current = pw
        await m.submit(vault: vault)
        XCTAssertEqual(m.phase, .done(biometricTurnedOff: false))
        XCTAssertEqual(m.newPassword, "")
        let v = try await Vault.open(path: path, masterPassword: Array("a perfectly new password".utf8))
        await v.close(); await vault.close()
    }

    func testExportVerifyPassphraseRulesAndCounts() async throws {
        let (vault, path) = try await makeVault()
        _ = try await vault.addLogin(NewLogin(title: "a", username: "u", password: "p"))
        let m = ExportModel(vaultPath: path, onVaultChanged: {})
        m.goToVerify()
        m.currentPassword = "wrong wrong wrong"
        await m.verify()
        XCTAssertEqual(m.verifyError, "That's not the master password.")
        XCTAssertEqual(m.currentPassword, "")
        XCTAssertEqual(m.step, .verify)

        m.currentPassword = pw
        await m.verify()
        XCTAssertEqual(m.step, .passphrase)
        m.passphrase = pw; m.confirm = pw
        XCTAssertEqual(m.passphraseError, "Use a different passphrase from your master password.")
        XCTAssertFalse(m.canContinueFromPassphrase)
        m.passphrase = "an export passphrase here"; m.confirm = "mismatch"
        XCTAssertEqual(m.confirmError, "The passphrases don't match.")
        m.confirm = m.passphrase
        m.continueToLocation()
        XCTAssertEqual(m.step, .location)

        let out = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).kdbx")
        defer { try? FileManager.default.removeItem(at: out) }
        let ok = await m.export(vault: vault, to: out, force: false)
        XCTAssertTrue(ok)
        XCTAssertEqual(m.step, .done(ExportSummary(logins: 1, withTotp: 0, skipped: 0)))
        XCTAssertEqual(m.passphrase, "")
        XCTAssertTrue(FileManager.default.fileExists(atPath: out.path))
        await vault.close()
    }

    func testExportVerifyAndChangePasswordShareTheBackoff() async throws {
        let (vault, path) = try await makeVault()
        let store = MemoryBackoffStore()
        let b = UnlockBackoff(store: store, clock: FakeClock())
        let export = ExportModel(vaultPath: path, backoff: b, onVaultChanged: {})
        for _ in 1...4 {
            export.currentPassword = "wrong wrong wrong"
            await export.verify()
        }
        XCTAssertTrue(export.backoff.isWaiting)
        // Change Password sees the same counter and refuses without checking.
        let change = ChangePasswordModel(biometrics: manager(), backoff: b, onVaultChanged: {})
        change.current = pw; change.newPassword = "a perfectly new password"; change.confirm = change.newPassword
        XCTAssertFalse(change.canSubmit)
        // A correct password during the delay is not even tried.
        export.currentPassword = pw
        await export.verify()
        XCTAssertEqual(export.step, .explain)
        await vault.close()
    }

    func testWrongCurrentPasswordInChangeRecordsFailure() async throws {
        let (vault, _) = try await makeVault()
        let b = UnlockBackoff(store: MemoryBackoffStore(), clock: FakeClock())
        let m = ChangePasswordModel(biometrics: manager(), backoff: b, onVaultChanged: {})
        for _ in 1...4 {
            m.current = "not the password at all"; m.newPassword = "a perfectly new password"; m.confirm = m.newPassword
            await m.submit(vault: vault)
        }
        XCTAssertTrue(m.backoff.isWaiting)
        XCTAssertGreaterThan(b.remaining(), 0)
        await vault.close()
    }
}
