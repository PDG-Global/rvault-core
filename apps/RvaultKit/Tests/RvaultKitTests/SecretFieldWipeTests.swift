// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

/// The screens rely on these models to drop typed secrets when a flow
/// closes, and on the shared length rule for new master passwords.
@MainActor
final class SecretFieldWipeTests: XCTestCase {
    func testExportWipeEmptiesEverySecretField() {
        let m = ExportModel(vaultPath: URL(fileURLWithPath: "/nonexistent/v.db"), onVaultChanged: {})
        m.currentPassword = "master-password-123"
        m.passphrase = "orbit candle maple tunnel"
        m.confirm = "orbit candle maple tunnel"
        m.wipeSecrets()
        XCTAssertEqual(m.currentPassword, "")
        XCTAssertEqual(m.passphrase, "")
        XCTAssertEqual(m.confirm, "")
    }

    func testChangePasswordClearEmptiesEverySecretField() {
        let m = ChangePasswordModel(onVaultChanged: {})
        m.current = "old-master-password"
        m.newPassword = "new-master-password"
        m.confirm = "new-master-password"
        m.clearFields()
        XCTAssertEqual(m.current, "")
        XCTAssertEqual(m.newPassword, "")
        XCTAssertEqual(m.confirm, "")
    }

    func testMasterPasswordNeedsTwelveCharacters() {
        XCTAssertFalse(PasswordPolicy.isLongEnough(String(repeating: "a", count: 11)))
        XCTAssertTrue(PasswordPolicy.isLongEnough(String(repeating: "a", count: 12)))
        // Characters, not bytes: 11 emoji are still too short.
        XCTAssertFalse(PasswordPolicy.isLongEnough(String(repeating: "🔑", count: 11)))
    }
}

final class NewErrorCodeTests: XCTestCase {
    /// Mirrors `rvault_ffi.h`: -16 deleted, -17 rate limited, and neither
    /// may read as the Tampered code (-15), which locks the vault read-only.
    func testDeletedAndRateLimitedCodes() {
        XCTAssertTrue(RvaultError.code(-17, message: "").isRateLimited)
        XCTAssertTrue(RvaultError.code(-16, message: "").isDeleted)
        XCTAssertFalse(RvaultError.code(-16, message: "").isControlTampered)
        XCTAssertFalse(RvaultError.code(-17, message: "").isControlTampered)
        XCTAssertFalse(RvaultError.code(-11, message: "").isRateLimited)
    }
}
