// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

/// The R5 Tampered screen: the FFI code maps to the error kind the apps
/// branch on, and the approved wording keeps its promises (read, copy and
/// export still work; "safe" is never claimed).
final class TamperedCopyTests: XCTestCase {
    func testControlTamperedCodeMapsToTheKind() {
        let tampered = RvaultError.code(-15, message: "control tampered")
        XCTAssertTrue(tampered.isControlTampered)
        XCTAssertTrue(isControlTampered(tampered))
        XCTAssertFalse(RvaultError.code(-14, message: "vault changed").isControlTampered)
        XCTAssertFalse(tampered.isVaultChanged)
    }

    func testWordingStaysAsApproved() {
        XCTAssertEqual(TamperedCopy.title, "Vault Changed Outside rvault")
        XCTAssertTrue(TamperedCopy.stillHere.contains("open, copy and export"))
        XCTAssertFalse(TamperedCopy.stillHere.lowercased().contains("safe"))
        XCTAssertEqual(TamperedCopy.steps.count, 3)
        XCTAssertEqual(TamperedCopy.export, "Export Vault")
    }
}

/// `Vault.controlState` reads `rvault_control_state` at open (#25): a vault
/// rvault just created opens Verified. (The Tampered side is pinned by the
/// FFI test, which edits the file on disk.)
final class ControlStateTests: XCTestCase {
    func testFreshVaultOpensVerified() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("v.rvault")
        let pw = Array("correct horse battery staple 42".utf8)
        _ = try await Vault.create(path: path, masterPassword: pw)
        let v = try await Vault.open(path: path, masterPassword: pw)
        XCTAssertEqual(v.controlState, .verified)
    }
}
