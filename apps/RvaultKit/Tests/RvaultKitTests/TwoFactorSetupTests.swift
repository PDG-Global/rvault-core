// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

final class TwoFactorSetupTests: XCTestCase {
    func testBareKeyWithSpacesAndLowercaseBecomesURI() throws {
        let uri = try XCTUnwrap(TwoFactorSetup.uri(from: " jbsw y3dp ehpk 3pxp ", title: "GitHub", username: "me@example.com"))
        let c = try XCTUnwrap(URLComponents(string: uri))
        XCTAssertEqual(c.scheme, "otpauth")
        XCTAssertEqual(c.host, "totp")
        XCTAssertEqual(c.path, "/GitHub:me@example.com")
        XCTAssertEqual(c.queryItems?.first { $0.name == "secret" }?.value, "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(c.queryItems?.first { $0.name == "issuer" }?.value, "GitHub")
    }

    func testFullURIIsKeptAsIs() {
        let raw = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=30"
        XCTAssertEqual(TwoFactorSetup.uri(from: raw, title: "x", username: "y"), raw)
    }

    func testRejectsNonsenseShortKeysAndHOTP() {
        XCTAssertNil(TwoFactorSetup.uri(from: "", title: "a", username: "b"))
        XCTAssertNil(TwoFactorSetup.uri(from: "hello world!", title: "a", username: "b"))
        XCTAssertNil(TwoFactorSetup.uri(from: "JBSWY3DP", title: "a", username: "b"))
        XCTAssertNil(TwoFactorSetup.uri(from: "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1", title: "a", username: "b"))
        XCTAssertNil(TwoFactorSetup.uri(from: "otpauth://totp/x?issuer=y", title: "a", username: "b"))
    }

    func testEmptyTitleStillMakesALabel() throws {
        let uri = try XCTUnwrap(TwoFactorSetup.uri(from: "JBSWY3DPEHPK3PXP", title: "", username: ""))
        XCTAssertTrue(uri.hasPrefix("otpauth://totp/rvault?secret="))
    }
}

final class RvaultErrorKindsTests: XCTestCase {
    func testNeverSyncedIsRecognisedOnlyForTheSyncCode() {
        XCTAssertTrue(RvaultError.code(-11, message: "sync: vault has never synced: no bucket to manage devices for").isNeverSynced)
        XCTAssertFalse(RvaultError.code(-11, message: "sync: server unreachable").isNeverSynced)
        XCTAssertFalse(RvaultError.code(-7, message: "never synced").isNeverSynced)
    }

    func testDetailsCarryTheCodeAndMessage() {
        XCTAssertEqual(RvaultError.code(-11, message: "sync: x").details, "Code -11: sync: x")
        XCTAssertEqual(RvaultError.code(-5, message: "").details, "Code -5")
    }
}
