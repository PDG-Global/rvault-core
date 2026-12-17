// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

final class CredentialMatchTests: XCTestCase {
    func testDotAnchoredSuffix() {
        XCTAssertTrue(hostMatches(request: "login.bank.com", stored: "bank.com"))
        XCTAssertTrue(hostMatches(request: "bank.com", stored: "bank.com"))
        XCTAssertFalse(hostMatches(request: "bank.com.evil.example", stored: "bank.com"))
        XCTAssertFalse(hostMatches(request: "evilbank.com", stored: "bank.com"))
    }
    func testCaseInsensitive() {
        XCTAssertTrue(hostMatches(request: "Login.Bank.COM", stored: "bank.com"))
    }
    func testEmptyFailsClosed() {
        XCTAssertFalse(hostMatches(request: "", stored: "bank.com"))
        XCTAssertFalse(hostMatches(request: "bank.com", stored: ""))
    }
    func testSingleMatchRejectsAmbiguousAndUnmatched() {
        let a = ItemSummary(id: "1", item_type: "login", version: 1, title: "A", username: "u", url: "https://bank.com", has_totp: false)
        let b = ItemSummary(id: "2", item_type: "login", version: 1, title: "B", username: "u", url: "https://bank.com", has_totp: false)
        XCTAssertNil(singleMatch([a, b], requestHosts: ["bank.com"], recordIdentifier: nil))     // ambiguous
        XCTAssertNil(singleMatch([a], requestHosts: ["other.com"], recordIdentifier: nil))         // unmatched
        XCTAssertEqual(singleMatch([a], requestHosts: ["bank.com"], recordIdentifier: nil)?.id, "1") // unique
        XCTAssertEqual(singleMatch([a, b], requestHosts: ["x"], recordIdentifier: "2")?.id, "2")     // by record id
    }
}
