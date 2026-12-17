// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
import CRvaultFFI
@testable import RvaultKit

final class SmokeTests: XCTestCase {
    func testVersion() { XCTAssertEqual(RvaultKit.version, "0.1.0") }

    func testFFISymbolLinks() {
        // rvault_generate_password needs no vault; proves the static lib links.
        var out: UnsafeMutablePointer<CChar>? = nil
        let rc = rvault_generate_password(16, &out)
        XCTAssertEqual(rc, 0)
        XCTAssertNotNil(out)
        if let out { XCTAssertEqual(strlen(out), 16); rvault_string_free(out) }
    }
}
