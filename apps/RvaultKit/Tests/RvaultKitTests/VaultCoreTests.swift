// SPDX-License-Identifier: AGPL-3.0-only
import XCTest
@testable import RvaultKit

final class VaultCoreTests: XCTestCase {
    func tempPath() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString).appendingPathComponent("v.db")
    }

    func testCreateAddListGetRoundTrip() async throws {
        let path = tempPath()
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        let pw = Array("correct horse".utf8)
        let vault = try await Vault.create(path: path, masterPassword: pw)
        let id = try await vault.addLogin(NewLogin(title: "GitHub", username: "jez",
                                                   password: "s3cr3t", url: "https://github.com", notes: nil, totp: nil))
        let list = try await vault.list()
        XCTAssertEqual(list.count, 1)
        XCTAssertEqual(list[0].title, "GitHub")
        // list is secret-free: assert no password surface exists on ItemSummary (compile-time via type).
        let detail = try await vault.get(id: id)
        XCTAssertEqual(detail.password, "s3cr3t")
        await vault.close()
    }

    func testOpenWrongPasswordFails() async throws {
        let path = tempPath()
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        _ = try await Vault.create(path: path, masterPassword: Array("right".utf8))
        do { _ = try await Vault.open(path: path, masterPassword: Array("wrong".utf8)); XCTFail("expected failure") }
        catch let RvaultError.code(rc, _) { XCTAssertNotEqual(rc, 0) }
    }

    func testGeneratePasswordLength() async throws {
        let s = try await Vault.generatePassword(length: 24)
        s.withValue { XCTAssertEqual($0.count, 24) }
    }

    func testGeneratePasswordNegativeLengthThrows() async throws {
        do { _ = try await Vault.generatePassword(length: -1); XCTFail("expected throw, not a trap") }
        catch RvaultError.decoding { /* expected */ }
    }

    func testEmptyPasswordDoesNotCrash() async throws {
        // Empty master password must yield a clean FFI error, never a baseAddress! crash.
        let path = tempPath()
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        do {
            let v = try await Vault.create(path: path, masterPassword: [])
            await v.close()   // if core accepts it, that's fine — the point is: no crash
        } catch { /* a clean error is the acceptable outcome too */ }
    }

    func testTotpAbsent() async throws {
        let path = tempPath()
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        let vault = try await Vault.create(path: path, masterPassword: Array("pw".utf8))
        let id = try await vault.addLogin(NewLogin(title: "n", username: "u", password: "p", url: nil, notes: nil, totp: nil))
        let t = try await vault.totpNow(id: id)
        XCTAssertFalse(t.present)
        await vault.close()
    }
}
