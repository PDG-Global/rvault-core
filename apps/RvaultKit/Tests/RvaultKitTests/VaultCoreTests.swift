// SPDX-License-Identifier: AGPL-3.0-or-later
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

    func testUpdateClearsFieldsAndDeleteRemovesTheItem() async throws {
        let path = tempPath()
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        let vault = try await Vault.create(path: path, masterPassword: Array("correct horse".utf8))
        let id = try await vault.addLogin(NewLogin(title: "GitHub", username: "jez", password: "one",
                                                   url: "https://github.com", notes: "n", totp: nil))
        // Every field is replaced; a nil url/notes clears it.
        try await vault.updateLogin(id: id, NewLogin(title: "GitHub (work)", username: "jez", password: "two"))
        let edited = try await vault.get(id: id)
        XCTAssertEqual(edited.title, "GitHub (work)")
        XCTAssertEqual(edited.password, "two")
        XCTAssertNil(edited.url)
        XCTAssertNil(edited.notes)
        XCTAssertNil(edited.conflict_of)
        let listed = try await vault.list()
        XCTAssertFalse(listed[0].isConflictCopy)

        try await vault.deleteItem(id: id)
        let afterDelete = try await vault.list()
        XCTAssertTrue(afterDelete.isEmpty)
        // Editing or deleting it again reports "deleted", never Tampered.
        do { try await vault.updateLogin(id: id, NewLogin(title: "x", username: "y", password: "z")); XCTFail("expected deleted") }
        catch let e as RvaultError { XCTAssertTrue(e.isDeleted, "\(e)"); XCTAssertFalse(e.isControlTampered) }
        do { try await vault.deleteItem(id: id); XCTFail("expected deleted") }
        catch let e as RvaultError { XCTAssertTrue(e.isDeleted, "\(e)") }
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
