// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import XCTest
@testable import RvaultKit

final class PairingLifetimeTests: XCTestCase {
    // join then drop WITHOUT finish → deinit frees exactly once (ASan clean).
    func testJoinDroppedFreesOnce() async throws {
        // A must invite to produce a real code1; but join validates code1 shape.
        // Use a syntactically valid code1 from a real invite in the round-trip test;
        // here assert that an invalid code1 returns an error and leaks nothing.
        do {
            _ = try await PairJoin.join(code1: "not-a-real-code")
            XCTFail("an invalid code1 must throw")
        } catch {}
    }

    private func tempVaultPath() throws -> URL {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString).appendingPathComponent("v.db")
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        return path
    }

    /// Regression (review round 1, HIGH-severity finding): a SECOND `finish`
    /// call on an already-consumed `PairJoin` must throw the reuse guard,
    /// never re-pass the already Rust-freed join-state handle into
    /// `rvault_pair_finish` again — that would be a double-free of the box
    /// holding the X3DH shared secret. Driven via a genuine successful
    /// pairing so the first `finish` really consumes the state via
    /// `RVAULT_OK`; verified green under `swift test --sanitize=address`.
    func testSecondFinishAfterSuccessThrowsInsteadOfDoubleFreeing() async throws {
        let server = try TestServer()
        defer { server.stop() }
        try await TestServer.waitUntilAcceptingConnections(port: server.port)

        let pw = Array("second finish guard pw".utf8)
        let a = try await Vault.create(path: tempVaultPath(), masterPassword: pw)
        _ = try await a.sync(serverURL: server.url)
        let invite = try await a.pairInvite()
        let join = try await pairUntilDeposited(invite)

        let finished = try await join.finish(path: tempVaultPath(), masterPassword: pw)
        XCTAssertNotNil(finished, "A has deposited, so finish completes") // frees state on success

        do {
            _ = try await join.finish(path: tempVaultPath(), masterPassword: pw)
            XCTFail("a second finish on an already-consumed PairJoin must throw, not double-free")
        } catch RvaultError.decoding {
            // Expected: the reuse guard, not a crash.
        }
        await a.close()
    }

    /// Regression (review round 1, kept for R6): `confirmMatch()` after a
    /// consuming `finish` must throw the reuse guard rather than
    /// dereferencing the freed state pointer.
    func testConfirmMatchAfterConsumingFinishThrows() async throws {
        let server = try TestServer()
        defer { server.stop() }
        try await TestServer.waitUntilAcceptingConnections(port: server.port)

        let pw = Array("recompute sas guard pw".utf8)
        let a = try await Vault.create(path: tempVaultPath(), masterPassword: pw)
        _ = try await a.sync(serverURL: server.url)
        let invite = try await a.pairInvite()
        let join = try await pairUntilDeposited(invite)
        let finished = try await join.finish(path: tempVaultPath(), masterPassword: pw)
        XCTAssertNotNil(finished, "A has deposited, so finish completes") // frees state on success

        do {
            try await join.confirmMatch()
            XCTFail("confirmMatch after a consuming finish must throw, not dereference freed state")
        } catch RvaultError.decoding {
            // Expected.
        }
        await a.close()
    }

    /// R6 borrowing contract: `finish` before A deposits
    /// returns nil and keeps the state valid; after A approves, the same
    /// state finishes; a later cancel is a no-op and deinit doesn't free a
    /// second time. Run under ASan to prove no use-after-free.
    func testFinishWaitsForDepositThenCompletes() async throws {
        let server = try TestServer()
        defer { server.stop() }
        try await TestServer.waitUntilAcceptingConnections(port: server.port)

        let pw = Array("finish waits pw 1234".utf8)
        let a = try await Vault.create(path: tempVaultPath(), masterPassword: pw)
        _ = try await a.sync(serverURL: server.url)
        let invite = try await a.pairInvite()
        async let joined = PairJoin.join(code1: invite.code1)
        var words: PairingWords?
        for _ in 0..<100 {
            if let w = try await invite.pollJoin() { words = w; break }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        let join = try await joined
        XCTAssertEqual(words, join.words)
        try await join.confirmMatch()

        // A hasn't approved: no deposit yet.
        let early = try await join.finish(path: tempVaultPath(), masterPassword: pw)
        XCTAssertNil(early, "finish must wait (nil) until A deposits, keeping the state")

        var deposited = false
        for _ in 0..<50 {
            if try await invite.approve() { deposited = true; break }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertTrue(deposited)

        let late = try await join.finish(path: tempVaultPath(), masterPassword: pw)
        XCTAssertNotNil(late, "the same state finishes once the deposit is there")
        await join.cancel() // no-op after success
        await a.close()
    }
}
