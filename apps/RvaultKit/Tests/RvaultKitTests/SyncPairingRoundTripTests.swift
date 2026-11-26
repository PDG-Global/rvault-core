// SPDX-License-Identifier: AGPL-3.0-only
import XCTest
import Darwin
@testable import RvaultKit

/// An out-of-process `rvault-server` (the real Rust binary, built via
/// `cargo build -p rvault-server`), bound to an ephemeral loopback port with
/// a fresh temp SQLite db, serving plain (non-TLS) HTTP — payloads are
/// already end-to-end encrypted, so plain HTTP on loopback is the correct,
/// documented mode (see `rvault-server`'s own `main.rs` module docs). Mirrors
/// the in-process harness `rvault-cli`'s own `tests/cli.rs` uses, adapted to
/// spawn the real binary since Swift has no `axum`/`tokio` binding to stand
/// the server up in-process.
final class TestServer {
    private let process = Process()
    private let tempDir: URL
    let port: UInt16
    let url: String

    /// Locates the `rvault-server` debug binary. Honors `RVAULT_SERVER_BIN`
    /// (an absolute path override) first; otherwise resolves relative to
    /// this source file's own location, which is stable regardless of the
    /// working directory `swift test`/Xcode invokes from.
    static func serverBinaryPath() -> String {
        if let override = ProcessInfo.processInfo.environment["RVAULT_SERVER_BIN"], !override.isEmpty {
            return override
        }
        // This file lives at
        // apps/RvaultKit/Tests/RvaultKitTests/SyncPairingRoundTripTests.swift
        // — five path components below the repo root.
        var repoRoot = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { repoRoot = repoRoot.deletingLastPathComponent() }
        return repoRoot.appendingPathComponent("target/debug/rvault-server").path
    }

    /// Asks the OS for a currently-free loopback TCP port by binding to
    /// port 0 and immediately releasing it. Small window for a racing bind
    /// by another process, same trade-off every "find a free port" test
    /// helper makes.
    static func findFreePort() throws -> UInt16 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw RvaultError.decoding("socket() failed") }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let bindRC = withUnsafePointer(to: &addr) { p -> Int32 in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0 else { throw RvaultError.decoding("bind() failed while finding a free port") }
        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let getRC = withUnsafeMutablePointer(to: &actual) { p -> Int32 in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len)
            }
        }
        guard getRC == 0 else { throw RvaultError.decoding("getsockname() failed while finding a free port") }
        return UInt16(bigEndian: actual.sin_port)
    }

    /// Polls a raw TCP connect to `127.0.0.1:port` until it succeeds or
    /// `timeout` elapses. A successful connect is sufficient evidence the
    /// listener is up; it never sends an HTTP request (no bucket-creation
    /// side effect).
    static func waitUntilAcceptingConnections(port: UInt16, timeout: TimeInterval = 10) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            if fd >= 0 {
                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                addr.sin_addr.s_addr = inet_addr("127.0.0.1")
                addr.sin_port = port.bigEndian
                let connectRC = withUnsafePointer(to: &addr) { p -> Int32 in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                close(fd)
                if connectRC == 0 { return }
            }
            try await Task.sleep(nanoseconds: 50_000_000) // 50ms
        }
        throw RvaultError.decoding("rvault-server did not start listening within \(timeout)s")
    }

    init() throws {
        tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let dbPath = tempDir.appendingPathComponent("server.db").path
        port = try Self.findFreePort()
        url = "http://127.0.0.1:\(port)"

        let binPath = Self.serverBinaryPath()
        guard FileManager.default.isExecutableFile(atPath: binPath) else {
            throw RvaultError.decoding(
                "rvault-server binary not found at \(binPath) — run `cargo build -p rvault-server` " +
                "at the repository root first, or set RVAULT_SERVER_BIN")
        }
        process.executableURL = URL(fileURLWithPath: binPath)
        process.arguments = ["--bind", "127.0.0.1:\(port)", "--db-path", dbPath]
        // No secret is ever logged by rvault-server (see its module docs),
        // but silence routine startup logging noise from the test output.
        process.environment = ["RUST_LOG": "error"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }

    func stop() {
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
        try? FileManager.default.removeItem(at: tempDir)
    }
}

/// Full A↔B pairing + sync round trip against a real `rvault-server`,
/// modeled on `rvault-cli`'s own `pair_two_devices_end_to_end_and_
/// bidirectional_multi_device_sync` integration test, but exercised through
/// RvaultKit's Swift FFI surface (Task 3) rather than CLI subprocesses.
///
/// Runs unconditionally (spawning the real binary + a loopback socket proved
/// reliable in this environment); `RVAULT_H_E2E` is honored as a soft
/// override (`RVAULT_H_E2E=0` skips) in case a CI environment cannot spawn
/// child processes or bind loopback sockets, but the pairing SAS-agreement
/// and consume-once lifetime assertions (`testJoinDroppedWithoutFinish...`,
/// `testFailedFinishDoesNotDoubleFree`, and the SAS check inside the full
/// round trip) are what actually exercise the ASan double-free gate, so they
/// are not skipped by default.
final class SyncPairingRoundTripTests: XCTestCase {
    var server: TestServer!

    override func setUpWithError() throws {
        if ProcessInfo.processInfo.environment["RVAULT_H_E2E"] == "0" {
            throw XCTSkip("RVAULT_H_E2E=0: skipping server-backed pairing/sync tests")
        }
        server = try TestServer()
    }

    override func tearDown() {
        server?.stop()
        server = nil
    }

    private func tempVaultPath() throws -> URL {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString).appendingPathComponent("v.db")
        try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        return path
    }

    /// Steps 2–10 of the Task 3 brief: A syncs first, invites B, the two
    /// sides agree on a SAS, A approves, B finishes (creating its vault),
    /// bidirectional sync round-trips a record, `deviceList` agrees on both
    /// sides, and revoking B on A drops it from A's verified set.
    func testPairingAndBidirectionalSyncRoundTrip() async throws {
        try await TestServer.waitUntilAcceptingConnections(port: server.port)

        let pw = Array("pairing round trip pw".utf8)
        let a = try await Vault.create(path: tempVaultPath(), masterPassword: pw)
        _ = try await a.addLogin(NewLogin(title: "GitHub", username: "jez", password: "hunter2", url: nil, notes: nil, totp: nil))
        let firstSync = try await a.sync(serverURL: server.url)
        XCTAssertEqual(firstSync.pushed, 1)

        let invite = try await a.pairInvite()
        let join = try PairJoin.join(code1: invite.code1)

        // The security-critical assertion: A's and B's independently
        // computed SAS must agree for a genuine, untampered pairing.
        let sasFromA = try await invite.sas(code2: join.code2)
        XCTAssertEqual(sasFromA, join.sas, "A and B must display the identical SAS")
        // Re-derivation (as a separate `pair finish` invocation would need
        // to do) must be stable too.
        let recomputed = try await join.recomputeSAS()
        XCTAssertEqual(recomputed, join.sas)

        try await invite.approve(code2: join.code2)

        let (b, _) = try await join.finish(path: tempVaultPath(), masterPassword: pw)

        let bootstrapSync = try await b.sync(serverURL: server.url)
        XCTAssertGreaterThanOrEqual(bootstrapSync.pulled, 0)
        let listB = try await b.list()
        XCTAssertTrue(listB.contains { $0.title == "GitHub" }, "B must see A's pre-existing item after pairing + sync")

        let bPub = try await b.deviceSelf()
        let devicesA = try await a.deviceList()
        XCTAssertEqual(devicesA.count, 2, "A must see exactly itself + B")
        XCTAssertTrue(devicesA.contains { $0.pubkey_hex == bPub })

        // B -> A: a new item added on B, once synced, is pulled by A.
        _ = try await b.addLogin(NewLogin(title: "Email", username: "jez2", password: "b-secret", url: nil, notes: nil, totp: nil))
        let pushFromB = try await b.sync(serverURL: server.url)
        XCTAssertEqual(pushFromB.pushed, 1)
        let pullByA = try await a.sync(serverURL: server.url)
        XCTAssertEqual(pullByA.pulled, 1)
        let listA = try await a.list()
        XCTAssertTrue(listA.contains { $0.title == "Email" })

        try await a.deviceRevoke(pub: bPub, rotate: true, serverURL: server.url)
        let devicesAfterRevoke = try await a.deviceList()
        XCTAssertFalse(devicesAfterRevoke.contains { $0.pubkey_hex == bPub }, "revoked device must drop out of A's verified set")

        await a.close()
        await b.close()
    }

    /// ASan gate #1: a `PairJoin` that is dropped WITHOUT calling `finish`
    /// must free its join-state handle exactly once, via `deinit`.
    func testJoinDroppedWithoutFinishFreesExactlyOnce() async throws {
        try await TestServer.waitUntilAcceptingConnections(port: server.port)
        let pw = Array("drop without finish pw".utf8)
        let a = try await Vault.create(path: tempVaultPath(), masterPassword: pw)
        _ = try await a.sync(serverURL: server.url)
        let invite = try await a.pairInvite()
        do {
            let join = try PairJoin.join(code1: invite.code1)
            XCTAssertEqual(join.sas.count, 6)
            // `join` drops here at end of scope without ever calling
            // `finish` — deinit must free the join-state exactly once.
        }
        await a.close()
    }

    /// ASan gate #2: a FAILED `finish` (a return code other than -1/-2, i.e.
    /// AFTER the join-state has already been consumed per the C-ABI
    /// contract) must not double-free. An unwritable target path makes vault
    /// creation fail inside core — after argument validation, so the state
    /// is consumed — while `finish` itself still surfaces as a thrown error.
    func testFailedFinishConsumesStateWithoutDoubleFree() async throws {
        try await TestServer.waitUntilAcceptingConnections(port: server.port)
        let pw = Array("fail finish pw".utf8)
        let a = try await Vault.create(path: tempVaultPath(), masterPassword: pw)
        _ = try await a.sync(serverURL: server.url)
        let invite = try await a.pairInvite()
        let join = try PairJoin.join(code1: invite.code1)
        try await invite.approve(code2: join.code2)

        // A path under a directory that does not exist and cannot be
        // created (no parent) makes vault creation fail with a core error
        // (RVAULT_ERR_STORAGE/IO — never -1 NULL_ARG or -2 UTF8, since every
        // argument here is well-formed), which per the consume-once
        // contract still consumes the join-state.
        let badPath = URL(fileURLWithPath: "/private/var/empty/rvault-h-e2e-\(UUID().uuidString)/v.db")
        do {
            _ = try await join.finish(path: badPath, masterPassword: pw)
            XCTFail("expected finish against an unwritable path to fail")
        } catch {
            // Expected. `join`'s deinit must now be a no-op (consumed == true) —
            // ASan is what actually proves no double-free occurs.
        }
        await a.close()
    }
}
