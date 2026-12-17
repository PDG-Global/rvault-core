// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

final class FakeClock: BackoffClock, @unchecked Sendable {
    private let lock = NSLock()
    private var _wall: TimeInterval
    private var _mono: TimeInterval
    init(wall: TimeInterval = 1_800_000_000, mono: TimeInterval = 10_000) { _wall = wall; _mono = mono }
    var wall: Date { lock.withLock { Date(timeIntervalSince1970: _wall) } }
    var monotonic: TimeInterval { lock.withLock { _mono } }
    /// Real time passing: both clocks advance.
    func advance(_ s: TimeInterval) { lock.withLock { _wall += s; _mono += s } }
    /// The user changing the wall clock only.
    func setWall(by s: TimeInterval) { lock.withLock { _wall += s } }
    /// Reboot: monotonic restarts near zero.
    func reboot(mono: TimeInterval = 5) { lock.withLock { _mono = mono } }
}

final class MemoryBackoffStore: BackoffStateStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?
    private var everWritten = false
    var failWrites = false
    /// The next N reads fail transiently even though data exists.
    var transientUnreadableReads = 0
    func read() -> KeychainStore.PlainRead {
        lock.withLock {
            if transientUnreadableReads > 0 { transientUnreadableReads -= 1; return .unreadable }
            if let data { return .value(data) }
            return everWritten ? .vanished : .absent
        }
    }
    func write(_ d: Data) throws {
        try lock.withLock {
            if failWrites { throw KeychainStore.KeychainError.osStatus(-1) }
            data = d; everWritten = true
        }
    }
    func vanish() { lock.withLock { data = nil } }
    func corrupt() { lock.withLock { data = Data("garbage".utf8) } }
}

final class UnlockBackoffTests: XCTestCase {
    func makeBackoff() -> (UnlockBackoff, FakeClock, MemoryBackoffStore) {
        let clock = FakeClock(), store = MemoryBackoffStore()
        return (UnlockBackoff(store: store, clock: clock), clock, store)
    }

    func testScheduleTable() {
        let expected: [Int: TimeInterval] = [1: 0, 2: 0, 3: 0, 4: 5, 5: 15, 6: 30, 7: 60, 8: 300, 9: 300, 50: 300]
        for (failures, delay) in expected {
            XCTAssertEqual(UnlockBackoff.delay(afterFailures: failures), delay, "failure \(failures)")
        }
    }

    func testFirstThreeFailuresAreFreeThenDelaysEscalate() {
        let (b, clock, _) = makeBackoff()
        for _ in 1...3 {
            XCTAssertEqual(b.recordFailure(), 0)
            XCTAssertEqual(b.remaining(), 0)
        }
        for delay in [5.0, 15, 30, 60, 300, 300] {
            XCTAssertEqual(b.recordFailure(), delay)
            XCTAssertEqual(b.remaining(), delay, accuracy: 0.001)
            clock.advance(delay)
            XCTAssertEqual(b.remaining(), 0, accuracy: 0.001)
        }
    }

    func testCountdownAndSuccessReset() {
        let (b, clock, _) = makeBackoff()
        for _ in 1...4 { b.recordFailure() }
        clock.advance(2)
        XCTAssertEqual(b.remaining(), 3, accuracy: 0.001)
        b.recordSuccess()
        XCTAssertEqual(b.remaining(), 0)
        // Counter restarted: three free failures again.
        for _ in 1...3 { XCTAssertEqual(b.recordFailure(), 0) }
        XCTAssertEqual(b.recordFailure(), 5)
    }

    func testFormat() {
        XCTAssertEqual(UnlockBackoff.format(30), "0:30")
        XCTAssertEqual(UnlockBackoff.format(29.2), "0:30")
        XCTAssertEqual(UnlockBackoff.format(60), "1:00")
        XCTAssertEqual(UnlockBackoff.format(300), "5:00")
        XCTAssertEqual(UnlockBackoff.format(0), "0:00")
        XCTAssertEqual(UnlockCopy.tooManyAttempts(remaining: 30), "Too many attempts. Try again in 0:30.")
    }

    // MARK: - Missing / unreadable counter

    func testFreshInstallHasNoDelay() {
        let (b, _, _) = makeBackoff()
        XCTAssertEqual(b.remaining(), 0)
    }

    func testCounterVanishingAfterExistingStartsAtFirstStepNotReset() {
        let (b, clock, store) = makeBackoff()
        b.recordSuccess()      // a counter now exists
        store.vanish()
        XCTAssertEqual(b.remaining(), 5, accuracy: 0.001)
        clock.advance(5)
        XCTAssertEqual(b.remaining(), 0, accuracy: 0.001)
        // ...and it keeps escalating from there, not from zero.
        XCTAssertEqual(b.recordFailure(), 5)
        clock.advance(5)
        XCTAssertEqual(b.recordFailure(), 15)
    }

    func testCorruptCounterStartsAtFirstStep() {
        let (b, _, store) = makeBackoff()
        b.recordSuccess()
        store.corrupt()
        XCTAssertEqual(b.remaining(), 5, accuracy: 0.001)
    }

    func testUnwritableStoreDoesNotLockOutForever() {
        let (b, clock, store) = makeBackoff()
        b.recordSuccess()
        store.vanish()
        store.failWrites = true
        XCTAssertEqual(b.remaining(), 0)
        clock.advance(1)
        XCTAssertEqual(b.remaining(), 0)
    }

    func testTransientUnreadableDoesNotLowerAnExistingHigherCount() {
        let (b, clock, store) = makeBackoff()
        for _ in 1...8 { b.recordFailure() }      // failures = 8 -> 300s
        clock.advance(300)
        store.transientUnreadableReads = 1         // one flaky read, then readable again
        XCTAssertEqual(b.recordFailure(), 300)     // 9th failure, not a restart at the 5s step
        clock.advance(300)
        XCTAssertEqual(b.recordFailure(), 300)
    }

    func testUnreadableThenReadableWithEightFailuresStaysAtLeastEight() {
        let (b, clock, store) = makeBackoff()
        for _ in 1...8 { b.recordFailure() }
        clock.advance(300)
        store.transientUnreadableReads = 2         // both reads in one load fail
        // Penalised at the first step in memory only; nothing is written.
        XCTAssertEqual(b.recordFailure(), 5)
        XCTAssertEqual(b.remaining(), 0)           // store readable again: stored record (8) wins
        XCTAssertEqual(b.recordFailure(), 300)     // 9th, i.e. >= 8 survived
    }

    func testUnreadableWindowStillEnforcesAndCountsDown() {
        let (b, clock, store) = makeBackoff()
        b.recordSuccess()
        store.transientUnreadableReads = 100
        XCTAssertEqual(b.remaining(), 5, accuracy: 0.001)
        clock.advance(5)
        XCTAssertEqual(b.remaining(), 0, accuracy: 0.001)   // not a perpetual lockout
    }

    // MARK: - gated checks

    func testGatedRecordsFailureResetsOnSuccessAndRefusesDuringDelay() async throws {
        let (b, clock, _) = makeBackoff()
        let bad = RvaultError.code(RvaultCode.badPassword, message: "bad")
        for _ in 1...4 {
            do { try await b.gated { throw bad }; XCTFail() } catch let e as RvaultError { XCTAssertTrue(e.isBadPassword) }
        }
        XCTAssertEqual(b.remaining(), 5, accuracy: 0.001)
        var ran = false
        do { try await b.gated { ran = true }; XCTFail() } catch is UnlockBackoff.Waiting {}
        XCTAssertFalse(ran)
        clock.advance(5)
        try await b.gated { ran = true }
        XCTAssertTrue(ran)
        // success reset the counter: free attempts again
        for _ in 1...3 { XCTAssertEqual(b.recordFailure(), 0) }
    }

    func testNonPasswordErrorsDoNotCount() async {
        let (b, _, _) = makeBackoff()
        for _ in 1...6 {
            do { try await b.gated { throw RvaultError.code(RvaultCode.storage, message: "disk") } } catch {}
        }
        XCTAssertEqual(b.remaining(), 0)
    }

    // MARK: - Clock tampering

    func testMovingWallClockForwardDoesNotSkipDelay() {
        let (b, clock, _) = makeBackoff()
        for _ in 1...5 { b.recordFailure() }          // 15s wait
        clock.setWall(by: 3600)
        XCTAssertEqual(b.remaining(), 15, accuracy: 0.001)
        clock.advance(10)                              // real time, wall already ahead
        XCTAssertEqual(b.remaining(), 5, accuracy: 0.001)
    }

    func testMovingWallClockBackwardCannotExtendBeyondTheDelay() {
        let (b, clock, _) = makeBackoff()
        for _ in 1...4 { b.recordFailure() }          // 5s wait
        clock.setWall(by: -86_400)
        XCTAssertLessThanOrEqual(b.remaining(), 5)
        clock.advance(5)
        XCTAssertEqual(b.remaining(), 0, accuracy: 0.001)
    }

    func testAfterRebootOnlyWallClockApplies() {
        let (b, clock, _) = makeBackoff()
        for _ in 1...5 { b.recordFailure() }          // 15s wait
        clock.advance(4)
        clock.reboot()
        XCTAssertEqual(b.remaining(), 11, accuracy: 0.001)
    }
}
