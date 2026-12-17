// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Observation

/// Time sources for the backoff, injectable so tests can move the wall clock
/// without moving the monotonic one (and vice versa).
public protocol BackoffClock: Sendable {
    /// Wall-clock time; the user can change it.
    var wall: Date { get }
    /// Seconds on a monotonic clock that keeps counting through sleep and
    /// can't be set by the user. Resets at reboot.
    var monotonic: TimeInterval { get }
}

public struct SystemBackoffClock: BackoffClock {
    public init() {}
    public var wall: Date { Date() }
    public var monotonic: TimeInterval {
        // CLOCK_MONOTONIC on Darwin includes time asleep (unlike
        // `ProcessInfo.systemUptime`) and ignores wall-clock changes.
        TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
    }
}

/// Where the counter lives. Production: a Keychain item in the access group
/// shared by the app and both extensions, so there is ONE counter.
public protocol BackoffStateStoring: Sendable {
    /// `.vanished` means "was written before but is gone now"; `.unreadable`
    /// is a read error that may be transient.
    func read() -> KeychainStore.PlainRead
    func write(_ data: Data) throws
}

/// Keychain-backed store. A marker in the shared App Group defaults records
/// that a counter has existed, so a deleted item reads as `.vanished`
/// (penalised) rather than `.absent` (fresh install).
public struct KeychainBackoffStore: BackoffStateStoring {
    private static let existedKey = "rvault.unlockBackoff.existed"
    private let keychain: KeychainStore
    nonisolated(unsafe) private let defaults: UserDefaults

    public init(keychain: KeychainStore = .rvaultBackoffState,
                defaults: UserDefaults = UserDefaults(suiteName: VaultLocation.rvaultAppGroup) ?? .standard) {
        self.keychain = keychain
        self.defaults = defaults
    }

    public func read() -> KeychainStore.PlainRead {
        let r = keychain.readPlain()
        if r == .absent, defaults.bool(forKey: Self.existedKey) { return .vanished }
        return r
    }

    public func write(_ data: Data) throws {
        try keychain.writePlain(data)
        defaults.set(true, forKey: Self.existedKey)
    }
}

/// Shared unlock backoff for the app, the macOS popover and both AutoFill
/// extensions. Failures 1-3 are free; after that the wait grows
/// 5s, 15s, 30s, 1min, then 5min for every further failure. Success resets.
/// Nothing is ever wiped. Only the master-password path is gated:
/// Touch ID/Face ID stays available during a wait.
///
/// Tamper resistance: each failure stores the wall-clock deadline AND the
/// monotonic time it was set. Within one boot the monotonic clock decides,
/// so changing the wall clock (either way) can't skip or stretch the wait.
/// After a reboot (monotonic clock went backwards) only the stored wall
/// deadline is available, capped at the original delay; setting the clock
/// forward AND rebooting inside a wait is the residual gap. If the stored counter
/// is unreadable or vanished after having existed, we start at the first
/// delay step rather than resetting. A vanished (or corrupt) counter has
/// nothing left to lose, so the penalty is persisted. A merely unreadable one
/// might still hold a higher count, so the penalty (and any further failures)
/// live in memory only and are never written over it; once the store reads
/// again, its stored count wins.
public struct UnlockBackoff: Sendable {
    public static let freeAttempts = 3
    public static let schedule: [TimeInterval] = [5, 15, 30, 60, 300]

    /// Delay imposed after the `failures`-th consecutive failure.
    public static func delay(afterFailures failures: Int) -> TimeInterval {
        guard failures > freeAttempts else { return 0 }
        let step = failures - freeAttempts - 1
        return schedule[min(step, schedule.count - 1)]
    }

    /// "0:30", "1:00", "5:00" — minutes:seconds, rounded up.
    public static func format(_ seconds: TimeInterval) -> String {
        let s = max(0, Int(seconds.rounded(.up)))
        return "\(s / 60):" + String(format: "%02d", s % 60)
    }

    struct Record: Codable, Equatable {
        var failures: Int
        var delay: TimeInterval
        var wallDeadline: TimeInterval   // seconds since 1970
        var monotonicSet: TimeInterval
    }

    /// In-process stand-in for a counter that can't be read right now.
    private final class Memory: @unchecked Sendable {
        let lock = NSLock()
        var record: Record?
    }

    private let store: BackoffStateStoring
    private let clock: BackoffClock
    private let memory = Memory()

    public init(store: BackoffStateStoring = KeychainBackoffStore(), clock: BackoffClock = SystemBackoffClock()) {
        self.store = store
        self.clock = clock
    }

    /// The one production instance's configuration.
    public static let shared = UnlockBackoff()

    /// Seconds until a password attempt is allowed; 0 if allowed now.
    public func remaining() -> TimeInterval {
        remaining(for: load().0)
    }

    /// Thrown by `gated` while a delay is running; no password was checked.
    public struct Waiting: Error, Equatable { public init() {} }

    /// Runs one master-password check (`op`) against the shared counter:
    /// refused outright during a delay, a wrong password records a failure,
    /// a correct one resets. Every place that verifies the master password
    /// (unlock, export re-verify, change password, turning biometrics on)
    /// goes through this, since each is a guessing oracle on an unlocked
    /// device.
    @MainActor
    public func gated<T>(_ op: () async throws -> T) async throws -> T {
        guard remaining() <= 0 else { throw Waiting() }
        do {
            let result = try await op()
            recordSuccess()
            return result
        } catch let e as RvaultError where e.isBadPassword {
            recordFailure()
            throw e
        }
    }

    /// Records a wrong-password attempt and returns the wait it imposes (0
    /// for the first three).
    @discardableResult
    public func recordFailure() -> TimeInterval {
        var (rec, source) = load()
        rec.failures += 1
        let delay = Self.delay(afterFailures: rec.failures)
        rec.delay = delay
        rec.wallDeadline = clock.wall.timeIntervalSince1970 + delay
        rec.monotonicSet = clock.monotonic
        if source == .memory {
            memory.lock.withLock { memory.record = rec }   // never overwrite an unreadable counter
        } else {
            save(rec)
        }
        return delay
    }

    /// A successful unlock clears the counter (kept as a zero record so a
    /// later disappearance is still detectable).
    public func recordSuccess() {
        // A correct password legitimately clears whatever was (or wasn't) readable.
        memory.lock.withLock { memory.record = nil }
        save(Record(failures: 0, delay: 0, wallDeadline: 0, monotonicSet: 0))
    }

    private func remaining(for rec: Record) -> TimeInterval {
        guard rec.delay > 0 else { return 0 }
        let elapsed = clock.monotonic - rec.monotonicSet
        let left: TimeInterval
        if elapsed >= 0 {
            // Same boot: the monotonic clock is authoritative, so neither
            // moving the wall clock forward (skip) nor back (extend) matters.
            left = rec.delay - elapsed
        } else {
            // Rebooted (monotonic clock restarted): only the wall clock is left.
            left = rec.wallDeadline - clock.wall.timeIntervalSince1970
        }
        return max(0, min(left, rec.delay))
    }

    private enum Source { case store, memory }

    private func load() -> (Record, Source) {
        var result = store.read()
        if result == .unreadable { result = store.read() }   // one retry for a transient error
        switch result {
        case .absent:
            return (Record(failures: 0, delay: 0, wallDeadline: 0, monotonicSet: 0), .store)
        case .value(let data):
            if let rec = decode(data) {
                memory.lock.withLock { memory.record = nil }
                return (rec, .store)
            }
            return (penalised(), .store)
        case .vanished:
            return (penalised(), .store)
        case .unreadable:
            return (memoryPenalty(), .memory)
        }
    }

    private func memoryPenalty() -> Record {
        memory.lock.withLock {
            if let rec = memory.record { return rec }
            let rec = penaltyRecord()
            memory.record = rec
            return rec
        }
    }

    private func decode(_ data: Data) -> Record? {
        guard let rec = try? JSONDecoder().decode(Record.self, from: data), rec.failures >= 0 else { return nil }
        return rec
    }

    private func penaltyRecord() -> Record {
        let failures = Self.freeAttempts
        let delay = Self.delay(afterFailures: failures + 1)
        return Record(
            failures: failures,
            delay: delay,
            wallDeadline: clock.wall.timeIntervalSince1970 + delay,
            monotonicSet: clock.monotonic
        )
    }

    /// Start at the first delay step (as if the third failure had just
    /// happened) and persist it so it counts down and keeps escalating.
    private func penalised() -> Record {
        let rec = penaltyRecord()
        // If the penalty can't be persisted it would restart on every read
        // and lock the person out for good, so fail open in that one case.
        guard save(rec) else { return Record(failures: rec.failures, delay: 0, wallDeadline: 0, monotonicSet: 0) }
        return rec
    }

    @discardableResult
    private func save(_ rec: Record) -> Bool {
        guard let data = try? JSONEncoder().encode(rec) else { return false }
        do { try store.write(data); return true } catch { return false }
    }
}

/// Drives the "Too many attempts. Try again in 0:30." text for one unlock
/// screen. Poll-based so a wait imposed by another process (the extension)
/// shows up too.
@Observable @MainActor
public final class BackoffTimer {
    public private(set) var remaining: TimeInterval = 0
    private let backoff: UnlockBackoff
    private var task: Task<Void, Never>?

    public init(backoff: UnlockBackoff = .shared) {
        self.backoff = backoff
        remaining = backoff.remaining()
    }

    public var isWaiting: Bool { remaining > 0 }
    public var message: String? { isWaiting ? UnlockCopy.tooManyAttempts(remaining: remaining) : nil }

    /// Starts (or restarts) the countdown loop; stops itself at zero.
    public func start() {
        task?.cancel()
        refresh()
        guard isWaiting else { return }
        task = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(500))
                guard let self else { return }
                self.refresh()
                if !self.isWaiting { return }
            }
        }
    }

    public func stop() { task?.cancel(); task = nil }

    public func refresh() { remaining = backoff.remaining() }
}
