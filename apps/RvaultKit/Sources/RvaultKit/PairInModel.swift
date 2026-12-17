// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Observation

/// Device B's side of the R6 ceremony, shared by the iOS and macOS
/// onboarding screens: join with device A's code, compare the words, tap
/// Match, then the screen collects a master password and calls
/// `VaultSession.finishPairing`. Every mid-ceremony exit cancels (burns):
/// while waiting for A, at the comparison, and after Match while waiting
/// for A's deposit (Thomas, 27 Nov).
@Observable @MainActor
public final class PairInModel {
    public enum Step {
        case enterCode
        /// `PairJoin.join` is running: it waits for A's reveal.
        case joining
        case compare(PairJoin)
        /// Match tapped; the screen asks for a master password and finishes.
        case matched(PairJoin)
        /// `finish` succeeded; nothing left to cancel.
        case done
    }

    public private(set) var step: Step = .enterCode
    public private(set) var errorMessage: String?
    public private(set) var isWorking = false

    /// Bumped on every cancel, so a `join` that returns after the person
    /// cancelled is recognised and burned instead of shown.
    private var attempt = 0
    private var joinTask: Task<Void, Never>?

    public init() {}

    public var isMidCeremony: Bool {
        switch step {
        case .joining, .compare, .matched: return true
        case .enterCode, .done: return false
        }
    }

    public func join(code: String) {
        let code1 = code.filter { !$0.isWhitespace }
        guard !code1.isEmpty, !isMidCeremony else { return }
        errorMessage = nil
        attempt += 1
        let mine = attempt
        step = .joining
        joinTask = Task { [weak self] in
            do {
                let join = try await PairJoin.join(code1: code1)
                guard let self, self.attempt == mine, !Task.isCancelled else {
                    // Cancelled while A was still catching up: burn it.
                    await join.cancel()
                    return
                }
                self.step = .compare(join)
            } catch {
                guard let self, self.attempt == mine else { return }
                self.step = .enterCode
                if let e = error as? RvaultError, e.isPairingRefused {
                    self.errorMessage = PairingCopy.refused(e)
                } else if let e = error as? RvaultError, e.isPairingWaiting {
                    // join's TTL cap: A never revealed within the window.
                    self.errorMessage = PairingCopy.expired
                } else {
                    self.errorMessage = "That pairing code didn't work. Check it and try again."
                }
            }
        }
    }

    /// The person compared the words and tapped Match.
    public func confirmMatch() {
        guard case let .compare(join) = step else { return }
        errorMessage = nil
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                try await join.confirmMatch()
                step = .matched(join)
            } catch {
                await join.cancel()
                step = .enterCode
                if let e = error as? RvaultError, e.isPairingRefused {
                    errorMessage = PairingCopy.refused(e)
                } else {
                    errorMessage = "Pairing stopped because the connection failed. Start again on both devices."
                }
            }
        }
    }

    /// Don't Match, Cancel, leaving the screen, or going to the background
    /// mid-ceremony. Safe in any step; a no-op once done.
    public func cancel(message: String? = nil) {
        switch step {
        case .joining:
            attempt += 1
            joinTask?.cancel()
        case .compare(let join), .matched(let join):
            Task { await join.cancel() }
        case .enterCode, .done:
            return
        }
        joinTask = nil
        step = .enterCode
        errorMessage = message
    }

    /// The password step's `finish` succeeded.
    public func finished() { step = .done }

    /// The password step's `finish` failed: the join state is consumed, so
    /// both devices start again.
    public func finishFailed(_ message: String) {
        step = .enterCode
        errorMessage = message
    }

    public func clearError() { errorMessage = nil }
}
