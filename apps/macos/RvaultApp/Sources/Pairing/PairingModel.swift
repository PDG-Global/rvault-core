// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Observation
import RvaultKit

/// Device A ("already has a vault") side of the R6 pairing ceremony (spec
/// §6): show code1 as a QR code, wait for the other device to join, show the
/// four words, and only after the person taps Match, approve until the other
/// device has confirmed too and the key is deposited. Don't match, closing
/// the sheet, or going to the background mid-ceremony cancels (burns) it.
/// Device B's side lives in `Onboarding/OnboardingView.swift`. Same model as
/// iOS; only the presenting view differs (a Window here, a sheet on iOS).
@Observable @MainActor
final class PairingModel {
    enum Step {
        case idle
        /// Showing code1 as a QR code; polling for the other device's join.
        case showingCode(PairInvite)
        /// The other device joined: compare these words on both screens.
        case compare(PairInvite, PairingWords)
        /// Match tapped here; waiting for the other device's Match.
        case waitingForOther(PairInvite, PairingWords)
        case approved
    }

    private(set) var step: Step = .idle
    private(set) var errorMessage: String?
    private(set) var isWorking = false

    private let vault: Vault
    private let session: VaultSession
    private var pollTask: Task<Void, Never>?

    /// RVAULT_ERR_SYNC: `pairInvite` refuses until this vault has synced once.
    private static let syncRequiredCode: Int32 = -11

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
    }

    /// True while a ceremony is in progress (not idle, not finished).
    var isMidCeremony: Bool {
        switch step {
        case .showingCode, .compare, .waitingForOther: return true
        case .idle, .approved: return false
        }
    }

    func startInvite() {
        session.touch()
        errorMessage = nil
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                let invite = try await vault.pairInvite()
                step = .showingCode(invite)
                pollForJoin(invite)
            } catch RvaultError.code(let code, _) where code == Self.syncRequiredCode {
                errorMessage = "This vault needs to sync at least once before pairing a new device. " +
                    "Set a server URL and tap \"Sync Now\" in Settings, then try again."
            } catch let e as RvaultError where e.isPairingRefused {
                errorMessage = PairingCopy.refused(e)
            } catch {
                errorMessage = "Couldn't start pairing. Check your connection and try again."
            }
        }
    }

    /// Polls once a second until the other device joins.
    private func pollForJoin(_ invite: PairInvite) {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    if let words = try await invite.pollJoin() {
                        self?.step = .compare(invite, words)
                        return
                    }
                } catch {
                    self?.fail(error)
                    return
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    /// The person compared the words on both screens and tapped Match.
    func match() {
        guard case let .compare(invite, words) = step else { return }
        session.touch()
        step = .waitingForOther(invite, words)
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    if try await invite.approve() {
                        self?.step = .approved
                        return
                    }
                } catch {
                    self?.fail(error)
                    return
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    /// Don't match, the sheet closing, or the app leaving the foreground
    /// mid-ceremony: stop polling and burn the ceremony so it can't be
    /// guessed again. A no-op once pairing is complete.
    func cancel(message: String? = nil) {
        pollTask?.cancel()
        pollTask = nil
        switch step {
        case .showingCode(let invite), .compare(let invite, _), .waitingForOther(let invite, _):
            Task { await invite.cancel() }
            step = .idle
            errorMessage = message
        case .idle, .approved:
            break
        }
    }

    func reset() {
        cancel()
        step = .idle
        errorMessage = nil
    }

    private func fail(_ error: Error) {
        pollTask = nil
        if case .showingCode(let invite) = step { Task { await invite.cancel() } }
        if case .compare(let invite, _) = step { Task { await invite.cancel() } }
        if case .waitingForOther(let invite, _) = step { Task { await invite.cancel() } }
        step = .idle
        if let e = error as? RvaultError, e.isPairingRefused {
            errorMessage = PairingCopy.refused(e)
        } else if let e = error as? RvaultError, e.isVaultChanged {
            _ = session.handleVaultChanged(e)
        } else {
            errorMessage = "Pairing stopped because the connection failed. Start again on both devices."
        }
    }
}
