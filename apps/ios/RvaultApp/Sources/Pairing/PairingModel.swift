// SPDX-License-Identifier: AGPL-3.0-only
import Observation
import RvaultKit

/// Device-A ("already has a vault") side of the X3DH pairing ceremony:
/// request an invite (`code1`), take the other device's `code2`, compute the
/// Short Authentication String for OUT-OF-BAND comparison, then approve only
/// after a SEPARATE, explicit user action confirms the SAS matches on both
/// screens. Device-B's "join" side lives in `Onboarding/OnboardingView.swift`
/// (Task 4) — this type is device-A only. Mirrors the macOS `PairingModel`
/// exactly (same RvaultKit call patterns — the API is shared); only the
/// presenting view differs (a sheet here instead of a `Window`).
@Observable @MainActor
final class PairingModel {
    enum Step {
        case idle
        /// Invite issued; `code1` is what the user shows/reads to device B.
        case invited(PairInvite)
        /// `code2` submitted and the SAS computed. `sas` MUST be shown
        /// verbatim by the view — no truncation/reformatting that could
        /// make a mismatch look like a match. `approve` is only reachable
        /// from here via a distinct, explicit button — never automatic.
        case sasReady(PairInvite, code2: String, sas: String)
        case approved
    }

    private(set) var step: Step = .idle
    private(set) var errorMessage: String?
    private(set) var isWorking = false

    private let vault: Vault
    private let session: VaultSession

    /// RVAULT_ERR_SYNC (`rvault-ffi/src/error.rs`) — `pairInvite` refuses to
    /// run until this vault has synced with a server at least once.
    private static let syncRequiredCode: Int32 = -11

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
    }

    func startInvite() {
        session.touch()
        errorMessage = nil
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                let invite = try await vault.pairInvite()
                step = .invited(invite)
            } catch RvaultError.code(let code, _) where code == Self.syncRequiredCode {
                errorMessage = "This vault needs to sync at least once before pairing a new device. " +
                    "Set a server URL and tap \"Sync Now\" in Settings, then try again."
            } catch {
                errorMessage = "Couldn't start pairing (\(error))."
            }
        }
    }

    func computeSAS(invite: PairInvite, code2: String) {
        let trimmed = code2.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        session.touch()
        errorMessage = nil
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                let sas = try await invite.sas(code2: trimmed)
                step = .sasReady(invite, code2: trimmed, sas: sas)
            } catch {
                errorMessage = "Couldn't compute the comparison code (\(error))."
            }
        }
    }

    /// Explicit, separate user action taken only AFTER out-of-band SAS
    /// confirmation — never invoked automatically by `computeSAS`.
    func approve(invite: PairInvite, code2: String) {
        session.touch()
        errorMessage = nil
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                try await invite.approve(code2: code2)
                step = .approved
            } catch {
                errorMessage = "Couldn't approve pairing (\(error))."
            }
        }
    }

    func reset() {
        step = .idle
        errorMessage = nil
    }
}
