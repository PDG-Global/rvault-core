// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Observation

/// State and rules for the Change Master Password form (R9 UX spec §3),
/// shared by the macOS sheet and the iOS screen. The views only bind fields
/// and show what this publishes.
@Observable @MainActor
public final class ChangePasswordModel {
    public enum Phase: Equatable {
        case form
        case working
        /// `biometricTurnedOff` means the Keychain write failed and the
        /// person must be told to turn biometrics back on in Settings.
        case done(biometricTurnedOff: Bool)
    }

    public var current = ""
    public var newPassword = ""
    public var confirm = ""
    public private(set) var phase: Phase = .form
    public private(set) var currentError: String?
    public private(set) var coreError: String?

    /// Countdown for the shared password-attempt backoff; the view disables
    /// the fields and shows `backoff.message` while it's waiting.
    public let backoff: BackoffTimer

    private let biometrics: BiometricManager
    private let limiter: UnlockBackoff
    private let onVaultChanged: @MainActor () -> Void

    public init(biometrics: BiometricManager = .shared, backoff: UnlockBackoff = .shared,
                onVaultChanged: @escaping @MainActor () -> Void) {
        self.biometrics = biometrics
        self.limiter = backoff
        self.backoff = BackoffTimer(backoff: backoff)
        self.onVaultChanged = onVaultChanged
    }

    // Live checks (inline, under the field).
    public var newError: String? {
        if coreError != nil { return coreError }
        guard !newPassword.isEmpty else { return nil }
        if !PasswordPolicy.isLongEnough(newPassword) { return "Use at least 12 characters." }
        if newPassword == current { return "Choose a password you haven't used here." }
        return nil
    }
    public var confirmError: String? {
        (!confirm.isEmpty && confirm != newPassword) ? "The passwords don't match." : nil
    }

    public var canSubmit: Bool {
        phase == .form && !backoff.isWaiting && !current.isEmpty && !newPassword.isEmpty && !confirm.isEmpty
            && newPassword == confirm && newError == nil
    }

    /// Verifies the current password and changes it in one action, then
    /// re-establishes biometric unlock if it was on. Fields are cleared as
    /// soon as the FFI call returns.
    public func submit(vault: Vault) async {
        guard canSubmit else { return }
        phase = .working
        currentError = nil
        coreError = nil
        var cur = Array(current.utf8)
        var new = Array(newPassword.utf8)
        defer { cur.zeroize(); new.zeroize() }
        do {
            let outcome = try await limiter.gated {
                try await biometrics.changePassword(vault: vault, currentPassword: cur, newPassword: new)
            }
            clearFields()
            phase = .done(biometricTurnedOff: outcome == .turnedOff)
        } catch is UnlockBackoff.Waiting {
            phase = .form
            backoff.start()
        } catch let e as RvaultError {
            phase = .form
            if e.isVaultChanged {
                clearFields()
                onVaultChanged()
            } else if e.isBadPassword {
                current = ""
                currentError = "That's not your current password."
                backoff.start()
            } else if let reason = e.weakPasswordReason {
                coreError = reason
            } else {
                coreError = "Couldn't change the password. Nothing was changed."
            }
        } catch {
            phase = .form
            coreError = "Couldn't change the password. Nothing was changed."
        }
    }

    public func clearFields() {
        current = ""; newPassword = ""; confirm = ""
    }
}
