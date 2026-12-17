// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import Observation

/// State and rules for the Export Vault flow (R9 UX spec §2), shared by the
/// macOS sheet and the iOS screens. Platform code owns only the save-location
/// step (NSSavePanel / document picker) and calls `export(to:force:)`.
@Observable @MainActor
public final class ExportModel {
    public enum Step: Equatable {
        case explain
        case verify
        case passphrase
        case location
        case done(ExportSummary)
    }

    public private(set) var step: Step = .explain
    public var currentPassword = ""
    public var passphrase = ""
    public var confirm = ""
    public private(set) var verifyError: String?
    public private(set) var exportError: String?
    /// True while the call runs; `showSpinner` only turns on after 0.5 s.
    public private(set) var isWorking = false
    public private(set) var showSpinner = false

    private let vaultPath: URL
    /// The verified master password, held (as bytes) only until the export
    /// call returns or the flow closes, since the core re-verifies it.
    private var verified: [UInt8]?
    private let onVaultChanged: @MainActor () -> Void
    private let limiter: UnlockBackoff
    /// Countdown for the shared password-attempt backoff (verify step).
    public let backoff: BackoffTimer

    public init(vaultPath: URL, backoff: UnlockBackoff = .shared, onVaultChanged: @escaping @MainActor () -> Void) {
        self.vaultPath = vaultPath
        self.limiter = backoff
        self.backoff = BackoffTimer(backoff: backoff)
        self.onVaultChanged = onVaultChanged
    }

    public func goToVerify() { step = .verify }

    /// Step 2: the master password is required even when unlocked; biometrics
    /// are deliberately not offered.
    public func verify() async {
        guard !currentPassword.isEmpty, !isWorking, !backoff.isWaiting else { return }
        isWorking = true
        verifyError = nil
        var pw = Array(currentPassword.utf8)
        defer { isWorking = false }
        do {
            try await limiter.gated { try await Vault.verifyPassword(path: vaultPath, masterPassword: pw) }
            verified?.zeroizeInPlace()
            verified = pw
            currentPassword = ""
            step = .passphrase
        } catch let e as RvaultError where e.isBadPassword {
            pw.zeroize()
            currentPassword = ""
            verifyError = UnlockCopy.wrongPassword
            backoff.start()
        } catch is UnlockBackoff.Waiting {
            pw.zeroize()
            currentPassword = ""
            backoff.start()
        } catch {
            pw.zeroize()
            currentPassword = ""
            verifyError = "Couldn't check the password. Try again."
        }
    }

    // Step 3.
    public var strength: PasswordPolicy.Strength { PasswordPolicy.strength(ofPassphrase: passphrase) }

    public var passphraseError: String? {
        guard !passphrase.isEmpty else { return nil }
        if !PasswordPolicy.isLongEnough(passphrase) { return "Use at least 12 characters." }
        if let verified, Array(passphrase.utf8) == verified {
            return "Use a different passphrase from your master password."
        }
        return nil
    }
    public var confirmError: String? {
        (!confirm.isEmpty && confirm != passphrase) ? "The passphrases don't match." : nil
    }
    public var canContinueFromPassphrase: Bool {
        !passphrase.isEmpty && passphrase == confirm && passphraseError == nil
    }

    public func continueToLocation() {
        guard canContinueFromPassphrase else { return }
        step = .location
    }

    /// Set by `export(... advance: false)`; shown by `finish()`.
    public private(set) var summary: ExportSummary?

    /// Step 4: writes the file. The passphrase and password are zeroed and
    /// cleared as soon as the call returns. Returns true on success. With
    /// `advance: false` (iOS: the file is only a temp copy until the document
    /// picker confirms) the done screen waits for `finish()`.
    @discardableResult
    public func export(vault: Vault, to url: URL, force: Bool, advance: Bool = true) async -> Bool {
        guard let password = verified, !isWorking else { return false }
        isWorking = true
        exportError = nil
        var kdbx = Array(passphrase.utf8)
        defer { kdbx.zeroize(); isWorking = false; showSpinner = false }
        let spinner = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(500))
            guard !Task.isCancelled else { return }
            self?.showSpinner = self?.isWorking ?? false
        }
        defer { spinner.cancel() }
        do {
            let summary = try await vault.exportKDBX(currentPassword: password, to: url, exportPassphrase: kdbx, force: force)
            wipeSecrets()
            self.summary = summary
            if advance { step = .done(summary) }
            return true
        } catch let e as RvaultError where e.isVaultChanged {
            wipeSecrets()
            onVaultChanged()
        } catch {
            // Detail is deliberately not surfaced: paths and item content
            // must not reach the UI or the log.
            exportError = "Couldn't export the vault. Nothing was saved."
        }
        return false
    }

    public func finish() {
        if let summary { step = .done(summary) }
    }

    /// Clears every secret the flow holds. Call whenever the flow closes.
    public func wipeSecrets() {
        verified?.zeroizeInPlace()
        verified = nil
        currentPassword = ""; passphrase = ""; confirm = ""
    }
}

private extension Array where Element == UInt8 {
    mutating func zeroizeInPlace() { for i in indices { self[i] = 0 } }
}
