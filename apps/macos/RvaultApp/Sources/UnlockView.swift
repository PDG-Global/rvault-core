// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import LocalAuthentication
import RvaultKit

/// Shown when `VaultSession.state == .locked`: an existing vault on disk
/// that needs the master password (via Touch ID or manually) to reopen.
struct UnlockView: View {
    var session: VaultSession

    @State private var password: String = ""
    @State private var errorMessage: String?
    @State private var isUnlocking = false
    @State private var biometryAvailable = false
    @State private var backoff = BackoffTimer()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("rvault is locked").font(.headline)

            if biometryAvailable {
                Button {
                    unlockWithBiometrics()
                } label: {
                    Label("Unlock with Touch ID", systemImage: "touchid")
                }
                .disabled(isUnlocking)

                Text("or enter your master password").font(.caption).foregroundStyle(.secondary)
            }

            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .onSubmit { unlockWithPassword() }
                .disabled(isUnlocking || backoff.isWaiting)

            if let notice = session.unlockNotice {
                Text(notice).font(.caption).foregroundStyle(.secondary)
            }

            if let waiting = backoff.message {
                Text(waiting)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .accessibilityLabel(waiting)
            } else if let errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("Unlock") { unlockWithPassword() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isUnlocking || backoff.isWaiting || password.isEmpty)
            }
        }
        .padding()
        .frame(width: 280)
        .onAppear {
            checkBiometryAvailability()
            backoff.start()
        }
        .onDisappear { backoff.stop() }
    }

    private func checkBiometryAvailability() {
        let ctx = LAContext()
        var error: NSError?
        biometryAvailable = session.biometricEnabled
            && ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    private func unlockWithBiometrics() {
        errorMessage = nil
        isUnlocking = true
        Task {
            defer { isUnlocking = false }
            do {
                if try await session.unlockWithBiometrics() == false {
                    checkBiometryAvailability()
                    errorMessage = nil
                }
            } catch {
                if session.handleVaultChanged(error) { return }
                checkBiometryAvailability()
                // Never interpolate `error` here: LocalAuthentication/Keychain
                // errors can echo back context that shouldn't be surfaced,
                // and this is exactly the code path a secret could otherwise
                // leak through.
                errorMessage = "Touch ID unlock failed."
            }
        }
    }

    private func unlockWithPassword() {
        guard !password.isEmpty else { return }
        errorMessage = nil
        isUnlocking = true
        let entered = password
        password = ""
        Task {
            defer { isUnlocking = false }
            var pw = Array(entered.utf8)
            defer { pw.zeroize() }
            do {
                try await session.unlock(masterPassword: pw)
                password = ""
            } catch {
                if session.handleVaultChanged(error) { return }
                if let e = error as? RvaultError, e.isBadPassword {
                    errorMessage = UnlockCopy.wrongPassword
                } else if error is VaultSession.UnlockError {
                    errorMessage = nil
                } else {
                    errorMessage = "Couldn't unlock the vault."
                }
                backoff.start()
            }
        }
    }
}
