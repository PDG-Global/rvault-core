// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import LocalAuthentication
import RvaultKit

/// Shown when `VaultSession.state == .locked`: an existing vault on disk
/// that needs the master password (via Face ID/Touch ID or manually) to
/// reopen. Mirrors the macOS `UnlockView`'s call patterns exactly (RvaultKit
/// is shared); only the layout is iOS-native (full-screen VStack instead of
/// a fixed-size popover) and the biometry label/icon adapt to whichever
/// kind (`LAContext.biometryType`) the device actually has.
struct UnlockView: View {
    var session: VaultSession

    @State private var password: String = ""
    @State private var errorMessage: String?
    @State private var isUnlocking = false
    @State private var biometryAvailable = false
    @State private var backoff = BackoffTimer()
    @State private var biometryLabel = "Face ID"
    @State private var biometryIcon = "faceid"

    var body: some View {
        VStack(spacing: 20) {
            Spacer()

            Image(systemName: "lock.fill")
                .font(.system(size: 44))
                .foregroundStyle(.secondary)
            Text("rvault is locked")
                .font(.title2.bold())

            if biometryAvailable {
                Button {
                    unlockWithBiometrics()
                } label: {
                    Label("Unlock with \(biometryLabel)", systemImage: biometryIcon)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(isUnlocking)

                Text("or enter your master password")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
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

            Button("Unlock") { unlockWithPassword() }
                .buttonStyle(.bordered)
                .frame(maxWidth: .infinity)
                .disabled(isUnlocking || backoff.isWaiting || password.isEmpty)

            Spacer()
        }
        .padding(.horizontal, 32)
        .onAppear {
            checkBiometryAvailability()
            backoff.start()
        }
        .onDisappear { backoff.stop() }
    }

    private func checkBiometryAvailability() {
        let ctx = LAContext()
        var error: NSError?
        let canEvaluate = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        biometryAvailable = session.biometricEnabled && canEvaluate
        switch ctx.biometryType {
        case .faceID: biometryLabel = "Face ID"; biometryIcon = "faceid"
        case .touchID: biometryLabel = "Touch ID"; biometryIcon = "touchid"
        default: break
        }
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
                errorMessage = "Face ID unlock failed."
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
