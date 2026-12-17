// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import LocalAuthentication
import RvaultKit

/// Shown when `VaultSession.state == .locked`: an existing vault on disk
/// that needs the master password (via Face ID/Touch ID or manually) to
/// reopen. Mirrors the macOS `UnlockView`'s call patterns exactly (RvaultKit
/// is shared); only the layout is iOS-native and the biometry label/icon
/// adapt to whichever kind (`LAContext.biometryType`) the device has.
///
/// Layout: the app mark and title in the upper third, then a full-width
/// password field, Unlock, and Unlock with Face ID when it's on. Face ID
/// is offered automatically once at launch and once each time the app
/// comes back to the foreground, but not right after the person taps Lock
/// (that would unlock again while they're looking at the phone). A failed
/// or cancelled attempt leaves the password field ready and never
/// re-prompts on its own; the unlock backoff still applies to the
/// password path.
struct UnlockView: View {
    var session: VaultSession

    @State private var password: String = ""
    @State private var errorMessage: String?
    @State private var isUnlocking = false
    @State private var biometryAvailable = false
    @State private var backoff = BackoffTimer()
    @State private var biometryLabel = "Face ID"
    @State private var biometryIcon = "faceid"
    @State private var wasBackgrounded = false
    @FocusState private var fieldFocused: Bool
    @Environment(\.scenePhase) private var scenePhase

    /// The launch prompt happens once per process, not per appearance.
    @MainActor private static var promptedAtLaunch = false

    var body: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 40)

            VStack(spacing: 14) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 34, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 76, height: 76)
                    .background(Color.accentColor.gradient, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .accessibilityHidden(true)
                Text("rvault is locked")
                    .font(.title2.bold())
                Text("Enter your master password to open your vault.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(.bottom, 32)

            VStack(alignment: .leading, spacing: 8) {
                SecureField("Master password", text: $password)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .focused($fieldFocused)
                    .onSubmit { unlockWithPassword() }
                    .disabled(isUnlocking || backoff.isWaiting)
                    .padding(.horizontal, 14)
                    .frame(minHeight: 50)
                    .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                Group {
                    if let waiting = backoff.message {
                        Text(waiting).foregroundStyle(.red)
                    } else if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    } else if let notice = session.unlockNotice {
                        Text(notice).foregroundStyle(.secondary)
                    }
                }
                .font(.footnote)
                .padding(.horizontal, 4)
            }

            VStack(spacing: 12) {
                Button { unlockWithPassword() } label: {
                    Text("Unlock").frame(maxWidth: .infinity, minHeight: 34)
                }
                .buttonStyle(.borderedProminent)
                .disabled(isUnlocking || backoff.isWaiting || password.isEmpty)

                if biometryAvailable {
                    Button { unlockWithBiometrics() } label: {
                        Label("Unlock with \(biometryLabel)", systemImage: biometryIcon)
                            .frame(maxWidth: .infinity, minHeight: 34)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isUnlocking)
                }
            }
            .controlSize(.large)
            .padding(.top, 20)

            Spacer(minLength: 40)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 24)
        .frame(maxWidth: 460)
        .onAppear {
            checkBiometryAvailability()
            backoff.start()
            if scenePhase != .active {
                // Locked on the way to the background: prompt on return.
                wasBackgrounded = true
            } else if !Self.promptedAtLaunch {
                Self.promptedAtLaunch = true
                autoPrompt()
            }
        }
        .onChange(of: scenePhase) { _, new in
            // Only a real trip to the background counts. The Face ID sheet
            // itself makes the app .inactive and then .active again, so
            // keying on .inactive would re-prompt after every cancel.
            switch new {
            case .background:
                wasBackgrounded = true
            case .active where wasBackgrounded:
                wasBackgrounded = false
                Self.promptedAtLaunch = true
                checkBiometryAvailability()
                if !isUnlocking { autoPrompt() }
            default:
                break
            }
        }
        .onDisappear { backoff.stop() }
    }

    /// One Face ID prompt, only when Face ID is on and usable. Never
    /// loops: a failure or cancel just leaves the field focused.
    private func autoPrompt() {
        if biometryAvailable {
            unlockWithBiometrics()
        } else {
            fieldFocused = true
        }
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
                    fieldFocused = true
                }
            } catch {
                if session.handleVaultChanged(error) { return }
                checkBiometryAvailability()
                // Never interpolate `error` here: LocalAuthentication/Keychain
                // errors can echo back context that shouldn't be surfaced,
                // and this is exactly the code path a secret could otherwise
                // leak through.
                errorMessage = "\(biometryLabel) didn't unlock the vault. Enter your master password."
                fieldFocused = true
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
                fieldFocused = true
            }
        }
    }
}
