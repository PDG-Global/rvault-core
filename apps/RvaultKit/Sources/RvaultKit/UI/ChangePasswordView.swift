// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI

/// The Change Master Password form and its done screen (R9 UX spec §3),
/// shared by the macOS sheet and the iOS screen. The host presents it and
/// supplies `onClose` / `onGoToDevices`; `biometryName` is "Touch ID" or
/// "Face ID" for the one message that mentions it.
public struct ChangePasswordView: View {
    let vault: Vault
    @State private var model: ChangePasswordModel
    @State private var showCompromise = false
    let biometryName: String
    let onClose: () -> Void
    let onGoToDevices: () -> Void

    public init(vault: Vault, biometryName: String,
                onVaultChanged: @escaping @MainActor () -> Void,
                onClose: @escaping () -> Void, onGoToDevices: @escaping () -> Void) {
        self.vault = vault
        self.biometryName = biometryName
        self.onClose = onClose
        self.onGoToDevices = onGoToDevices
        _model = State(initialValue: ChangePasswordModel(onVaultChanged: onVaultChanged))
    }

    public var body: some View {
        #if os(iOS)
        iOSBody
            .onAppear { model.backoff.start() }
            .onDisappear { model.clearFields(); model.backoff.stop() }
        #else
        VStack(alignment: .leading, spacing: 12) {
            Text("Change Master Password").font(.headline)
            switch model.phase {
            case .form: form
            case .working: working
            case .done(let turnedOff): done(biometricTurnedOff: turnedOff)
            }
        }
        .padding()
        .onAppear { model.backoff.start() }
        .onDisappear { model.clearFields(); model.backoff.stop() }
        #endif
    }

    #if os(iOS)
    // MARK: - iOS: a grouped form, Cancel in the bar, the action as one
    // prominent button. Same fields and wording as the Mac sheet.

    private var iOSBody: some View {
        Form {
            switch model.phase {
            case .form, .working:
                Section {
                    SecureField("Current password", text: $model.current)
                        .accessibilityLabel("Current password")
                        .disabled(model.backoff.isWaiting || isWorking)
                } header: {
                    Text("Current Password")
                } footer: {
                    FormErrorText(message: model.backoff.message ?? model.currentError)
                }
                Section {
                    SecureField("New password", text: $model.newPassword)
                        .accessibilityLabel("New password")
                    SecureField("Confirm new password", text: $model.confirm)
                        .accessibilityLabel("Confirm new password")
                        .onSubmit { submit() }
                } header: {
                    Text("New Password")
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        FormErrorText(message: model.newError)
                        FormErrorText(message: model.confirmError)
                        Text("This changes the password on this device only. Your other devices keep their own passwords.")
                    }
                }
                .disabled(isWorking)
                Section {
                    Button { submit() } label: {
                        HStack(spacing: 8) {
                            if isWorking { ProgressView().tint(.white) }
                            Text(isWorking ? "Changing password…" : "Change Password")
                        }
                        .frame(maxWidth: .infinity, minHeight: 34)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(!model.canSubmit || isWorking)
                }
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)

            case .done(let turnedOff):
                Section {
                    Label {
                        Text("Master password changed.")
                    } icon: {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                    }
                    if turnedOff {
                        Text(UnlockCopy.biometricTurnedOff(biometryName))
                    }
                } footer: {
                    Text("Older backups of this iPhone (in iCloud or on a computer) still open with the old password.")
                }
                Section {
                    if showCompromise {
                        Text("Also rotate your vault key in Devices so anything they copied before can't read new items.")
                        Button("Go to Devices") { onGoToDevices() }
                    } else {
                        Button("Changing it because someone may know the old one?") { showCompromise = true }
                    }
                }
                Section {
                    Button { onClose() } label: {
                        Text("Done").frame(maxWidth: .infinity, minHeight: 34)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Change Master Password")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        .toolbar {
            if !isDone {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { onClose() }
                        .disabled(isWorking)
                }
            }
        }
    }

    private var isDone: Bool {
        if case .done = model.phase { return true }
        return false
    }

    private var isWorking: Bool {
        if case .working = model.phase { return true }
        return false
    }
    #endif

    private var form: some View {
        VStack(alignment: .leading, spacing: 8) {
            SecureField("Current password", text: $model.current)
                .accessibilityLabel("Current password")
                .disabled(model.backoff.isWaiting)
            FormErrorText(message: model.backoff.message ?? model.currentError)

            SecureField("New password", text: $model.newPassword)
                .accessibilityLabel("New password")
            FormErrorText(message: model.newError)

            SecureField("Confirm new password", text: $model.confirm)
                .accessibilityLabel("Confirm new password")
                .onSubmit { submit() }
            FormErrorText(message: model.confirmError)

            Text("This changes the password on this device only. Your other devices keep their own passwords.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack {
                Button("Cancel", role: .cancel) { onClose() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Change Password") { submit() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!model.canSubmit)
            }
        }
    }

    private var working: some View {
        HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text("Changing password…")
        }
        .accessibilityElement(children: .combine)
    }

    private func done(biometricTurnedOff: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Master password changed.")
            if biometricTurnedOff {
                Text(UnlockCopy.biometricTurnedOff(biometryName)).font(.callout)
            }
            Text("Older backups of this device (for example Time Machine) still open with the old password.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if showCompromise {
                Text("Also rotate your vault key in Devices so anything they copied before can't read new items.")
                    .font(.callout)
                Button("Go to Devices") { onGoToDevices() }
            } else {
                Button("Changing it because someone may know the old one?") { showCompromise = true }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(.tint)
                    .underline()
            }

            HStack {
                Spacer()
                Button("Done") { onClose() }
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    private func submit() {
        guard model.canSubmit else { return }
        Task { await model.submit(vault: vault) }
    }
}
