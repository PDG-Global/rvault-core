// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Device-A pairing sheet (R6, spec §6.5): show the pairing QR code, wait
/// for the other device to join, compare four words on both screens, tap
/// Match. Nothing is typed and there is no second code. Don't match,
/// closing the sheet, or leaving the foreground mid-ceremony burns the
/// ceremony. Presented from `ItemListView`'s menu while unlocked. Device
/// B's side is `OnboardingView`'s pair-in flow.
struct InviteView: View {
    let vault: Vault
    let session: VaultSession

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var model: PairingModel

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
        _model = State(initialValue: PairingModel(vault: vault, session: session))
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    content
                    if let errorMessage = model.errorMessage {
                        Text(errorMessage)
                            .font(.callout)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding()
            }
            .navigationTitle("Add a Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(model.isMidCeremony ? "Cancel" : "Close") {
                        model.cancel()
                        dismiss()
                    }
                }
            }
        }
        // Closing the sheet any other way, or leaving the foreground,
        // mid-ceremony counts as Don't match (Thomas, 27 Nov).
        .onDisappear { model.cancel() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active, model.isMidCeremony { model.cancel(message: PairingCopy.leftForeground) }
        }
        .interactiveDismissDisabled(model.isMidCeremony)
    }

    private func step(_ n: Int, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("\(n)")
                .font(.subheadline.bold())
                .foregroundStyle(.white)
                .frame(width: 24, height: 24)
                .background(Color.accentColor, in: Circle())
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.step {
        case .idle:
            VStack(spacing: 12) {
                Image(systemName: "laptopcomputer.and.iphone")
                    .font(.system(size: 40))
                    .foregroundStyle(Color.accentColor)
                    .padding(.top, 24)
                    .accessibilityHidden(true)
                Text("Add Another Device").font(.title2.bold())
            }
            .frame(maxWidth: .infinity)

            VStack(alignment: .leading, spacing: 14) {
                step(1, "On the other device, open rvault and choose Use an Existing Vault.")
                step(2, "Scan the code this device shows.")
                step(3, "Check that both devices show the same four words, then tap Match on both.")
            }
            .padding(.vertical, 8)

            Button {
                model.startInvite()
            } label: {
                Text("Show Pairing Code").frame(maxWidth: .infinity, minHeight: 34)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.isWorking)

        case .showingCode(let invite):
            VStack(spacing: 14) {
                Text("Scan this with the other device")
                    .font(.headline)
                PairingQRCode(text: invite.code1)
                    .frame(width: 240, height: 240)
                Label("Waiting for the other device…", systemImage: "hourglass")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Code1FallbackView(code1: invite.code1)
            }
            .frame(maxWidth: .infinity)

        case .compare(_, let words):
            compareView(words: words, waiting: false)

        case .waitingForOther(_, let words):
            compareView(words: words, waiting: true)

        case .approved:
            VStack(spacing: 12) {
                Label("Device Added", systemImage: "checkmark.circle.fill")
                    .font(.headline)
                    .foregroundStyle(.green)
                Text("The other device can now finish setup with its own master password.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder
    private func compareView(words: PairingWords, waiting: Bool) -> some View {
        Text("Do these words match the other device?")
            .font(.headline)
        Text(PairingCopy.compareHint)
            .font(.callout)
            .foregroundStyle(.secondary)
        PairingWordsView(words: words)
        if waiting {
            Label("Waiting for the other device to tap Match…", systemImage: "hourglass")
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
            Button("Cancel", role: .cancel) { model.cancel() }
                .frame(maxWidth: .infinity)
        } else {
            HStack(spacing: 12) {
                Button(role: .destructive) {
                    model.cancel(message: PairingCopy.dontMatch)
                } label: {
                    Text("Don't Match").frame(maxWidth: .infinity, minHeight: 34)
                }
                .buttonStyle(.bordered)
                Button {
                    model.match()
                } label: {
                    Text("Match").frame(maxWidth: .infinity, minHeight: 34)
                }
                .buttonStyle(.borderedProminent)
            }
            .controlSize(.large)
        }
    }
}
