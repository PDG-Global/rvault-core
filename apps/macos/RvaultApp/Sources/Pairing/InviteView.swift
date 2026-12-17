// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Device-A pairing window (R6, spec §6.5): show the pairing QR code, wait
/// for the other device to join, compare four words, click Match. Nothing
/// is typed and there's no second code. Don't Match or closing the window
/// mid-ceremony burns the ceremony. Opened via `Window("Add a device",
/// id: "pair")` from the menu-bar popover while unlocked. Device B's side
/// is `OnboardingView`'s pair-in flow.
struct InviteView: View {
    let vault: Vault
    let session: VaultSession

    @Environment(\.dismissWindow) private var dismissWindow
    @State private var model: PairingModel

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
        _model = State(initialValue: PairingModel(vault: vault, session: session))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add Another Device").font(.headline)

            switch model.step {
            case .idle:
                Text("On the other device, open rvault and choose Use an Existing Vault. Then show the pairing code here and scan it there.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Show Pairing Code") { model.startInvite() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.isWorking)
                }

            case .showingCode(let invite):
                VStack(spacing: 12) {
                    Text("Scan this with the other device").font(.callout)
                    PairingQRCode(text: invite.code1)
                        .frame(width: 220, height: 220)
                    Label("Waiting for the other device…", systemImage: "hourglass")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Code1FallbackView(code1: invite.code1)
                }
                .frame(maxWidth: .infinity)
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { model.cancel() }
                }

            case .compare(_, let words):
                compareView(words: words, waiting: false)

            case .waitingForOther(_, let words):
                compareView(words: words, waiting: true)

            case .approved:
                Label("Device Added", systemImage: "checkmark.circle.fill")
                    .font(.headline)
                    .foregroundStyle(.green)
                Text("The other device can now finish setup with its own master password.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Done") { dismissWindow(id: "pair") }
                        .keyboardShortcut(.defaultAction)
                }
            }

            if let errorMessage = model.errorMessage {
                Text(errorMessage)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding()
        .frame(width: 400)
        // Closing the window mid-ceremony counts as Don't Match.
        .onDisappear { model.cancel() }
    }

    @ViewBuilder
    private func compareView(words: PairingWords, waiting: Bool) -> some View {
        Text("Do these words match the other device?").font(.callout.bold())
        Text(PairingCopy.compareHint)
            .font(.callout)
            .foregroundStyle(.secondary)
        PairingWordsView(words: words)
        if waiting {
            Label("Waiting for the other device to tap Match…", systemImage: "hourglass")
                .font(.callout)
                .foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { model.cancel() }
            }
        } else {
            HStack {
                Button("Don't Match", role: .destructive) { model.cancel(message: PairingCopy.dontMatch) }
                Spacer()
                Button("Match") { model.match() }
                    .keyboardShortcut(.defaultAction)
            }
        }
    }
}
