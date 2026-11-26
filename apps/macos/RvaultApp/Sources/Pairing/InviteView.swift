// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Device-A pairing window: request an invite (`code1`), take device B's
/// `code2`, compare the Short Authentication String (SAS) out-of-band, then
/// approve. Opened via `Window("Pair a device", id: "pair")` from the
/// menu-bar popover, only reachable while the vault is unlocked — see
/// `RvaultAppMain`. Device-B's "join" flow lives in `OnboardingView`.
struct InviteView: View {
    let vault: Vault
    let session: VaultSession

    @State private var model: PairingModel
    @State private var code2Input = ""

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
        _model = State(initialValue: PairingModel(vault: vault, session: session))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Pair a New Device").font(.headline)

            switch model.step {
            case .idle:
                Text("Start an invite, then read the code it gives you to the other device.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Start Invite") { model.startInvite() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.isWorking)
                }

            case .invited(let invite):
                VStack(alignment: .leading, spacing: 8) {
                    Text("Read this code to the other device:")
                        .font(.callout)
                    Text(invite.code1)
                        .font(.system(.title2, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .center)
                }

                Divider()

                Text("Then enter the code shown on the other device:")
                    .font(.callout)
                TextField("Other device's code", text: $code2Input)
                    .textFieldStyle(.roundedBorder)
                    .disabled(model.isWorking)
                    .onSubmit { model.computeSAS(invite: invite, code2: code2Input) }
                HStack {
                    Spacer()
                    Button("Continue") { model.computeSAS(invite: invite, code2: code2Input) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.isWorking || code2Input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

            case .sasReady(let invite, let code2, let sas):
                Text("Compare this code with the other device")
                    .font(.subheadline)
                // Shown VERBATIM — no truncation/reformatting, so a
                // mismatch can never be mistaken for a match.
                Text(sas)
                    .font(.system(.title, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .center)
                Text("Only approve if this matches EXACTLY what's shown on the other device.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack {
                    Button("Cancel", role: .cancel) {
                        model.reset()
                        code2Input = ""
                    }
                    Spacer()
                    // Separate, explicit action from the SAS display above —
                    // approval is never automatic.
                    Button("SAS Matches — Approve") { model.approve(invite: invite, code2: code2) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.isWorking)
                }

            case .approved:
                Label("Device Paired", systemImage: "checkmark.circle.fill")
                    .font(.headline)
                    .foregroundStyle(.green)
                Text("The other device can now finish setup with its own master password.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Pair Another Device") {
                        model.reset()
                        code2Input = ""
                    }
                }
            }

            if let errorMessage = model.errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
        .padding()
        .frame(width: 380)
    }
}
