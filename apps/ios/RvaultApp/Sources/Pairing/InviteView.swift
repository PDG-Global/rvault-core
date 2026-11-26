// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Device-A pairing sheet: request an invite (`code1`), take device B's
/// `code2` (scanned or pasted), compare the Short Authentication String
/// (SAS) out-of-band, then approve. Presented from `ItemListView`'s toolbar
/// menu, only reachable while the vault is unlocked. Device-B's "join" flow
/// lives in `OnboardingView`. Mirrors the macOS `InviteView` at the
/// RvaultKit call-pattern level (same `PairingModel`); only the layout and
/// the code1 presentation (QR + text here, vs. text-only on macOS) differ.
struct InviteView: View {
    let vault: Vault
    let session: VaultSession

    @Environment(\.dismiss) private var dismiss
    @State private var model: PairingModel
    @State private var code2Input = ""
    @State private var showingScanner = false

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
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
                .padding()
            }
            .navigationTitle("Pair a Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
            .onChange(of: code2Input) { _, _ in session.touch() }
        }
        .sheet(isPresented: $showingScanner) {
            InvitePairScannerSheet(
                onCode: { text in
                    showingScanner = false
                    code2Input = text
                },
                onCancel: { showingScanner = false }
            )
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.step {
        case .idle:
            Text("Start an invite, then show its QR code (or read the code aloud) to the other device.")
                .font(.callout)
                .foregroundStyle(.secondary)
            Button("Start Invite") {
                session.touch()
                model.startInvite()
            }
            .buttonStyle(.borderedProminent)
            .frame(maxWidth: .infinity)
            .disabled(model.isWorking)

        case .invited(let invite):
            VStack(alignment: .leading, spacing: 12) {
                Text("Show this QR code to the other device, or read out the code below:")
                    .font(.callout)
                QRCodeImage(text: invite.code1)
                    .frame(width: 220, height: 220)
                    .frame(maxWidth: .infinity)
                Text(invite.code1)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .center)
            }

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                Text("Then enter the code shown on the other device:")
                    .font(.callout)
                TextField("Other device's code", text: $code2Input)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(model.isWorking)
                    .onSubmit { model.computeSAS(invite: invite, code2: code2Input) }

                Button {
                    showingScanner = true
                } label: {
                    Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(model.isWorking)

                Button("Continue") { model.computeSAS(invite: invite, code2: code2Input) }
                    .buttonStyle(.borderedProminent)
                    .frame(maxWidth: .infinity)
                    .disabled(model.isWorking || code2Input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

        case .sasReady(let invite, let code2, let sas):
            Text("Compare this code with the other device")
                .font(.subheadline)
            // Shown VERBATIM — no truncation/reformatting, so a mismatch
            // can never be mistaken for a match.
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
                .buttonStyle(.bordered)
                Spacer()
                // Separate, explicit action from the SAS display above —
                // approval is never automatic.
                Button("SAS Matches — Approve") { model.approve(invite: invite, code2: code2) }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isWorking)
            }
            .frame(maxWidth: .infinity)

        case .approved:
            VStack(spacing: 12) {
                Label("Device Paired", systemImage: "checkmark.circle.fill")
                    .font(.headline)
                    .foregroundStyle(.green)
                Text("The other device can now finish setup with its own master password.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Button("Pair Another Device") {
                    model.reset()
                    code2Input = ""
                }
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity)
        }
    }
}

/// Full-screen sheet hosting `QRScannerView` for device A to scan device B's
/// `code2`, with a manual-entry fallback — the same shape as
/// `OnboardingView`'s private `QRScannerSheet`, duplicated here (rather than
/// shared) since that one is `private` to its file and scoped to the pair-in
/// (device-B) flow.
private struct InvitePairScannerSheet: View {
    var onCode: (String) -> Void
    var onCancel: () -> Void

    @State private var manualCode = ""
    @State private var scannerFailed = false

    private var showScanner: Bool { QRScannerView.isSupported && !scannerFailed }

    var body: some View {
        NavigationStack {
            Group {
                if showScanner {
                    QRScannerView(
                        onScan: { onCode($0) },
                        onUnavailable: { scannerFailed = true }
                    )
                    .overlay(alignment: .bottom) {
                        Text("Point your camera at the other device's QR code")
                            .font(.footnote)
                            .padding(8)
                            .background(.thinMaterial, in: Capsule())
                            .padding(.bottom, 24)
                    }
                } else {
                    VStack(spacing: 12) {
                        Text("Camera scanning isn't available on this device.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        TextField("Other device's code", text: $manualCode)
                            .textFieldStyle(.roundedBorder)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .onSubmit { onCode(manualCode) }
                        Button("Use Code") { onCode(manualCode) }
                            .buttonStyle(.borderedProminent)
                            .disabled(manualCode.isEmpty)
                    }
                    .padding()
                }
            }
            .navigationTitle("Scan Code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
                if showScanner {
                    ToolbarItem(placement: .primaryAction) {
                        Button("Enter Manually") { scannerFailed = true }
                    }
                }
            }
        }
    }
}
