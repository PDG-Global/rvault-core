// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Shown when `VaultSession.state == .empty`: no vault exists on this
/// device yet. Two paths, matching the macOS `OnboardingView` exactly at the
/// RvaultKit call-pattern level (only the layout is iOS-native):
///   - Create a brand-new vault (device A's very first setup).
///   - Pair in as a second device against an already-existing vault (the
///     device-B "join" side of the X3DH pairing ceremony, here with an
///     added QR-scan option for `code1` — device A's invite UI is
///     `Pairing/InviteView.swift`, Task 6). The `.confirmSAS` step also
///     surfaces `join.code2` (text + `QRCodeImage`) for the user to relay
///     back to device A, which needs it for `invite.sas(code2:)`/
///     `invite.approve(code2:)` — without this, device A could never
///     obtain `code2` and the ceremony couldn't complete (Task 6 fix
///     round 1).
struct OnboardingView: View {
    var session: VaultSession

    private enum Mode: String, CaseIterable, Identifiable {
        case create = "Create Vault"
        case pairIn = "Pair with a Device"
        var id: String { rawValue }
    }

    @State private var mode: Mode = .create

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Welcome to rvault")
                        .font(.title2.bold())
                        .frame(maxWidth: .infinity, alignment: .center)

                    Picker("", selection: $mode) {
                        ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()

                    switch mode {
                    case .create: CreateVaultView(session: session)
                    case .pairIn: PairInView(session: session)
                    }
                }
                .padding()
            }
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

/// Device A's very first setup: pick a master password, create the vault.
private struct CreateVaultView: View {
    var session: VaultSession

    @State private var password = ""
    @State private var confirm = ""
    @State private var errorMessage: String?
    @State private var isWorking = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(isWorking)
            SecureField("Confirm password", text: $confirm)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(isWorking)
                .onSubmit { create() }

            if let errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
            }

            Button("Create Vault") { create() }
                .buttonStyle(.borderedProminent)
                .frame(maxWidth: .infinity)
                .disabled(isWorking || password.isEmpty || password != confirm)
        }
    }

    private func create() {
        guard password == confirm else {
            errorMessage = "The passwords don't match."
            return
        }
        guard PasswordPolicy.isLongEnough(password) else {
            errorMessage = "Use at least 12 characters."
            return
        }
        errorMessage = nil
        isWorking = true
        let entered = password
        Task {
            defer { isWorking = false }
            var pw = Array(entered.utf8)
            defer { pw.zeroize() }
            do {
                try await session.create(masterPassword: pw)
            } catch {
                errorMessage = "Couldn't create vault (\(error))."
            }
        }
    }
}

/// Device B's "pair-in" flow: obtain the invite code (code1) shown by
/// device A — either scanned via `QRScannerView` or typed/pasted — then
/// surface this device's own `code2` (text + QR, via `QRCodeImage`) so the
/// user can relay it back to device A, verify the Short Authentication
/// String out-of-band against the other device's screen, then pick a local
/// master password to finish the ceremony and materialize a new vault
/// seeded from the pairing.
private struct PairInView: View {
    var session: VaultSession

    private enum Step {
        case enterCode1
        case confirmSAS(join: PairJoin, sas: String)
        case enterPassword(join: PairJoin)
    }

    @State private var step: Step = .enterCode1
    @State private var code1 = ""
    @State private var errorMessage: String?
    @State private var isWorking = false
    @State private var showingScanner = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            switch step {
            case .enterCode1:
                Text("Enter the pairing code shown on your other device, or scan its QR code.")
                    .font(.caption).foregroundStyle(.secondary)
                TextField("Pairing code", text: $code1)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(isWorking)
                    .onSubmit { joinWithCode1(code1) }

                Button {
                    showingScanner = true
                } label: {
                    Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(isWorking)

                Button("Continue") { joinWithCode1(code1) }
                    .buttonStyle(.borderedProminent)
                    .frame(maxWidth: .infinity)
                    .disabled(isWorking || code1.isEmpty)

            case .confirmSAS(let join, let sas):
                Text("Show this code (or its QR) on the OTHER device — the one that started the invite:")
                    .font(.callout)
                QRCodeImage(text: join.code2)
                    .frame(width: 180, height: 180)
                    .frame(maxWidth: .infinity)
                Text(join.code2)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .center)

                Divider()

                Text("Compare this code with the other device")
                    .font(.subheadline)
                // Shown VERBATIM — no truncation/reformatting, so a
                // mismatch can never be mistaken for a match.
                Text(sas)
                    .font(.system(.title, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .center)
                Text("Only continue if the codes match exactly on both devices.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    Button("Cancel", role: .cancel) {
                        step = .enterCode1
                        code1 = ""
                    }
                    Spacer()
                    // Separate, explicit action from the SAS display above —
                    // approval is never automatic.
                    Button("Codes Match") { step = .enterPassword(join: join) }
                        .buttonStyle(.borderedProminent)
                }

            case .enterPassword(let join):
                PairInPasswordView(session: session, join: join) { errorMessage = $0 }
            }

            if let errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
            }
        }
        .sheet(isPresented: $showingScanner) {
            QRScannerSheet(
                onCode: { text in
                    showingScanner = false
                    code1 = text
                    joinWithCode1(text)
                },
                onCancel: { showingScanner = false }
            )
        }
    }

    private func joinWithCode1(_ code: String) {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        errorMessage = nil
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                let join = try PairJoin.join(code1: trimmed)
                let sas = try await join.recomputeSAS()
                step = .confirmSAS(join: join, sas: sas)
            } catch {
                errorMessage = "Couldn't join pairing (\(error))."
            }
        }
    }
}

/// Last step of pair-in: choose the master password that will protect this
/// device's copy of the vault, then consume `join` via `VaultSession.finishPairing`.
private struct PairInPasswordView: View {
    var session: VaultSession
    let join: PairJoin
    var onError: (String) -> Void

    @State private var password = ""
    @State private var confirm = ""
    @State private var isWorking = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Choose a master password for this device.")
                .font(.caption).foregroundStyle(.secondary)
            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(isWorking)
            SecureField("Confirm password", text: $confirm)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .disabled(isWorking)
                .onSubmit { finish() }
            Button("Finish Pairing") { finish() }
                .buttonStyle(.borderedProminent)
                .frame(maxWidth: .infinity)
                .disabled(isWorking || password.isEmpty || password != confirm)
        }
    }

    private func finish() {
        guard password == confirm else {
            onError("The passwords don't match.")
            return
        }
        guard PasswordPolicy.isLongEnough(password) else {
            onError("Use at least 12 characters.")
            return
        }
        isWorking = true
        let entered = password
        Task {
            defer { isWorking = false }
            var pw = Array(entered.utf8)
            defer { pw.zeroize() }
            do {
                // The non-fatal sync note is surfaced to the user once the
                // main item UI exists (Task 5) — finishing pairing already
                // transitions `session.state` to `.unlocked` here.
                _ = try await session.finishPairing(join, masterPassword: pw)
            } catch {
                onError("Couldn't finish pairing (\(error)).")
            }
        }
    }
}

/// Full-screen sheet hosting `QRScannerView`, with a manual-entry fallback
/// for when scanning is unsupported (always true in the Simulator — no
/// camera), the user denies camera permission, or explicitly prefers to
/// type/paste the code instead.
private struct QRScannerSheet: View {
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
                        Text("Point your camera at the pairing QR code")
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
                        TextField("Pairing code", text: $manualCode)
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
            .navigationTitle("Scan Pairing Code")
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
