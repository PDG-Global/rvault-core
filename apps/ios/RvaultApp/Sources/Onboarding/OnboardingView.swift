// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Shown when `VaultSession.state == .empty`: no vault exists on this
/// device yet. Two paths, matching the macOS `OnboardingView` exactly at the
/// RvaultKit call-pattern level (only the layout is iOS-native):
///   - Create a brand-new vault (device A's very first setup).
///   - Pair in as a second device against an already-existing vault (the
///     device-B "join" side of the R6 pairing ceremony: scan device A's
///     code, compare four words, tap Match. Device A's side is
///     `Pairing/InviteView.swift`.
struct OnboardingView: View {
    var session: VaultSession

    private enum Route: Hashable { case create, pairIn }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Spacer(minLength: 40)
                VStack(spacing: 14) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 38, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(width: 84, height: 84)
                        .background(Color.accentColor.gradient, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        .accessibilityHidden(true)
                    Text("Welcome to rvault")
                        .font(.largeTitle.bold())
                        .multilineTextAlignment(.center)
                    Text("Your passwords, encrypted on your devices. Only you hold the key.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                Spacer(minLength: 40)
                VStack(spacing: 12) {
                    NavigationLink(value: Route.create) {
                        Text("Create a New Vault").frame(maxWidth: .infinity, minHeight: 34)
                    }
                    .buttonStyle(.borderedProminent)
                    NavigationLink(value: Route.pairIn) {
                        Text("Use an Existing Vault").frame(maxWidth: .infinity, minHeight: 34)
                    }
                    .buttonStyle(.bordered)
                    Text("Already use rvault on another device? Choose Use an Existing Vault to pair this one.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.top, 4)
                }
                .controlSize(.large)
                .padding(.bottom, 24)
            }
            .padding(.horizontal, 24)
            .frame(maxWidth: 460)
            .navigationDestination(for: Route.self) { route in
                switch route {
                case .create:
                    CreateVaultView(session: session)
                case .pairIn:
                    ScrollView {
                        PairInView(session: session).padding()
                    }
                    .navigationTitle("Use an Existing Vault")
                    .navigationBarTitleDisplayMode(.inline)
                }
            }
        }
    }
}

/// Device A's very first setup: pick a master password, create the vault.
/// A grouped form with labelled fields, the one sentence that matters (no
/// one can recover this password), and the action as one prominent button.
private struct CreateVaultView: View {
    var session: VaultSession

    @State private var password = ""
    @State private var confirm = ""
    @State private var errorMessage: String?
    @State private var isWorking = false

    private var longEnough: Bool { PasswordPolicy.isLongEnough(password) }
    private var mismatch: Bool { !confirm.isEmpty && password != confirm }

    var body: some View {
        Form {
            Section {
                SecureField("Master password", text: $password)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(isWorking)
                SecureField("Confirm password", text: $confirm)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(isWorking)
                    .onSubmit { create() }
            } header: {
                Text("Master Password")
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    if mismatch {
                        Text("The passwords don't match.").foregroundStyle(.red)
                    } else if !password.isEmpty && !longEnough {
                        Text("Use at least 12 characters.").foregroundStyle(.red)
                    } else {
                        Text("At least 12 characters. A few random words work well.")
                    }
                    if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    }
                }
            }

            Section {
                Label {
                    Text("No one, including us, can recover this password. If you forget it, this vault can't be opened.")
                } icon: {
                    Image(systemName: "exclamationmark.lock.fill").foregroundStyle(.orange)
                }
            }

            Section {
                Button { create() } label: {
                    HStack(spacing: 8) {
                        if isWorking { ProgressView().tint(.white) }
                        Text(isWorking ? "Creating Vault…" : "Create Vault")
                    }
                    .frame(maxWidth: .infinity, minHeight: 34)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(isWorking || !longEnough || password != confirm)
            }
            .listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
        }
        .formStyle(.grouped)
        .navigationTitle("Create a New Vault")
        .navigationBarTitleDisplayMode(.inline)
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
                errorMessage = "Couldn't create the vault. Try again."
            }
        }
    }
}

/// Device B's "pair-in" flow (R6, spec §6.5): scan device A's pairing QR
/// code (or paste it), wait for A, compare the four words with A's screen,
/// tap Match, then choose this device's master password to finish. The
/// ceremony state lives in RvaultKit's `PairInModel`, which cancels (burns)
/// on every mid-ceremony exit: Cancel, Don't Match, leaving this screen, or
/// going to the background.
private struct PairInView: View {
    var session: VaultSession

    @Environment(\.scenePhase) private var scenePhase
    @State private var model = PairInModel()
    @State private var code1 = ""
    @State private var showingScanner = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            switch model.step {
            case .enterCode, .done:
                Text("On your other device, choose Add a Device, then scan the code it shows.")
                    .font(.caption).foregroundStyle(.secondary)
                Button {
                    showingScanner = true
                } label: {
                    Label("Scan Pairing Code", systemImage: "qrcode.viewfinder")
                        .frame(maxWidth: .infinity, minHeight: 30)
                }
                .buttonStyle(.borderedProminent)

                Text("Can't scan? Paste the code shown on the other device.")
                    .font(.caption).foregroundStyle(.secondary)
                TextField("Pairing code", text: $code1)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onSubmit { start(code1) }
                Button("Continue") { start(code1) }
                    .buttonStyle(.bordered)
                    .frame(maxWidth: .infinity)
                    .disabled(code1.isEmpty)

            case .joining:
                Label("Waiting for the other device…", systemImage: "hourglass")
                    .font(.callout).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                Button("Cancel", role: .cancel) { model.cancel() }
                    .frame(maxWidth: .infinity)

            case .compare(let join):
                Text("Do these words match the other device?")
                    .font(.headline)
                Text(PairingCopy.compareHint)
                    .font(.caption).foregroundStyle(.secondary)
                PairingWordsView(words: join.words)
                HStack(spacing: 12) {
                    Button(role: .destructive) {
                        model.cancel(message: PairingCopy.dontMatch)
                    } label: {
                        Text("Don't Match").frame(maxWidth: .infinity, minHeight: 30)
                    }
                    .buttonStyle(.bordered)
                    Button {
                        model.confirmMatch()
                    } label: {
                        Text("Match").frame(maxWidth: .infinity, minHeight: 30)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isWorking)
                }

            case .matched(let join):
                PairInPasswordView(session: session, join: join, model: model)
                Button("Cancel", role: .cancel) { model.cancel() }
                    .frame(maxWidth: .infinity)
            }

            if let errorMessage = model.errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onDisappear { model.cancel() }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active, model.isMidCeremony { model.cancel(message: PairingCopy.leftForeground) }
        }
        .sheet(isPresented: $showingScanner) {
            QRScannerSheet(
                onCode: { text in
                    showingScanner = false
                    start(text)
                },
                onCancel: { showingScanner = false }
            )
        }
    }

    private func start(_ code: String) {
        code1 = ""
        model.join(code: code)
    }
}

/// Last step of pair-in: choose the master password that will protect this
/// device's copy of the vault, then consume `join` via `VaultSession.finishPairing`.
private struct PairInPasswordView: View {
    var session: VaultSession
    let join: PairJoin
    var model: PairInModel

    @State private var password = ""
    @State private var confirm = ""
    @State private var isWorking = false
    @State private var localError: String?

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
            if let localError {
                Text(localError).font(.caption).foregroundStyle(.red)
            }
        }
    }

    private func finish() {
        guard password == confirm else {
            localError = "The passwords don't match."
            return
        }
        guard PasswordPolicy.isLongEnough(password) else {
            localError = "Use at least 12 characters."
            return
        }
        localError = nil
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
                model.finished()
            } catch {
                model.finishFailed("Couldn't finish pairing. Start again on both devices.")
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
                        Text("Point your camera at the code on the other device")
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
                        TextField("Paste the pairing code", text: $manualCode)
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
