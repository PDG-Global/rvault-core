// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Shown when `VaultSession.state == .empty`: no vault exists on this
/// device yet. Two paths:
///   - Create a brand-new vault (device A's very first setup).
///   - Pair in as a second device against an already-existing vault (the
///     device-B "join" side of the X3DH pairing ceremony; device A's invite
///     UI is Task 6, out of scope here).
struct OnboardingView: View {
    var session: VaultSession

    private enum Mode: String, CaseIterable, Identifiable {
        case create = "Create Vault"
        case pairIn = "Pair with a Device"
        var id: String { rawValue }
    }

    @State private var mode: Mode = .create

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Welcome to rvault").font(.headline)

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
        .frame(width: 340)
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
        VStack(alignment: .leading, spacing: 8) {
            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .disabled(isWorking)
            SecureField("Confirm password", text: $confirm)
                .textFieldStyle(.roundedBorder)
                .disabled(isWorking)
                .onSubmit { create() }

            if let errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("Create Vault") { create() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isWorking || password.isEmpty || password != confirm)
            }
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
                errorMessage = "Couldn't create the vault. Try again."
            }
        }
    }
}

/// Device B's "pair-in" flow (R6, spec §6.5). A Mac can't scan, so paste
/// the code device A shows under "Can't scan? Show the code", wait for A,
/// compare the four words with A's screen, click Match, then choose this
/// device's master password. The ceremony state lives in RvaultKit's
/// `PairInModel`, which cancels (burns) on every mid-ceremony exit: Cancel,
/// Don't Match, or leaving this screen.
private struct PairInView: View {
    var session: VaultSession

    @State private var model = PairInModel()
    @State private var code1 = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            switch model.step {
            case .enterCode, .done:
                Text("On your other device, choose Add a Device, then Can't scan? Show the code. Paste or type that code here.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                TextField("Pairing code", text: $code1)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { start() }
                HStack {
                    Spacer()
                    Button("Continue") { start() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(code1.isEmpty)
                }

            case .joining:
                Label("Waiting for the other device…", systemImage: "hourglass")
                    .font(.callout).foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { model.cancel() }
                }

            case .compare(let join):
                Text("Do these words match the other device?").font(.callout.bold())
                Text(PairingCopy.compareHint)
                    .font(.caption).foregroundStyle(.secondary)
                PairingWordsView(words: join.words)
                HStack {
                    Button("Don't Match", role: .destructive) { model.cancel(message: PairingCopy.dontMatch) }
                    Spacer()
                    Button("Match") { model.confirmMatch() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.isWorking)
                }

            case .matched(let join):
                PairInPasswordView(session: session, join: join, model: model)
                HStack {
                    Button("Cancel", role: .cancel) { model.cancel() }
                    Spacer()
                }
            }

            if let errorMessage = model.errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onDisappear { model.cancel() }
    }

    private func start() {
        let code = code1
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
        VStack(alignment: .leading, spacing: 8) {
            Text("Choose a master password for this device.")
                .font(.caption).foregroundStyle(.secondary)
            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .disabled(isWorking)
            SecureField("Confirm password", text: $confirm)
                .textFieldStyle(.roundedBorder)
                .disabled(isWorking)
                .onSubmit { finish() }
            HStack {
                Spacer()
                Button("Finish Pairing") { finish() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isWorking || password.isEmpty || password != confirm)
            }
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
