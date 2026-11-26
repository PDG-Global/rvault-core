// SPDX-License-Identifier: AGPL-3.0-only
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
                errorMessage = "Couldn't create vault (\(error))."
            }
        }
    }
}

/// Device B's "pair-in" flow: enter the invite code (code1) shown by device
/// A, verify the Short Authentication String out-of-band against the other
/// device's screen, then pick a local master password to finish the
/// ceremony and materialize a new vault seeded from the pairing.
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

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            switch step {
            case .enterCode1:
                Text("Enter the pairing code shown on your other device.")
                    .font(.caption).foregroundStyle(.secondary)
                TextField("Pairing code", text: $code1)
                    .textFieldStyle(.roundedBorder)
                    .disabled(isWorking)
                    .onSubmit { joinWithCode1() }
                HStack {
                    Spacer()
                    Button("Continue") { joinWithCode1() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(isWorking || code1.isEmpty)
                }

            case .confirmSAS(let join, let sas):
                // Device B must relay this code2 back to device A (the inviter),
                // which needs it to compute the SAS and approve the pairing.
                // Without surfacing it here the ceremony cannot complete.
                Text("Enter this code on your other device").font(.subheadline)
                Text(join.code2)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                Text("Type this code into the device that showed you the pairing code above.")
                    .font(.caption).foregroundStyle(.secondary)
                Divider()
                Text("Compare this code with the other device").font(.subheadline)
                Text(sas)
                    .font(.system(.title2, design: .monospaced))
                    .textSelection(.enabled)
                Text("Only continue if the codes match exactly on both devices.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    Button("Cancel", role: .cancel) {
                        step = .enterCode1
                        code1 = ""
                    }
                    Spacer()
                    Button("Codes Match") { step = .enterPassword(join: join) }
                        .keyboardShortcut(.defaultAction)
                }

            case .enterPassword(let join):
                PairInPasswordView(session: session, join: join) { errorMessage = $0 }
            }

            if let errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
            }
        }
    }

    private func joinWithCode1() {
        errorMessage = nil
        isWorking = true
        let code = code1
        Task {
            defer { isWorking = false }
            do {
                let join = try PairJoin.join(code1: code)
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
