// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import LocalAuthentication
import RvaultKit

/// Settings sheet: sync server URL (+ "Sync Now"), auto-lock idle seconds,
/// clipboard clear delay, and Face ID opt-in. Presented from `ItemListView`'s
/// toolbar menu, only reachable while the vault is unlocked (mirrors the
/// macOS `SettingsView`'s RvaultKit call patterns — the API is shared; only
/// the presentation, "Face ID" naming, and layout are iOS-native).
struct SettingsView: View {
    let vault: Vault
    var session: VaultSession
    var onGoToDevices: () -> Void

    @Environment(\.dismiss) private var dismiss

    @State private var serverURL: String = AppSettings.serverURL
    @State private var clipboardClearSeconds: Double = AppSettings.clipboardClearSeconds
    @State private var useFaceID: Bool = BiometricManager.shared.isEnabled
    @State private var showingPasswordPrompt = false
    @State private var errorMessage: String?
    @State private var syncStatus: String?
    @State private var isSyncing = false
    @State private var syncDetail: String?
    @State private var lastSyncOK: Bool?
    @State private var path: [VaultScreen] = []

    private enum VaultScreen: Hashable { case sync, export, changePassword }

    var body: some View {
        NavigationStack(path: $path) {
            Form {
                Section {
                    NavigationLink(value: VaultScreen.sync) {
                        LabeledContent("Sync", value: syncSummary)
                    }
                }

                Section {
                    Picker("Auto-Lock", selection: Binding(
                        get: { session.autoLockSeconds },
                        set: { session.autoLockSeconds = $0; session.touch() }
                    )) {
                        ForEach(Self.options(Self.autoLockChoices, current: session.autoLockSeconds), id: \.self) {
                            Text(Self.duration($0)).tag($0)
                        }
                    }
                    Picker("Clear Clipboard", selection: $clipboardClearSeconds) {
                        ForEach(Self.options(Self.clipboardChoices, current: clipboardClearSeconds), id: \.self) {
                            Text(Self.duration($0)).tag($0)
                        }
                    }
                    .onChange(of: clipboardClearSeconds) { _, new in
                        session.touch()
                        AppSettings.clipboardClearSeconds = new
                    }
                    Toggle(
                        "Face ID",
                        isOn: Binding(
                            get: { useFaceID },
                            set: { newValue in
                                session.touch()
                                if newValue {
                                    showingPasswordPrompt = true
                                } else {
                                    disableFaceID()
                                }
                            }
                        )
                    )
                } header: {
                    Text("Security")
                } footer: {
                    if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    } else {
                        Text("Auto-Lock locks rvault after this long without use. Copied passwords and codes are removed from the clipboard after the time you choose.")
                    }
                }

                Section("Vault") {
                    NavigationLink("Export Vault", value: VaultScreen.export)
                    NavigationLink("Change Master Password", value: VaultScreen.changePassword)
                }

                Section("About") {
                    LabeledContent("Version", value: RvaultKit.version)
                    LabeledContent("Licence", value: "AGPL-3.0")
                    Link(destination: URL(string: "https://github.com/PDG-Global/rvault-core")!) {
                        LabeledContent("Source Code") {
                            Image(systemName: "arrow.up.right").font(.caption)
                        }
                    }
                    .foregroundStyle(.primary)
                }
            }
            .formStyle(.grouped)
            .navigationDestination(for: VaultScreen.self) { screen in
                switch screen {
                case .sync:
                    syncPage
                case .export:
                    ExportView(
                        vault: vault,
                        vaultPath: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup),
                        onVaultChanged: { Task { await session.lockForVaultChange() } },
                        onClose: { path.removeAll() }
                    )
                    .onAppear { session.pauseAutoLock() }
                    .onDisappear { session.resumeAutoLock() }
                case .changePassword:
                    ChangePasswordView(
                        vault: vault,
                        biometryName: "Face ID",
                        onVaultChanged: { Task { await session.lockForVaultChange() } },
                        onClose: { path.removeAll() },
                        onGoToDevices: onGoToDevices
                    )
                    .onAppear { session.pauseAutoLock() }
                    .onDisappear { session.resumeAutoLock(); useFaceID = BiometricManager.shared.isEnabled }
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .task {
                // Prefill from the vault's own record of its last sync
                // server, if it has one — can be more current than
                // UserDefaults (e.g. right after a pair-in that inherited a
                // server URL from the inviting device).
                guard let known = try? await vault.syncServerURL(), !known.isEmpty else { return }
                serverURL = known
                AppSettings.serverURL = known
            }
            .sheet(isPresented: $showingPasswordPrompt) {
                FaceIDEnablePrompt(
                    onCancel: {
                        showingPasswordPrompt = false
                        useFaceID = false
                    },
                    onConfirm: { pw in await enableFaceID(masterPassword: pw) }
                )
            }
        }
    }

    // MARK: - Sync page

    /// One line for the Settings row: off, or the server's host and the
    /// last result from this session.
    private var syncSummary: String {
        let url = serverURL.trimmingCharacters(in: .whitespaces)
        if url.isEmpty { return "Off" }
        if isSyncing { return "Syncing…" }
        if let lastSyncOK { return lastSyncOK ? "Synced" : "Didn't sync" }
        return URLComponents(string: url)?.host ?? url
    }

    private var syncPage: some View {
        Form {
            Section {
                TextField("Server", text: $serverURL, prompt: Text("https://sync.example.com"))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .onChange(of: serverURL) { _, new in
                        session.touch()
                        AppSettings.serverURL = new
                    }
            } header: {
                Text("Sync Server")
            } footer: {
                Text("Your logins are encrypted on this device before they’re sent to the server.")
            }

            Section {
                Button {
                    syncNow()
                } label: {
                    HStack {
                        Text(isSyncing ? "Syncing…" : "Sync Now")
                        Spacer()
                        if isSyncing { ProgressView() }
                    }
                }
                .disabled(isSyncing || serverURL.trimmingCharacters(in: .whitespaces).isEmpty)
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    if let syncStatus {
                        Text(syncStatus).foregroundStyle(lastSyncOK == false ? .red : .secondary)
                    }
                    if let syncDetail {
                        DisclosureGroup("Details") {
                            Text(syncDetail).font(.footnote.monospaced()).textSelection(.enabled)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Sync")
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - Durations

    static let autoLockChoices: [TimeInterval] = [60, 300, 900, 3600]
    static let clipboardChoices: [TimeInterval] = [30, 60, 120]

    /// The fixed choices plus the current value if it isn't one of them
    /// (so an older setting still shows, and isn't silently changed).
    static func options(_ choices: [TimeInterval], current: TimeInterval) -> [TimeInterval] {
        choices.contains(current) ? choices : (choices + [current]).sorted()
    }

    static func duration(_ seconds: TimeInterval) -> String {
        let s = Int(seconds)
        if s % 3600 == 0 { return s == 3600 ? "1 Hour" : "\(s / 3600) Hours" }
        if s % 60 == 0 { return s == 60 ? "1 Minute" : "\(s / 60) Minutes" }
        return "\(s) Seconds"
    }

    private func syncNow() {
        let url = serverURL.trimmingCharacters(in: .whitespaces)
        guard !url.isEmpty else { return }
        session.touch()
        isSyncing = true
        syncStatus = nil
        syncDetail = nil
        Task {
            defer { isSyncing = false }
            do {
                let report = try await vault.sync(serverURL: url)
                syncStatus = "Synced. Sent \(report.pushed), received \(report.pulled)."
                lastSyncOK = true
            } catch {
                if session.handleVaultChanged(error) { return }
                syncStatus = (error as? RvaultError)?.isRateLimited == true ? SyncCopy.rateLimited : SyncCopy.failed
                syncDetail = (error as? RvaultError)?.details
                lastSyncOK = false
            }
        }
    }

    /// `pw` is zeroed by the caller (`FaceIDEnablePrompt.confirm`) once this
    /// returns; nothing here keeps it.
    private func enableFaceID(masterPassword pw: [UInt8]) async -> String? {
        do {
            try await session.enableBiometric(masterPassword: pw)
            useFaceID = true
            errorMessage = nil
            showingPasswordPrompt = false
            return nil
        } catch {
            useFaceID = false
            if session.handleVaultChanged(error) { return nil }
            if error is UnlockBackoff.Waiting { return nil }
            if let e = error as? RvaultError, e.isBadPassword { return UnlockCopy.wrongPassword }
            return "Couldn't turn on Face ID."
        }
    }

    private func disableFaceID() {
        Task {
            do {
                try await session.disableBiometric()
                useFaceID = false
                errorMessage = nil
            } catch {
                useFaceID = BiometricManager.shared.isEnabled
                if session.handleVaultChanged(error) { return }
                errorMessage = "Couldn't turn off Face ID."
            }
        }
    }
}

/// Captures the master password (as `[UInt8]`) needed to turn on Face ID
/// (same style as the export re-verify step). `confirm()` hands the bytes to
/// `onConfirm`, then zeroes its own copy in place as soon as that finishes. (The `SecureField`'s own `String` backing
/// isn't reliably zeroizable, but nobody keeps a reference to it either —
/// `password` falls out of scope once the sheet is dismissed.)
private struct FaceIDEnablePrompt: View {
    var onCancel: () -> Void
    var onConfirm: ([UInt8]) async -> String?

    @State private var password = ""
    @State private var backoff = BackoffTimer()
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                Text("Enter your master password to turn on Face ID")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                SecureField("Master password", text: $password)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityLabel("Master password")
                    .disabled(backoff.isWaiting)
                    .onSubmit { confirm() }
                if let text = backoff.message ?? errorMessage {
                    Text(text).font(.caption).foregroundStyle(.red)
                }
                Button("Turn On") { confirm() }
                    .buttonStyle(.borderedProminent)
                    .frame(maxWidth: .infinity)
                    .disabled(password.isEmpty || backoff.isWaiting)
                Spacer()
            }
            .padding()
            .onAppear { backoff.start() }
            .onDisappear { backoff.stop() }
            .navigationTitle("Turn On Face ID")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { onCancel() }
                }
            }
        }
    }

    private func confirm() {
        guard !password.isEmpty, !backoff.isWaiting else { return }
        let entered = password
        password = ""
        errorMessage = nil
        Task {
            var pw = Array(entered.utf8)
            errorMessage = await onConfirm(pw)
            pw.zeroize()
            backoff.start()
        }
    }
}
