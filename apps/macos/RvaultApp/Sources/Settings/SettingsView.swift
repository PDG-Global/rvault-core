// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Non-secret app preferences persisted in `UserDefaults.standard`.
/// `SettingsView` is the only writer, but `clipboardClearSeconds` is also
/// read from `Items/ItemRowView.swift`'s copy-password action, and
/// `serverURL` from wherever a future sync trigger needs the last-configured
/// address. Nothing stored here is secret — the master password itself
/// never touches `UserDefaults` (see `KeychainStore` for that, which is
/// biometric-gated Keychain storage instead).
/// `@MainActor`-isolated because `UserDefaults` isn't `Sendable`; every
/// caller (SwiftUI view bodies/models) is already on `MainActor`, so this
/// adds no extra hopping.
@MainActor
enum AppSettings {
    private static let defaults = UserDefaults.standard
    private static let serverURLKey = "rvault.settings.serverURL"
    private static let clipboardClearSecondsKey = "rvault.settings.clipboardClearSeconds"

    static var serverURL: String {
        get { defaults.string(forKey: serverURLKey) ?? "" }
        set { defaults.set(newValue, forKey: serverURLKey) }
    }

    /// Seconds before the clipboard is cleared after copying a password.
    /// Defaults to 30 (the value the copy path used before this setting
    /// existed) until the user changes it.
    static var clipboardClearSeconds: TimeInterval {
        get {
            let v = defaults.double(forKey: clipboardClearSecondsKey)
            return v > 0 ? v : 30
        }
        set { defaults.set(newValue, forKey: clipboardClearSecondsKey) }
    }
}

/// The `Settings { }` scene body. Reachable at any time the app is running
/// (empty/locked/unlocked) — the parts that need a live vault (server-URL
/// prefill/Sync Now, Touch ID enable) simply no-op or show a note when the
/// vault isn't currently unlocked, rather than requiring it.
struct SettingsView: View {
    var session: VaultSession

    @State private var serverURL: String = AppSettings.serverURL
    @State private var clipboardClearSeconds: Double = AppSettings.clipboardClearSeconds
    @State private var useTouchID: Bool = BiometricManager.shared.isEnabled
    @State private var showingPasswordPrompt = false
    @State private var errorMessage: String?
    @State private var syncStatus: String?
    @State private var isSyncing = false
    @State private var showingExport = false
    @State private var showingChangePassword = false
    @Environment(\.openWindow) private var openWindow

    private var vault: Vault? {
        if case .unlocked(let v) = session.state { return v }
        return nil
    }

    var body: some View {
        Form {
            Section("Sync Server") {
                TextField("Server URL", text: $serverURL, prompt: Text("https://sync.example.com"))
                    .textFieldStyle(.roundedBorder)
                    .onChange(of: serverURL) { _, new in AppSettings.serverURL = new }

                HStack {
                    Button("Sync Now") { syncNow() }
                        .disabled(isSyncing || vault == nil || serverURL.trimmingCharacters(in: .whitespaces).isEmpty)
                    if isSyncing {
                        ProgressView().controlSize(.small)
                    }
                    if vault == nil {
                        Text("Unlock the vault to sync.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if let syncStatus {
                    Text(syncStatus).font(.caption).foregroundStyle(.secondary)
                }
            }

            Section("Auto-Lock") {
                Stepper(
                    value: Binding(
                        get: { session.autoLockSeconds },
                        set: { session.autoLockSeconds = $0 }
                    ),
                    in: 30...3600,
                    step: 30
                ) {
                    Text("Lock after \(Int(session.autoLockSeconds)) seconds idle")
                }
            }

            Section("Clipboard") {
                Stepper(value: $clipboardClearSeconds, in: 5...300, step: 5) {
                    Text("Clear copied passwords after \(Int(clipboardClearSeconds)) seconds")
                }
                .onChange(of: clipboardClearSeconds) { _, new in AppSettings.clipboardClearSeconds = new }
            }

            Section("Touch ID") {
                Toggle(
                    "Use Touch ID to unlock",
                    isOn: Binding(
                        get: { useTouchID },
                        set: { newValue in
                            if newValue {
                                showingPasswordPrompt = true
                            } else {
                                disableTouchID()
                            }
                        }
                    )
                )
                .disabled(vault == nil)
                if let errorMessage {
                    Text(errorMessage).font(.caption).foregroundStyle(.red)
                }
            }

            Section("Vault") {
                HStack {
                    Button("Export Vault…") { showingExport = true }
                    Button("Change Master Password…") { showingChangePassword = true }
                }
                .disabled(vault == nil)
                if vault == nil {
                    Text("Unlock the vault first.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .padding()
        .frame(width: 440, height: 460)
        .task {
            // Prefill from the vault's own record of its last sync server,
            // if it has one — can be more current than UserDefaults (e.g.
            // right after a pair-in that inherited a server URL from the
            // inviting device).
            guard let vault, let known = try? await vault.syncServerURL(), !known.isEmpty else { return }
            serverURL = known
            AppSettings.serverURL = known
        }
        .sheet(isPresented: $showingPasswordPrompt) {
            TouchIDEnablePrompt(
                onCancel: { showingPasswordPrompt = false },
                onConfirm: { pw in await enableTouchID(masterPassword: pw) }
            )
        }
        .sheet(isPresented: $showingExport) {
            if let vault {
                ExportView(
                    vault: vault,
                    vaultPath: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup),
                    onVaultChanged: { Task { await session.lockForVaultChange() } },
                    onClose: { showingExport = false }
                )
                .frame(width: 400)
                .onAppear { session.pauseAutoLock() }
                .onDisappear { session.resumeAutoLock() }
            }
        }
        .sheet(isPresented: $showingChangePassword) {
            if let vault {
                ChangePasswordView(
                    vault: vault,
                    biometryName: "Touch ID",
                    onVaultChanged: { Task { await session.lockForVaultChange() } },
                    onClose: { showingChangePassword = false; useTouchID = BiometricManager.shared.isEnabled },
                    onGoToDevices: { showingChangePassword = false; openWindow(id: "devices") }
                )
                .frame(width: 400)
                .onAppear { session.pauseAutoLock() }
                .onDisappear { session.resumeAutoLock() }
            }
        }
        // Locking (sleep, manual lock, vault changed) closes any open flow.
        .onChange(of: session.isUnlocked) { _, unlocked in
            if !unlocked {
                showingExport = false
                showingChangePassword = false
                showingPasswordPrompt = false
            }
            useTouchID = BiometricManager.shared.isEnabled
        }
    }

    private func syncNow() {
        guard let vault else { return }
        let url = serverURL.trimmingCharacters(in: .whitespaces)
        guard !url.isEmpty else { return }
        session.touch()
        isSyncing = true
        syncStatus = nil
        Task {
            defer { isSyncing = false }
            do {
                let report = try await vault.sync(serverURL: url)
                syncStatus = "Synced — pushed \(report.pushed), pulled \(report.pulled)."
            } catch {
                if session.handleVaultChanged(error) { return }
                syncStatus = (error as? RvaultError)?.isRateLimited == true ? SyncCopy.rateLimited : SyncCopy.failed
            }
        }
    }

    /// Returns an inline error for the sheet, or nil when it should close
    /// (success, or the vault locked under us).
    private func enableTouchID(masterPassword pw: [UInt8]) async -> String? {
        do {
            try await session.enableBiometric(masterPassword: pw)
            useTouchID = true
            errorMessage = nil
            showingPasswordPrompt = false
            return nil
        } catch {
            useTouchID = false
            if session.handleVaultChanged(error) { return nil }
            if error is UnlockBackoff.Waiting { return nil }
            if let e = error as? RvaultError, e.isBadPassword { return UnlockCopy.wrongPassword }
            return "Couldn't turn on Touch ID."
        }
    }

    private func disableTouchID() {
        Task {
            do {
                try await session.disableBiometric()
                useTouchID = false
                errorMessage = nil
            } catch {
                useTouchID = BiometricManager.shared.isEnabled
                if session.handleVaultChanged(error) { return }
                errorMessage = "Couldn't turn off Touch ID."
            }
        }
    }
}

/// Captures the master password (as `[UInt8]`) needed to turn on Touch ID
/// (same style as the export re-verify step). The bytes are handed to
/// `onConfirm` and zeroed as soon as it finishes; nothing here retains them. (The
/// `SecureField`'s own `String` backing isn't reliably zeroizable, but nobody
/// keeps a reference to it either — `password` falls out of scope once the
/// sheet is dismissed.)
private struct TouchIDEnablePrompt: View {
    var onCancel: () -> Void
    var onConfirm: ([UInt8]) async -> String?

    @State private var password = ""
    @State private var backoff = BackoffTimer()
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Turn On Touch ID").font(.headline)
            Text("Enter your master password to turn on Touch ID")
                .font(.caption)
                .foregroundStyle(.secondary)
            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel("Master password")
                .disabled(backoff.isWaiting)
                .onSubmit { confirm() }
            if let text = backoff.message ?? errorMessage {
                Text(text).font(.caption).foregroundStyle(.red)
            }
            HStack {
                Button("Cancel", role: .cancel) { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Turn On") { confirm() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.isEmpty || backoff.isWaiting)
            }
        }
        .padding()
        .frame(width: 320)
        .onAppear { backoff.start() }
        .onDisappear { backoff.stop() }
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
