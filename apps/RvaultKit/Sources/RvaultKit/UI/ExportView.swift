// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import UniformTypeIdentifiers
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

/// The Export Vault flow (R9 UX spec §2), shared by the macOS sheet and the
/// iOS screen. Steps and copy come from the spec; only the save-location
/// step differs per platform (NSSavePanel vs. a document picker).
public struct ExportView: View {
    let vault: Vault
    @State private var model: ExportModel
    @State private var exportedURL: URL?
    #if canImport(UIKit)
    @State private var pickerItem: PickerItem?
    @State private var pickerCancelled = false
    #endif
    let onClose: () -> Void

    public init(vault: Vault, vaultPath: URL, onVaultChanged: @escaping @MainActor () -> Void, onClose: @escaping () -> Void) {
        self.vault = vault
        self.onClose = onClose
        _model = State(initialValue: ExportModel(vaultPath: vaultPath, onVaultChanged: onVaultChanged))
    }

    public var body: some View {
        #if os(iOS)
        iOSBody
            .onAppear { model.backoff.start() }
            .onDisappear { model.wipeSecrets(); model.backoff.stop() }
        #else
        VStack(alignment: .leading, spacing: 12) {
            Text("Export Vault").font(.headline)
            switch model.step {
            case .explain: explain
            case .verify: verify
            case .passphrase: passphrase
            case .location: location
            case .done(let summary): done(summary)
            }
        }
        .padding()
        .onAppear { model.backoff.start() }
        .onDisappear { model.wipeSecrets(); model.backoff.stop() }
        #endif
    }

    #if os(iOS)
    // MARK: - iOS: a grouped form per step, Cancel in the bar, the step's
    // action as one prominent button. Same steps and wording as the Mac.

    private var iOSBody: some View {
        Form {
            switch model.step {
            case .explain:
                Section {
                    Text("This saves every login to a KeePass file (.kdbx), protected by a passphrase you choose. Anyone with the file and the passphrase can read every password in it. Keep both somewhere safe, apart from each other.")
                } footer: {
                    Text("The file is a snapshot. It won't update when your vault changes.")
                }
                primaryRow("Continue", enabled: true) { model.goToVerify() }

            case .verify:
                Section {
                    SecureField("Master password", text: $model.currentPassword)
                        .accessibilityLabel("Master password")
                        .disabled(model.isWorking || model.backoff.isWaiting)
                        .onSubmit { Task { await model.verify() } }
                } header: {
                    Text("Master Password")
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        FormErrorText(message: model.backoff.message ?? model.verifyError)
                        Text("Enter your master password to continue. Touch ID and Face ID can't be used here.")
                    }
                }
                primaryRow("Continue", enabled: !model.currentPassword.isEmpty && !model.isWorking && !model.backoff.isWaiting) {
                    Task { await model.verify() }
                }

            case .passphrase:
                Section {
                    SecureField("Export passphrase", text: $model.passphrase)
                        .accessibilityLabel("Export passphrase")
                    SecureField("Confirm", text: $model.confirm)
                        .accessibilityLabel("Confirm export passphrase")
                        .onSubmit { model.continueToLocation() }
                } header: {
                    Text("Export Passphrase")
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        if !model.passphrase.isEmpty {
                            Text("Strength: \(model.strength.rawValue)")
                        }
                        FormErrorText(message: model.passphraseError)
                        FormErrorText(message: model.confirmError)
                        Text("Tip: several random words, like \"orbit candle maple tunnel\", are easy to remember and hard to guess.")
                    }
                }
                primaryRow("Continue", enabled: model.canContinueFromPassphrase) { model.continueToLocation() }

            case .location:
                Section {
                    if model.showSpinner {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Exporting…")
                        }
                        .accessibilityElement(children: .combine)
                    } else {
                        Text("Choose where to save the file.")
                    }
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        FormErrorText(message: model.exportError)
                        if pickerCancelled {
                            Text("Nothing was saved. Choose a location to try again.")
                        }
                    }
                }
                primaryRow("Choose Location…", enabled: !model.isWorking) { chooseLocation() }

            case .done(let s):
                Section {
                    Label {
                        Text("Exported \(s.logins) \(s.logins == 1 ? "login" : "logins") (\(s.withTotp) with two-factor codes).")
                    } icon: {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                    }
                    if s.skipped > 0 {
                        Text(s.skipped == 1
                             ? "1 item wasn't exported because KeePass can't hold it."
                             : "\(s.skipped) items weren't exported because KeePass can't hold them.")
                            .foregroundStyle(.secondary)
                    }
                } footer: {
                    if let url = exportedURL, Self.isSynced(url) {
                        Text("This folder syncs to the cloud. Your export was copied off this device.")
                    }
                }
                primaryRow("Done", enabled: true) { onClose() }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Export Vault")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        .toolbar {
            if !isDone {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { onClose() }
                        .disabled(model.isWorking)
                }
            }
        }
        .sheet(item: $pickerItem) { item in
            DocumentExporter(url: item.url) { picked in
                removeTemp(item.url)
                pickerItem = nil
                if let picked {
                    exportedURL = picked
                    model.finish()
                } else {
                    pickerCancelled = true
                }
            }
        }
    }

    private var isDone: Bool {
        if case .done = model.step { return true }
        return false
    }

    /// The step's action: one full-width prominent button under the form.
    private func primaryRow(_ title: String, enabled: Bool, action: @escaping () -> Void) -> some View {
        Section {
            Button(action: action) {
                Text(title).frame(maxWidth: .infinity, minHeight: 34)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!enabled)
        }
        .listRowInsets(EdgeInsets())
        .listRowBackground(Color.clear)
    }
    #endif

    // MARK: - Steps

    private var explain: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("This saves every login to a KeePass file (.kdbx), protected by a passphrase you choose. Anyone with the file and the passphrase can read every password in it. Keep both somewhere safe, apart from each other.")
            Text("The file is a snapshot. It won't update when your vault changes.")
                .foregroundStyle(.secondary)
            buttons(primary: "Continue", enabled: true) { model.goToVerify() }
        }
    }

    private var verify: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Enter your master password to continue. Touch ID and Face ID can't be used here.")
                .font(.callout)
            SecureField("Master password", text: $model.currentPassword)
                .accessibilityLabel("Master password")
                .disabled(model.isWorking || model.backoff.isWaiting)
                .onSubmit { Task { await model.verify() } }
            FormErrorText(message: model.backoff.message ?? model.verifyError)
            buttons(primary: "Continue", enabled: !model.currentPassword.isEmpty && !model.isWorking && !model.backoff.isWaiting) {
                Task { await model.verify() }
            }
        }
    }

    private var passphrase: some View {
        VStack(alignment: .leading, spacing: 8) {
            SecureField("Export passphrase", text: $model.passphrase)
                .accessibilityLabel("Export passphrase")
            if !model.passphrase.isEmpty {
                Text("Strength: \(model.strength.rawValue)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            FormErrorText(message: model.passphraseError)
            SecureField("Confirm", text: $model.confirm)
                .accessibilityLabel("Confirm export passphrase")
                .onSubmit { model.continueToLocation() }
            FormErrorText(message: model.confirmError)
            Text("Tip: several random words, like \"orbit candle maple tunnel\", are easy to remember and hard to guess.")
                .font(.caption)
                .foregroundStyle(.secondary)
            buttons(primary: "Continue", enabled: model.canContinueFromPassphrase) { model.continueToLocation() }
        }
    }

    private var location: some View {
        VStack(alignment: .leading, spacing: 8) {
            if model.showSpinner {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Exporting…")
                }
                .accessibilityElement(children: .combine)
            } else {
                Text("Choose where to save the file.")
            }
            FormErrorText(message: model.exportError)
            #if canImport(UIKit)
            if pickerCancelled {
                Text("Nothing was saved. Choose a location to try again.").font(.caption).foregroundStyle(.secondary)
            }
            #endif
            buttons(primary: "Choose Location…", enabled: !model.isWorking, cancelEnabled: !model.isWorking) { chooseLocation() }
        }
        #if canImport(UIKit)
        .sheet(item: $pickerItem) { item in
            DocumentExporter(url: item.url) { picked in
                removeTemp(item.url)
                pickerItem = nil
                if let picked {
                    exportedURL = picked
                    model.finish()
                } else {
                    pickerCancelled = true
                }
            }
        }
        #endif
    }

    private func done(_ s: ExportSummary) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Exported \(s.logins) \(s.logins == 1 ? "login" : "logins") (\(s.withTotp) with two-factor codes).")
            if s.skipped > 0 {
                Text(s.skipped == 1
                     ? "1 item wasn't exported because KeePass can't hold it."
                     : "\(s.skipped) items weren't exported because KeePass can't hold them.")
                    .foregroundStyle(.secondary)
            }
            #if canImport(UIKit)
            if let url = exportedURL, Self.isSynced(url) {
                Text("This folder syncs to the cloud. Your export was copied off this device.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            #endif
            HStack {
                #if canImport(AppKit)
                if let url = exportedURL {
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                }
                #endif
                Spacer()
                Button("Done") { onClose() }.keyboardShortcut(.defaultAction)
            }
        }
    }

    /// Cancel / primary button row shared by the steps.
    private func buttons(primary: String, enabled: Bool, cancelEnabled: Bool = true, action: @escaping () -> Void) -> some View {
        HStack {
            Button("Cancel", role: .cancel) { onClose() }
                .keyboardShortcut(.cancelAction)
                .disabled(!cancelEnabled)
            Spacer()
            Button(primary, action: action)
                .keyboardShortcut(.defaultAction)
                .disabled(!enabled)
        }
    }

    private static func defaultFileName() -> String {
        let f = DateFormatter()
        f.calendar = Calendar(identifier: .gregorian)
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return "rvault-export-\(f.string(from: Date())).kdbx"
    }

    // MARK: - Platform: choosing where to save

    #if canImport(AppKit)
    private func chooseLocation() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = Self.defaultFileName()
        panel.directoryURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        panel.allowedContentTypes = [UTType(filenameExtension: "kdbx") ?? .data]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if Self.isSynced(url.deletingLastPathComponent()), !Self.confirmSyncedSave() { return }
        // The panel's own replace prompt was the confirmation.
        let force = FileManager.default.fileExists(atPath: url.path)
        Task {
            if await model.export(vault: vault, to: url, force: force) { exportedURL = url }
        }
    }

    /// True for iCloud Drive and other cloud-synced folders (Dropbox, Google
    /// Drive, OneDrive via File Provider all live under ~/Library/CloudStorage).
    /// Walks up from `dir` because with iCloud "Desktop & Documents" on, a
    /// subfolder of ~/Documents can report not-ubiquitous while an ancestor
    /// does, and resolves symlinks so the real iCloud path is seen.
    static func isSynced(_ dir: URL) -> Bool {
        var url = dir.standardizedFileURL.resolvingSymlinksInPath()
        let path = url.path
        if path.contains("/Library/Mobile Documents/") || path.contains("/Library/CloudStorage/") { return true }
        while url.path != "/" {
            if FileManager.default.isUbiquitousItem(at: url) { return true }
            if (try? url.resourceValues(forKeys: [.isUbiquitousItemKey]))?.isUbiquitousItem == true { return true }
            url.deleteLastPathComponent()
        }
        return false
    }

    private static func confirmSyncedSave() -> Bool {
        let alert = NSAlert()
        alert.messageText = "This folder syncs to the cloud."
        alert.informativeText = "Your export would be copied off this device."
        alert.addButton(withTitle: "Choose Another Location")   // default
        alert.addButton(withTitle: "Save Anyway")
        return alert.runModal() == .alertSecondButtonReturn
    }
    #elseif canImport(UIKit)
    private struct PickerItem: Identifiable { let id = UUID(); let url: URL }

    /// Writes to the temp directory (excluded from backup), then hands the
    /// file to the document picker. The temp file is deleted whatever the
    /// outcome.
    private func chooseLocation() {
        pickerCancelled = false
        var tmp = FileManager.default.temporaryDirectory.appendingPathComponent(Self.defaultFileName())
        Task {
            guard await model.export(vault: vault, to: tmp, force: true, advance: false) else { return }
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? tmp.setResourceValues(values)
            pickerItem = PickerItem(url: tmp)
        }
    }

    private func removeTemp(_ url: URL) { try? FileManager.default.removeItem(at: url) }

    static func isSynced(_ url: URL) -> Bool {
        let dir = url.deletingLastPathComponent()
        if FileManager.default.isUbiquitousItem(at: dir) || FileManager.default.isUbiquitousItem(at: url) { return true }
        let path = dir.path
        return path.contains("/Mobile Documents/") || path.contains("/File Provider Storage/")
    }
    #endif
}

#if canImport(UIKit)
/// `UIDocumentPickerViewController` in export mode, copying the temp file to
/// the chosen destination. Reports the saved URL, or nil if cancelled.
private struct DocumentExporter: UIViewControllerRepresentable {
    let url: URL
    let onFinish: (URL?) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forExporting: [url], asCopy: true)
        picker.delegate = context.coordinator
        return picker
    }
    func updateUIViewController(_ vc: UIDocumentPickerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(onFinish: onFinish) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onFinish: (URL?) -> Void
        init(onFinish: @escaping (URL?) -> Void) { self.onFinish = onFinish }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) { onFinish(urls.first) }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { onFinish(nil) }
    }
}
#endif
