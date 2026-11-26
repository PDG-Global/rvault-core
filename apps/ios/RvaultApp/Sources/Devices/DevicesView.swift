// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Backs `DevicesView`: the paired-device list plus revoke / revoke+rotate /
/// rotate-key-now actions. Every destructive action is gated behind
/// `pendingAction`, which the view surfaces as a SwiftUI `.alert`
/// confirmation — never fired automatically. Mirrors the macOS
/// `DevicesModel` exactly (same RvaultKit call patterns — the API is
/// shared).
@Observable @MainActor
final class DevicesModel {
    struct PendingAction: Identifiable {
        enum Kind {
            case revoke(DeviceEntry)
            case revokeAndRotate(DeviceEntry)
            case rotateKey
        }
        let kind: Kind

        var id: String {
            switch kind {
            case .revoke(let d): "revoke-\(d.pubkey_hex)"
            case .revokeAndRotate(let d): "revoke-rotate-\(d.pubkey_hex)"
            case .rotateKey: "rotate-key"
            }
        }
        var title: String {
            switch kind {
            case .revoke: "Revoke this device?"
            case .revokeAndRotate: "Revoke device and rotate key?"
            case .rotateKey: "Rotate the vault's encryption key?"
            }
        }
        var confirmLabel: String {
            switch kind {
            case .revoke: "Revoke"
            case .revokeAndRotate: "Revoke & Rotate"
            case .rotateKey: "Rotate"
            }
        }
        var message: String {
            switch kind {
            case .revoke:
                return "This device immediately loses the ability to sync or decrypt future vault updates."
            case .revokeAndRotate:
                return "This device loses access immediately, and the vault's encryption key is rotated so it " +
                    "can't decrypt future updates even from cached key material."
            case .rotateKey:
                return "Generates a new key-wrapping key and re-wraps the vault key for every currently-approved device."
            }
        }
    }

    private(set) var devices: [DeviceEntry] = []
    private(set) var errorMessage: String?
    private(set) var statusNote: String?
    private(set) var isWorking = false
    var pendingAction: PendingAction?

    private let vault: Vault
    private let session: VaultSession

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
    }

    func reload() async {
        session.touch()
        do {
            devices = try await vault.deviceList()
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't load devices (\(error))."
        }
    }

    /// Runs a confirmed `pendingAction`. Called only from the view's
    /// `.alert` confirm button, i.e. always after explicit user consent.
    func perform(_ action: PendingAction) async {
        session.touch()
        pendingAction = nil
        isWorking = true
        defer { isWorking = false }
        switch action.kind {
        case .revoke(let device):
            await revoke(device, rotate: false)
        case .revokeAndRotate(let device):
            await revoke(device, rotate: true)
        case .rotateKey:
            await rotateKeyNow()
        }
    }

    /// `vault.syncServerURL()` (`Models+Sync.swift`) returns `nil` when no
    /// server is configured (a legitimate, expected state — this vault may
    /// be local-only) but THROWS on an actual failure to read it. Those are
    /// different situations for a security-relevant action like revoke: if
    /// the fetch merely returned "no server", passing `serverURL: nil`
    /// through to `deviceRevoke` is exactly correct and the revoke is
    /// genuinely complete. If the fetch THREW, we still don't know whether
    /// a server is configured, so we must NOT claim the revocation reached
    /// it — `deviceRevoke` still runs (recording the revoke locally so it
    /// pushes on the next successful sync), but the status note says so
    /// honestly instead of an unqualified "revoked".
    private func revoke(_ device: DeviceEntry, rotate: Bool) async {
        var url: String?
        var urlFetchFailed = false
        do {
            url = try await vault.syncServerURL()
        } catch {
            urlFetchFailed = true
        }

        do {
            try await vault.deviceRevoke(pub: device.pubkey_hex, rotate: rotate, serverURL: url)
            if urlFetchFailed {
                statusNote = rotate
                    ? "Device revoked and key rotated locally — sync to complete removal on the server."
                    : "Device revoked locally — sync to complete removal on the server."
            } else {
                statusNote = rotate ? "Device revoked and key rotated." : "Device revoked."
            }
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't revoke device (\(error))."
        }
        await reload()
    }

    /// Same thrown-vs-legitimately-absent distinction as `revoke` above:
    /// `keyRotate()` itself is always local and, if it throws, is reported
    /// as a failure outright. Once it succeeds, pushing the new
    /// wrapped-key material out is best-effort — but "no server configured"
    /// (fetch returns `nil` without throwing) and "couldn't tell whether a
    /// server is configured" (fetch threw) get different status notes so
    /// the user isn't told other devices have the new key when we don't
    /// actually know that.
    private func rotateKeyNow() async {
        do {
            try await vault.keyRotate()
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't rotate key (\(error))."
            await reload()
            return
        }
        errorMessage = nil

        var url: String?
        var urlFetchFailed = false
        do {
            url = try await vault.syncServerURL()
        } catch {
            urlFetchFailed = true
        }

        if let url, !url.isEmpty {
            let pushed = (try? await vault.sync(serverURL: url)) != nil
            statusNote = pushed
                ? "Key rotated."
                : "Key rotated locally — sync to finish updating other devices."
        } else if urlFetchFailed {
            statusNote = "Key rotated locally — sync to finish updating other devices."
        } else {
            // No server configured at all — a purely local vault, nothing
            // to push, so this genuinely is complete.
            statusNote = "Key rotated."
        }
        await reload()
    }
}

/// Paired-device list with revoke / revoke+rotate per non-self device and a
/// standalone "rotate key now" action. Presented from `ItemListView`'s
/// toolbar menu, only reachable while the vault is unlocked.
struct DevicesView: View {
    let vault: Vault
    let session: VaultSession

    @Environment(\.dismiss) private var dismiss
    @State private var model: DevicesModel

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
        _model = State(initialValue: DevicesModel(vault: vault, session: session))
    }

    var body: some View {
        NavigationStack {
            List {
                if let errorMessage = model.errorMessage {
                    Text(errorMessage).font(.caption).foregroundStyle(.red)
                }
                if let note = model.statusNote {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }

                if model.devices.isEmpty {
                    Text("No devices yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Section("Devices") {
                        ForEach(model.devices) { device in
                            DeviceRow(device: device, model: model)
                        }
                    }
                }

                Section {
                    Button {
                        model.pendingAction = .init(kind: .rotateKey)
                    } label: {
                        Label("Rotate Key Now", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(model.isWorking)
                }
            }
            .navigationTitle("Devices")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
            .task { await model.reload() }
            .refreshable { await model.reload() }
            .alert(
                model.pendingAction?.title ?? "",
                isPresented: Binding(
                    get: { model.pendingAction != nil },
                    set: { if !$0 { model.pendingAction = nil } }
                ),
                presenting: model.pendingAction
            ) { action in
                Button("Cancel", role: .cancel) { model.pendingAction = nil }
                Button(action.confirmLabel, role: .destructive) {
                    Task { await model.perform(action) }
                }
            } message: { action in
                Text(action.message)
            }
        }
    }
}

private struct DeviceRow: View {
    let device: DeviceEntry
    var model: DevicesModel

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(device.pubkey_hex)
                        .font(.system(.callout, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if device.is_self {
                        Text("This device").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
            }
            if !device.is_self {
                HStack {
                    Button("Revoke", role: .destructive) {
                        model.pendingAction = .init(kind: .revoke(device))
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.isWorking)
                    Button("Revoke & Rotate", role: .destructive) {
                        model.pendingAction = .init(kind: .revokeAndRotate(device))
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.isWorking)
                }
            }
        }
        .padding(.vertical, 2)
    }
}
