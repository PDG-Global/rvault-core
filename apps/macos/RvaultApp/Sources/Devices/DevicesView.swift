// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Backs `DevicesView`: the paired-device list plus revoke / revoke+rotate /
/// rotate-key-now actions. Every destructive action is gated behind
/// `pendingAction`, which the view surfaces as a SwiftUI `.alert`
/// confirmation — never a blocking NSAlert, and never fired automatically.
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

    private func revoke(_ device: DeviceEntry, rotate: Bool) async {
        do {
            // Distinguish "no server configured" (local revoke is the complete
            // operation) from "couldn't read the server URL" (a throw) — in the
            // latter case the server was NOT notified, so report local-only
            // rather than unqualified success.
            let url: String?
            var urlFetchFailed = false
            do { url = try await vault.syncServerURL() } catch { url = nil; urlFetchFailed = true }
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

    private func rotateKeyNow() async {
        do {
            try await vault.keyRotate()
            // The key is rotated locally regardless; pushing it to the server is
            // best-effort. Report honestly: pushed, push-failed, couldn't-read-URL,
            // or no-server-configured (local is complete).
            let url: String?
            var urlFetchFailed = false
            do { url = try await vault.syncServerURL() } catch { url = nil; urlFetchFailed = true }
            if let url, !url.isEmpty {
                do {
                    _ = try await vault.sync(serverURL: url)
                    statusNote = "Key rotated and synced."
                } catch {
                    statusNote = "Key rotated locally — pushing the new key failed; retry sync."
                }
            } else if urlFetchFailed {
                statusNote = "Key rotated locally — couldn't read the server URL; sync to push the new key."
            } else {
                statusNote = "Key rotated."
            }
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't rotate key (\(error))."
        }
        await reload()
    }
}

/// Paired-device list with revoke / revoke+rotate per non-self device and a
/// standalone "rotate key now" action. Opened via
/// `Window("Devices", id: "devices")` from the menu-bar popover, only
/// reachable while the vault is unlocked — see `RvaultAppMain`.
struct DevicesView: View {
    let vault: Vault
    let session: VaultSession

    @State private var model: DevicesModel

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
        _model = State(initialValue: DevicesModel(vault: vault, session: session))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Devices").font(.headline)
                Spacer()
                Button {
                    model.pendingAction = .init(kind: .rotateKey)
                } label: {
                    Label("Rotate Key Now", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(model.isWorking)
            }
            .padding()

            if let errorMessage = model.errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .padding(.horizontal)
                    .padding(.bottom, 6)
            }
            if let note = model.statusNote {
                Text(note)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal)
                    .padding(.bottom, 6)
            }

            Divider()

            if model.devices.isEmpty {
                Spacer()
                Text("No devices yet.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding()
                Spacer()
            } else {
                List(model.devices) { device in
                    DeviceRow(device: device, model: model)
                }
                .listStyle(.inset)
            }
        }
        .frame(width: 440, height: 380)
        .task { await model.reload() }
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

private struct DeviceRow: View {
    let device: DeviceEntry
    var model: DevicesModel

    var body: some View {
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
            if !device.is_self {
                Button("Revoke") {
                    model.pendingAction = .init(kind: .revoke(device))
                }
                .disabled(model.isWorking)
                Button("Revoke & Rotate") {
                    model.pendingAction = .init(kind: .revokeAndRotate(device))
                }
                .disabled(model.isWorking)
            }
        }
        .padding(.vertical, 2)
    }
}
