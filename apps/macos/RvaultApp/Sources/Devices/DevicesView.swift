// SPDX-License-Identifier: AGPL-3.0-or-later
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
            case .revoke: "Remove this device?"
            case .revokeAndRotate: "Remove this device and change the key?"
            case .rotateKey: "Change the vault's encryption key?"
            }
        }
        var confirmLabel: String {
            switch kind {
            case .revoke: "Remove"
            case .revokeAndRotate: "Remove and Change Key"
            case .rotateKey: "Change Key"
            }
        }
        var message: String {
            switch kind {
            case .revoke:
                return "It can't sync any more and won't get new changes. Passwords it already has stay on it."
            case .revokeAndRotate:
                return "It can't sync any more, and the vault gets a new key, so nothing it kept can open new changes. " +
                    "Use this for a lost or stolen device."
            case .rotateKey:
                return "Your devices switch to a new key the next time they sync. Nothing else changes."
            }
        }
    }

    private(set) var devices: [DeviceEntry] = []
    /// No signed device list yet (R1+R2): offer "Confirm Your Devices".
    private(set) var needsGenesis = false
    /// The ceremony's rows while its sheet is open.
    var genesisCandidates: [GenesisCandidate]?
    private(set) var errorMessage: String?
    /// The raw code and core message behind `errorMessage`, shown only
    /// under "Details" for support. Never the headline.
    private(set) var errorDetail: String?
    /// The vault hasn't synced yet, so there's no device list to show.
    private(set) var neverSynced = false
    private(set) var statusNote: String?
    private(set) var isWorking = false
    var pendingAction: PendingAction?

    private let vault: Vault
    private let session: VaultSession

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
    }

    /// Opens the ceremony with the current candidate list. Needs a sync
    /// server: the list comes from it.
    func startGenesis() async {
        session.touch()
        do {
            guard let url = try await vault.syncServerURL(), !url.isEmpty else {
                errorMessage = "Set up sync first. The device list comes from the sync server."
                errorDetail = nil
                return
            }
            genesisCandidates = try await vault.epochGenesisCandidates(serverURL: url)
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            fail("Couldn't load your devices.", error)
        }
    }

    func commitGenesis(_ confirmed: [(pubkeyHex: String, label: String)], _ admins: [String]) async throws -> GenesisCommitResult {
        session.touch()
        return try await vault.epochGenesisCommit(confirmed: confirmed, admins: admins)
    }

    func finishGenesis(_ result: GenesisCommitResult) async {
        genesisCandidates = nil
        statusNote = result.status == "confirmed"
            ? "Device list confirmed."
            : "Saved on this device. It will finish the next time rvault syncs."
        await reload()
    }

    private func fail(_ message: String, _ error: Error) {
        errorMessage = message
        errorDetail = (error as? RvaultError)?.details
    }

    func reload() async {
        session.touch()
        do {
            devices = try await vault.deviceList()
            neverSynced = false
            // Offer the ceremony only when the core says no signed list
            // exists yet; on any error (e.g. a Tampered vault) offer nothing.
            do { needsGenesis = try await vault.epochState().needsGenesis } catch { needsGenesis = false }
            errorMessage = nil
            errorDetail = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            if let e = error as? RvaultError, e.isNeverSynced {
                neverSynced = true
                devices = []
                errorMessage = nil
                errorDetail = nil
                return
            }
            fail("Couldn't load devices.", error)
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
                    ? "Device removed and key changed on this Mac. It finishes the next time rvault syncs."
                    : "Device removed on this Mac. It finishes the next time rvault syncs."
            } else {
                statusNote = rotate ? "Device removed and key changed." : "Device removed."
            }
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            fail("Couldn't remove the device.", error)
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
                    statusNote = "Key changed."
                } catch {
                    statusNote = "Key changed on this Mac. Your other devices get it the next time rvault syncs."
                }
            } else if urlFetchFailed {
                statusNote = "Key changed on this Mac. Your other devices get it the next time rvault syncs."
            } else {
                statusNote = "Key changed."
            }
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            fail("Couldn't change the key.", error)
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
    @State private var removing: DeviceEntry?

    static func name(_ device: DeviceEntry) -> String {
        "Device \(device.pubkey_hex.uppercased().prefix(4))"
    }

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
                if !model.neverSynced {
                    Button {
                        model.pendingAction = .init(kind: .rotateKey)
                    } label: {
                        Label("Change Key…", systemImage: "key.horizontal")
                    }
                    .help("Do this after removing a device you no longer trust.")
                    .disabled(model.isWorking)
                }
            }
            .padding()

            if let errorMessage = model.errorMessage {
                VStack(alignment: .leading, spacing: 4) {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.red)
                    if let detail = model.errorDetail {
                        DisclosureGroup("Details") {
                            Text(detail)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        .font(.caption)
                    }
                }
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

            if model.needsGenesis {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "laptopcomputer.and.iphone").foregroundStyle(.tint)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Confirm Your Devices").font(.headline)
                        Text("rvault now keeps a signed list of the devices that can open this vault. Confirm which ones are yours, once.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Confirm…") { Task { await model.startGenesis() } }
                        .disabled(model.isWorking)
                }
                .padding(.horizontal)
                .padding(.bottom, 8)
            }

            Divider()

            if model.neverSynced {
                ContentUnavailableView {
                    Label("No Devices Yet", systemImage: "laptopcomputer.and.iphone")
                } description: {
                    Text("Devices appear here after this vault syncs. Turn on sync in Settings to use it on your other devices.")
                }
            } else if model.devices.isEmpty {
                Spacer()
                Text("No devices yet.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding()
                Spacer()
            } else {
                List(model.devices) { device in
                    DeviceRow(device: device, model: model, removing: $removing)
                }
                .listStyle(.inset)
                Text("Each code should match the one in that device's Devices screen.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal)
                    .padding(.vertical, 8)
            }
        }
        .frame(width: 440, height: 380)
        .task { await model.reload() }
        .sheet(isPresented: Binding(get: { model.genesisCandidates != nil }, set: { if !$0 { model.genesisCandidates = nil } })) {
            ConfirmDevicesView(
                candidates: model.genesisCandidates ?? [],
                selfModel: "Mac",
                commit: { c, a in try await model.commitGenesis(c, a) },
                onDone: { r in Task { await model.finishGenesis(r) } },
                onCancel: { model.genesisCandidates = nil }
            )
            .onAppear { session.pauseAutoLock() }
            .onDisappear { session.resumeAutoLock() }
        }
        .confirmationDialog(
            "Remove \(removing.map(Self.name) ?? "this device")?",
            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
            presenting: removing
        ) { device in
            Button("Remove Device", role: .destructive) {
                model.pendingAction = .init(kind: .revoke(device))
            }
            Button("Remove and Change Key", role: .destructive) {
                model.pendingAction = .init(kind: .revokeAndRotate(device))
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Choose Remove and Change Key if the device was lost or stolen.")
        }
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
    @Binding var removing: DeviceEntry?

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: device.is_self ? "laptopcomputer" : "laptopcomputer.and.iphone")
                .foregroundStyle(.tint)
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(DevicesView.name(device))
                Text(ConfirmDevicesModel.fingerprint(device.pubkey_hex))
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if device.is_self {
                Text("This Mac").font(.caption).foregroundStyle(.secondary)
            } else {
                Button("Remove…") { removing = device }
                    .disabled(model.isWorking)
            }
        }
        .padding(.vertical, 2)
    }
}
