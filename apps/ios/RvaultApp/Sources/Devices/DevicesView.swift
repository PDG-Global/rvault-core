// SPDX-License-Identifier: AGPL-3.0-or-later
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
                    ? "Device removed and key changed on this iPhone. It finishes the next time rvault syncs."
                    : "Device removed on this iPhone. It finishes the next time rvault syncs."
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
            fail("Couldn't change the key.", error)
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
                ? "Key changed."
                : "Key changed on this iPhone. Your other devices get it the next time rvault syncs."
        } else if urlFetchFailed {
            statusNote = "Key changed on this iPhone. Your other devices get it the next time rvault syncs."
        } else {
            // No server configured at all — a purely local vault, nothing
            // to push, so this genuinely is complete.
            statusNote = "Key changed."
        }
        await reload()
    }
}

/// The devices that can open this vault: each as a name and its short
/// code (never the full key), this iPhone marked. Remove is a swipe
/// action with a plain confirmation; changing the key sits under the list
/// with one line saying when to use it. Before the first sync there's no
/// list, so the screen says so and offers sync setup instead of an error.
struct DevicesView: View {
    let vault: Vault
    let session: VaultSession
    var onSetUpSync: (() -> Void)? = nil

    @Environment(\.dismiss) private var dismiss
    @State private var model: DevicesModel
    @State private var removing: DeviceEntry?

    init(vault: Vault, session: VaultSession, onSetUpSync: (() -> Void)? = nil) {
        self.vault = vault
        self.session = session
        self.onSetUpSync = onSetUpSync
        _model = State(initialValue: DevicesModel(vault: vault, session: session))
    }

    var body: some View {
        NavigationStack {
            Group {
                if model.neverSynced {
                    ContentUnavailableView {
                        Label("No Devices Yet", systemImage: "laptopcomputer.and.iphone")
                    } description: {
                        Text("Devices appear here after this vault syncs. Turn on sync to use it on your other devices.")
                    } actions: {
                        if let onSetUpSync {
                            Button("Set Up Sync") { onSetUpSync() }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                } else {
                    list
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
            .sheet(isPresented: Binding(get: { model.genesisCandidates != nil }, set: { if !$0 { model.genesisCandidates = nil } })) {
                ConfirmDevicesView(
                    candidates: model.genesisCandidates ?? [],
                    selfModel: "iPhone",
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
                titleVisibility: .visible,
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

    private var list: some View {
        List {
            if let errorMessage = model.errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    if let detail = model.errorDetail {
                        DisclosureGroup("Details") {
                            Text(detail)
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                }
            }
            if let note = model.statusNote {
                Section {
                    Label(note, systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.secondary)
                }
            }

            if model.needsGenesis {
                Section {
                    Button {
                        Task { await model.startGenesis() }
                    } label: {
                        Label("Confirm Your Devices", systemImage: "checkmark.shield")
                    }
                    .disabled(model.isWorking)
                } footer: {
                    Text("rvault now keeps a signed list of the devices that can open this vault. Confirm which ones are yours, once.")
                }
            }

            Section {
                ForEach(model.devices) { device in
                    DeviceRow(device: device)
                        .swipeActions(edge: .trailing) {
                            if !device.is_self {
                                Button("Remove", role: .destructive) { removing = device }
                                    .disabled(model.isWorking)
                            }
                        }
                }
            } header: {
                Text("This vault opens on")
            } footer: {
                if model.devices.count > 1 {
                    Text("Swipe left on a device to remove it. Each code should match the one in that device's Devices screen.")
                }
            }

            Section {
                Button {
                    model.pendingAction = .init(kind: .rotateKey)
                } label: {
                    Label("Change Encryption Key", systemImage: "key.horizontal")
                }
                .disabled(model.isWorking)
            } footer: {
                Text("Do this after removing a device you no longer trust.")
            }
        }
    }

    static func name(_ device: DeviceEntry) -> String {
        "Device \(device.pubkey_hex.uppercased().prefix(4))"
    }
}

private struct DeviceRow: View {
    let device: DeviceEntry

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: device.is_self ? "iphone" : "laptopcomputer.and.iphone")
                .font(.title3)
                .foregroundStyle(Color.accentColor)
                .frame(width: 30)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(DevicesView.name(device))
                Text(ConfirmDevicesModel.fingerprint(device.pubkey_hex))
                    .font(.footnote.monospaced())
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Code \(ConfirmDevicesModel.fingerprint(device.pubkey_hex))")
            }
            Spacer()
            if device.is_self {
                Text("This iPhone")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}
