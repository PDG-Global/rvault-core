// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import AuthenticationServices
import RvaultKit

/// The AutoFill extension's own small UI: unlock the shared vault (Face
/// ID/Touch ID first, manual master password as fallback), then pick which
/// stored login to hand back to the requesting app/Safari. Mirrors the
/// macOS `RvaultAutoFill/Sources/AutoFillUnlockView.swift` (pure SwiftUI —
/// no AppKit/UIKit dependency in this file itself) with layout tweaks for
/// iOS's full-screen extension presentation instead of a fixed-size popover.
///
/// Secret-hygiene lifecycle: the vault is opened only once the master
/// password is known (`openAndList`), kept open ONLY while the pick list is
/// on screen, and closed the moment a credential is fetched (`select(_:)`)
/// or the flow is cancelled/torn down (`cleanupAndCancel`). The fetched
/// password never lives in a stored property — `select(_:)` hands
/// `detail.password` straight into `ASPasswordCredential` and then drops it.
struct AutoFillUnlockView: View {
    let serviceIdentifiers: [ASCredentialServiceIdentifier]
    var preferredIdentity: ASPasswordCredentialIdentity?
    let onCredential: (ASPasswordCredential) -> Void
    let onCancel: () -> Void

    init(
        serviceIdentifiers: [ASCredentialServiceIdentifier],
        preferredIdentity: ASPasswordCredentialIdentity? = nil,
        onCredential: @escaping (ASPasswordCredential) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.serviceIdentifiers = serviceIdentifiers
        self.preferredIdentity = preferredIdentity
        self.onCredential = onCredential
        self.onCancel = onCancel
    }

    private enum Phase {
        case authenticating
        case locked(message: String?)
        case picking([ItemSummary])
        case working
        case empty
    }

    @State private var phase: Phase = .authenticating
    @State private var manualPassword: String = ""
    @State private var openVault: Vault?
    @State private var backoff = BackoffTimer()

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                content
                Spacer(minLength: 0)
            }
            .padding()
            .navigationTitle("rvault AutoFill")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { cleanupAndCancel() }
                }
            }
        }
        .task {
            BiometricManager.shared.purgeLegacyPasswordItem()
            backoff.start()
            await attemptBiometricUnlock()
        }
    }

    @ViewBuilder
    private var content: some View {
        switch phase {
        case .authenticating, .working:
            HStack {
                Spacer()
                ProgressView()
                Spacer()
            }
        case .locked(let message):
            VStack(alignment: .leading, spacing: 8) {
                if let waiting = backoff.message {
                    Text(waiting).font(.caption).foregroundStyle(.red)
                } else if let message {
                    Text(message).font(.caption).foregroundStyle(.red)
                }
                SecureField("Master password", text: $manualPassword)
                    .disabled(backoff.isWaiting)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onSubmit { unlockWithManualPassword() }
                Button("Unlock") { unlockWithManualPassword() }
                    .buttonStyle(.borderedProminent)
                    .disabled(manualPassword.isEmpty || backoff.isWaiting)
            }
        case .picking(let items):
            List(items) { item in
                Button {
                    select(item)
                } label: {
                    VStack(alignment: .leading) {
                        Text(item.title).font(.body)
                        Text(item.username).font(.caption).foregroundStyle(.secondary)
                    }
                }
                .buttonStyle(.plain)
            }
            .listStyle(.plain)
        case .empty:
            Text("No saved logins in this vault.").foregroundStyle(.secondary)
        }
    }

    // MARK: - Unlock

    private func attemptBiometricUnlock() async {
        do {
            let path = VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup)
            guard let vault = try await BiometricManager.shared.openVault(at: path) else {
                phase = .locked(message: nil)
                return
            }
            await list(vault)
        } catch {
            if isVaultChanged(error) {
                phase = .locked(message: UnlockCopy.vaultChanged)
                return
            }
            phase = .locked(message: "Face ID/Touch ID unavailable — enter your master password.")
        }
    }

    private func unlockWithManualPassword() {
        guard !manualPassword.isEmpty, !backoff.isWaiting else { return }
        let entered = manualPassword
        manualPassword = ""
        phase = .working
        Task {
            var pw = Array(entered.utf8)
            defer { pw.zeroize() }
            await openAndList(masterPassword: pw)
        }
    }

    /// Opens the shared vault with the master password (counted by the
    /// shared backoff, same counter as the app), then lists items. On any
    /// failure falls back to the manual-password prompt.
    private func openAndList(masterPassword pw: [UInt8]) async {
        guard !backoff.isWaiting else {
            phase = .locked(message: nil)
            return
        }
        do {
            let vault = try await Vault.open(path: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup), masterPassword: pw)
            UnlockBackoff.shared.recordSuccess()
            await list(vault)
        } catch {
            if isVaultChanged(error) {
                phase = .locked(message: UnlockCopy.vaultChanged)
            } else if let e = error as? RvaultError, e.isBadPassword {
                UnlockBackoff.shared.recordFailure()
                phase = .locked(message: UnlockCopy.wrongPassword)
            } else {
                phase = .locked(message: "Couldn't unlock the vault.")
            }
            backoff.start()
        }
    }

    /// Lists items and either shows the pick list or (empty vault) an
    /// empty-state message. On failure the vault is closed immediately.
    private func list(_ vault: Vault) async {
        do {
            let items = try await vault.list()
            guard !items.isEmpty else {
                await vault.close()
                phase = .empty
                return
            }
            openVault = vault
            phase = .picking(Self.matchingItems(items, serviceIdentifiers: serviceIdentifiers))
        } catch {
            await vault.close()
            phase = .locked(message: isVaultChanged(error) ? UnlockCopy.vaultChanged : "Could not read vault.")
        }
    }

    /// Fetches the one selected item's secrets, completes the AutoFill
    /// request, and closes the vault — in that order, with no window where
    /// the plaintext password outlives this function's local scope.
    private func select(_ item: ItemSummary) {
        guard let vault = openVault else { return }
        openVault = nil
        phase = .working
        Task {
            do {
                let detail = try await vault.get(id: item.id)
                await vault.close()
                onCredential(ASPasswordCredential(user: detail.username, password: detail.password))
            } catch {
                await vault.close()
                phase = .locked(message: isVaultChanged(error) ? UnlockCopy.vaultChanged : "Could not load credential.")
            }
        }
    }

    private func cleanupAndCancel() {
        if let vault = openVault {
            openVault = nil
            Task { await vault.close() }
        }
        onCancel()
    }

    // MARK: - Matching (also used by the non-interactive extension entry points)

    /// Filters `items` to those whose stored `url` host strictly matches one
    /// of the requested service identifiers (see `RvaultKit.hostMatches`).
    /// Falls back to showing every item when nothing strictly matches, so
    /// the user can still find and pick the right one by hand — this
    /// leniency is safe ONLY because a human is choosing; the
    /// no-interaction path (`RvaultKit.singleMatch`) must never do this.
    static func matchingItems(_ items: [ItemSummary], serviceIdentifiers: [ASCredentialServiceIdentifier]) -> [ItemSummary] {
        let hosts = serviceIdentifiers.map(\.rvaultHost)
        let strict = strictMatchingHosts(items, requestHosts: hosts)
        return strict.isEmpty ? items : strict
    }
}

/// Maps a system `ASCredentialServiceIdentifier` down to the plain host
/// string `RvaultKit`'s (AuthenticationServices-free) matching functions
/// operate on. This is the one place in the AutoFill target that knows about
/// `ASCredentialServiceIdentifier`'s internal shape; everything downstream
/// (`hostMatches`/`strictMatchingHosts`/`singleMatch`) is plain-string and
/// lives in RvaultKit so it can be unit-tested headlessly.
extension ASCredentialServiceIdentifier {
    var rvaultHost: String {
        switch type {
        case .URL:
            if let host = URL(string: identifier)?.host { return host.lowercased() }
            return identifier.lowercased()
        case .domain, .app:
            // `.app` identifies an app-based credential request (the
            // identifier is the app's bundle/app-clip identifier, not a
            // web host) — treated the same as `.domain`: an opaque
            // lowercased string compared verbatim/suffix-wise by
            // `hostMatches`. No web host parsing applies to either.
            return identifier.lowercased()
        @unknown default:
            return identifier.lowercased()
        }
    }
}

extension [UInt8] {
    /// Best-effort zeroing of a byte array this call site owns exclusively
    /// (mirrors `RvaultApp/Sources/VaultSession.swift`'s helper — kept as a
    /// separate copy here since this file is compiled into the extension
    /// target, not that one).
    mutating func zeroize() {
        for i in indices { self[i] = 0 }
    }
}
