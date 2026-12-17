// SPDX-License-Identifier: AGPL-3.0-or-later
import Observation
import RvaultKit
import Foundation

/// Backs the unlocked vault's item list: holds the (secret-free)
/// `ItemSummary` list and the search text. Never stores a decrypted
/// password or TOTP code — `copyPassword`/`copyUsername` fetch the
/// `ItemDetail` on demand via `vault.get(id:)`, hand the relevant field
/// straight to `Secret.copyToPasteboard`, and let the local `detail`
/// binding fall out of scope immediately after the call returns. Nothing
/// decrypted is ever assigned to a stored property here.
@Observable @MainActor
final class ItemsModel {
    private(set) var items: [ItemSummary] = []
    var search: String = ""
    private(set) var errorMessage: String?

    let vault: Vault
    private let session: VaultSession

    init(vault: Vault, session: VaultSession) {
        self.vault = vault
        self.session = session
    }

    /// `items` filtered by `search` over title/username/url. Case-insensitive
    /// substring match; empty search returns everything.
    var filtered: [ItemSummary] {
        let q = search.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return items }
        let lower = q.lowercased()
        return items.filter {
            $0.title.lowercased().contains(lower)
                || $0.username.lowercased().contains(lower)
                || ($0.url?.lowercased().contains(lower) ?? false)
        }
    }

    func reload() async {
        do {
            items = try await vault.list()
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't load items."
        }
    }

    /// Fetches the item's password and copies it via `Secret`
    /// (auto-expiring pasteboard item, per `AppSettings.clipboardClearSeconds`).
    /// The plaintext only ever exists in the local `detail` binding for the
    /// duration of this call.
    func copyPassword(id: String) async {
        do {
            let detail = try await vault.get(id: id)
            Secret(wrapping: detail.password).copyToPasteboard(clearAfter: AppSettings.clipboardClearSeconds)
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't copy password."
        }
    }

    /// Usernames aren't secret in the same sense as passwords, but copied
    /// the same auto-expiring way for one consistent pasteboard-hygiene
    /// story (and because a username can itself be sensitive, e.g. an
    /// email address).
    func copyUsername(id: String) async {
        do {
            let detail = try await vault.get(id: id)
            Secret(wrapping: detail.username).copyToPasteboard(clearAfter: AppSettings.clipboardClearSeconds)
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't copy username."
        }
    }
}
