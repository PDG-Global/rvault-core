// SPDX-License-Identifier: AGPL-3.0-only
import Observation
import RvaultKit
import AppKit

/// Backs the unlocked popover's item list: holds the (secret-free)
/// `ItemSummary` list, the search text, and the copy actions. Never stores a
/// decrypted password/TOTP code — `copyPassword`/`copyUsername` fetch the
/// `ItemDetail` on demand via `vault.get(id:)`, hand the password straight to
/// `Secret.copyToPasteboard`, and let the local `ItemDetail` fall out of
/// scope immediately after.
@Observable @MainActor
final class ItemsModel {
    private(set) var items: [ItemSummary] = []
    var search: String = ""
    private(set) var errorMessage: String?

    private let vault: Vault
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
    /// (transient/concealed pasteboard type, auto-clearing). The plaintext
    /// only ever exists in the local `detail` binding for the duration of
    /// this call.
    func copyPassword(id: String, clearAfter seconds: TimeInterval = 30) async {
        do {
            let detail = try await vault.get(id: id)
            Secret(wrapping: detail.password).copyToPasteboard(clearAfter: seconds)
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't copy password."
        }
    }

    /// Usernames aren't secret — copied plainly, no auto-clear.
    func copyUsername(id: String) async {
        do {
            let detail = try await vault.get(id: id)
            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString(detail.username, forType: .string)
            errorMessage = nil
        } catch {
            if session.handleVaultChanged(error) { return }
            errorMessage = "Couldn't copy username."
        }
    }
}
