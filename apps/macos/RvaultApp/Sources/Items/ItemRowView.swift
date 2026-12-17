// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// One row in `ItemListView`: title/username, a live TOTP badge when the
/// item has one, and copy-username/copy-password buttons. Right-click (or
/// double-click) to edit; right-click to delete. Never holds a
/// decrypted secret itself — copies go through `ItemsModel`, which fetches
/// on demand.
struct ItemRowView: View {
    let item: ItemSummary
    let vault: Vault
    var model: ItemsModel
    var session: VaultSession

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title)
                    .font(.body)
                    .lineLimit(1)
                if !item.username.isEmpty {
                    Text(item.username)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 8)

            if item.has_totp {
                TOTPBadge(vault: vault, itemID: item.id)
            }

            Button {
                session.touch()
                Task { await model.copyUsername(id: item.id) }
            } label: {
                Image(systemName: "person.crop.circle")
            }
            .buttonStyle(.plain)
            .help("Copy username")

            Button {
                session.touch()
                let delay = AppSettings.clipboardClearSeconds
                Task { await model.copyPassword(id: item.id, clearAfter: delay) }
            } label: {
                Image(systemName: "key.fill")
            }
            .buttonStyle(.plain)
            .help("Copy password (clears in \(Int(AppSettings.clipboardClearSeconds))s)")
        }
        .padding(.vertical, 2)
        .contentShape(Rectangle())
        .contextMenu {
            Button("Edit\u{2026}") {
                session.touch()
                Task { await model.startEditing(id: item.id) }
            }
            Divider()
            Button(item.isConflictCopy ? "Delete This Copy\u{2026}" : "Delete\u{2026}", role: .destructive) {
                session.touch()
                model.deleting = item
            }
        }
        .onTapGesture(count: 2) {
            session.touch()
            Task { await model.startEditing(id: item.id) }
        }
    }
}
