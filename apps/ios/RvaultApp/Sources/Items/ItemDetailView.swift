// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Detail pane for one item: read-only non-secret fields, copy-username/
/// copy-password actions, and a live TOTP code when the item has one.
/// Never fetches or holds a decrypted secret itself — copy actions go
/// through `ItemsModel` and the TOTP code through `TOTPView`, both of which
/// fetch on demand and never retain the decrypted value past the call that
/// uses it.
struct ItemDetailView: View {
    let item: ItemSummary
    let vault: Vault
    var model: ItemsModel
    var session: VaultSession

    var body: some View {
        Form {
            Section {
                LabeledContent("Title", value: item.title)
                if !item.username.isEmpty {
                    LabeledContent("Username", value: item.username)
                }
                if let url = item.url, !url.isEmpty {
                    LabeledContent("URL", value: url)
                }
            }

            Section {
                Button {
                    session.touch()
                    Task { await model.copyUsername(id: item.id) }
                } label: {
                    Label("Copy Username", systemImage: "person.crop.circle")
                }
                .disabled(item.username.isEmpty)

                Button {
                    session.touch()
                    Task { await model.copyPassword(id: item.id) }
                } label: {
                    Label("Copy Password", systemImage: "key.fill")
                }
            } footer: {
                Text("Copied values clear from the clipboard after \(Int(AppSettings.clipboardClearSeconds))s.")
            }

            if item.has_totp {
                Section("Authenticator Code") {
                    TOTPView(vault: vault, itemID: item.id, session: session)
                }
            }

            if let errorMessage = model.errorMessage {
                Section {
                    Text(errorMessage).foregroundStyle(.red)
                }
            }
        }
        .navigationTitle(item.title)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { session.touch() }
    }
}
