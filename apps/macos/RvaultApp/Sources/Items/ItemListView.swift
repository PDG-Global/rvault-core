// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// The popover's main content while `VaultSession.state == .unlocked`: a
/// search field over `list()` results, per-row copy actions and TOTP
/// badges, and an "Add Login" sheet.
struct ItemListView: View {
    var session: VaultSession
    let vault: Vault

    @State private var model: ItemsModel
    @State private var showingAddLogin = false

    init(session: VaultSession, vault: Vault) {
        self.session = session
        self.vault = vault
        _model = State(initialValue: ItemsModel(vault: vault, session: session))
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Search", text: $model.search)
                    .textFieldStyle(.plain)
                    .onChange(of: model.search) { _, _ in session.touch() }
                Button {
                    session.touch()
                    showingAddLogin = true
                } label: {
                    Image(systemName: "plus.circle.fill")
                }
                .buttonStyle(.plain)
                .help("Add Login")
            }
            .padding(10)

            if let note = session.pendingSyncNote {
                HStack(alignment: .top) {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        session.dismissSyncNote()
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 6)
            }

            if let errorMessage = model.errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .padding(.horizontal, 10)
                    .padding(.bottom, 6)
            }

            Divider()

            if model.filtered.isEmpty {
                Spacer()
                Text(model.items.isEmpty ? "No items yet." : "No matches.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding()
                Spacer()
            } else {
                List(model.filtered) { item in
                    ItemRowView(item: item, vault: vault, model: model, session: session)
                }
                .listStyle(.plain)
            }

            Divider()
            HStack {
                Spacer()
                Button("Lock Now") { Task { await session.lock() } }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                    .font(.caption)
            }
            .padding(8)
        }
        .frame(width: 340, height: 420)
        .task { await model.reload() }
        .sheet(isPresented: $showingAddLogin) {
            AddLoginView(vault: vault) { await model.reload() }
        }
    }
}
