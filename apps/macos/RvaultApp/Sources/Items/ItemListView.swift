// SPDX-License-Identifier: AGPL-3.0-or-later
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
        .sheet(item: Binding(get: { model.editing.map(EditingItem.init) }, set: { if $0 == nil { model.editing = nil } })) { e in
            AddLoginView(vault: vault, existing: e.detail) { await model.reload() }
                .onDisappear { model.editing = nil }
        }
        .confirmationDialog(
            deleteTitle,
            isPresented: Binding(get: { model.deleting != nil }, set: { if !$0 { model.deleting = nil } }),
            titleVisibility: .visible,
            presenting: model.deleting
        ) { item in
            Button(item.isConflictCopy ? "Delete This Copy" : "Delete Login", role: .destructive) {
                Task { await model.delete(id: item.id) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("It's removed from this Mac now and from your other devices the next time they sync.")
        }
    }
}

private extension ItemListView {
    var deleteTitle: String {
        guard let item = model.deleting else { return "" }
        return item.isConflictCopy ? "Delete this copy?" : "Delete \u{201C}\(item.title)\u{201D}?"
    }
}

/// Wraps the login being edited so `.sheet(item:)` can present it.
private struct EditingItem: Identifiable {
    let detail: ItemDetail
    var id: String { detail.id }
}
