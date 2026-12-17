// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// The main unlocked-vault UI, wired into `RootView`'s `.unlocked` branch:
/// a searchable, selectable list of items in a `NavigationSplitView`
/// sidebar, the selected item's detail (or a placeholder) in the detail
/// column, and an "Add Login" sheet reachable from the toolbar.
///
/// `.searchable` works here (unlike on macOS's `MenuBarExtra` popover,
/// which used a plain `TextField`) because this is a real
/// `NavigationStack`/`NavigationSplitView` scene.
struct ItemListView: View {
    var session: VaultSession
    let vault: Vault

    @State private var model: ItemsModel
    @State private var showingAddLogin = false
    @State private var showingInvite = false
    @State private var showingDevices = false
    @State private var showingSettings = false
    @State private var selection: String?

    init(session: VaultSession, vault: Vault) {
        self.session = session
        self.vault = vault
        _model = State(initialValue: ItemsModel(vault: vault, session: session))
    }

    var body: some View {
        NavigationSplitView {
            sidebarContent
        } detail: {
            detailContent
        }
        .task { await model.reload() }
    }

    @ViewBuilder
    private var sidebarContent: some View {
        Group {
            if model.items.isEmpty {
                ContentUnavailableView {
                    Label("No Passwords Yet", systemImage: "key.fill")
                } description: {
                    Text("Add your first login. rvault keeps it encrypted and fills it in for you.")
                } actions: {
                    Button("Add Login") {
                        session.touch()
                        showingAddLogin = true
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if model.filtered.isEmpty {
                ContentUnavailableView.search(text: model.search)
            } else {
                List(model.filtered, selection: $selection) { item in
                    HStack(spacing: 12) {
                        MonogramTile(title: item.title, url: item.url)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .lineLimit(1)
                            if item.isConflictCopy {
                                Label("Conflict", systemImage: "arrow.triangle.branch")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.orange)
                            }
                            if !item.username.isEmpty {
                                Text(item.username)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                    .padding(.vertical, 2)
                    .swipeActions(edge: .leading) {
                        Button {
                            session.touch()
                            Task { await model.copyPassword(id: item.id) }
                        } label: {
                            Label("Copy Password", systemImage: "key.fill")
                        }
                        .tint(.accentColor)
                    }
                    .contextMenu {
                        if !item.username.isEmpty {
                            Button {
                                session.touch()
                                Task { await model.copyUsername(id: item.id) }
                            } label: {
                                Label("Copy Username", systemImage: "person")
                            }
                        }
                        Button {
                            session.touch()
                            Task { await model.copyPassword(id: item.id) }
                        } label: {
                            Label("Copy Password", systemImage: "key")
                        }
                    }
                }
            }
        }
        .navigationTitle("rvault")
        .searchable(text: $model.search, prompt: "Search")
        .onChange(of: model.search) { _, _ in session.touch() }
        .onChange(of: selection) { _, _ in session.touch() }
        .safeAreaInset(edge: .top) { banners }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    session.touch()
                    showingAddLogin = true
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("Add Login")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    Task { await session.lock() }
                } label: {
                    Image(systemName: "lock")
                }
                .accessibilityLabel("Lock")
            }
            ToolbarItem(placement: .secondaryAction) {
                Menu {
                    Button {
                        session.touch()
                        showingInvite = true
                    } label: {
                        Label("Pair a Device", systemImage: "qrcode")
                    }
                    Button {
                        session.touch()
                        showingDevices = true
                    } label: {
                        Label("Devices", systemImage: "laptopcomputer.and.iphone")
                    }
                    Button {
                        session.touch()
                        showingSettings = true
                    } label: {
                        Label("Settings", systemImage: "gearshape")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("More")
            }
        }
        .sheet(isPresented: $showingAddLogin) {
            AddLoginView(vault: vault) { await model.reload() }
        }
        .sheet(isPresented: $showingInvite) {
            InviteView(vault: vault, session: session)
        }
        .sheet(isPresented: $showingDevices) {
            DevicesView(vault: vault, session: session, onSetUpSync: {
                showingDevices = false
                Task {
                    try? await Task.sleep(for: .milliseconds(400))
                    showingSettings = true
                }
            })
        }
        .sheet(isPresented: $showingSettings) {
            SettingsView(vault: vault, session: session, onGoToDevices: {
                showingSettings = false
                // Let the settings sheet finish dismissing before presenting the next.
                Task {
                    try? await Task.sleep(for: .milliseconds(400))
                    showingDevices = true
                }
            })
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        if let selected = selection, let item = model.items.first(where: { $0.id == selected }) {
            ItemDetailView(item: item, vault: vault, model: model, session: session, onDeleted: { selection = nil })
                .id(item.id)
        } else {
            Text("Select an item to view its details.")
                .foregroundStyle(.secondary)
        }
    }

    /// Non-fatal sync note (from a just-finished pair-in) and the model's
    /// last error, if any. Empty (zero height) when there's nothing to show.
    @ViewBuilder
    private var banners: some View {
        if session.pendingSyncNote != nil || model.errorMessage != nil {
            VStack(alignment: .leading, spacing: 4) {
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
                }
                if let errorMessage = model.errorMessage {
                    Text(errorMessage).font(.caption).foregroundStyle(.red)
                }
            }
            .padding(8)
            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 8))
            .padding(.horizontal)
            .padding(.top, 6)
        }
    }
}
