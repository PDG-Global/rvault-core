// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Detail page for one login: every field as a row, copy on tap.
///
/// - Username and Website come from the (secret-free) summary.
/// - Password is hidden by default. The eye reveals it: only then is it
///   fetched into `revealed`, and it's dropped again when hidden, when the
///   page goes away, and whenever the app stops being active. Tapping the
///   row copies it through `ItemsModel` (fetched on demand, auto-clearing
///   pasteboard) without revealing it.
/// - The two-factor code is `TOTPView`, which fetches on demand too.
struct ItemDetailView: View {
    let item: ItemSummary
    let vault: Vault
    var model: ItemsModel
    var session: VaultSession
    /// Called after this login is deleted, so the list can clear its selection.
    var onDeleted: () -> Void = {}

    @Environment(\.scenePhase) private var scenePhase
    @State private var revealed: String?
    @State private var copiedField: String?
    /// The full login while the Edit sheet is open; dropped on dismiss.
    @State private var editing: ItemDetail?
    @State private var confirmingDelete = false
    @State private var actionError: String?

    var body: some View {
        Form {
            if item.isConflictCopy {
                Section {
                    Label {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Changed on two devices").font(.headline)
                            Text(conflictText)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    } icon: {
                        Image(systemName: "arrow.triangle.branch").foregroundStyle(.orange)
                    }
                    Button("Delete This Copy", role: .destructive) { confirmingDelete = true }
                }
            }

            Section {
                HStack(spacing: 14) {
                    MonogramTile(title: item.title, url: item.url, size: 52)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.title)
                            .font(.title3.weight(.semibold))
                            .lineLimit(2)
                        if let host = MonogramTile.host(item.url) {
                            Text(host).font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.vertical, 4)
            }

            Section {
                if !item.username.isEmpty {
                    copyRow("Username", field: "username") {
                        Text(item.username).foregroundStyle(.primary)
                    } action: {
                        await model.copyUsername(id: item.id)
                    }
                }

                copyRow("Password", field: "password") {
                    if let revealed {
                        Text(revealed)
                            .font(.body.monospaced())
                            .foregroundStyle(.primary)
                            .textSelection(.disabled)
                    } else {
                        Text(verbatim: "••••••••••••")
                            .foregroundStyle(.primary)
                            .accessibilityLabel("Hidden")
                    }
                } trailing: {
                    Button {
                        session.touch()
                        Task { await toggleReveal() }
                    } label: {
                        Image(systemName: revealed == nil ? "eye" : "eye.slash")
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(revealed == nil ? "Show Password" : "Hide Password")
                } action: {
                    await model.copyPassword(id: item.id)
                }

                if let link = websiteURL {
                    Link(destination: link) {
                        LabeledContent("Website") {
                            HStack(spacing: 4) {
                                Text(MonogramTile.host(item.url) ?? link.absoluteString)
                                Image(systemName: "arrow.up.right").font(.caption)
                            }
                            .foregroundStyle(Color.accentColor)
                        }
                    }
                    .foregroundStyle(.primary)
                } else if let url = item.url, !url.isEmpty {
                    LabeledContent("Website", value: url)
                }

                if item.has_totp {
                    LabeledContent("Two-factor") {
                        TOTPView(vault: vault, itemID: item.id, session: session)
                            .foregroundStyle(.primary)
                    }
                }
            } footer: {
                Text("Tap a row to copy it. Copied values clear after \(clearAfterText).")
            }

            if let message = actionError ?? model.errorMessage {
                Section {
                    Text(message).foregroundStyle(.red)
                }
            }

            if !item.isConflictCopy {
                Section {
                    Button("Delete Login", role: .destructive) { confirmingDelete = true }
                        .frame(maxWidth: .infinity)
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("Edit") {
                    session.touch()
                    Task { await startEditing() }
                }
            }
        }
        .sheet(item: Binding(get: { editing.map(EditingItem.init) }, set: { if $0 == nil { editing = nil } })) { e in
            AddLoginView(vault: vault, existing: e.detail) {
                await model.reload()
            }
            // Idle auto-lock stays on: a short form, not a long flow.
            .onDisappear { editing = nil }
        }
        .confirmationDialog(
            item.isConflictCopy ? "Delete this copy?" : "Delete \u{201C}\(item.title)\u{201D}?",
            isPresented: $confirmingDelete,
            titleVisibility: .visible
        ) {
            Button(item.isConflictCopy ? "Delete This Copy" : "Delete Login", role: .destructive) {
                Task { await delete() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("It's removed from this device now and from your other devices the next time they sync.")
        }
        .navigationTitle(item.title)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { session.touch() }
        .onDisappear { revealed = nil }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { revealed = nil }
        }
        .sensoryFeedback(.success, trigger: copiedField)
    }

    private var conflictText: String {
        let original = model.items.first(where: { $0.id == item.conflict_of })?.title ?? item.title
        var text = "This is the other version of \u{201C}\(original)\u{201D}"
        if let at = item.conflicted_at {
            let date = Date(timeIntervalSince1970: TimeInterval(at))
            text += ", kept on \(date.formatted(date: .abbreviated, time: .shortened))"
        }
        return text + ". Keep the one you want and delete the other."
    }

    /// Fetches the full login for the Edit form. Held only while the sheet
    /// is open.
    private func startEditing() async {
        actionError = nil
        do {
            editing = try await vault.get(id: item.id)
        } catch {
            if session.handleVaultChanged(error) { return }
            actionError = "Couldn't open this login for editing."
        }
    }

    private func delete() async {
        session.touch()
        actionError = nil
        do {
            try await vault.deleteItem(id: item.id)
        } catch let e as RvaultError where e.isDeleted {
            // Already deleted on another device: same end state.
        } catch {
            if session.handleVaultChanged(error) { return }
            actionError = "Couldn't delete this login."
            return
        }
        revealed = nil
        onDeleted()
        await model.reload()
    }

    /// A labelled row that copies on tap and briefly says "Copied".
    @ViewBuilder
    private func copyRow<Value: View, Trailing: View>(
        _ label: String,
        field: String,
        @ViewBuilder value: () -> Value,
        @ViewBuilder trailing: () -> Trailing = { EmptyView() },
        action: @escaping () async -> Void
    ) -> some View {
        HStack {
            Button {
                session.touch()
                Task {
                    await action()
                    if model.errorMessage == nil { flashCopied(field) }
                }
            } label: {
                LabeledContent(label) {
                    if copiedField == field {
                        Text("Copied").foregroundStyle(Color.accentColor)
                    } else {
                        value()
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("Copies the \(label.lowercased())")
            trailing()
        }
    }

    private func flashCopied(_ field: String) {
        copiedField = field
        Task {
            try? await Task.sleep(for: .seconds(1.2))
            if copiedField == field { copiedField = nil }
        }
    }

    private func toggleReveal() async {
        if revealed != nil {
            revealed = nil
            return
        }
        do {
            let detail = try await vault.get(id: item.id)
            revealed = detail.password
        } catch {
            if session.handleVaultChanged(error) { return }
            revealed = nil
        }
    }

    /// Only http(s) links open; anything else stays plain text.
    private var websiteURL: URL? {
        guard let raw = item.url?.trimmingCharacters(in: .whitespaces), !raw.isEmpty else { return nil }
        let withScheme = raw.contains("://") ? raw : "https://\(raw)"
        guard let url = URL(string: withScheme), let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http", url.host != nil
        else { return nil }
        return url
    }

    private var clearAfterText: String {
        let s = Int(AppSettings.clipboardClearSeconds)
        if s % 60 == 0 { return s == 60 ? "1 minute" : "\(s / 60) minutes" }
        return "\(s) seconds"
    }
}

/// `sheet(item:)` needs an Identifiable; the login's id is stable.
private struct EditingItem: Identifiable {
    let detail: ItemDetail
    var id: String { detail.id }
}
