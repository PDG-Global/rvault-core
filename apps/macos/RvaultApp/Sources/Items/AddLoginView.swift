// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Sheet form for adding a login, or editing one when `existing` is set
/// (same rules as iOS). `onSaved` is called after a successful save (before
/// dismiss) so the presenting view can `reload()` the list. An existing
/// two-factor URI is never shown: it can only be kept, replaced or removed.
struct AddLoginView: View {
    let vault: Vault
    /// The login being edited. Its secrets live only in this sheet's state
    /// until Save or Cancel.
    var existing: ItemDetail? = nil
    var onSaved: () async -> Void

    @Environment(\.dismiss) private var dismiss

    @State private var title = ""
    @State private var username = ""
    @State private var password = ""
    @State private var url = ""
    @State private var notes = ""
    @State private var totp = ""
    @State private var passwordLength = 20
    @State private var isSaving = false
    @State private var errorMessage: String?
    @State private var removeTwoFactor = false
    @State private var didPrefill = false

    private var isEditing: Bool { existing != nil }
    private var hasExistingTwoFactor: Bool { existing?.totp != nil && !removeTwoFactor }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(isEditing ? "Edit Login" : "Add Login").font(.headline)

            TextField("Title", text: $title)
                .textFieldStyle(.roundedBorder)
            TextField("Username", text: $username)
                .textFieldStyle(.roundedBorder)

            HStack {
                SecureField("Password", text: $password)
                    .textFieldStyle(.roundedBorder)
                Button("Generate") { generate() }
            }
            Stepper("Length: \(passwordLength)", value: $passwordLength, in: 8...64)
                .font(.caption)

            TextField("URL (optional)", text: $url)
                .textFieldStyle(.roundedBorder)
            TextField("Notes (optional)", text: $notes)
                .textFieldStyle(.roundedBorder)
            if hasExistingTwoFactor {
                HStack {
                    Label("Two-factor code is set", systemImage: "checkmark.shield")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Remove") { removeTwoFactor = true; totp = "" }
                        .font(.caption)
                }
                TextField("Replace with a new otpauth:// URI (optional)", text: $totp)
                    .textFieldStyle(.roundedBorder)
            } else {
                TextField("TOTP otpauth:// URI (optional)", text: $totp)
                    .textFieldStyle(.roundedBorder)
            }

            if let errorMessage {
                Text(errorMessage).font(.caption).foregroundStyle(.red)
            }

            HStack {
                Button("Cancel", role: .cancel) { dismiss() }
                    .disabled(isSaving)
                Spacer()
                Button("Save") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isSaving || title.isEmpty || username.isEmpty || password.isEmpty)
            }
        }
        .padding()
        .frame(width: 340)
        .onAppear(perform: prefill)
        .onDisappear { password = ""; totp = "" }
    }

    private func prefill() {
        guard let existing, !didPrefill else { return }
        didPrefill = true
        title = existing.title
        username = existing.username
        password = existing.password
        url = existing.url ?? ""
        notes = existing.notes ?? ""
    }

    private func generate() {
        do {
            let secret = try Vault.generatePassword(length: passwordLength)
            secret.withValue { password = $0 }
        } catch {
            errorMessage = "Couldn't generate a password."
        }
    }

    private func save() {
        errorMessage = nil
        isSaving = true
        let input = NewLogin(
            title: title,
            username: username,
            password: password,
            url: url.isEmpty ? nil : url,
            notes: notes.isEmpty ? nil : notes,
            totp: !totp.isEmpty ? totp : (removeTwoFactor ? nil : existing?.totp)
        )
        Task {
            defer { isSaving = false }
            do {
                if let existing {
                    try await vault.updateLogin(id: existing.id, input)
                } else {
                    _ = try await vault.addLogin(input)
                }
                password = ""
                totp = ""
                await onSaved()
                dismiss()
            } catch let e as RvaultError where e.isDeleted {
                errorMessage = "This login was deleted on another device, so it can't be saved."
            } catch {
                errorMessage = "Couldn't save this login."
            }
        }
    }
}
