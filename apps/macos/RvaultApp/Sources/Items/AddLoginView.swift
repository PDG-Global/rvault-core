// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Sheet form for adding a new login item. `onSaved` is called after a
/// successful `vault.addLogin` (before dismiss) so the presenting view can
/// `reload()` the list.
struct AddLoginView: View {
    let vault: Vault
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

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Add Login").font(.headline)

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
            TextField("TOTP otpauth:// URI (optional)", text: $totp)
                .textFieldStyle(.roundedBorder)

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
            totp: totp.isEmpty ? nil : totp
        )
        Task {
            defer { isSaving = false }
            do {
                _ = try await vault.addLogin(input)
                password = ""
                await onSaved()
                dismiss()
            } catch {
                errorMessage = "Couldn't save item."
            }
        }
    }
}
