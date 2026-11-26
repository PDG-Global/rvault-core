// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import RvaultKit

/// Sheet form for adding a new login item. `onSaved` is called after a
/// successful `vault.addLogin` (before dismiss) so the presenting view can
/// `reload()` the list. The generated/typed password lives only in this
/// view's local `@State` until it's handed to `vault.addLogin` (at which
/// point it's being *created*, not fetched as an existing decrypted
/// secret) and is cleared immediately after a successful save.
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
        NavigationStack {
            Form {
                Section {
                    TextField("Title", text: $title)
                    TextField("Username", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section {
                    HStack {
                        SecureField("Password", text: $password)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button("Generate") { generate() }
                            .buttonStyle(.borderless)
                    }
                    Stepper("Length: \(passwordLength)", value: $passwordLength, in: 8...64)
                        .font(.caption)
                }

                Section {
                    TextField("URL (optional)", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    TextField("Notes (optional)", text: $notes)
                    TextField("TOTP otpauth:// URI (optional)", text: $totp)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Add Login")
            .navigationBarTitleDisplayMode(.inline)
            .disabled(isSaving)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                        .disabled(isSaving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(isSaving || title.isEmpty || username.isEmpty || password.isEmpty)
                }
            }
        }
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
