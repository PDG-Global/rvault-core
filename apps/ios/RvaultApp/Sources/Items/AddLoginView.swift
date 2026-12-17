// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Sheet form for adding a new login item. `onSaved` is called after a
/// successful `vault.addLogin` (before dismiss) so the presenting view can
/// `reload()` the list. The generated/typed password lives only in this
/// view's local `@State` until it's handed to `vault.addLogin` (at which
/// point it's being *created*, not fetched as an existing decrypted
/// secret) and is cleared immediately after a successful save. The same
/// goes for the two-factor setup key.
///
/// Every field has a visible label (placeholders vanish once you type),
/// the password can be shown while you type it, and the two-factor row
/// takes a QR code or a pasted setup key instead of a raw URI. No field
/// sets a username/password content type, so iOS never offers to save
/// what's typed here into another password manager.
struct AddLoginView: View {
    let vault: Vault
    /// When set, the form edits this login instead of adding a new one.
    /// Its secrets live only in this view's state until Save or Cancel.
    var existing: ItemDetail? = nil
    var onSaved: () async -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var title = ""
    @State private var username = ""
    @State private var password = ""
    @State private var showPassword = false
    @State private var url = ""
    @State private var notes = ""
    @State private var twoFactorInput = ""
    @State private var showingScanner = false
    @State private var showingGenerator = false
    @State private var passwordLength: Double = 20
    @State private var isSaving = false
    @State private var errorMessage: String?
    @State private var removeTwoFactor = false
    @State private var didPrefill = false

    private var isEditing: Bool { existing != nil }
    private var hasExistingTwoFactor: Bool { existing?.totp != nil && !removeTwoFactor }

    private var twoFactorURI: String? {
        TwoFactorSetup.uri(from: twoFactorInput, title: title, username: username)
    }
    private var twoFactorInvalid: Bool {
        !twoFactorInput.trimmingCharacters(in: .whitespaces).isEmpty && twoFactorURI == nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    field("Title", text: $title, prompt: "Required")
                    field("Username", text: $username, prompt: "Required", plain: true)
                }

                Section {
                    LabeledContent("Password") {
                        HStack(spacing: 10) {
                            Group {
                                if showPassword {
                                    TextField("", text: $password, prompt: Text("Required"))
                                        .font(.body.monospaced())
                                } else {
                                    SecureField("", text: $password, prompt: Text("Required"))
                                }
                            }
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .multilineTextAlignment(.trailing)

                            Button {
                                showPassword.toggle()
                            } label: {
                                Image(systemName: showPassword ? "eye.slash" : "eye")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel(showPassword ? "Hide Password" : "Show Password")
                        }
                    }

                    Button {
                        generate()
                        showPassword = true
                    } label: {
                        Label("Generate Password", systemImage: "wand.and.stars")
                    }

                    DisclosureGroup("Options", isExpanded: $showingGenerator) {
                        VStack(alignment: .leading) {
                            LabeledContent("Length", value: "\(Int(passwordLength)) characters")
                            Slider(value: $passwordLength, in: 8...64, step: 1) {
                                Text("Length")
                            } onEditingChanged: { editing in
                                if !editing { generate() }
                            }
                        }
                    }
                }

                Section {
                    field("Website", text: $url, prompt: "example.com", plain: true, content: .URL, keyboard: .URL)
                } footer: {
                    Text("AutoFill offers this login on the website you enter here.")
                }

                Section {
                    if QRScannerView.isSupported {
                        Button {
                            showingScanner = true
                        } label: {
                            Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                        }
                    }
                    if hasExistingTwoFactor && twoFactorInput.isEmpty {
                        Button("Remove Two-Factor Code", role: .destructive) { removeTwoFactor = true }
                    }
                    LabeledContent(hasExistingTwoFactor ? "New setup key" : "Setup key") {
                        TextField("", text: $twoFactorInput, prompt: Text("Paste key"))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .multilineTextAlignment(.trailing)
                            .font(twoFactorInput.isEmpty ? .body : .body.monospaced())
                    }
                } header: {
                    Text("Two-Factor Code")
                } footer: {
                    if twoFactorInvalid {
                        Text("That doesn't look like a setup key. Copy the key the site shows under \u{201C}Can't scan the code?\u{201D}, or scan its QR code.")
                            .foregroundStyle(.red)
                    } else if twoFactorURI != nil {
                        Label("Two-factor code added", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    } else if hasExistingTwoFactor {
                        Text("A two-factor code is set. Paste a new setup key only to replace it.")
                    } else if removeTwoFactor {
                        Text("The two-factor code will be removed when you save.")
                    } else {
                        Text("Optional. rvault shows the six-digit code with this login.")
                    }
                }

                Section("Notes") {
                    TextField("", text: $notes, prompt: Text("Optional"), axis: .vertical)
                        .lineLimit(3...8)
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(isEditing ? "Edit Login" : "New Login")
            .navigationBarTitleDisplayMode(.inline)
            .disabled(isSaving)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }
                        .disabled(isSaving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(isSaving || title.isEmpty || username.isEmpty || password.isEmpty || twoFactorInvalid)
                }
            }
            .sheet(isPresented: $showingScanner) {
                NavigationStack {
                    QRScannerView(
                        onScan: { scanned in
                            twoFactorInput = scanned
                            showingScanner = false
                        },
                        onUnavailable: { showingScanner = false }
                    )
                    .ignoresSafeArea()
                    .navigationTitle("Scan QR Code")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showingScanner = false }
                        }
                    }
                }
            }
            .onChange(of: scenePhase) { _, phase in
                if phase != .active { showPassword = false }
            }
            .onAppear { prefill() }
            .onDisappear {
                password = ""
                twoFactorInput = ""
            }
        }
    }

    @ViewBuilder
    private func field(
        _ label: String,
        text: Binding<String>,
        prompt: String,
        plain: Bool = false,
        content: UITextContentType? = nil,
        keyboard: UIKeyboardType = .default
    ) -> some View {
        LabeledContent(label) {
            TextField("", text: text, prompt: Text(prompt))
                .multilineTextAlignment(.trailing)
                .textContentType(content)
                .keyboardType(keyboard)
                .textInputAutocapitalization(plain ? .never : .sentences)
                .autocorrectionDisabled(plain)
        }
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
            let secret = try Vault.generatePassword(length: Int(passwordLength))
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
            totp: twoFactorURI ?? (removeTwoFactor ? nil : existing?.totp)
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
                twoFactorInput = ""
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
