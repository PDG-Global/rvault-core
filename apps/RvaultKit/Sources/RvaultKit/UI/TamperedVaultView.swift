// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI

/// The "Vault Changed Outside rvault" screen (R5 Tampered state; the maintainer,
/// 26 Nov: Apple HIG). Shown when a vault opens Tampered, or when an
/// operation is refused with `RVAULT_ERR_CONTROL_TAMPERED`. Explains, then
/// leads to Export. Built from standard SwiftUI pieces (an inset grouped
/// list, a prominent button) so it follows system type, Dark Mode and
/// Dynamic Type. The macOS host presents it as a sheet; iOS full screen.
public struct TamperedVaultView: View {
    let onExport: () -> Void
    let onContinue: () -> Void

    public init(onExport: @escaping () -> Void, onContinue: @escaping () -> Void) {
        self.onExport = onExport
        self.onContinue = onContinue
    }

    public var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    VStack(spacing: 10) {
                        Image(systemName: "exclamationmark.shield")
                            .font(.system(size: 48))
                            .foregroundStyle(.orange)
                            .accessibilityHidden(true)
                        Text(TamperedCopy.title)
                            .font(.title2.bold())
                            .multilineTextAlignment(.center)
                            .accessibilityAddTraits(.isHeader)
                        Text(TamperedCopy.lead)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .listRowBackground(Color.clear)
                }
                Section {
                    Label {
                        Text(TamperedCopy.stillHere)
                    } icon: {
                        Image(systemName: "checkmark").foregroundStyle(.green)
                    }
                    Label {
                        Text(TamperedCopy.turnedOff)
                    } icon: {
                        Image(systemName: "nosign").foregroundStyle(Color.secondary)
                    }
                } footer: {
                    Text(TamperedCopy.why)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Section(TamperedCopy.whatToDo) {
                    ForEach(Array(TamperedCopy.steps.enumerated()), id: \.offset) { i, step in
                        Label {
                            Text(step)
                        } icon: {
                            Image(systemName: "\(i + 1).circle.fill").foregroundStyle(.tint)
                        }
                    }
                }
            }
            // Grouped on both platforms: inset grouped on iOS, the grouped
            // form Apple uses in macOS sheets and settings.
            .formStyle(.grouped)

            VStack(spacing: 8) {
                Button(action: onExport) {
                    Text(TamperedCopy.export).frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                Button(TamperedCopy.continueReadOnly, action: onContinue)
                    .buttonStyle(.borderless)
                    .controlSize(.large)
            }
            .padding()
            #if os(iOS)
            .background(Color(uiColor: .systemGroupedBackground))
            #endif
        }
        #if os(macOS)
        .frame(width: 480, height: 620)
        #endif
    }
}

/// The screen plus its way out: Export Vault opens the normal Export flow
/// in place; closing it comes back here. Hosts present this (iOS full
/// screen, macOS sheet) and dismiss it on `onContinue`. Auto-lock keeps
/// running on the explanation (a suspect vault must not stay unlocked when
/// someone walks away; Thomas, #26) and pauses only while Export is open,
/// as the normal Export screen does.
public struct TamperedFlowView: View {
    let vault: Vault
    let vaultPath: URL
    let onVaultChanged: @MainActor () -> Void
    let onContinue: () -> Void
    let pauseAutoLock: () -> Void
    let resumeAutoLock: () -> Void
    @State private var exporting = false

    public init(vault: Vault, vaultPath: URL, onVaultChanged: @escaping @MainActor () -> Void,
                onContinue: @escaping () -> Void,
                pauseAutoLock: @escaping () -> Void, resumeAutoLock: @escaping () -> Void) {
        self.vault = vault
        self.vaultPath = vaultPath
        self.onVaultChanged = onVaultChanged
        self.onContinue = onContinue
        self.pauseAutoLock = pauseAutoLock
        self.resumeAutoLock = resumeAutoLock
    }

    public var body: some View {
        if exporting {
            exportView
                .onAppear { pauseAutoLock() }
                .onDisappear { resumeAutoLock() }
        } else {
            TamperedVaultView(onExport: { exporting = true }, onContinue: onContinue)
        }
    }

    /// On iOS the export screen carries its own title and Cancel in a
    /// navigation bar, so it needs a stack here (it has none of its own).
    @ViewBuilder private var exportView: some View {
        let view = ExportView(vault: vault, vaultPath: vaultPath, onVaultChanged: onVaultChanged, onClose: { exporting = false })
        #if os(iOS)
        NavigationStack { view }
        #else
        view
        #endif
    }
}

#Preview {
    TamperedVaultView(onExport: {}, onContinue: {})
}
