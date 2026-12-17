// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI

/// "Confirm Your Devices" (R1+R2 genesis ceremony, §5.8). Shown once, when a
/// vault moves to the signed device list. Laid out to Apple HIG. Rules:
/// nothing pre-ticked except this device, a key
/// fingerprint next to every name, and the consequence said plainly before
/// the button. Every security check runs in core; this view only collects
/// the choices.
public struct ConfirmDevicesView: View {
    @State private var model: ConfirmDevicesModel
    private let selfModel: String
    private let commit: ([(pubkeyHex: String, label: String)], [String]) async throws -> GenesisCommitResult
    private let onDone: (GenesisCommitResult) -> Void
    private let onCancel: () -> Void
    @State private var working = false
    @State private var errorText: String?

    public init(candidates: [GenesisCandidate], selfModel: String,
                commit: @escaping ([(pubkeyHex: String, label: String)], [String]) async throws -> GenesisCommitResult,
                onDone: @escaping (GenesisCommitResult) -> Void, onCancel: @escaping () -> Void) {
        _model = State(initialValue: ConfirmDevicesModel(candidates: candidates, selfModel: selfModel))
        self.selfModel = selfModel
        self.commit = commit
        self.onDone = onDone
        self.onCancel = onCancel
    }

    private func nameOf(_ hex: String) -> String {
        if let r = model.rows.first(where: { $0.id == hex }) { return model.label(for: r, selfModel: selfModel) }
        return "an earlier device"
    }

    private func meta(_ c: GenesisCandidate) -> String {
        var parts: [String] = []
        if c.is_founder { parts.append("Created this vault") }
        else { parts.append("Added by \(nameOf(c.authorized_by_hex)) (\(ConfirmDevicesModel.fingerprint(c.authorized_by_hex).prefix(9)))") }
        if c.is_self {
            // This device: "last seen" would only say "now".
        } else if let t = c.last_seen_unix {
            let rel = RelativeDateTimeFormatter().localizedString(for: Date(timeIntervalSince1970: TimeInterval(t)), relativeTo: Date())
            parts.append("Last seen \(rel)")
        } else {
            parts.append("Never seen syncing")
        }
        return parts.joined(separator: "\n")
    }

    public var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    VStack(spacing: 10) {
                        Image(systemName: "laptopcomputer.and.iphone")
                            .font(.system(size: 40)).foregroundStyle(.tint)
                            .accessibilityHidden(true)
                        Text("Confirm Your Devices").font(.title2.bold()).multilineTextAlignment(.center)
                            .accessibilityAddTraits(.isHeader)
                        Text("rvault now keeps a signed list of the devices that can open this vault. Tick the ones that are yours. Any you leave unticked lose access.")
                            .foregroundStyle(.secondary).multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .listRowBackground(Color.clear)
                }
                Section {
                    ForEach(model.rows) { row in
                        DeviceRow(row: row, meta: meta(row.candidate),
                                  setName: { model.setName($0, for: row.id) },
                                  setKeep: { model.setKeep($0, for: row.id) },
                                  setAdmin: { model.setAdmin($0, for: row.id) })
                    }
                } header: {
                    Text("Devices that synced this vault")
                } footer: {
                    Text("Check each code against the device itself (Settings › Devices shows it). Names can be changed by anyone with access; the code can’t.")
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !model.losing.isEmpty {
                    Section {
                        Text("**\(model.losing.count) \(model.losing.count == 1 ? "device" : "devices") will lose access:** \(model.losing.map { model.label(for: $0, selfModel: selfModel) }.formatted(.list(type: .and))). \(model.losing.count == 1 ? "It" : "They") can be added again later by pairing.")
                            .foregroundStyle(.orange)
                    }
                }
                if let errorText {
                    Section { Text(errorText).foregroundStyle(.red) }
                }
            }
            .formStyle(.grouped)

            VStack(spacing: 8) {
                Button {
                    Task { await confirm() }
                } label: {
                    Group {
                        if working { ProgressView() } else {
                            Text("Confirm \(model.kept.count) \(model.kept.count == 1 ? "Device" : "Devices")")
                        }
                    }.frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent).controlSize(.large)
                .disabled(working)
                Button("Cancel", role: .cancel, action: onCancel).buttonStyle(.borderless).disabled(working)
            }
            .padding()
        }
        #if os(macOS)
        .frame(width: 520, height: 680)
        #endif
    }

    private func confirm() async {
        working = true
        errorText = nil
        defer { working = false }
        do {
            let result = try await commit(model.confirmed(selfModel: selfModel), model.admins)
            onDone(result)
        } catch {
            errorText = "Couldn’t save the device list. Nothing changed. Try again; if it keeps failing, check your connection. (\(error))"
        }
    }
}

private struct DeviceRow: View {
    let row: ConfirmDevicesModel.Row
    let meta: String
    let setName: (String) -> Void
    let setKeep: (Bool) -> Void
    let setAdmin: (Bool) -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Button { setKeep(!row.keep) } label: {
                Image(systemName: row.keep ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(row.isSelf ? AnyShapeStyle(.secondary) : (row.keep ? AnyShapeStyle(.tint) : AnyShapeStyle(.tertiary)))
            }
            .buttonStyle(.plain)
            .disabled(row.isSelf)
            .accessibilityLabel(row.keep ? "Keep" : "Remove")
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    TextField("Name this device", text: Binding(get: { row.name }, set: setName))
                        .labelsHidden()
                        .font(.body.weight(.semibold))
                        .accessibilityLabel("Name for device \(ConfirmDevicesModel.fingerprint(row.candidate.device_pub_hex))")
                    if row.isSelf {
                        Text("This device").font(.caption2.weight(.semibold))
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(.secondary.opacity(0.25), in: RoundedRectangle(cornerRadius: 4))
                    }
                }
                Text(ConfirmDevicesModel.fingerprint(row.candidate.device_pub_hex))
                    .font(.footnote.monospaced())
                    .accessibilityLabel("Code \(ConfirmDevicesModel.fingerprint(row.candidate.device_pub_hex))")
                Text(meta).font(.footnote).foregroundStyle(.secondary)
                Toggle("Admin", isOn: Binding(get: { row.admin }, set: setAdmin))
                    .disabled(row.isSelf || !row.keep)
                    .padding(.top, 4)
            }
            .opacity(row.keep ? 1 : 0.55)
        }
        .padding(.vertical, 4)
    }
}
