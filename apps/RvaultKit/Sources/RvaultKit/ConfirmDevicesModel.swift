// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation

/// The "Confirm Your Devices" choices (R1+R2 genesis, §5.8). Nothing is
/// trusted by default: only this device starts
/// ticked, and it stays ticked and admin. Every row always has a name,
/// because core rejects an empty label (1–63 bytes): rows start with one
/// made from the key's fingerprint (not unique on its own; the full code
/// shown beside it is the identity), and a cleared name falls back to it.
public struct ConfirmDevicesModel: Sendable, Equatable {
    public struct Row: Sendable, Equatable, Identifiable {
        public let candidate: GenesisCandidate
        public var name: String
        public var keep: Bool
        public var admin: Bool
        public var id: String { candidate.id }
        public var isSelf: Bool { candidate.is_self }
    }

    /// The sealed label's 1-byte length prefix leaves 63 bytes for the name.
    public static let maxLabelBytes = 63
    public private(set) var rows: [Row]

    /// `selfModel` names this device ("iPhone", "Mac").
    public init(candidates: [GenesisCandidate], selfModel: String) {
        rows = candidates
            .sorted { ($0.is_self ? 0 : 1, -($0.last_seen_unix ?? 0)) < ($1.is_self ? 0 : 1, -($1.last_seen_unix ?? 0)) }
            .map { c in
                Row(candidate: c,
                    name: Self.defaultName(for: c, selfModel: selfModel),
                    keep: c.is_self, admin: c.is_self)
            }
    }

    /// Short key fingerprint for display next to every name (a name can be
    /// set by anyone with access, the code can't): the first 12 hex
    /// digits in groups of four, e.g. "4F2A 91C7 0BE3".
    public static func fingerprint(_ hex: String) -> String {
        let up = Array(hex.uppercased().prefix(12))
        return stride(from: 0, to: up.count, by: 4).map { String(up[$0..<min($0 + 4, up.count)]) }.joined(separator: " ")
    }

    /// Code-only, never the device model (labels are plaintext in the
    /// epoch the server stores, so a model name would be
    /// device metadata on a server that should know nothing). `selfModel`
    /// stays in the API for when labels are encrypted.
    static func defaultName(for c: GenesisCandidate, selfModel: String) -> String {
        "Device \(c.device_pub_hex.uppercased().prefix(4))"
    }

    /// Control, bidi and zero-width characters, which core rejects in labels.
    static func isForbidden(_ u: Unicode.Scalar) -> Bool {
        u.properties.generalCategory == .control
            || (0x202A...0x202E).contains(u.value) || (0x2066...0x2069).contains(u.value)
            || u.value == 0x200E || u.value == 0x200F || u.value == 0x061C
            || (0x200B...0x200D).contains(u.value) || u.value == 0xFEFF
    }

    /// Drops characters core would reject, then trims to at most 63 UTF-8
    /// bytes without splitting a character.
    public static func capped(_ s: String) -> String {
        var clean = String.UnicodeScalarView()
        clean.append(contentsOf: s.unicodeScalars.filter { !isForbidden($0) })
        var out = ""
        for ch in String(clean) {
            if (out + String(ch)).utf8.count > maxLabelBytes { break }
            out.append(ch)
        }
        return out
    }

    public mutating func setName(_ name: String, for id: String) {
        guard let i = rows.firstIndex(where: { $0.id == id }) else { return }
        rows[i].name = Self.capped(name)
    }
    public mutating func setKeep(_ keep: Bool, for id: String) {
        guard let i = rows.firstIndex(where: { $0.id == id }), !rows[i].isSelf else { return }
        rows[i].keep = keep
        if !keep { rows[i].admin = false }
    }
    public mutating func setAdmin(_ admin: Bool, for id: String) {
        guard let i = rows.firstIndex(where: { $0.id == id }), !rows[i].isSelf, rows[i].keep else { return }
        rows[i].admin = admin
    }

    /// The label actually sent: the typed name, or the default when blank.
    public func label(for row: Row, selfModel: String) -> String {
        let t = row.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? Self.defaultName(for: row.candidate, selfModel: selfModel) : Self.capped(t)
    }

    public var kept: [Row] { rows.filter(\.keep) }
    public var losing: [Row] { rows.filter { !$0.keep } }

    public func confirmed(selfModel: String) -> [(pubkeyHex: String, label: String)] {
        kept.map { ($0.candidate.device_pub_hex, label(for: $0, selfModel: selfModel)) }
    }
    public var admins: [String] { kept.filter(\.admin).map(\.candidate.device_pub_hex) }
}
