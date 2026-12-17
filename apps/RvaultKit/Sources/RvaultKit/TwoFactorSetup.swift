// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation

/// Turns what a person scans or pastes when adding a two-factor code into
/// the `otpauth://` URI the core stores. Accepts either a full
/// `otpauth://totp/...` URI (from a QR code) or a bare setup key (the
/// base32 text sites show under "can't scan?"), with spaces, dashes and
/// lower case allowed. Returns nil for anything else, so the form can say
/// so instead of saving a code that will never work.
///
/// The input is secret (it carries the shared seed): this only rewrites
/// it, never logs or keeps it.
public enum TwoFactorSetup {
    public static func uri(from input: String, title: String, username: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.lowercased().hasPrefix("otpauth://") {
            guard let c = URLComponents(string: trimmed),
                  c.host?.lowercased() == "totp",
                  let secret = c.queryItems?.first(where: { $0.name.lowercased() == "secret" })?.value,
                  normalizedKey(secret) != nil
            else { return nil }
            return trimmed
        }

        guard let key = normalizedKey(trimmed) else { return nil }
        var c = URLComponents()
        c.scheme = "otpauth"
        c.host = "totp"
        let name = title.trimmingCharacters(in: .whitespaces)
        let account = username.trimmingCharacters(in: .whitespaces)
        let labelText = [name, account].filter { !$0.isEmpty }.joined(separator: ":")
        c.path = "/" + (labelText.isEmpty ? "rvault" : labelText)
        var items = [URLQueryItem(name: "secret", value: key)]
        if !name.isEmpty { items.append(URLQueryItem(name: "issuer", value: name)) }
        c.queryItems = items
        return c.string
    }

    /// Upper-case base32 with separators and padding removed, or nil if
    /// it isn't base32 or is too short to be a real key (under 16 chars,
    /// i.e. 80 bits).
    static func normalizedKey(_ raw: String) -> String? {
        let cleaned = raw.uppercased().filter { !" -\t\n=".contains($0) }
        let alphabet = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        guard cleaned.count >= 16, cleaned.allSatisfy({ alphabet.contains($0) }) else { return nil }
        return cleaned
    }
}
