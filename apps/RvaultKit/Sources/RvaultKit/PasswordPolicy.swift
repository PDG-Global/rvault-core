// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation

/// UI-side mirror of the core's password rules (R9 UX spec §3.3, §5). The
/// core stays authoritative; this only gives live inline feedback.
public enum PasswordPolicy {
    public static let minimumLength = 12

    public static func isLongEnough(_ s: String) -> Bool { s.count >= minimumLength }

    public enum Strength: String, Equatable, Sendable {
        case short = "Short", ok = "OK", strong = "Strong"
    }

    /// Words, not bars: "Short" (under 12, blocks Continue), "OK" (12-19),
    /// "Strong" (20+ characters or 4+ words separated by spaces).
    public static func strength(ofPassphrase s: String) -> Strength {
        if s.count < minimumLength { return .short }
        let words = s.split(separator: " ", omittingEmptySubsequences: true)
        if s.count >= 20 || words.count >= 4 { return .strong }
        return .ok
    }
}
