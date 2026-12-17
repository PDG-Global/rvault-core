// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI

/// A rounded tile with the login's first letter, coloured from its website
/// (or title) so the same site always gets the same colour. Purely visual:
/// built from the non-secret summary fields only.
struct MonogramTile: View {
    let title: String
    let url: String?
    var size: CGFloat = 32

    private static let palette: [Color] = [.blue, .indigo, .purple, .pink, .red, .orange, .teal, .green, .mint, .cyan, .brown]

    var body: some View {
        Text(letter)
            .font(.system(size: size * 0.5, weight: .semibold, design: .rounded))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(color.gradient, in: RoundedRectangle(cornerRadius: size * 0.24, style: .continuous))
            .accessibilityHidden(true)
    }

    private var letter: String {
        let source = title.trimmingCharacters(in: .whitespacesAndNewlines)
        return source.first.map { String($0).uppercased() } ?? "?"
    }

    private var color: Color {
        let key = (Self.host(url) ?? title).lowercased()
        // Stable across launches (unlike `hashValue`).
        let sum = key.unicodeScalars.reduce(UInt32(0)) { ($0 &* 31) &+ $1.value }
        return Self.palette[Int(sum % UInt32(Self.palette.count))]
    }

    static func host(_ url: String?) -> String? {
        guard let url, !url.isEmpty else { return nil }
        let withScheme = url.contains("://") ? url : "https://\(url)"
        guard let host = URLComponents(string: withScheme)?.host, !host.isEmpty else { return nil }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }
}
