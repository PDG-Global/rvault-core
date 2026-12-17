// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// A live TOTP code for one item. Polls `vault.totpNow(id:)` on a ~1s cycle
/// via `.task(id:)`, which SwiftUI automatically cancels when the view
/// disappears (row scrolled away, list rebuilt, or the whole popover goes
/// away because the vault locked) — there is no manually-managed timer to
/// forget to stop.
///
/// Holds only the current 6-digit code in `@State`, overwritten in place
/// every refresh; nothing accumulates and nothing is logged.
struct TOTPBadge: View {
    let vault: Vault
    let itemID: String

    private static let period: Double = 30

    @State private var code: String?
    @State private var secondsRemaining: Int = 0

    var body: some View {
        Group {
            if let code {
                Button {
                    Secret(wrapping: code).copyToPasteboard(clearAfter: AppSettings.clipboardClearSeconds)
                } label: {
                    HStack(spacing: 4) {
                        Text(grouped(code))
                            .font(.system(.caption, design: .monospaced))
                        ring
                    }
                }
                .buttonStyle(.plain)
                .help("Copy TOTP code")
            } else {
                ring.opacity(0.3)
            }
        }
        .task(id: itemID) {
            while !Task.isCancelled {
                await refresh()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private var ring: some View {
        ZStack {
            Circle().stroke(Color.secondary.opacity(0.3), lineWidth: 2)
            Circle()
                .trim(from: 0, to: min(1, max(0, Double(secondsRemaining) / Self.period)))
                .stroke(Color.accentColor, lineWidth: 2)
                .rotationEffect(.degrees(-90))
        }
        .frame(width: 12, height: 12)
    }

    private func refresh() async {
        do {
            let state = try await vault.totpNow(id: itemID)
            if state.present, let c = state.code {
                code = c
                secondsRemaining = state.seconds_remaining ?? 0
            } else {
                code = nil
                secondsRemaining = 0
            }
        } catch {
            code = nil
            secondsRemaining = 0
        }
    }

    private func grouped(_ code: String) -> String {
        guard code.count == 6 else { return code }
        let mid = code.index(code.startIndex, offsetBy: 3)
        return "\(code[..<mid]) \(code[mid...])"
    }
}
