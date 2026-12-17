// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// A live TOTP code for one item, shown in `ItemDetailView` when
/// `item.has_totp`. Polls `vault.totpNow(id:)` on a ~1s cycle via
/// `.task(id:)`, which SwiftUI cancels automatically when the view goes
/// away (navigated away from, item deselected, or the vault locks). Holds
/// only the current 6-digit code and non-secret ring metadata in `@State`;
/// the code is overwritten in place every refresh and never logged.
///
/// Unlike the macOS `TOTPBadge`, this does NOT assume a 30-second period.
/// `vault.totpNow` only reports `seconds_remaining`, not the period, so the
/// period is derived once by parsing the (non-secret) `period` query
/// parameter out of the item's `otpauth://` URI. That URI itself IS a
/// secret (it embeds the shared TOTP seed) — it's fetched via a single
/// `vault.get(id:)` call, the `period` integer is extracted from it, and
/// the URI string is discarded immediately (never assigned to a stored
/// property). If no `period` param is present, or the fetch fails, the
/// ring is simply not drawn — the code and raw `seconds_remaining` are
/// still shown as text, rather than drawing a ring against an assumed
/// period that could be wrong.
struct TOTPView: View {
    let vault: Vault
    let itemID: String
    var session: VaultSession

    @State private var code: String?
    @State private var secondsRemaining: Int = 0
    @State private var period: Int?

    var body: some View {
        HStack(spacing: 12) {
            if let period {
                ring(period: period)
            }

            if let code {
                Text(grouped(code))
                    .font(.system(.title2, design: .monospaced))
            } else {
                Text("······").font(.system(.title2, design: .monospaced)).foregroundStyle(.secondary)
            }

            Spacer()

            if code != nil {
                Text("\(secondsRemaining)s")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }

            Button {
                session.touch()
                guard let code else { return }
                Secret(wrapping: code).copyToPasteboard(clearAfter: AppSettings.clipboardClearSeconds)
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .disabled(code == nil)
            .accessibilityLabel("Copy TOTP code")
        }
        .task(id: itemID) {
            if period == nil {
                period = await fetchPeriod()
            }
            while !Task.isCancelled {
                await refresh()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private func ring(period: Int) -> some View {
        ZStack {
            Circle().stroke(Color.secondary.opacity(0.3), lineWidth: 2)
            Circle()
                .trim(from: 0, to: min(1, max(0, Double(secondsRemaining) / Double(period))))
                .stroke(Color.accentColor, lineWidth: 2)
                .rotationEffect(.degrees(-90))
        }
        .frame(width: 18, height: 18)
        .animation(.linear(duration: 1), value: secondsRemaining)
    }

    /// Fetches the item's TOTP URI exactly once (per `itemID`) to derive
    /// the non-secret `period` parameter, then discards the URI. `detail`
    /// (which carries the secret `password`/`totp` fields) is entirely
    /// local to this function and falls out of scope on return — only the
    /// derived `Int?` escapes.
    private func fetchPeriod() async -> Int? {
        do {
            let detail = try await vault.get(id: itemID)
            return Self.derivePeriod(from: detail.totp)
        } catch {
            return nil
        }
    }

    private static func derivePeriod(from totpURI: String?) -> Int? {
        guard let totpURI,
              let components = URLComponents(string: totpURI),
              let value = components.queryItems?.first(where: { $0.name == "period" })?.value,
              let period = Int(value),
              period > 0
        else { return nil }
        return period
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
