// SPDX-License-Identifier: AGPL-3.0-or-later
import CoreImage.CIFilterBuiltins
import SwiftUI
#if canImport(UIKit)
import UIKit
#else
import AppKit
#endif

/// The four comparison words of an R6 pairing ceremony (spec §6.3/§6.5):
/// large, numbered, all four always visible at the same size, never
/// truncated or re-wrapped, so people compare every word. The words come
/// only from the FFI; this view never derives or compares them.
public struct PairingWordsView: View {
    let words: PairingWords
    public init(words: PairingWords) { self.words = words }

    public var body: some View {
        VStack(spacing: 10) {
            ForEach(Array(words.words.enumerated()), id: \.offset) { i, word in
                HStack(spacing: 14) {
                    Text("\(i + 1)")
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .frame(width: 18, alignment: .trailing)
                    Text(word)
                        .font(.system(size: 30, weight: .semibold, design: .rounded))
                        .lineLimit(1)
                        .fixedSize()
                    Spacer(minLength: 0)
                }
                .padding(.vertical, 8)
                .padding(.horizontal, 16)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("The four words: " + words.words.joined(separator: ", "))
    }
}

/// Device A's pairing code (code1) as a QR code, via CoreImage. The QR is
/// the only way code1 is shown (plus `Code1FallbackView` on request); if
/// rendering fails, this says so instead of falling back to the text.
public struct PairingQRCode: View {
    let text: String
    public init(text: String) { self.text = text }

    public var body: some View {
        if let cg = Self.render(text) {
            Image(decorative: cg, scale: 1)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .accessibilityLabel("Pairing QR code")
        } else {
            Text("Couldn't draw the pairing code. Use Can't scan? below.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    static func render(_ text: String) -> CGImage? {
        guard let data = text.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let out = filter.outputImage else { return nil }
        let scaled = out.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        return CIContext().createCGImage(scaled, from: scaled.extent)
    }
}

/// "Can't scan? Show the code" fallback for code1 (Thomas, 27 Nov): plain,
/// non-selectable text in blocks of five, hidden again after 60 s or when the
/// view goes away. No text field, no share, no drag; Copy only with a 60 s
/// pasteboard expiry, and never on the QR itself. Never logged.
public struct Code1FallbackView: View {
    let code1: String
    @State private var shown = false
    @State private var hideTask: Task<Void, Never>?
    public init(code1: String) { self.code1 = code1 }

    var grouped: String {
        stride(from: 0, to: code1.count, by: 5).map { i -> String in
            let start = code1.index(code1.startIndex, offsetBy: i)
            let end = code1.index(start, offsetBy: min(5, code1.count - i))
            return String(code1[start..<end])
        }.joined(separator: " ")
    }

    public var body: some View {
        VStack(spacing: 8) {
            if shown {
                Text(grouped)
                    .font(.system(.callout, design: .monospaced))
                    .multilineTextAlignment(.center)
                    .textSelection(.disabled)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 16) {
                    Button("Copy for 60 Seconds") { copyFor60s() }
                    Button("Hide") { hide() }
                }
                .font(.footnote)
            } else {
                Button("Can't scan? Show the code") { show() }
                    .font(.footnote)
            }
        }
        .onDisappear { hide() }
    }

    private func show() {
        shown = true
        hideTask?.cancel()
        hideTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 60_000_000_000)
            if !Task.isCancelled { shown = false }
        }
    }

    private func hide() {
        hideTask?.cancel()
        shown = false
    }

    private func copyFor60s() {
        #if canImport(UIKit)
        UIPasteboard.general.setItems(
            [["public.utf8-plain-text": code1]],
            options: [.expirationDate: Date().addingTimeInterval(60), .localOnly: true]
        )
        #else
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(code1, forType: .string)
        let count = pb.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
            if NSPasteboard.general.changeCount == count { NSPasteboard.general.clearContents() }
        }
        #endif
    }
}
