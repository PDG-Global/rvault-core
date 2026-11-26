// SPDX-License-Identifier: AGPL-3.0-only
import CoreImage.CIFilterBuiltins
import SwiftUI

/// Renders a string (device A's pairing `code1`) as a QR code, purely via
/// CoreImage's built-in `CIFilter.qrCodeGenerator()` — no external
/// dependency. `code1` is the public half of the X3DH pairing handshake
/// (not secret by itself, same reasoning as `QRScannerView`'s doc comment),
/// so there's no hygiene concern in rendering/displaying it; nothing here
/// logs the input string.
struct QRCodeImage: View {
    let text: String

    var body: some View {
        if let uiImage = Self.render(text) {
            Image(uiImage: uiImage)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
        } else {
            // Rendering only fails for pathological input (e.g. exceeding
            // the QR payload capacity); fall back to the raw text rather
            // than showing nothing.
            Text(text)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
        }
    }

    private static func render(_ text: String) -> UIImage? {
        guard let data = text.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        // Scale up from the filter's native ~1pt-per-module output so the
        // rendered bitmap isn't blurry when displayed larger.
        let scale = 10.0
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let context = CIContext()
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
