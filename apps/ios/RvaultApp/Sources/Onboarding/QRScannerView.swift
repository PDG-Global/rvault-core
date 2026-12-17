// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import VisionKit

/// Wraps VisionKit's `DataScannerViewController` to scan a QR-encoded
/// pairing code (device A's `code1`). The scanned payload is NOT secret
/// material by itself (it's the public half of the X3DH pairing handshake —
/// the SAS step later is what's gated on human confirmation), so this view
/// only has to get the string out reliably; it never logs the scanned text.
///
/// Degrades to a manual-entry fallback (via `onUnavailable`) whenever
/// scanning can't proceed: unsupported hardware/OS (`isSupported`/
/// `isAvailable`), or the user denies the camera permission prompt that
/// `startScanning()` triggers on first use. `Coordinator.attemptedStart`
/// ensures we only try to start scanning — and only report unavailability —
/// once per instance, so `updateUIViewController` (called repeatedly by
/// SwiftUI) can't spam `onUnavailable`.
///
/// MANUAL VERIFICATION REQUIRED: the simulator has no camera, so the actual
/// scan (and the permission-denied fallback) can only be exercised on a
/// signed physical-device build — see `apps/ios/README.md`.
struct QRScannerView: UIViewControllerRepresentable {
    var onScan: (String) -> Void
    var onUnavailable: () -> Void

    /// Whether this device/OS can show a live scanner at all. Callers should
    /// check this BEFORE constructing the view (e.g. to decide whether to
    /// show it or go straight to manual entry) — always false in the
    /// Simulator (no camera).
    static var isSupported: Bool {
        DataScannerViewController.isSupported && DataScannerViewController.isAvailable
    }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighlightingEnabled: true
        )
    }

    func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) {
        uiViewController.delegate = context.coordinator
        guard Self.isSupported, !context.coordinator.attemptedStart else { return }
        context.coordinator.attemptedStart = true
        do {
            try uiViewController.startScanning()
        } catch {
            // Most commonly: the user denied the camera permission prompt
            // this call just triggered. Never log `error` here — on some
            // OS versions it can echo back scan-session state.
            onUnavailable()
        }
    }

    static func dismantleUIViewController(_ uiViewController: DataScannerViewController, coordinator: Coordinator) {
        uiViewController.stopScanning()
    }

    func makeCoordinator() -> Coordinator { Coordinator(onScan: onScan, onUnavailable: onUnavailable) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let onScan: (String) -> Void
        let onUnavailable: () -> Void
        var attemptedStart = false
        private var delivered = false

        init(onScan: @escaping (String) -> Void, onUnavailable: @escaping () -> Void) {
            self.onScan = onScan
            self.onUnavailable = onUnavailable
        }

        func dataScanner(
            _ dataScanner: DataScannerViewController,
            didAdd addedItems: [RecognizedItem],
            allItems: [RecognizedItem]
        ) {
            guard !delivered else { return }
            for item in addedItems {
                if case .barcode(let barcode) = item, let text = barcode.payloadStringValue {
                    delivered = true
                    dataScanner.stopScanning()
                    onScan(text)
                    return
                }
            }
        }

        /// The scanner stopped working mid-session (e.g. camera permission
        /// revoked while the sheet was open, or another app claimed the
        /// camera). Never log `error` — just fall back to manual entry.
        func dataScanner(
            _ dataScanner: DataScannerViewController,
            becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable
        ) {
            guard !delivered else { return }
            delivered = true
            onUnavailable()
        }
    }
}
