// SPDX-License-Identifier: AGPL-3.0-or-later
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
import UniformTypeIdentifiers
#endif

/// A secret string surfaced from the FFI. The C buffer is already freed
/// (zeroized) by the time this exists; Swift String is not reliably
/// zeroizable (documented limit) — minimize its lifetime; prefer the pasteboard.
public struct Secret: Sendable {
    private let value: String
    init(_ v: String) { self.value = v }
    /// Public entry point for wrapping plaintext the app fetched itself
    /// (e.g. `ItemDetail.password`/`TotpState.code` from `Vault.get`/`totpNow`)
    /// so it can go straight to `copyToPasteboard` without a bare `String`
    /// ever living in app-owned state longer than the copy call.
    public init(wrapping v: String) { self.value = v }
    public func withValue<T>(_ body: (String) -> T) -> T { body(value) }
    @MainActor public func copyToPasteboard(clearAfter seconds: TimeInterval = 30) {
        #if canImport(AppKit)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        pb.setData(Data([1]), forType: .init("org.nspasteboard.ConcealedType"))
        let copied = value
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) {
            if pb.string(forType: .string) == copied { pb.clearContents() }
        }
        #elseif canImport(UIKit)
        // iOS: the OS auto-expires the item; also mark it not for universal clipboard.
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: value]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(seconds),
            ]
        )
        #endif
    }
}
