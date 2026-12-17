// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation
import os.log

/// Resolves where the vault database lives, shared between an app and its
/// AutoFill/credential-provider extension via an App Group container.
/// Cross-platform (macOS + iOS): both use the same `FileManager` App-Group
/// and Application-Support APIs.
///
/// IMPORTANT resilience note: `containerURL(forSecurityApplicationGroupIdentifier:)`
/// returns `nil` whenever the App Group entitlement isn't actually provisioned
/// by a real Apple Team ID — which is exactly the case for a local, unsigned
/// dev build (`CODE_SIGNING_ALLOWED=NO`). We must never force-unwrap that into
/// a launch-time crash. Instead we fall back to a plain Application Support
/// directory so `make build`/local runs work; only a properly signed build
/// with a provisioned App Group gets the real shared container (required for
/// the AutoFill extension to see the same vault).
public enum VaultLocation {
    /// The real App Group identifier shared by the rvault apps and their
    /// AutoFill extensions. Callers pass this explicitly (rather than it
    /// being baked into every call) so tests/other platforms can supply
    /// their own, but this is the one production value.
    public static let rvaultAppGroup = "group.net.rvault.app"

    private static let log = Logger(subsystem: "net.rvault.app", category: "VaultLocation")

    /// The directory the vault database lives in. Prefers the shared App
    /// Group container; falls back to `~/Library/Application Support/rvault`
    /// (or the iOS-sandboxed equivalent) when the App Group isn't available
    /// (unsigned/dev builds).
    public static func containerURL(appGroup: String) -> URL {
        if let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) {
            log.info("using App Group container for vault storage")
            return shared
        }
        log.info("App Group container unavailable (unsigned/dev build?) — falling back to Application Support")
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let dir = appSupport.appendingPathComponent("rvault", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    public static func vaultURL(appGroup: String) -> URL { containerURL(appGroup: appGroup).appendingPathComponent("rvault.db") }
    public static func vaultExists(appGroup: String) -> Bool { FileManager.default.fileExists(atPath: vaultURL(appGroup: appGroup).path) }
}
