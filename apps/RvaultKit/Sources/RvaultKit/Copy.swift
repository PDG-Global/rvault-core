// SPDX-License-Identifier: AGPL-3.0-only
import Foundation

/// User-facing strings shared by the apps and both AutoFill extensions, so
/// the wording (R9 UX spec) can't drift between four call sites.
public enum UnlockCopy {
    public static let wrongPassword = "That's not the master password."

    #if os(macOS)
    private static let deviceNoun = "Mac"
    #else
    private static let deviceNoun = "device"
    #endif

    /// Shown on the normal unlock screen after the core reported the vault
    /// changed under an open handle (never the raw error).
    public static var vaultChanged: String {
        "Your master password was changed on this \(deviceNoun). Unlock with the new one."
    }

    /// `biometry` is "Touch ID" or "Face ID".
    public static func biometricTurnedOff(_ biometry: String) -> String {
        "\(biometry) was turned off. Turn it on again in Settings."
    }

    public static func tooManyAttempts(remaining: TimeInterval) -> String {
        "Too many attempts. Try again in \(UnlockBackoff.format(remaining))."
    }
}

/// The "vault changed outside rvault" screen (R5 Tampered state).
/// Read, copy and export still work; sync, pairing, key
/// changes and edits are off for this vault only.
public enum TamperedCopy {
    public static let title = "Vault Changed Outside rvault"
    public static let lead = "This vault’s protected settings don’t match what rvault last saved. To keep you safe, it’s now read-only."
    public static let stillHere = "Your passwords are still here and still encrypted. You can open, copy and export them."
    public static let turnedOff = "Sync, pairing, key changes and edits are turned off for this vault."
    #if os(macOS)
    private static let deviceNoun = "Mac"
    #else
    private static let deviceNoun = "device"
    #endif
    public static var why: String {
        "rvault checks the sync server and who can approve new devices every time it opens. A backup restore, or someone with access to this \(deviceNoun), can change them."
    }
    public static let whatToDo = "What to Do"
    public static let steps = [
        "Export this vault.",
        "Create a new vault and import the export.",
        "Delete this copy when the new one works.",
    ]
    public static let export = "Export Vault"
    public static let continueReadOnly = "Continue Read-Only"
    /// One line for places that can't show the full screen (the AutoFill
    /// extension, a refused action's alert).
    public static let short = "This vault was changed outside rvault, so it’s read-only. Open rvault to export it."
}
