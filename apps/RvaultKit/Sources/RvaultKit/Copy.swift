// SPDX-License-Identifier: AGPL-3.0-or-later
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

/// The "vault changed outside rvault" screen (R5 Tampered state). Wording
/// fact-checked by Thomas and approved by the maintainer (26 Nov,
/// Apple HIG version): read, copy and export still work; sync, pairing, key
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

/// Sync result wording shared by both apps.
public enum SyncCopy {
    public static let rateLimited = "The sync server is busy. Nothing was lost. Try Sync Now again in a minute."
    public static let failed = "Couldn't sync. Check the server address and your connection."
}

/// Plain messages for the R6 pairing ceremony, shared by both apps.
public enum PairingCopy {
    /// A refused pairing, by reason (typed FFI codes -19…-22).
    public static func refused(_ error: RvaultError) -> String {
        if error.isPairingConflict {
            return "Someone else already used this pairing code, so pairing stopped. " +
                "Nothing was shared. Start again on both devices, and only show the code to your own device."
        }
        if error.isNotAdmin {
            return "Only an admin device can pair new devices. Use an admin device to add this one."
        }
        if error.isPairingBurned {
            return "This pairing code can't be used any more. Start again on both devices."
        }
        return "Pairing stopped. Start again on both devices."
    }
    /// B's join gave up because device A didn't respond within the pairing
    /// window (the FFI reports that as WAITING).
    public static let expired =
        "The other device didn't respond in time, so this code expired. Start again on both devices."
    public static let dontMatch =
        "Pairing cancelled because the words didn't match. Nothing was shared. " +
        "If you didn't expect this, someone may have tried to join with your code."
    public static let leftForeground =
        "Pairing stopped because rvault left the screen. Start again on both devices."
    public static let compareHint =
        "Check that the other device shows these same four words, in the same order."
}
