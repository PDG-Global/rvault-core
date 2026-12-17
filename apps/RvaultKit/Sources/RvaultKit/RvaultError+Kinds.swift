// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation

/// Stable FFI codes the apps branch on (mirrors `rvault_ffi.h`; the C macros
/// aren't imported as Swift constants through the shim).
enum RvaultCode {
    static let badPassword: Int32 = -4
    static let storage: Int32 = -7
    static let export: Int32 = -12
    static let sync: Int32 = -11
    static let weakPassword: Int32 = -13
    static let vaultChanged: Int32 = -14
    static let controlTampered: Int32 = -15
    static let deleted: Int32 = -16
    static let rateLimited: Int32 = -17
    /// R6 pairing: the other device hasn't acted yet; poll again.
    static let pairingWaiting: Int32 = -18
    /// R6 pairing: the ceremony was refused or burned; start again.
    static let pairing: Int32 = -19
    /// The ceremony was burned (Don't match, cancelled, or a bad reveal).
    static let pairingBurned: Int32 = -20
    /// Someone else already joined this code: a sign of interception.
    static let pairingConflict: Int32 = -21
    /// Only an admin device can pair new devices (post-genesis).
    static let notAdmin: Int32 = -22
}

extension RvaultError {
    /// R6 pairing: the other device hasn't joined / confirmed yet
    /// (`RVAULT_ERR_PAIRING_WAITING`). Not a failure: the app polls again.
    public var isPairingWaiting: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.pairingWaiting }
        return false
    }
    /// R6 pairing refused or burned (`RVAULT_ERR_PAIRING`): words didn't
    /// match, someone else joined the code, or the code expired. The
    /// ceremony can't continue; both devices start again.
    public var isPairingRefused: Bool {
        if case let .code(rc, _) = self {
            return [RvaultCode.pairing, RvaultCode.pairingBurned, RvaultCode.pairingConflict, RvaultCode.notAdmin].contains(rc)
        }
        return false
    }
    /// `RVAULT_ERR_PAIRING_BURNED`: this ceremony is dead; start a new one.
    public var isPairingBurned: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.pairingBurned }
        return false
    }
    /// `RVAULT_ERR_PAIRING_CONFLICT`: someone else already joined this code.
    public var isPairingConflict: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.pairingConflict }
        return false
    }
    /// `RVAULT_ERR_NOT_ADMIN`: this device can't pair new devices.
    public var isNotAdmin: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.notAdmin }
        return false
    }
    /// The core's refusal to write on a stale handle ("vault changed,
    /// reopen"): another process (the other app, an extension, a password
    /// change) rewrote the vault under this handle. Reported as
    /// `RVAULT_ERR_VAULT_CHANGED`.
    public var isVaultChanged: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.vaultChanged }
        return false
    }
    /// The core's refusal on a vault whose protected settings failed the
    /// R5 integrity check (`RVAULT_ERR_CONTROL_TAMPERED`): sync, pairing,
    /// key changes and edits are off; the app shows `TamperedVaultView`.
    public var isControlTampered: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.controlTampered }
        return false
    }
    public var isBadPassword: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.badPassword }
        return false
    }
    public var isExportFailure: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.export }
        return false
    }
    /// The sync server refused the request twice for rate limiting
    /// (`RVAULT_ERR_RATE_LIMITED`). Nothing changed locally, so trying
    /// again later is safe.
    public var isRateLimited: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.rateLimited }
        return false
    }
    /// The item was deleted (here or on another device) before this edit
    /// or delete (`RVAULT_ERR_DELETED`).
    public var isDeleted: Bool {
        if case let .code(rc, _) = self { return rc == RvaultCode.deleted }
        return false
    }
    /// A vault that has never synced has no device list yet (the core
    /// answers `RVAULT_ERR_SYNC` "vault has never synced"). There's no
    /// separate code for it, so this matches the core's fixed wording.
    public var isNeverSynced: Bool {
        if case let .code(rc, message) = self { return rc == RvaultCode.sync && message.contains("never synced") }
        return false
    }
    /// The raw code and core message, for a "Details" disclosure that
    /// support can read. Core messages are non-secret by contract.
    public var details: String {
        switch self {
        case let .code(rc, message): return message.isEmpty ? "Code \(rc)" : "Code \(rc): \(message)"
        case let .decoding(what): return "Couldn't read the response (\(what))"
        }
    }
    /// The core's non-secret plain-words reason for `RVAULT_ERR_WEAK_PASSWORD`,
    /// or nil for any other error.
    public var weakPasswordReason: String? {
        if case let .code(rc, message) = self, rc == RvaultCode.weakPassword { return message }
        return nil
    }
}

/// True if `error` is the core's "vault changed" refusal. Convenience for
/// call sites that only hold an `Error`.
public func isVaultChanged(_ error: Error) -> Bool {
    (error as? RvaultError)?.isVaultChanged ?? false
}

/// True if `error` is the core's "vault changed outside rvault" refusal.
public func isControlTampered(_ error: Error) -> Bool {
    (error as? RvaultError)?.isControlTampered ?? false
}
