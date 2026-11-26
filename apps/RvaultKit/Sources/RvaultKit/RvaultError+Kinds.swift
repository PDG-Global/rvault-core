// SPDX-License-Identifier: AGPL-3.0-only
import Foundation

/// Stable FFI codes the apps branch on (mirrors `rvault_ffi.h`; the C macros
/// aren't imported as Swift constants through the shim).
enum RvaultCode {
    static let badPassword: Int32 = -4
    static let storage: Int32 = -7
    static let export: Int32 = -12
    static let weakPassword: Int32 = -13
    static let vaultChanged: Int32 = -14
    static let controlTampered: Int32 = -15
}

extension RvaultError {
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
