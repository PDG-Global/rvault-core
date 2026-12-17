// SPDX-License-Identifier: AGPL-3.0-or-later
import CRvaultFFI
import Foundation

/// Counts shown on the export "done" screen. Counts only, never titles.
public struct ExportSummary: Equatable, Sendable {
    public let logins: Int
    public let withTotp: Int
    /// Items the KeePass format can't hold (anything that isn't a login).
    public let skipped: Int
}

// R9 (export, master-password change) and R11 (biometric wrap). Same
// handle-isolation rule as `Vault`: no `await` between `requireHandle()` and
// the C call. Every password/secret goes through `withPasswordBytes`, which
// zeroes its temporary copy.
extension Vault {
    /// Exports every login to a KDBX4 file at `url`, encrypted under
    /// `exportPassphrase`. `currentPassword` is re-verified inside the core
    /// even on an open handle. `force` overwrites an existing file (the
    /// caller has already had the replace confirmed by the save panel).
    public func exportKDBX(currentPassword: [UInt8], to url: URL, exportPassphrase: [UInt8], force: Bool) throws -> ExportSummary {
        let h = try requireHandle()
        let rc = withPasswordBytes(currentPassword) { cp, cl in
            withPasswordBytes(exportPassphrase) { kp, kl in
                rvault_export_kdbx(h, cp, UInt(cl), url.path, kp, UInt(kl), force)
            }
        }
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
        // The FFI returns no counts; derive them from the (secret-free) list.
        let items = try list()
        let logins = items.filter { $0.item_type == "login" }
        return ExportSummary(
            logins: logins.count,
            withTotp: logins.filter(\.has_totp).count,
            skipped: items.count - logins.count
        )
    }

    /// Re-verifies `currentPassword` and rotates the master password.
    /// `replaceKeychainSecret` declares the caller will refresh or retire its
    /// biometric Keychain item in the same user action (see
    /// `BiometricManager.changePassword`, which does exactly that).
    public func changePassword(currentPassword: [UInt8], newPassword: [UInt8], replaceKeychainSecret: Bool) throws {
        let h = try requireHandle()
        let rc = withPasswordBytes(currentPassword) { cp, cl in
            withPasswordBytes(newPassword) { np, nl in
                rvault_change_password(h, cp, UInt(cl), np, UInt(nl), replaceKeychainSecret)
            }
        }
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }

    /// Seals the KWK under `secret` (random, Keychain-held) in the vault
    /// file. Re-verifies `currentPassword`.
    public func enableBiometric(currentPassword: [UInt8], secret: [UInt8]) throws {
        let h = try requireHandle()
        let rc = withPasswordBytes(currentPassword) { cp, cl in
            withPasswordBytes(secret) { sp, sl in
                rvault_enable_biometric(h, cp, UInt(cl), sp, UInt(sl))
            }
        }
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }

    /// Deletes the biometric wrap from the vault file. No password needed
    /// (removing an unlock path is never gated). Idempotent.
    public func disableBiometric() throws {
        let h = try requireHandle()
        let rc = rvault_disable_biometric(h)
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }

    /// Opens the vault from the Keychain-held secret alone (no password, no
    /// Argon2). A wrong secret or a stale/absent wrap is `isBadPassword`.
    public static func openBiometric(path: URL, secret: [UInt8]) async throws -> Vault {
        var h: OpaquePointer? = nil
        let rc = withPasswordBytes(secret) { sp, sl in
            rvault_open_biometric(path.path, sp, UInt(sl), &h)
        }
        guard rc == 0, let h else { throw RvaultError.fromLastError(rc) }
        let box = RvaultVaultHandleBox(ptr: h)
        return Vault(box.ptr)
    }
}

extension Vault {
    /// Checks `masterPassword` against the vault file by opening (and
    /// immediately closing) a second, throwaway handle. Used by the export
    /// flow's re-verify step, which must reject a wrong password before the
    /// person is asked to choose a passphrase. No side effects.
    public static func verifyPassword(path: URL, masterPassword pw: [UInt8]) async throws {
        let v = try await Vault.open(path: path, masterPassword: pw)
        await v.close()
    }
}
