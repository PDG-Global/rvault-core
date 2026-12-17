// SPDX-License-Identifier: AGPL-3.0-or-later
import Observation
import RvaultKit
import Foundation

/// The app-wide lock/unlock state machine. Owns the live `Vault` actor while
/// unlocked, drives the idle auto-lock timer, and is the only place that
/// calls into `RvaultKit` from the app target.
///
/// This mirrors the macOS `VaultSession` (same states, same
/// create/unlock/finishPairing/lock semantics, same Vault/PairJoin call
/// patterns — RvaultKit is shared) with one deliberate platform difference:
/// macOS needs `@unchecked Sendable` conformance so `RvaultAppMain` can
/// capture the session in the plain, non-actor-isolated `@Sendable` closures
/// `NotificationCenter`/`NSWorkspace` require for its resign-active/sleep
/// observers. iOS has no such API in its locking path — `RvaultIOSApp`
/// drives locking via SwiftUI's `@Environment(\.scenePhase)`, whose
/// `onChange` closure is not `@Sendable` and (being written inside an
/// `@MainActor`-isolated `App.body`) is inferred `@MainActor`-isolated
/// itself, so it — and the `Task { await session.lock() }` it spawns — can
/// capture this plain `@MainActor` class directly. No `Sendable` workaround
/// needed; see `RvaultIOSApp.swift`.
@Observable @MainActor
final class VaultSession {
    enum State {
        case empty
        case locked
        case unlocked(Vault)
    }

    private(set) var state: State = VaultLocation.vaultExists(appGroup: VaultLocation.rvaultAppGroup) ? .locked : .empty
    var autoLockSeconds: TimeInterval = 300
    private var lockTask: Task<Void, Never>?

    /// Whether biometric unlock is currently set up (the Keychain holds the
    /// random secret; the matching wrap lives in the vault file).
    private(set) var biometricEnabled: Bool = BiometricManager.shared.isEnabled

    /// Message for the normal unlock screen after the vault was locked for a
    /// reason the person should know about (e.g. the password was changed
    /// elsewhere). Cleared by `consumeUnlockNotice()`.
    private(set) var unlockNotice: String?

    /// Shared unlock backoff: one counter for the app and both AutoFill
    /// extensions.
    let backoff = UnlockBackoff.shared

    private let biometrics = BiometricManager.shared
    private var autoLockPauses = 0

    init() {
        // R11 upgrade: the old Keychain item held the raw master password.
        // Remove it on first launch whatever happens next.
        biometrics.purgeLegacyPasswordItem()
        biometricEnabled = biometrics.isEnabled
    }

    var isUnlocked: Bool { if case .unlocked = state { return true } else { return false } }

    func consumeUnlockNotice() { unlockNotice = nil }

    /// Pauses the idle auto-lock while a long flow (export) is open; every
    /// call must be balanced by `resumeAutoLock()`.
    func pauseAutoLock() {
        autoLockPauses += 1
        lockTask?.cancel()
        lockTask = nil
    }

    func resumeAutoLock() {
        autoLockPauses = max(0, autoLockPauses - 1)
        touch()
    }

    /// Call from any `catch`: if the core refused because the vault changed
    /// under this handle, lock and show the normal unlock screen with the
    /// explanatory message (never the raw error). Returns true if handled.
    @discardableResult
    func handleVaultChanged(_ error: Error) -> Bool {
        // R5: the vault's protected settings failed the integrity check
        // after unlock. Keep it open read-only and show the explanation.
        if isControlTampered(error) { showTampered = true; return true }
        guard isVaultChanged(error) else { return false }
        Task { await lockForVaultChange() }
        return true
    }

    func lockForVaultChange() async {
        unlockNotice = UnlockCopy.vaultChanged
        await lock()
    }

    /// The non-fatal sync note from a just-finished pair-in ceremony (see
    /// `finishPairing`), if any. Surfaced non-blockingly by the item list
    /// (Task 5) and cleared via `dismissSyncNote()`; never re-populated
    /// except by another `finishPairing` call.
    private(set) var pendingSyncNote: String?

    func dismissSyncNote() { pendingSyncNote = nil }

    func create(masterPassword pw: [UInt8]) async throws {
        let v = try await Vault.create(path: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup), masterPassword: pw)
        setUnlocked(v)
        scheduleAutoLock()
    }

    /// Password unlock, gated by the shared backoff. Throws
    /// `UnlockError.waiting` without touching the vault during a delay; a
    /// wrong password counts as a failure, success resets the counter and
    /// finishes any pending R11 biometric upgrade.
    func unlock(masterPassword pw: [UInt8]) async throws {
        guard backoff.remaining() <= 0 else { throw UnlockError.waiting }
        let v: Vault
        do {
            v = try await Vault.open(path: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup), masterPassword: pw)
        } catch let e as RvaultError where e.isBadPassword {
            backoff.recordFailure()
            throw e
        }
        backoff.recordSuccess()
        unlockNotice = nil
        if await biometrics.migrateIfNeeded(vault: v, masterPassword: pw) == .turnedOff {
            pendingSyncNote = UnlockCopy.biometricTurnedOff(Self.biometryName)
        }
        biometricEnabled = biometrics.isEnabled
        setUnlocked(v)
        scheduleAutoLock()
    }

    /// Biometric unlock: reads the Keychain secret (system prompt) and opens
    /// the vault from it. Not gated by the backoff and doesn't reset it.
    /// Returns false if biometrics aren't set up.
    func unlockWithBiometrics() async throws -> Bool {
        let path = VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup)
        do {
            guard let v = try await biometrics.openVault(at: path) else { return false }
            unlockNotice = nil
            setUnlocked(v)
            scheduleAutoLock()
            return true
        } catch {
            biometricEnabled = biometrics.isEnabled
            throw error
        }
    }

    enum UnlockError: Error { case waiting }
    static let biometryName = "Face ID"

    /// Device-B "pair-in" onboarding path: consumes `join` (already produced
    /// by `PairJoin.join(code1:)` and word-confirmed by the user, R6)
    /// and finishes the ceremony, writing a brand-new vault at
    /// `VaultLocation.vaultURL(appGroup:)`.
    /// Returns the (possibly empty) non-fatal sync note from `PairJoin.finish`.
    func finishPairing(_ join: PairJoin, masterPassword pw: [UInt8]) async throws -> String {
        // R6: finish returns nil until device A has deposited the key;
        // retry once a second. The join's TTL ends the wait, and the screen's
        // Cancel cancels this task.
        let path = VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup)
        var finished: (Vault, String)?
        while finished == nil {
            try Task.checkCancellation()
            finished = try await join.finish(path: path, masterPassword: pw)
            if finished == nil { try await Task.sleep(nanoseconds: 1_000_000_000) }
        }
        let (v, note) = finished!
        setUnlocked(v)
        scheduleAutoLock()
        if !note.isEmpty { pendingSyncNote = note }
        return note
    }

    /// Turns biometric unlock on (re-verifies the master password in the
    /// core, gated by the shared backoff; the Keychain stores only a random secret, never the password).
    func enableBiometric(masterPassword pw: [UInt8]) async throws {
        guard case .unlocked(let v) = state else { return }
        defer { biometricEnabled = biometrics.isEnabled }
        // Shares the unlock counter: this is a password-guessing oracle too.
        try await backoff.gated { try await biometrics.enable(vault: v, masterPassword: pw) }
    }

    /// Turns biometric unlock off: removes the vault-file wrap and the
    /// Keychain item. Needs no password.
    func disableBiometric() async throws {
        guard case .unlocked(let v) = state else { return }
        defer { biometricEnabled = biometrics.isEnabled }
        try await biometrics.disable(vault: v)
    }

    /// Locks the vault. Awaits `Vault.close()` directly (rather than firing
    /// a detached `Task`) so the FFI free/zeroize of the decrypted key
    /// material has actually completed by the time this returns. Every
    /// caller — the idle-auto-lock timer below and `RvaultIOSApp`'s
    /// `scenePhase == .background` handler — either already runs inside an
    /// `async` context or wraps this call in `Task { await session.lock() }`.
    /// iOS gives a backgrounding app a short execution window after
    /// `scenePhase` flips to `.background` before actually suspending it,
    /// which is enough for this fast, local FFI call to complete — there's
    /// no `willSleep`-style synchronous-observer deadline to race the way
    /// macOS's sleep path has to (see the macOS `VaultSession` for that).
    func lock() async {
        if case .unlocked(let v) = state {
            await v.close()
        }
        markLocked()
    }

    /// True while the "Vault Changed Outside rvault" screen should show:
    /// set when a vault opens Tampered, or when any operation is refused
    /// with `RVAULT_ERR_CONTROL_TAMPERED`; cleared by Continue Read-Only
    /// and on lock.
    var showTampered = false

    private func setUnlocked(_ v: Vault) {
        state = .unlocked(v)
        showTampered = v.controlState == .tampered
    }

    private func markLocked() {
        showTampered = false
        state = VaultLocation.vaultExists(appGroup: VaultLocation.rvaultAppGroup) ? .locked : .empty
        lockTask?.cancel()
        lockTask = nil
    }

    /// Resets the idle-auto-lock timer; call on any user activity while unlocked.
    func touch() {
        if case .unlocked = state {
            scheduleAutoLock()
        }
    }

    private func scheduleAutoLock() {
        lockTask?.cancel()
        guard autoLockPauses == 0 else { return }
        let secs = autoLockSeconds
        lockTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(secs))
            guard let self, !Task.isCancelled else { return }
            await self.lock()
        }
    }
}

extension [UInt8] {
    /// Best-effort zeroing of a byte array this call site owns exclusively
    /// (e.g. one built from a SecureField's `String` via `Array(s.utf8)`).
    /// Swift `String` itself is not reliably zeroizable — this only cleans
    /// up the `[UInt8]` copies the UI layer creates on top of it.
    mutating func zeroize() {
        for i in indices { self[i] = 0 }
    }
}
