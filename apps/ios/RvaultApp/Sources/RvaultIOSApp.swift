// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit
import UIKit

@main
struct RvaultIOSApp: App {
    @State private var session = VaultSession()
    @State private var backgroundLock = BackgroundLockCoordinator()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView(session: session)
                .onChange(of: scenePhase) { _, newPhase in
                    handle(newPhase)
                }
        }
    }

    /// iOS's locking trigger, standing in for macOS's `MenuBarExtra`
    /// resign-active/`NSWorkspace.willSleepNotification` pair (see
    /// `VaultSession`'s doc comment for why the two platforms differ here).
    ///
    /// - `.background`: the vault MUST be locked — and the FFI's
    ///   free/zeroize of the decrypted key material MUST actually complete —
    ///   before the process is suspended. `await`ing `session.lock()` inside
    ///   a bare `Task` only orders the work; it does NOT by itself guarantee
    ///   iOS grants the process enough execution time to finish before
    ///   suspending it. `BackgroundLockCoordinator` wraps the same
    ///   `Task { await session.lock() }` in a `UIApplication`
    ///   begin/endBackgroundTask assertion, which is what actually buys a
    ///   guaranteed execution window — the OS does not suspend an app while
    ///   a background task is outstanding.
    /// - `.active`: resets the idle-auto-lock timer (equivalent to a
    ///   `session.touch()` from user activity) — coming back to the
    ///   foreground itself counts as activity, so the idle clock doesn't
    ///   fire the instant the user returns.
    /// - `.inactive` (e.g. a transient interruption, or the mid-transition
    ///   state) is intentionally a no-op: it's not a reliable signal of
    ///   either "user is done" or "user resumed".
    private func handle(_ phase: ScenePhase) {
        switch phase {
        case .background:
            PrivacyShield.shared.show()
            backgroundLock.lock(session)
        case .active:
            PrivacyShield.shared.hide()
            session.touch()
        case .inactive:
            // Shield only an unlocked vault: on the lock screen the Face ID
            // sheet makes the app inactive, and nothing there is secret.
            if session.isUnlocked { PrivacyShield.shared.show() }
        @unknown default:
            break
        }
    }
}

/// Wraps a `VaultSession.lock()` call in a `UIApplication` background-task
/// assertion, so the OS grants the process execution time to actually
/// finish `await Vault.close()` (freeing/zeroizing the decrypted key
/// material) before it can be suspended — a bare `Task { await
/// session.lock() }` fired from the `scenePhase == .background` transition
/// only orders the close before whatever suspension follows, it doesn't
/// guarantee time to run it.
///
/// `@MainActor` (not just "happens to run on the main thread"): `taskID` is
/// mutated from both `lock(_:)`'s `Task` continuation and the
/// `beginBackgroundTask` expiration handler, and `UIApplication` itself is
/// `@MainActor`-isolated — pinning this coordinator to the same actor is
/// what makes those two call sites provably non-concurrent (the actor's
/// executor serializes them) rather than a bare shared-mutable-state race,
/// and lets `endTask()`'s "already ended" guard be correct without any
/// additional locking.
@MainActor
final class BackgroundLockCoordinator {
    private var taskID: UIBackgroundTaskIdentifier = .invalid

    /// No-op if a lock is already in flight (e.g. a rapid
    /// background/foreground/background flap) — `VaultSession.lock()` is
    /// itself idempotent (a second call against an already-`.locked`/
    /// `.empty` state is a no-op), so this guard only exists to avoid
    /// clobbering `taskID` with a second `beginBackgroundTask` before the
    /// first has ended.
    func lock(_ session: VaultSession) {
        guard taskID == .invalid else { return }
        taskID = UIApplication.shared.beginBackgroundTask(withName: "net.rvault.app.lock-on-background") { [weak self] in
            // Expiration handler: the OS's background-execution budget is
            // up and it is about to reclaim it regardless of whether
            // `Vault.close()` below has finished. End the assertion so the
            // app isn't penalized for overrunning it. Never logs anything.
            self?.endTask()
        }
        guard taskID != .invalid else {
            // No background time available at all (e.g. background App
            // Refresh disabled system-wide) — still attempt the lock
            // best-effort rather than skipping it outright.
            Task { await session.lock() }
            return
        }
        Task {
            await session.lock()
            endTask()
        }
    }

    private func endTask() {
        guard taskID != .invalid else { return }
        UIApplication.shared.endBackgroundTask(taskID)
        taskID = .invalid
    }
}
