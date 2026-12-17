// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import AppKit
import RvaultKit

@main
struct RvaultAppMain: App {
    @State private var session: VaultSession
    @Environment(\.openWindow) private var openWindow

    init() {
        let session = VaultSession()
        _session = State(initialValue: session)
        Self.registerLockObservers(for: session)
    }

    var body: some Scene {
        MenuBarExtra("rvault", systemImage: menuBarIcon) {
            content
        }
        .menuBarExtraStyle(.window)
        .commands {
            CommandMenu("Vault") {
                Button("Add a Device…") { openWindow(id: "pair") }
                Button("Devices…") { openWindow(id: "devices") }
            }
        }

        Window("Add a device", id: "pair") {
            PairWindowContent(session: session)
        }

        Window("Devices", id: "devices") {
            DevicesWindowContent(session: session)
        }

        Settings {
            SettingsView(session: session)
        }
    }

    private var menuBarIcon: String {
        if case .unlocked = session.state { return "lock.open" }
        return "lock"
    }

    @ViewBuilder
    private var content: some View {
        switch session.state {
        case .empty:
            OnboardingView(session: session)
        case .locked:
            UnlockView(session: session)
        case .unlocked(let vault):
            VStack(spacing: 0) {
                ItemListView(session: session, vault: vault)
                    .sheet(isPresented: Binding(get: { session.showTampered }, set: { session.showTampered = $0 })) {
                        TamperedFlowView(
                            vault: vault,
                            vaultPath: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup),
                            onVaultChanged: { Task { await session.lockForVaultChange() } },
                            onContinue: { session.showTampered = false },
                            pauseAutoLock: { session.pauseAutoLock() },
                            resumeAutoLock: { session.resumeAutoLock() }
                        )
                    }
                Divider()
                HStack(spacing: 16) {
                    Button {
                        session.touch()
                        openWindow(id: "pair")
                    } label: {
                        Label("Pair Device", systemImage: "person.badge.plus")
                    }
                    .buttonStyle(.plain)
                    .font(.caption)

                    Button {
                        session.touch()
                        openWindow(id: "devices")
                    } label: {
                        Label("Devices", systemImage: "macbook.and.iphone")
                    }
                    .buttonStyle(.plain)
                    .font(.caption)

                    Spacer()
                }
                .padding(8)
            }
        }
    }

    /// Locks the vault when the app resigns active (menu closes, user
    /// switches away, etc.) and when the Mac goes to sleep. Registered once
    /// for the app's lifetime; there's exactly one `VaultSession` per launch
    /// so the observers are never torn down.
    private static func registerLockObservers(for session: VaultSession) {
        NotificationCenter.default.addObserver(
            forName: NSApplication.willResignActiveNotification, object: nil, queue: .main
        ) { _ in
            Task { @MainActor in await session.lock() }
        }
        // `willSleepNotification` is delivered synchronously on the main
        // thread and the system only waits (bounded) for THIS call to
        // return before it may suspend the process — a detached
        // `Task { await session.lock() }` racing that suspension is exactly
        // the bug being fixed here (the vault's decrypted key material could
        // still be resident in memory across sleep/wake). So: flip session
        // state synchronously via `MainActor.assumeIsolated` (safe — we're
        // provably already on the main thread/queue that MainActor uses),
        // pull out the still-open `Vault` if any, then close it on a plain
        // task (isolated to the `Vault` actor's own executor, not
        // MainActor's) and block this thread on a *bounded* semaphore until
        // that finishes — never an unbounded block, but long enough in
        // practice that the close (a fast local FFI call) always finishes
        // first.
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification, object: nil, queue: .main
        ) { _ in
            let vault: Vault? = MainActor.assumeIsolated { session.beginSleepLock() }
            guard let vault else { return }
            let closed = DispatchSemaphore(value: 0)
            Task {
                await vault.close()
                closed.signal()
            }
            _ = closed.wait(timeout: .now() + 2.5)
        }
    }
}

/// Content for the `Window("Add a device", id: "pair")` scene. Requires an
/// unlocked vault (`InviteView`'s job needs the live `Vault` actor); shows a
/// placeholder if the window is left open across a lock.
private struct PairWindowContent: View {
    var session: VaultSession

    var body: some View {
        switch session.state {
        case .unlocked(let vault):
            InviteView(vault: vault, session: session)
        case .empty, .locked:
            LockedAuxiliaryWindowPlaceholder()
        }
    }
}

/// Content for the `Window("Devices", id: "devices")` scene. Same
/// unlocked-only requirement as `PairWindowContent`.
private struct DevicesWindowContent: View {
    var session: VaultSession

    var body: some View {
        switch session.state {
        case .unlocked(let vault):
            DevicesView(vault: vault, session: session)
        case .empty, .locked:
            LockedAuxiliaryWindowPlaceholder()
        }
    }
}

/// Shown by the auxiliary windows above if the vault is locked (or has no
/// vault yet) — e.g. the user left one of these windows open, then the idle
/// auto-lock timer or a sleep/resign-active event locked the vault under it.
private struct LockedAuxiliaryWindowPlaceholder: View {
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "lock.fill")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
            Text("Unlock the vault to continue.")
                .foregroundStyle(.secondary)
        }
        .frame(width: 340, height: 220)
    }
}
