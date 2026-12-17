// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI
import RvaultKit

/// Top-level view, switching on `VaultSession.state`. `.empty`/`.locked`
/// are single full-screen flows (onboarding, unlock) where a sidebar makes
/// no sense yet. `.unlocked` hands the live `Vault` to `ItemListView`
/// (Task 5), which owns the `NavigationSplitView` shape (sidebar item list,
/// detail pane).
struct RootView: View {
    var session: VaultSession

    var body: some View {
        switch session.state {
        case .empty:
            OnboardingView(session: session)
        case .locked:
            UnlockView(session: session)
        case .unlocked(let vault):
            ItemListView(session: session, vault: vault)
                .fullScreenCover(isPresented: Binding(get: { session.showTampered }, set: { session.showTampered = $0 })) {
                    TamperedFlowView(
                        vault: vault,
                        vaultPath: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup),
                        onVaultChanged: { Task { await session.lockForVaultChange() } },
                        onContinue: { session.showTampered = false },
                        pauseAutoLock: { session.pauseAutoLock() },
                        resumeAutoLock: { session.resumeAutoLock() }
                    )
                }
        }
    }
}
