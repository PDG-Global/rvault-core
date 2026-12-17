// SPDX-License-Identifier: AGPL-3.0-or-later
import UIKit
import SwiftUI
import AuthenticationServices
import RvaultKit

/// The AutoFill credential-provider extension's entry point. Runs in its own
/// sandboxed process, with NO network entitlement (see
/// `RvaultAutoFill.entitlements`) — this target only ever reads the LOCAL
/// vault. It shares the vault with `RvaultApp` via the App Group container
/// (`RvaultKit.VaultLocation`) and the shared, biometric-gated Keychain item
/// (`RvaultKit.KeychainStore`), both of which live in the shared `RvaultKit`
/// package (see `project.yml`) rather than being duplicated per-target, so
/// the two processes always resolve the same paths/queries. This mirrors the
/// macOS `RvaultAutoFill/Sources/CredentialProviderViewController.swift`
/// (AppKit→UIKit only) — keep the security decisions identical across both.
///
/// Secret hygiene: every code path opens the vault, fetches at most one
/// `ItemDetail`, hands its password straight to `ASPasswordCredential`, and
/// closes the vault (`Vault.close()`) before returning control to the
/// system — never keeps a decrypted vault handle or a plaintext password
/// around longer than that. No `print`/`os_log`/`NSLog`/`Logger` of any
/// secret anywhere in this target.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var inFlightTask: Task<Void, Never>?

    override func viewWillDisappear(_ animated: Bool) {
        inFlightTask?.cancel()
        super.viewWillDisappear(animated)
    }

    // MARK: - Interactive: full pick list (user tapped the AutoFill key icon)

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        presentUnlockFlow(serviceIdentifiers: serviceIdentifiers)
    }

    // MARK: - Non-interactive: QuickType-bar fill (must never show UI)

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        inFlightTask?.cancel()
        inFlightTask = Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                BiometricManager.shared.purgeLegacyPasswordItem()
                guard let vault = try await BiometricManager.shared.openVaultNoPrompt(
                    at: VaultLocation.vaultURL(appGroup: VaultLocation.rvaultAppGroup)
                ) else {
                    self.extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
                    return
                }
                do {
                    let items = try await vault.list()
                    guard let match = singleMatch(
                        items,
                        requestHosts: [credentialIdentity.serviceIdentifier.rvaultHost],
                        recordIdentifier: credentialIdentity.recordIdentifier
                    ) else {
                        await vault.close()
                        self.extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
                        return
                    }
                    let detail = try await vault.get(id: match.id)
                    await vault.close()
                    self.extensionContext.completeRequest(
                        withSelectedCredential: ASPasswordCredential(user: detail.username, password: detail.password),
                        completionHandler: nil
                    )
                } catch {
                    await vault.close()
                    self.extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
                }
            } catch {
                // Missing/stale biometric secret without prompting, or the vault
                // simply doesn't exist yet — either way, ask for interaction.
                self.extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
            }
        }
    }

    // MARK: - Interactive: system decided it needs UI for one specific identity

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        presentUnlockFlow(serviceIdentifiers: [credentialIdentity.serviceIdentifier], preferredIdentity: credentialIdentity)
    }

    // MARK: - Shared interactive flow (unlock + pick list, SwiftUI hosted)

    private func presentUnlockFlow(
        serviceIdentifiers: [ASCredentialServiceIdentifier],
        preferredIdentity: ASPasswordCredentialIdentity? = nil
    ) {
        for child in children { child.removeFromParent() }
        for subview in view.subviews { subview.removeFromSuperview() }

        let hosted = AutoFillUnlockView(
            serviceIdentifiers: serviceIdentifiers,
            preferredIdentity: preferredIdentity,
            onCredential: { [weak self] credential in
                self?.extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            },
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
            }
        )
        let hosting = UIHostingController(rootView: hosted)
        addChild(hosting)
        hosting.view.frame = view.bounds
        hosting.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(hosting.view)
        hosting.didMove(toParent: self)
    }
}
