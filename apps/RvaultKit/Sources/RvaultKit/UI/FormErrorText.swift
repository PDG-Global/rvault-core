// SPDX-License-Identifier: AGPL-3.0-or-later
import SwiftUI

/// Inline error text under a field. Announced to VoiceOver when it appears
/// or changes, and never conveyed by colour alone (the words carry it).
struct FormErrorText: View {
    let message: String?

    var body: some View {
        if let message {
            Text(message)
                .font(.caption)
                .foregroundStyle(.red)
                .accessibilityLabel("Error: \(message)")
                .onAppear { AccessibilityNotification.Announcement(message).post() }
                .onChange(of: message) { _, new in AccessibilityNotification.Announcement(new).post() }
        }
    }
}
