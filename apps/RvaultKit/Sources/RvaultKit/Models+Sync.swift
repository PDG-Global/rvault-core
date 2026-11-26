// SPDX-License-Identifier: AGPL-3.0-only
public struct SyncReport: Codable, Sendable {
    public let pushed: Int
    public let pulled: Int
    public let deltas_pushed: Int
    public let deltas_applied: Int
    public let keys_installed: Int
}
public struct DeviceEntry: Codable, Identifiable, Sendable {
    public let pubkey_hex: String
    public let is_self: Bool
    public var id: String { pubkey_hex }
}
