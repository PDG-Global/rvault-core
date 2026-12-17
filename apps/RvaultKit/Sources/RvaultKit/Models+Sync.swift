// SPDX-License-Identifier: AGPL-3.0-or-later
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

/// One row of the "Confirm Your Devices" list (R1+R2 genesis, §5.8), from
/// `rvault_epoch_genesis_candidates`. `last_seen_unix` is display-only;
/// the key (shown as a fingerprint) is the identity.
public struct GenesisCandidate: Codable, Identifiable, Sendable, Equatable {
    public let device_pub_hex: String
    public let authorized_by_hex: String
    public let is_founder: Bool
    public let is_self: Bool
    public let last_seen_unix: Int64?
    public var id: String { device_pub_hex }
}

/// `rvault_epoch_genesis_commit`'s answer: `confirmed`, or `retry` (pinned
/// on this device; every sync retries the upload).
public struct GenesisCommitResult: Codable, Sendable, Equatable {
    public let status: String
    public let epoch_id: Int64?
}

/// The part of `rvault_epoch_state` the apps branch on: no current epoch
/// means the vault hasn't confirmed its signed device list yet.
public struct EpochState: Codable, Sendable, Equatable {
    public let current_epoch_id: Int64?
    /// Before genesis the core reports `current_epoch_id: 0` (nil is
    /// treated the same, to be safe).
    public var needsGenesis: Bool { (current_epoch_id ?? 0) == 0 }
}
