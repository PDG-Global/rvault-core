// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

/// The "Confirm Your Devices" rules (R1+R2 genesis): nothing pre-ticked but
/// this device, names never empty (core rejects empty labels), 64-byte cap.
final class ConfirmDevicesModelTests: XCTestCase {
    let me = GenesisCandidate(device_pub_hex: "4f2a91c70be3" + String(repeating: "0", count: 52), authorized_by_hex: "4f2a91c70be3" + String(repeating: "0", count: 52), is_founder: true, is_self: true, last_seen_unix: 1_764_000_000)
    let mac = GenesisCandidate(device_pub_hex: "a17d3c0855e9" + String(repeating: "1", count: 52), authorized_by_hex: "4f2a91c70be3" + String(repeating: "0", count: 52), is_founder: false, is_self: false, last_seen_unix: 1_764_100_000)
    let old = GenesisCandidate(device_pub_hex: "07c5e2a9b861" + String(repeating: "2", count: 52), authorized_by_hex: "a17d3c0855e9" + String(repeating: "1", count: 52), is_founder: false, is_self: false, last_seen_unix: nil)

    func testOnlyThisDeviceStartsTickedAndAdmin() {
        let m = ConfirmDevicesModel(candidates: [old, mac, me], selfModel: "iPhone")
        XCTAssertEqual(m.rows.first?.id, me.id, "this device is listed first")
        XCTAssertEqual(m.kept.map(\.id), [me.id])
        XCTAssertEqual(m.admins, [me.device_pub_hex])
    }

    func testThisDeviceCannotBeUntickedOrDemoted() {
        var m = ConfirmDevicesModel(candidates: [me, mac], selfModel: "iPhone")
        m.setKeep(false, for: me.id)
        m.setAdmin(false, for: me.id)
        XCTAssertEqual(m.kept.map(\.id), [me.id])
        XCTAssertEqual(m.admins, [me.device_pub_hex])
    }

    func testAdminNeedsKeepAndUntickingDropsAdmin() {
        var m = ConfirmDevicesModel(candidates: [me, mac], selfModel: "iPhone")
        m.setAdmin(true, for: mac.id)
        XCTAssertFalse(m.admins.contains(mac.device_pub_hex), "can't be admin without being kept")
        m.setKeep(true, for: mac.id); m.setAdmin(true, for: mac.id)
        XCTAssertTrue(m.admins.contains(mac.device_pub_hex))
        m.setKeep(false, for: mac.id)
        XCTAssertFalse(m.admins.contains(mac.device_pub_hex))
    }

    func testNamesArePrefilledAndNeverSentEmpty() {
        var m = ConfirmDevicesModel(candidates: [me, mac], selfModel: "iPhone")
        XCTAssertEqual(m.rows.first { $0.id == me.id }?.name, "Device 4F2A", "code only, never the model name (labels are plaintext to the server)")
        XCTAssertEqual(m.rows.first { $0.id == mac.id }?.name, "Device A17D")
        m.setKeep(true, for: mac.id)
        m.setName("   ", for: mac.id)
        let sent = m.confirmed(selfModel: "iPhone")
        XCTAssertEqual(sent.first { $0.pubkeyHex == mac.device_pub_hex }?.label, "Device A17D")
    }

    func testNamesAreCappedAt63BytesWithoutSplittingCharacters() {
        var m = ConfirmDevicesModel(candidates: [me], selfModel: "iPhone")
        m.setName(String(repeating: "密", count: 30), for: me.id) // 3 bytes each
        let name = m.rows[0].name
        XCTAssertLessThanOrEqual(name.utf8.count, 63)
        XCTAssertEqual(name.count, 21)
        // ASCII tells 63 from 64 apart (the 3-byte case lands on 21 either way).
        XCTAssertEqual(ConfirmDevicesModel.capped(String(repeating: "a", count: 70)).utf8.count, 63)
    }

    func testFingerprintIsTwelveHexInGroupsOfFour() {
        XCTAssertEqual(ConfirmDevicesModel.fingerprint("4f2a91c70be3ffff"), "4F2A 91C7 0BE3")
    }

    func testEpochStateZeroMeansGenesisNeeded() throws {
        let before = try JSONDecoder().decode(EpochState.self, from: Data(#"{"current_epoch_id":0,"flags":0,"fork":null,"pending":null,"removed":[]}"#.utf8))
        XCTAssertTrue(before.needsGenesis)
        let after = try JSONDecoder().decode(EpochState.self, from: Data(#"{"current_epoch_id":1,"flags":0,"fork":null,"pending":null,"removed":[]}"#.utf8))
        XCTAssertFalse(after.needsGenesis)
    }

    func testNamesDropControlAndBidiCharacters() {
        XCTAssertEqual(ConfirmDevicesModel.capped("Mac\u{202E}evil\u{0007}"), "Macevil")
        XCTAssertEqual(ConfirmDevicesModel.capped("Ma\u{200B}c\u{FEFF}"), "Mac", "zero-width characters are dropped too")
    }
}
