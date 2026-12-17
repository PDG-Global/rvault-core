// SPDX-License-Identifier: AGPL-3.0-or-later
import CRvaultFFI
import Foundation
#if DEBUG
import os.log
#endif

// OpaquePointer is not Sendable, and Swift 6's region-based isolation checker
// cannot prove a local `var` mutated through an inout-capturing closure is safe
// to hand to an actor initializer. Box it in an `@unchecked Sendable` wrapper to
// cross that boundary explicitly; safety is still the actor's job once inside.
struct RvaultVaultHandleBox: @unchecked Sendable {
    let ptr: OpaquePointer
}

public actor Vault {
    // OpaquePointer is not Sendable; `nonisolated(unsafe)` is safe here because the
    // actor's isolation already enforces the FFI's single-thread-per-handle contract
    // for every read/mutation except `deinit`, which by construction has no other
    // live reference to `self` (and thus no concurrent access) when it runs.
    //
    // INVARIANT (load-bearing — every task adding methods to `Vault`, incl. the
    // sync/pairing/device/rotation extension, MUST preserve it): `handle` is
    // touched ONLY from actor-isolated context. Never add a `nonisolated`
    // accessor to it, never hand the raw pointer outside the actor, and keep each
    // FFI call synchronous (no `await` between `requireHandle()` and the C call)
    // so no reentrancy window can put two calls on one handle at once.
    nonisolated(unsafe) private var handle: OpaquePointer?   // RvaultVault*

    init(_ h: OpaquePointer) {
        self.handle = h
        self.controlState = rvault_control_state(h) == 1 ? .tampered : .verified
    }

    /// Wraps an already-owned vault handle (e.g. one produced by
    /// `rvault_pair_finish`) without going through `create`/`open`. Package-
    /// internal: only `PairJoin.finish` (same module) needs it.
    init(consuming h: OpaquePointer) { self.init(h) }

    public static func create(path: URL, masterPassword pw: [UInt8]) async throws -> Vault {
        try makeVault(pw) { p, len, out in rvault_create(path.path, p, UInt(len), out) }
    }
    public static func open(path: URL, masterPassword pw: [UInt8]) async throws -> Vault {
        #if DEBUG
        // R9c release gate (Thomas): on-device KDF timing. The core's
        // `rvault-kdf-timing` tracing line never reaches iOS (the FFI installs
        // no subscriber and ships release builds), so time the master-password
        // open here. Argon2 dominates it. Logs elapsed ms only, never vault or
        // credential data. Debug builds only; remove once t=6 vs t=4 is decided.
        let start = ContinuousClock.now
        defer {
            let ms = (ContinuousClock.now - start).components
            let elapsed = ms.seconds * 1000 + ms.attoseconds / 1_000_000_000_000_000
            Logger(subsystem: "net.rvault", category: "kdf-timing")
                .notice("vault open (master password) elapsed_ms=\(elapsed, privacy: .public)")
        }
        #endif
        return try makeVault(pw) { p, len, out in rvault_open(path.path, p, UInt(len), out) }
    }
    private static func makeVault(_ pw: [UInt8],
        _ call: (UnsafePointer<UInt8>, Int, UnsafeMutablePointer<OpaquePointer?>) -> Int32) throws -> Vault {
        var h: OpaquePointer? = nil
        let rc = withPasswordBytes(pw) { p, len in call(p, len, &h) }
        guard rc == 0, let h else { throw RvaultError.fromLastError(rc) }
        let box = RvaultVaultHandleBox(ptr: h)
        return Vault(box.ptr)
    }

    public func close() {
        if let h = handle { rvault_free(h); handle = nil }
    }
    deinit { if let h = handle { rvault_free(h) } }

    /// The R5 integrity state as of open (`rvault_control_state`). A tamper
    /// after unlock shows up as `RVAULT_ERR_CONTROL_TAMPERED` on the next
    /// control operation instead, so hosts check both.
    public enum ControlState: Equatable, Sendable { case verified, tampered }
    /// Read once at open; immutable, so hosts read it without `await`.
    public nonisolated let controlState: ControlState

    func requireHandle() throws -> OpaquePointer {
        guard let h = handle else { throw RvaultError.decoding("vault is closed") }
        return h
    }

    public func addLogin(_ input: NewLogin) throws -> String {
        let h = try requireHandle()
        let json = try String(data: JSONEncoder().encode(input), encoding: .utf8) ?? ""
        return try withOutString { out in rvault_add_login(h, json, out) }
    }
    /// Replaces every field of a login (a nil url/notes/totp clears it).
    /// A concurrent edit elsewhere becomes a conflict copy on the next
    /// sync; nothing is dropped. Throws `isDeleted` if it was deleted.
    public func updateLogin(id: String, _ input: NewLogin) throws {
        let h = try requireHandle()
        let json = try String(data: JSONEncoder().encode(input), encoding: .utf8) ?? ""
        let rc = rvault_update_login(h, id, json)
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }
    /// Deletes an item; the delete syncs to every device.
    public func deleteItem(id: String) throws {
        let h = try requireHandle()
        let rc = rvault_delete_item(h, id)
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }
    public func get(id: String) throws -> ItemDetail {
        let h = try requireHandle()
        let json = try withOutString { out in rvault_get(h, id, out) }
        return try decode(ItemDetail.self, json)
    }
    public func list() throws -> [ItemSummary] {
        let h = try requireHandle()
        let json = try withOutString { out in rvault_list(h, out) }
        return try decode([ItemSummary].self, json)
    }
    public func totpNow(id: String) throws -> TotpState {
        let h = try requireHandle()
        let json = try withOutString { out in rvault_totp_now(h, id, out) }
        return try decode(TotpState.self, json)
    }
    public static func generatePassword(length: Int) throws -> Secret {
        guard length >= 0 else { throw RvaultError.decoding("password length must be non-negative") }
        return Secret(try withOutString { out in rvault_generate_password(UInt(length), out) })
    }

    func decode<T: Decodable>(_ t: T.Type, _ json: String) throws -> T {
        guard let data = json.data(using: .utf8) else { throw RvaultError.decoding("non-utf8 json") }
        do { return try JSONDecoder().decode(t, from: data) }
        catch { throw RvaultError.decoding("\(t): \(error)") }
    }
}

// Sync, pairing (device A side), device management, and key rotation. Lives
// in this file (not a separate extension file) so it can see `handle` via
// `requireHandle()` and `decode()` — see the load-bearing handle-isolation
// invariant documented on `Vault.handle` above, which every method here
// preserves: no `await` between `requireHandle()` and the C call.
extension Vault {
    public func sync(serverURL: String) throws -> SyncReport {
        let h = try requireHandle()
        let json = try withOutString { out in rvault_sync(h, serverURL, out) }
        return try decode(SyncReport.self, json)
    }
    public func syncServerURL() throws -> String? {
        let h = try requireHandle()
        let s = try withOutString { out in rvault_sync_server_url(h, out) }
        return s.isEmpty ? nil : s
    }
    /// The genesis ceremony's confirmation list (R1+R2 E3).
    public func epochGenesisCandidates(serverURL: String) throws -> [GenesisCandidate] {
        let h = try requireHandle()
        return try decode([GenesisCandidate].self, withOutString { out in rvault_epoch_genesis_candidates(h, serverURL, out) })
    }
    /// The ceremony's confirm button: build, pin and try to upload the
    /// signed device list. Every security check runs in core.
    public func epochGenesisCommit(confirmed: [(pubkeyHex: String, label: String)], admins: [String]) throws -> GenesisCommitResult {
        let h = try requireHandle()
        let rows = confirmed.map { ["pubkey_hex": $0.pubkeyHex, "label": $0.label] }
        let cj = String(data: try JSONSerialization.data(withJSONObject: rows), encoding: .utf8) ?? "[]"
        let aj = String(data: try JSONSerialization.data(withJSONObject: admins), encoding: .utf8) ?? "[]"
        return try decode(GenesisCommitResult.self, withOutString { out in rvault_epoch_genesis_commit(h, cj, aj, out) })
    }
    public func epochState() throws -> EpochState {
        let h = try requireHandle()
        return try decode(EpochState.self, withOutString { out in rvault_epoch_state(h, out) })
    }
    public func deviceList() throws -> [DeviceEntry] {
        let h = try requireHandle()
        return try decode([DeviceEntry].self, withOutString { out in rvault_device_list(h, out) })
    }
    public func deviceSelf() throws -> String {
        let h = try requireHandle()
        return try withOutString { out in rvault_device_self(h, out) }
    }
    public func deviceRevoke(pub: String, rotate: Bool, serverURL: String?) throws {
        let h = try requireHandle()
        let rc: Int32 = serverURL.withCStringOrNull { cptr in
            rvault_device_revoke(h, pub, rotate, cptr)
        }
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }
    public func keyRotate() throws {
        let h = try requireHandle()
        let rc = rvault_key_rotate(h)
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }
    // A-side pairing needs the live handle:
    public func pairInvite() throws -> PairInvite {
        let h = try requireHandle()
        var code1: UnsafeMutablePointer<CChar>? = nil
        var st: OpaquePointer? = nil
        let rc = rvault_pair_invite(h, &code1, &st)
        guard rc == 0, let code1, let st else { throw RvaultError.fromLastError(rc) }
        defer { rvault_string_free(code1) }
        return PairInvite(state: st, code1: String(cString: code1), vault: self)
    }
    // exposed for PairInvite's poll/approve (they need the vault handle):
    func pairPollJoin(state: OpaquePointer) throws -> (String, RvaultVaultHandleBox) {
        let h = try requireHandle()
        var sas: UnsafeMutablePointer<CChar>? = nil
        var j: OpaquePointer? = nil
        let rc = rvault_pair_poll_join(h, state, &sas, &j)
        guard rc == 0, let sas, let j else { throw RvaultError.fromLastError(rc) }
        defer { rvault_string_free(sas) }
        return (String(cString: sas), RvaultVaultHandleBox(ptr: j))
    }
    /// Best effort: a burn that can't reach the server is still burned
    /// locally. Errors are not surfaced (the person is already leaving).
    func pairCancelInvite(state: OpaquePointer) {
        guard let h = try? requireHandle() else { return }
        _ = rvault_pair_cancel_invite(h, state)
    }
    func pairApprove(state: OpaquePointer, join: RvaultVaultHandleBox) throws {
        let h = try requireHandle()
        let rc = rvault_pair_approve(h, state, join.ptr)
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }
}

extension Optional where Wrapped == String {
    func withCStringOrNull<R>(_ body: (UnsafePointer<CChar>?) -> R) -> R {
        switch self { case .some(let s): return s.withCString(body); case .none: return body(nil) }
    }
}
