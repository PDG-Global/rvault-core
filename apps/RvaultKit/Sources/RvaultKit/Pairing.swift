// SPDX-License-Identifier: AGPL-3.0-only
import CRvaultFFI
import Foundation

/// Device A's invite state. Frees its handle on deinit. `sas`/`approve` route
/// through the owning Vault (they need the vault handle).
public final class PairInvite: @unchecked Sendable {
    let state: OpaquePointer
    public let code1: String
    private weak var vault: Vault?
    private var freed = false
    init(state: OpaquePointer, code1: String, vault: Vault) { self.state = state; self.code1 = code1; self.vault = vault }
    public func sas(code2: String) async throws -> String {
        guard let v = vault else { throw RvaultError.decoding("vault gone") }
        return try await v.pairSAS(state: state, code2: code2)
    }
    public func approve(code2: String) async throws {
        guard let v = vault else { throw RvaultError.decoding("vault gone") }
        try await v.pairApprove(state: state, code2: code2)
    }
    deinit { if !freed { rvault_pair_invite_state_free(state) } }
}

/// Device B's join state. CONSUMED by `finish` (per the G C-ABI rule: the
/// callee frees it on every return except -1/-2). We free in deinit ONLY when
/// not consumed.
///
/// An `actor` (not a plain `@unchecked Sendable` class): `state` and
/// `consumed` are only ever touched from actor-isolated context, so
/// `finish`/`recomputeSAS` cannot race each other or themselves — the
/// reuse guard below (checked-and-set atomically under actor isolation) is
/// what actually prevents a second `finish`/`recomputeSAS` call from
/// re-passing an already-consumed-and-freed handle into the FFI, which
/// would be a double-free/use-after-free of the box holding the X3DH shared
/// secret. `code2`/`sas` are immutable and set once at init, so they're
/// exposed `nonisolated` for synchronous access (matching how callers
/// already read `PairInvite.code1`).
public actor PairJoin {
    // OpaquePointer is not Sendable. `deinit` runs with no other live
    // reference to `self` (by construction, same reasoning as
    // `Vault.handle`'s doc comment), so it needs unescorted access to free
    // this — hence `nonisolated(unsafe)` on this one stored property.
    // Nothing about that weakens the actor-isolation safety property this
    // type exists for: every OTHER read of `state` goes through
    // `finish`/`recomputeSAS`, which are actor-isolated (so they cannot run
    // concurrently with each other or with `deinit`), and both check the
    // `consumed` guard (itself ordinary actor-isolated, non-unsafe, storage)
    // before ever touching `state`.
    private nonisolated(unsafe) let state: OpaquePointer
    public nonisolated let code2: String
    public nonisolated let sas: String
    private var consumed = false
    private init(state: OpaquePointer, code2: String, sas: String) { self.state = state; self.code2 = code2; self.sas = sas }

    public static func join(code1: String) throws -> PairJoin {
        var code2: UnsafeMutablePointer<CChar>? = nil
        var sas: UnsafeMutablePointer<CChar>? = nil
        var st: OpaquePointer? = nil
        let rc = rvault_pair_join(code1, &code2, &sas, &st)
        guard rc == 0, let code2, let sas, let st else { throw RvaultError.fromLastError(rc) }
        defer { rvault_string_free(code2); rvault_string_free(sas) }
        // `st` was written through an inout-capturing closure above, so
        // (same reasoning as `Vault.makeVault`) box it in the `@unchecked
        // Sendable` wrapper before crossing into the actor-isolated
        // initializer.
        let box = RvaultVaultHandleBox(ptr: st)
        return PairJoin(state: box.ptr, code2: String(cString: code2), sas: String(cString: sas))
    }

    /// Throws (rather than dereferencing the freed state) once `finish` has
    /// consumed this instance — see the type doc comment.
    public func recomputeSAS() throws -> String {
        guard !consumed else {
            throw RvaultError.decoding("pairing state already used — restart the pairing ceremony")
        }
        return try withOutString { out in rvault_pair_join_sas(state, out) }
    }

    /// CONSUMES self. Returns the new Vault + a non-fatal sync note ("" on
    /// clean). A second call on an already-consumed instance throws instead
    /// of re-passing the freed handle into `rvault_pair_finish` — see the
    /// type doc comment for why that matters.
    public func finish(path: URL, masterPassword pw: [UInt8]) async throws -> (Vault, String) {
        guard !consumed else {
            throw RvaultError.decoding("pairing state already used — restart the pairing ceremony")
        }
        let result = Self.callFinish(path: path.path, pw: pw, state: state)
        // Per the C-ABI contract: st is consumed on EVERY return except -1/-2.
        if result.rc != -1 && result.rc != -2 { consumed = true }
        guard result.rc == 0, let box = result.vaultBox else {
            throw RvaultError.fromLastError(result.rc)
        }
        return (Vault(consuming: box.ptr), result.note ?? "")
    }

    /// The raw FFI call, factored into a `nonisolated` (`static`) helper so
    /// the inout-capturing `withPasswordBytes` closure runs in plain
    /// synchronous, non-actor-isolated context — mirrors `Vault.makeVault`'s
    /// identical shape, which needs the same treatment for the same reason.
    /// Returns only Sendable-safe values (the raw vault handle boxed, the
    /// sync note already decoded to a Swift `String` and its C buffer
    /// already freed) so the caller (actor-isolated `finish`) never touches
    /// a non-Sendable value produced across that boundary.
    private static func callFinish(
        path: String, pw: [UInt8], state: OpaquePointer
    ) -> (rc: Int32, vaultBox: RvaultVaultHandleBox?, note: String?) {
        var vaultH: OpaquePointer? = nil
        var noteRaw: UnsafeMutablePointer<CChar>? = nil
        let rc = withPasswordBytes(pw) { p, len in
            rvault_pair_finish(path, p, UInt(len), state, &vaultH, &noteRaw)
        }
        let box = vaultH.map { RvaultVaultHandleBox(ptr: $0) }
        let note = noteRaw.map { String(cString: $0) }
        if let noteRaw { rvault_string_free(noteRaw) }
        return (rc, box, note)
    }

    deinit { if !consumed { rvault_pair_join_state_free(state) } }
}
