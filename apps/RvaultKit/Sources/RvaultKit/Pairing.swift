// SPDX-License-Identifier: AGPL-3.0-or-later
import CRvaultFFI
import Foundation

/// The four comparison words of an R6 pairing ceremony, exactly as the FFI
/// returned them. The app never derives or compares words itself; it only
/// shows them (all four, same size on both devices) and asks the person.
public struct PairingWords: Sendable, Equatable {
    public let words: [String]
    init(_ spaceJoined: String) {
        words = spaceJoined.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
    }
}

/// Device A's side of the R6 ceremony (§6): show `code1` as a QR code, poll
/// until B joins (then show the words), and after the person taps Match,
/// `approve` until B's signed match arrives and the key is deposited.
/// Frees its FFI handles on deinit.
public final class PairInvite: @unchecked Sendable {
    let state: OpaquePointer
    /// Shown ONLY as a QR code (no text field, no clipboard, never logged).
    public let code1: String
    private weak var vault: Vault?
    private let lock = NSLock()
    /// B's join as A received it. A keeps the first join it saw and frees
    /// it only in deinit (approve may be using it).
    private var join: OpaquePointer?

    init(state: OpaquePointer, code1: String, vault: Vault) {
        self.state = state
        self.code1 = code1
        self.vault = vault
    }

    /// Polls once for B's join. Returns the words when B has joined, nil
    /// while waiting. Throws `isPairingRefused` if the ceremony was burned.
    public func pollJoin() async throws -> PairingWords? {
        guard let v = vault else { throw RvaultError.decoding("vault gone") }
        do {
            let (sas, j) = try await v.pairPollJoin(state: state)
            // Keep the FIRST join, as the core does: never replace or free
            // it here, because approve() may hold the pointer across its
            // await. A later join handle is freed at once; the first is
            // freed only in deinit.
            let kept = lock.withLock { () -> Bool in
                if join == nil { join = j.ptr; return true }
                return false
            }
            if !kept { rvault_pair_join_free(j.ptr) }
            return PairingWords(sas)
        } catch let e as RvaultError where e.isPairingWaiting {
            return nil
        }
    }

    /// The person confirmed the words match. Returns true once B's signed
    /// match verified and the key is deposited, false while B hasn't tapped
    /// Match yet (call again on a timer).
    public func approve() async throws -> Bool {
        guard let v = vault else { throw RvaultError.decoding("vault gone") }
        let j = lock.withLock { join }
        guard let j else { throw RvaultError.decoding("no join to approve") }
        do {
            try await v.pairApprove(state: state, join: RvaultVaultHandleBox(ptr: j))
            return true
        } catch let e as RvaultError where e.isPairingWaiting {
            return false
        }
    }

    /// Burns the ceremony (Don't match, sheet closed, app backgrounded).
    /// Safe to call more than once, and a no-op once pairing completed.
    /// Tombstones the code on the server (best effort; the TTL sweeps the
    /// rest).
    public func cancel() async {
        guard let v = vault else { return }
        await v.pairCancelInvite(state: state)
    }

    deinit {
        if let join { rvault_pair_join_free(join) }
        rvault_pair_invite_state_free(state)
    }
}

/// Device B's side: join with the scanned `code1` (gets the words), confirm
/// Match, then `finish` to create the vault from A's deposit. `finish`
/// borrows the join state (a WAITING result keeps it valid for the retry);
/// it's freed after a successful finish, or in deinit otherwise.
public actor PairJoin {
    private nonisolated(unsafe) let state: OpaquePointer
    public nonisolated let words: PairingWords
    private var consumed = false
    private init(state: OpaquePointer, words: PairingWords) { self.state = state; self.words = words }

    /// Joins device A's ceremony. The FFI call blocks while it waits for A's
    /// reveal (A publishes it when it polls), so it runs off the calling
    /// actor: the UI stays responsive while the other device catches up.
    public static func join(code1: String) async throws -> PairJoin {
        let result: (rc: Int32, box: RvaultVaultHandleBox?, sas: String?) = await Task.detached {
            var sas: UnsafeMutablePointer<CChar>? = nil
            var st: OpaquePointer? = nil
            let rc = rvault_pair_join(code1, &sas, &st)
            defer { if let sas { rvault_string_free(sas) } }
            return (rc, st.map { RvaultVaultHandleBox(ptr: $0) }, sas.map { String(cString: $0) })
        }.value
        guard result.rc == 0, let box = result.box, let sas = result.sas else {
            if let box = result.box { rvault_pair_join_state_free(box.ptr) }
            throw RvaultError.fromLastError(result.rc)
        }
        return PairJoin(state: box.ptr, words: PairingWords(sas))
    }

    /// The person tapped Match: signs and posts B's match confirmation.
    public func confirmMatch() throws {
        guard !consumed else { throw RvaultError.decoding("pairing state already used — restart the pairing ceremony") }
        let rc = rvault_pair_confirm_match(state)
        guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    }

    /// Burns the ceremony from B's side (Don't match, screen closed, app
    /// backgrounded). Safe to call more than once; a no-op after `finish`.
    public func cancel() {
        guard !consumed else { return }
        _ = rvault_pair_cancel_join(state)
    }

    /// Finishes once device A has deposited. Returns nil while A hasn't yet
    /// (call again on a timer: the state stays valid). On success returns
    /// the new Vault + a non-fatal sync note ("" on clean) and frees the
    /// state, so a second call throws the reuse guard.
    public func finish(path: URL, masterPassword pw: [UInt8]) async throws -> (Vault, String)? {
        guard !consumed else {
            throw RvaultError.decoding("pairing state already used — restart the pairing ceremony")
        }
        let result = Self.callFinish(path: path.path, pw: pw, state: state)
        if result.rc == RvaultCode.pairingWaiting { return nil }
        guard result.rc == 0, let box = result.vaultBox else {
            throw RvaultError.fromLastError(result.rc)
        }
        consumed = true
        rvault_pair_join_state_free(state)
        return (Vault(consuming: box.ptr), result.note ?? "")
    }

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
