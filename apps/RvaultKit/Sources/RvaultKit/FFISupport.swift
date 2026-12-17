// SPDX-License-Identifier: AGPL-3.0-or-later
import CRvaultFFI

/// Runs `call` with an out-pointer; on OK, copies the C string to Swift and
/// frees the C buffer (zeroizing). Non-OK maps to RvaultError.
func withOutString(_ call: (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32) throws -> String {
    var out: UnsafeMutablePointer<CChar>? = nil
    let rc = call(&out)
    guard rc == 0 else { throw RvaultError.fromLastError(rc) }
    guard let out else { throw RvaultError.decoding("null out-string on OK") }
    defer { rvault_string_free(out) }
    return String(cString: out)
}

/// Passes password bytes to the FFI; zeroes the temporary copy afterward.
/// An empty password is passed as a valid non-null pointer with length 0
/// (the FFI reads no bytes when `pw_len == 0`), never a force-unwrapped nil
/// base address — so an empty `[UInt8]` yields a clean FFI error, not a crash.
func withPasswordBytes<T>(_ pw: [UInt8], _ body: (UnsafePointer<UInt8>, Int) throws -> T) rethrows -> T {
    var buf = pw
    defer { for i in buf.indices { buf[i] = 0 } }
    return try buf.withUnsafeBufferPointer { bp in
        if let base = bp.baseAddress { return try body(base, bp.count) }
        var dummy: UInt8 = 0
        return try withUnsafePointer(to: &dummy) { try body($0, 0) }
    }
}
