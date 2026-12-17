// SPDX-License-Identifier: AGPL-3.0-or-later
import CRvaultFFI

public enum RvaultError: Error, Equatable {
    case code(Int32, message: String)
    case decoding(String)

    static func fromLastError(_ rc: Int32) -> RvaultError {
        let msg = String(cString: rvault_last_error())   // thread-local, non-secret
        return .code(rc, message: msg)
    }
}
