// SPDX-License-Identifier: AGPL-3.0-or-later
import XCTest
@testable import RvaultKit

/// Drives an R6 ceremony to the point where B can `finish`: B joins, A polls
/// until it sees the join, both sides' words are compared, B taps Match and
/// A approves until the deposit is written. Returns B's join for `finish`.
func pairUntilDeposited(_ invite: PairInvite, file: StaticString = #filePath, line: UInt = #line) async throws -> PairJoin {
    // B's join blocks until A publishes its reveal, which A does while
    // polling, so the two run concurrently, as on two real devices.
    async let joined = PairJoin.join(code1: invite.code1)
    var wordsA: PairingWords?
    for _ in 0..<100 {
        if let w = try await invite.pollJoin() { wordsA = w; break }
        try await Task.sleep(nanoseconds: 100_000_000)
    }
    let join = try await joined
    let a = try XCTUnwrap(wordsA, "A never saw B's join", file: file, line: line)
    XCTAssertEqual(a, join.words, "A and B must show the identical words", file: file, line: line)
    XCTAssertEqual(a.words.count, 4, "the comparison is four words", file: file, line: line)
    try await join.confirmMatch()
    var deposited = false
    for _ in 0..<50 {
        if try await invite.approve() { deposited = true; break }
        try await Task.sleep(nanoseconds: 100_000_000)
    }
    XCTAssertTrue(deposited, "A must deposit once B's match is in", file: file, line: line)
    return join
}
