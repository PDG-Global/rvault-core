// SPDX-License-Identifier: AGPL-3.0-or-later
import Foundation

/// Credential-matching logic shared by every platform's AutoFill/credential-
/// provider surface (macOS `RvaultAutoFill` today; the future iOS AutoFill
/// extension). This is a SECURITY BOUNDARY — a wrong match auto-fills a
/// credential on the wrong site — so it is deliberately dependency-free
/// (no `AuthenticationServices`; callers map their platform's service-
/// identifier type down to plain host strings before calling in here) and
/// unit-tested headlessly (see `CredentialMatchTests`).

/// Dot-anchored host match: `requestHost` matches `storedHost` iff they
/// are exactly equal, or `requestHost` is a subdomain of `storedHost`
/// (ends with `.storedHost`). This is intentionally ONE-DIRECTIONAL and
/// anchored on a leading dot — NOT a bare substring check — so that:
///   - `login.victimbank.com` (request) matches `victimbank.com` (stored) ✓
///   - `victimbank.com.evil.example` (request) does NOT match
///     `victimbank.com` (stored) ✗ (no dot boundary — would have been a
///     false positive under naive `contains`, i.e. cross-origin
///     credential disclosure)
/// This is a proportionate fix, not a full public-suffix-list
/// implementation — it is exactly the check Safari/WebKit's own
/// same-site heuristics use at the "is A a subdomain of B" level.
public func hostMatches(request requestHost: String, stored storedHost: String) -> Bool {
    // Defensively normalize case here too: callers already lowercase, but
    // hosts are case-insensitive and this is a security-sensitive helper —
    // normalizing both operands can only make the exact/suffix compare more
    // conservative, never looser, so a future caller that forgets can't
    // cause an over-match.
    let requestHost = requestHost.lowercased()
    let storedHost = storedHost.lowercased()
    guard !requestHost.isEmpty, !storedHost.isEmpty else { return false }
    if requestHost == storedHost { return true }
    return requestHost.hasSuffix(".\(storedHost)")
}

/// Host-matched subset of `items` for `requestHosts`, with NO fallback —
/// empty in, empty out. Callers that want a human-driven "show everything
/// if nothing strictly matches" leniency (safe only because a human is
/// choosing) must layer that on top themselves; `singleMatch` (the
/// no-interaction auto-fill path) must NOT apply that leniency.
public func strictMatchingHosts(_ items: [ItemSummary], requestHosts: [String]) -> [ItemSummary] {
    let needles = requestHosts.map { $0.lowercased() }.filter { !$0.isEmpty }
    guard !needles.isEmpty else { return [] }
    return items.filter { item in
        guard let urlString = item.url, let itemHost = URL(string: urlString)?.host?.lowercased(), !itemHost.isEmpty else { return false }
        return needles.contains { needle in hostMatches(request: needle, stored: itemHost) }
    }
}

/// Resolves the ONE item that `requestHosts`/`recordIdentifier` refers to,
/// preferring an exact `recordIdentifier` (item id) match and otherwise
/// requiring a STRICT, unambiguous host match (`strictMatchingHosts` — NO
/// show-all-on-no-match fallback here). Returns nil whenever the match is
/// missing OR ambiguous (more than one candidate), so the caller falls back
/// to requesting interactive UI instead of silently disclosing a credential
/// for the wrong origin. Used by the non-interactive AutoFill entry points
/// (e.g. `provideCredentialWithoutUserInteraction`), which are contractually
/// forbidden from showing UI.
public func singleMatch(_ items: [ItemSummary], requestHosts: [String], recordIdentifier: String?) -> ItemSummary? {
    if let recordIdentifier, let byID = items.first(where: { $0.id == recordIdentifier }) {
        return byID
    }
    let strict = strictMatchingHosts(items, requestHosts: requestHosts)
    return strict.count == 1 ? strict.first : nil
}
