// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-client-IP rate limiting (GCRA via `governor`), with a separate,
//! much stricter quota for unauthenticated bucket creation.
//!
//! Zero-knowledge note: the limiter keys on client IP only. It never sees,
//! stores, or logs a capability or ciphertext. Rejections log the route
//! pattern and a coarse reason, never the IP.

use crate::config::RateLimitConfig;
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

type KeyedLimiter = RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock>;

/// Holds the two independent per-IP GCRA limiters: a general one for all
/// traffic, and a much stricter one applied additionally to unauthenticated
/// bucket creation (`POST /v1/bucket`).
pub struct Limiters {
    general: KeyedLimiter,
    bucket_create: KeyedLimiter,
    clock: DefaultClock,
}

/// Builds a `Quota` allowing `per_period` requests per `period`, with the
/// given burst capacity. `per_period` and `burst` are clamped to at least 1
/// (config validation already rejects 0 when rate limiting is enabled; this
/// is just a defensive floor so this constructor itself can never panic).
fn quota(per_period: u32, period: Duration, burst: u32) -> Quota {
    let cell = period / per_period.max(1);
    Quota::with_period(cell)
        .expect("non-zero period")
        .allow_burst(NonZeroU32::new(burst.max(1)).expect("burst.max(1) is never 0"))
}

impl Limiters {
    /// Builds both limiters from the resolved server configuration.
    pub fn from_config(cfg: &RateLimitConfig) -> Arc<Self> {
        let general = RateLimiter::keyed(quota(
            cfg.per_ip_per_minute,
            Duration::from_secs(60),
            cfg.per_ip_burst,
        ));
        let bucket_create = RateLimiter::keyed(quota(
            cfg.bucket_create_per_hour,
            Duration::from_secs(3600),
            cfg.bucket_create_burst,
        ));
        Arc::new(Self {
            general,
            bucket_create,
            clock: DefaultClock::default(),
        })
    }

    /// Checks (and, on success, consumes) one unit of the general per-IP
    /// quota. `Err` carries how long the caller must wait before retrying.
    pub fn check_general(&self, ip: IpAddr) -> Result<(), Duration> {
        self.general
            .check_key(&ip)
            .map_err(|n| n.wait_time_from(self.clock.now()))
    }

    /// Checks (and, on success, consumes) one unit of the bucket-creation
    /// quota. Independent of `check_general` — the two never share state.
    pub fn check_bucket_create(&self, ip: IpAddr) -> Result<(), Duration> {
        self.bucket_create
            .check_key(&ip)
            .map_err(|n| n.wait_time_from(self.clock.now()))
    }

    /// Evict idle keys so the keyed state stores don't grow unbounded as
    /// distinct client IPs are seen over the server's lifetime. Intended to
    /// be called periodically by a background sweep task.
    pub fn retain_recent(&self) {
        self.general.retain_recent();
        self.bucket_create.retain_recent();
    }
}

/// Resolves the client IP for rate-limiting purposes. Uses the socket peer
/// address unless `trust_forwarded_for` is set, in which case the
/// RIGHT-MOST `X-Forwarded-For` entry (the hop appended by the immediate,
/// trusted reverse proxy) is used, falling back to the peer address if the
/// header is absent or unparseable. `X-Forwarded-For` is never consulted
/// when `trust_forwarded_for` is false — that header is fully
/// client-controlled, and the left-most entry always is regardless.
pub fn client_ip(headers: &HeaderMap, peer: SocketAddr, trust_forwarded_for: bool) -> IpAddr {
    if trust_forwarded_for {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(last) = xff.split(',').map(str::trim).rfind(|s| !s.is_empty()) {
                if let Ok(ip) = last.parse::<IpAddr>() {
                    return ip;
                }
            }
        }
    }
    peer.ip()
}

/// Normalizes a resolved client IP into the key actually used to look up
/// rate-limit state. `IpAddr::V4` addresses pass through unchanged (a /32
/// identifies exactly one host). `IpAddr::V6` addresses that are IPv4-mapped
/// (`::ffff:a.b.c.d` — how IPv4 clients commonly arrive on a dual-stack
/// `[::]` bind) are unwrapped to their embedded `IpAddr::V4` and likewise
/// left at full /32: they identify one real IPv4 host, and /64-masking them
/// would zero the embedded IPv4 entirely (every mapped address collapses to
/// `::`), merging all unrelated IPv4 clients into one shared bucket — both a
/// rate-limit-evasion vector and an accidental self-DoS. Only a genuine
/// native IPv6 address (`to_ipv4_mapped()` returns `None`) is masked to its
/// /64 prefix (the low 64 bits zeroed): ISPs and hosting providers routinely
/// route an entire /64 to a single customer, so keying on the full /128
/// would let an attacker mint effectively unbounded distinct limiter keys —
/// unbounded growth of the keyed state store, and a trivial way to evade the
/// per-IP quota entirely by rotating addresses within their own /64. The
/// tradeoff — every host that happens to share a /64 shares one rate-limit
/// bucket — is the standard, intended behavior for per-IP rate limiting
/// applied to native IPv6.
fn key_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            // NOTE: `to_ipv4_mapped()`, not `to_ipv4()` — the latter also
            // unwraps deprecated IPv4-compatible `::a.b.c.d` addresses,
            // which is broader than intended here.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let mut octets = v6.octets();
            for b in &mut octets[8..] {
                *b = 0;
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

/// Axum middleware enforcing the rate-limit quotas. Always checks the
/// general per-IP limiter; additionally checks the bucket-create limiter
/// for `POST` requests matched to the `/v1/bucket` route (unauthenticated
/// bucket creation is the prime abuse vector). The resolved client IP is
/// normalized via [`key_ip`] before either limiter sees it, so both quotas
/// key on the same (IPv6-aggregated) identity. Denials respond `429` with a
/// `Retry-After` header and a generic JSON body, and log only the matched
/// route pattern plus a coarse reason — never the client IP or any
/// capability/path segment.
pub async fn rate_limit_mw(
    State((limiters, trust_xff)): State<(Arc<Limiters>, bool)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    matched: Option<MatchedPath>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    let ip = key_ip(client_ip(&headers, peer, trust_xff));
    let route = matched
        .as_ref()
        .map(MatchedPath::as_str)
        .unwrap_or("<unmatched>");

    if let Err(wait) = limiters.check_general(ip) {
        return too_many(route, wait);
    }
    if method == Method::POST && route == "/v1/bucket" {
        if let Err(wait) = limiters.check_bucket_create(ip) {
            return too_many(route, wait);
        }
    }
    next.run(req).await
}

/// Builds the `429 Too Many Requests` response for a denied request. Logs
/// the route pattern and a coarse reason only — never the client IP or the
/// literal request path (which may carry a bearer capability).
fn too_many(route: &str, wait: Duration) -> Response {
    tracing::info!(route, "rate limited");
    let secs = wait.as_secs().max(1);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, secs.to_string())],
        Json(serde_json::json!({"error": "rate limited"})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RateLimitConfig;

    fn tiny_cfg() -> RateLimitConfig {
        RateLimitConfig {
            enabled: true,
            per_ip_per_minute: 60,
            per_ip_burst: 2,
            bucket_create_per_hour: 1000,
            bucket_create_burst: 1,
            trust_forwarded_for: false,
        }
    }

    #[test]
    fn general_limiter_denies_after_burst_exhausted() {
        let cfg = tiny_cfg();
        let l = Limiters::from_config(&cfg);
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert!(l.check_general(ip).is_ok());
        assert!(l.check_general(ip).is_ok());
        assert!(
            l.check_general(ip).is_err(),
            "3rd request within burst window must be denied"
        );
    }

    #[test]
    fn bucket_create_limiter_is_independent_and_stricter() {
        let cfg = tiny_cfg();
        let l = Limiters::from_config(&cfg);
        let ip: std::net::IpAddr = "203.0.113.10".parse().unwrap();
        assert!(l.check_bucket_create(ip).is_ok());
        assert!(
            l.check_bucket_create(ip).is_err(),
            "2nd create within window denied"
        );
        // General quota for the same IP is untouched by create checks.
        assert!(l.check_general(ip).is_ok());
    }

    #[test]
    fn client_ip_prefers_peer_unless_forwarded_trusted() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.7, 10.0.0.1".parse().unwrap());
        let peer: std::net::SocketAddr = "127.0.0.1:5555".parse().unwrap();
        // Not trusted → peer IP.
        assert_eq!(client_ip(&h, peer, false), peer.ip());
        // Trusted → right-most XFF entry (added by our proxy).
        assert_eq!(
            client_ip(&h, peer, true),
            "10.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn key_ip_aggregates_ipv6_to_slash_64_but_leaves_ipv4_untouched() {
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::dead:beef".parse().unwrap();
        let different_64: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        assert_eq!(
            key_ip(a),
            key_ip(b),
            "addresses within the same /64 must map to the same key"
        );
        assert_ne!(
            key_ip(a),
            key_ip(different_64),
            "addresses in different /64s must map to different keys"
        );

        let v4a: IpAddr = "203.0.113.1".parse().unwrap();
        let v4b: IpAddr = "203.0.113.2".parse().unwrap();
        assert_eq!(key_ip(v4a), v4a, "IPv4 keys pass through unchanged");
        assert_ne!(
            key_ip(v4a),
            key_ip(v4b),
            "distinct IPv4 addresses remain independent"
        );
    }

    /// Regression test: `key_ip` must NOT /64-mask IPv4-mapped IPv6
    /// addresses (`::ffff:a.b.c.d`, how IPv4 clients commonly arrive on a
    /// dual-stack `[::]` bind) — doing so zeroes the embedded IPv4 entirely
    /// (every mapped address collapses to `::`), merging all unrelated IPv4
    /// clients into one shared bucket.
    #[test]
    fn ipv4_mapped_ipv6_addresses_key_like_their_plain_ipv4_form_and_stay_distinct() {
        let mapped_1: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let mapped_2: IpAddr = "::ffff:192.0.2.2".parse().unwrap();
        let plain_1: IpAddr = "192.0.2.1".parse().unwrap();

        assert_ne!(
            key_ip(mapped_1),
            key_ip(mapped_2),
            "distinct IPv4-mapped addresses must NOT collapse to one key"
        );
        assert_eq!(
            key_ip(mapped_1),
            key_ip(plain_1),
            "an IPv4-mapped address must key identically to its plain IPv4 form"
        );
    }

    #[test]
    fn addresses_in_the_same_ipv6_slash_64_share_one_general_limiter_key() {
        let cfg = tiny_cfg(); // per_ip_burst = 2
        let l = Limiters::from_config(&cfg);
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::dead:beef".parse().unwrap();
        assert!(l.check_general(key_ip(a)).is_ok());
        assert!(l.check_general(key_ip(b)).is_ok());
        assert!(
            l.check_general(key_ip(a)).is_err(),
            "a 3rd request from the same /64 (even via a different address \
             within it) must be denied — the two addresses share one key"
        );
    }
}
