// SPDX-License-Identifier: AGPL-3.0-or-later
//! Configuration for the `rvault-server` binary: an optional TOML file
//! merged with CLI flags (flags always win). Nothing configured here is
//! secret — `bind` and `db_path` are safe to log.

use clap::Parser;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Default bind address when neither a config file nor `--bind` sets one.
const DEFAULT_BIND: &str = "127.0.0.1:8787";
/// Default SQLite database path when neither a config file nor `--db-path`
/// sets one.
const DEFAULT_DB_PATH: &str = "rvault-server.db";

/// Command-line flags for `rvault-server`. See [`Config::load`] for how
/// these combine with an optional TOML config file.
#[derive(Debug, Parser)]
#[command(
    name = "rvault-server",
    about = "Blind, zero-knowledge rvault sync server"
)]
pub struct Cli {
    /// Path to a TOML config file providing `bind` / `db_path`. CLI flags
    /// below override any value it sets.
    #[arg(long, env = "RVAULT_SERVER_CONFIG")]
    pub config: Option<PathBuf>,

    /// Address to bind the HTTP listener to, e.g. `0.0.0.0:8787`.
    #[arg(long)]
    pub bind: Option<SocketAddr>,

    /// Path to the SQLite database file (created if absent).
    #[arg(long)]
    pub db_path: Option<PathBuf>,
}

/// How the server terminates TLS. Exactly one mode is active; ACME and a
/// static cert are mutually exclusive by construction, not by runtime check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Plain HTTP. Payloads are already end-to-end encrypted, so this is
    /// the correct mode behind a TLS-terminating reverse proxy, or on a
    /// trusted LAN/loopback.
    #[default]
    Plain,
    /// Terminate TLS with an operator-provided certificate and key (PEM).
    Static,
    /// Obtain and renew a Let's Encrypt certificate automatically via the
    /// ACME TLS-ALPN-01 challenge on the same listener.
    Acme,
}

/// Fully-resolved TLS configuration. Non-secret (paths and hostnames only;
/// the private key itself is read from disk at serve time, never logged).
#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub mode: TlsMode,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub acme_domains: Vec<String>,
    pub acme_contacts: Vec<String>,
    pub acme_cache_dir: PathBuf,
    pub acme_staging: bool,
}

/// Abuse-control quotas. Zero-knowledge buckets are created without
/// authentication (`POST /v1/bucket`), so that endpoint gets a much
/// stricter, separate quota than ordinary reads/writes.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub per_ip_per_minute: u32,
    pub per_ip_burst: u32,
    pub bucket_create_per_hour: u32,
    pub bucket_create_burst: u32,
    /// When true, derive the client IP from the right-most `X-Forwarded-For`
    /// entry (the one added by your immediate trusted proxy) instead of the
    /// socket peer address. Leave FALSE unless the server sits behind a
    /// reverse proxy you control — X-Forwarded-For is client-spoofable and a
    /// naive trust lets an attacker forge a fresh key per request and evade
    /// every per-IP limit.
    pub trust_forwarded_for: bool,
}

/// Server-side lifetime controls for X3DH pairing deposits.
#[derive(Debug, Clone)]
pub struct PairingConfig {
    /// Seconds a deposited pairing payload remains fetchable before the
    /// sweep deletes it. Matches the client-side pairing TTL (10 min).
    pub ttl_secs: u64,
    /// Maximum simultaneously-pending deposits per bucket; further deposits
    /// are rejected until some are fetched or expire. Bounds disk abuse.
    pub max_pending_per_bucket: u32,
}

/// R6 pairbox (spec §6.5): the token-keyed pairing mailbox's global cap.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PairboxConfig {
    /// Maximum simultaneously-live (non-expired) pairbox slots across the
    /// whole server. The mailbox is token-keyed and unauthenticated at the
    /// bucket level, so this global cap (plus the per-IP rate limit) is the
    /// disk-abuse bound; further writes are rejected 429.
    pub max_slots: u32,
}

impl Default for PairboxConfig {
    fn default() -> Self {
        PairboxConfig { max_slots: 4096 }
    }
}

/// Per-bucket record-storage caps, bounding disk growth from an authorized
/// device flooding `PUT /v1/bucket/{cap}/records/{item_id}` (see
/// `rvault_server::store::BlobStore::put_record_checked`'s enforcement).
#[derive(Debug, Clone)]
pub struct LimitsConfig {
    /// Maximum distinct `item_id`s (records) a single bucket may hold.
    pub max_records_per_bucket: u32,
    /// Maximum total ciphertext (`ct`) bytes a single bucket may hold,
    /// summed across every record in it.
    pub max_bucket_ct_bytes: u64,
}

/// Server-side lifetime and per-recipient-cap controls for the blind relay
/// queue (E2), bounding disk growth from a permanently-offline (or
/// abusive) recipient's undelivered ratchet deltas — see
/// `rvault_server::store::BlobStore::queue_deposit`'s enforcement.
#[derive(Debug, Clone)]
pub struct QueueConfig {
    /// Seconds a queued delta remains fetchable before the background
    /// sweep deletes it. Much longer than the pairing TTL by design: a
    /// device can be offline for a while and must still be able to catch
    /// up on its ratchet delta stream (see the E2 task brief's "the queue
    /// can never block convergence" constraint).
    pub queue_ttl_secs: u64,
    /// Maximum simultaneously-queued (non-expired) deltas per
    /// `(cap, recipient_pub)`; further deposits are rejected (507) until
    /// some are fetched-and-expired. Bounds disk abuse.
    pub max_queue_per_recipient: u32,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileTls {
    #[serde(default)]
    mode: TlsMode,
    cert_file: Option<PathBuf>,
    key_file: Option<PathBuf>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    contacts: Vec<String>,
    cache_dir: Option<PathBuf>,
    #[serde(default)]
    staging: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRateLimit {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_per_ip_per_minute")]
    per_ip_per_minute: u32,
    #[serde(default = "default_per_ip_burst")]
    per_ip_burst: u32,
    #[serde(default = "default_bucket_create_per_hour")]
    bucket_create_per_hour: u32,
    #[serde(default = "default_bucket_create_burst")]
    bucket_create_burst: u32,
    #[serde(default)]
    trust_forwarded_for: bool,
}
impl Default for FileRateLimit {
    fn default() -> Self {
        Self {
            enabled: true,
            per_ip_per_minute: default_per_ip_per_minute(),
            per_ip_burst: default_per_ip_burst(),
            bucket_create_per_hour: default_bucket_create_per_hour(),
            bucket_create_burst: default_bucket_create_burst(),
            trust_forwarded_for: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePairing {
    #[serde(default = "default_pairing_ttl")]
    ttl_secs: u64,
    #[serde(default = "default_max_pending")]
    max_pending_per_bucket: u32,
}
impl Default for FilePairing {
    fn default() -> Self {
        Self {
            ttl_secs: default_pairing_ttl(),
            max_pending_per_bucket: default_max_pending(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLimits {
    #[serde(default = "default_max_records_per_bucket")]
    max_records_per_bucket: u32,
    #[serde(default = "default_max_bucket_ct_bytes")]
    max_bucket_ct_bytes: u64,
}
impl Default for FileLimits {
    fn default() -> Self {
        Self {
            max_records_per_bucket: default_max_records_per_bucket(),
            max_bucket_ct_bytes: default_max_bucket_ct_bytes(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileQueue {
    #[serde(default = "default_queue_ttl")]
    queue_ttl_secs: u64,
    #[serde(default = "default_max_queue_per_recipient")]
    max_queue_per_recipient: u32,
}
impl Default for FileQueue {
    fn default() -> Self {
        Self {
            queue_ttl_secs: default_queue_ttl(),
            max_queue_per_recipient: default_max_queue_per_recipient(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_per_ip_per_minute() -> u32 {
    120
}
fn default_per_ip_burst() -> u32 {
    60
}
fn default_bucket_create_per_hour() -> u32 {
    10
}
fn default_bucket_create_burst() -> u32 {
    5
}
fn default_pairing_ttl() -> u64 {
    600
}
fn default_max_pending() -> u32 {
    32
}
fn default_acme_cache_dir() -> PathBuf {
    PathBuf::from("acme-cache")
}
fn default_max_records_per_bucket() -> u32 {
    100_000
}
fn default_max_bucket_ct_bytes() -> u64 {
    268_435_456
}
fn default_queue_ttl() -> u64 {
    604_800
}
fn default_max_queue_per_recipient() -> u32 {
    256
}

/// The subset of [`Config`] that may come from a TOML file. All fields
/// optional: an absent file, or an absent field within a present file,
/// falls back to CLI flags and then to the built-in defaults.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    bind: Option<SocketAddr>,
    db_path: Option<PathBuf>,
    #[serde(default)]
    tls: FileTls,
    #[serde(default)]
    rate_limit: FileRateLimit,
    #[serde(default)]
    pairing: FilePairing,
    #[serde(default)]
    limits: FileLimits,
    #[serde(default)]
    queue: FileQueue,
}

/// Fully resolved server configuration: exactly one bind address and one
/// database path, after merging CLI flags, an optional config file, and
/// built-in defaults (in that precedence order).
#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub db_path: PathBuf,
    pub tls: TlsConfig,
    pub rate_limit: RateLimitConfig,
    pub pairing: PairingConfig,
    pub pairbox: PairboxConfig,
    pub limits: LimitsConfig,
    pub queue: QueueConfig,
}

impl Config {
    /// Resolves the final configuration from `cli`, reading `cli.config`
    /// (if set) as a TOML file. Precedence: CLI flag > config file field >
    /// built-in default.
    pub fn load(cli: &Cli) -> Result<Self, String> {
        let file_cfg = match &cli.config {
            Some(path) => load_file(path)?,
            None => FileConfig::default(),
        };

        let bind = cli
            .bind
            .or(file_cfg.bind)
            .unwrap_or_else(|| DEFAULT_BIND.parse().expect("valid default bind addr"));
        let db_path = cli
            .db_path
            .clone()
            .or(file_cfg.db_path)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DB_PATH));

        let t = file_cfg.tls;
        let tls = TlsConfig {
            mode: t.mode,
            cert_file: t.cert_file,
            key_file: t.key_file,
            acme_domains: t.domains,
            acme_contacts: t.contacts,
            acme_cache_dir: t.cache_dir.unwrap_or_else(default_acme_cache_dir),
            acme_staging: t.staging,
        };
        let r = file_cfg.rate_limit;
        let rate_limit = RateLimitConfig {
            enabled: r.enabled,
            per_ip_per_minute: r.per_ip_per_minute,
            per_ip_burst: r.per_ip_burst,
            bucket_create_per_hour: r.bucket_create_per_hour,
            bucket_create_burst: r.bucket_create_burst,
            trust_forwarded_for: r.trust_forwarded_for,
        };
        let p = file_cfg.pairing;
        let pairing = PairingConfig {
            ttl_secs: p.ttl_secs,
            max_pending_per_bucket: p.max_pending_per_bucket,
        };
        let l = file_cfg.limits;
        let limits = LimitsConfig {
            max_records_per_bucket: l.max_records_per_bucket,
            max_bucket_ct_bytes: l.max_bucket_ct_bytes,
        };
        let q = file_cfg.queue;
        let queue = QueueConfig {
            queue_ttl_secs: q.queue_ttl_secs,
            max_queue_per_recipient: q.max_queue_per_recipient,
        };

        let cfg = Config {
            bind,
            db_path,
            tls,
            rate_limit,
            pairing,
            pairbox: PairboxConfig::default(),
            limits,
            queue,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Rejects internally-inconsistent configurations before the server
    /// binds anything. All errors are operator-facing strings.
    pub fn validate(&self) -> Result<(), String> {
        match self.tls.mode {
            TlsMode::Plain => {}
            TlsMode::Static => {
                if self.tls.cert_file.is_none() || self.tls.key_file.is_none() {
                    return Err("[tls] mode=\"static\" requires both cert_file and key_file".into());
                }
            }
            TlsMode::Acme => {
                if self.tls.acme_domains.is_empty() {
                    return Err("[tls] mode=\"acme\" requires at least one entry in domains".into());
                }
            }
        }
        if self.rate_limit.enabled {
            if self.rate_limit.per_ip_per_minute == 0 || self.rate_limit.per_ip_burst == 0 {
                return Err(
                    "[rate_limit] per_ip_per_minute and per_ip_burst must be > 0 when enabled"
                        .into(),
                );
            }
            if self.rate_limit.bucket_create_per_hour == 0
                || self.rate_limit.bucket_create_burst == 0
            {
                return Err("[rate_limit] bucket_create_per_hour and bucket_create_burst must be > 0 when enabled".into());
            }
        }
        if self.pairing.ttl_secs == 0 {
            return Err("[pairing] ttl_secs must be > 0".into());
        }
        // 1 year, in seconds. Pairing deposits are short-lived (default
        // 600s); an operator-set value large enough that `ttl_secs as i64`
        // (used in the store's `now_unix() - ttl_secs as i64` cutoff math)
        // could ever approach overflow, or even just an absurdly long
        // window, is almost certainly a misconfiguration rather than an
        // intentional "never expire" switch.
        const MAX_TTL_SECS: u64 = 31_536_000;
        if self.pairing.ttl_secs > MAX_TTL_SECS {
            return Err(format!(
                "[pairing] ttl_secs must be <= {MAX_TTL_SECS} (1 year); pairing deposits are short-lived"
            ));
        }
        if self.pairing.max_pending_per_bucket == 0 {
            // A 0 cap would silently make every new pairing deposit fail
            // (see `BlobStore::pair_deposit`'s cap check), which is almost
            // certainly a misconfiguration rather than an intentional
            // "disable pairing" switch — reject it up front instead of
            // letting every client discover it one 429 at a time.
            return Err("[pairing] max_pending_per_bucket must be > 0".into());
        }
        if self.limits.max_records_per_bucket == 0 {
            // A 0 cap would silently make every new item's first write fail
            // (see `BlobStore::put_record_checked`'s cap check) — almost
            // certainly a misconfiguration, not an intentional "disable
            // sync" switch.
            return Err("[limits] max_records_per_bucket must be > 0".into());
        }
        if self.limits.max_bucket_ct_bytes == 0 {
            // Same reasoning: a 0 byte budget would reject every write,
            // including a brand-new bucket's very first one.
            return Err("[limits] max_bucket_ct_bytes must be > 0".into());
        }
        if self.queue.queue_ttl_secs == 0 {
            return Err("[queue] queue_ttl_secs must be > 0".into());
        }
        // 30 days, in seconds. The queue is meant for a device that's
        // offline for a while, not indefinite storage — an operator-set
        // value this large is almost certainly a misconfiguration, same
        // reasoning as pairing's 1-year cap (just a tighter bound, since
        // the queue's default is already 7 days vs pairing's 10 minutes).
        const MAX_QUEUE_TTL_SECS: u64 = 2_592_000;
        if self.queue.queue_ttl_secs > MAX_QUEUE_TTL_SECS {
            return Err(format!(
                "[queue] queue_ttl_secs must be <= {MAX_QUEUE_TTL_SECS} (30 days)"
            ));
        }
        if self.queue.max_queue_per_recipient == 0 {
            // A 0 cap would silently make every new queue deposit fail
            // (see `BlobStore::queue_deposit`'s cap check) — almost
            // certainly a misconfiguration, not an intentional "disable
            // the relay queue" switch.
            return Err("[queue] max_queue_per_recipient must be > 0".into());
        }
        Ok(())
    }
}

fn load_file(path: &Path) -> Result<FileConfig, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading config file: {e}"))?;
    toml::from_str(&text).map_err(|e| format!("parsing config file: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_with(config: Option<PathBuf>, bind: Option<&str>, db_path: Option<&str>) -> Cli {
        Cli {
            config,
            bind: bind.map(|s| s.parse().unwrap()),
            db_path: db_path.map(PathBuf::from),
        }
    }

    #[test]
    fn defaults_apply_when_nothing_is_set() {
        let cli = cli_with(None, None, None);
        let cfg = Config::load(&cli).unwrap();
        assert_eq!(cfg.bind, DEFAULT_BIND.parse().unwrap());
        assert_eq!(cfg.db_path, PathBuf::from(DEFAULT_DB_PATH));
    }

    #[test]
    fn cli_flags_override_defaults() {
        let cli = cli_with(None, Some("0.0.0.0:9999"), Some("/tmp/custom.db"));
        let cfg = Config::load(&cli).unwrap();
        assert_eq!(cfg.bind, "0.0.0.0:9999".parse().unwrap());
        assert_eq!(cfg.db_path, PathBuf::from("/tmp/custom.db"));
    }

    #[test]
    fn config_file_values_apply_and_cli_flags_take_precedence_over_it() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("server.toml");
        std::fs::write(
            &config_path,
            "bind = \"127.0.0.1:7000\"\ndb_path = \"/data/rvault.db\"\n",
        )
        .unwrap();

        // No CLI overrides: file values win over built-in defaults.
        let cli = cli_with(Some(config_path.clone()), None, None);
        let cfg = Config::load(&cli).unwrap();
        assert_eq!(cfg.bind, "127.0.0.1:7000".parse().unwrap());
        assert_eq!(cfg.db_path, PathBuf::from("/data/rvault.db"));

        // A CLI flag overrides the same field in the file.
        let cli = cli_with(Some(config_path), Some("127.0.0.1:1234"), None);
        let cfg = Config::load(&cli).unwrap();
        assert_eq!(cfg.bind, "127.0.0.1:1234".parse().unwrap());
        assert_eq!(cfg.db_path, PathBuf::from("/data/rvault.db"));
    }

    #[test]
    fn missing_config_file_is_an_error_not_a_panic() {
        let cli = cli_with(Some(PathBuf::from("/does/not/exist.toml")), None, None);
        assert!(Config::load(&cli).is_err());
    }

    #[test]
    fn tls_defaults_to_plain_and_rate_limit_defaults_are_populated() {
        let cli = cli_with(None, None, None);
        let cfg = Config::load(&cli).unwrap();
        assert!(matches!(cfg.tls.mode, TlsMode::Plain));
        assert!(cfg.rate_limit.enabled);
        assert_eq!(cfg.rate_limit.per_ip_per_minute, 120);
        assert_eq!(cfg.rate_limit.bucket_create_per_hour, 10);
        assert!(!cfg.rate_limit.trust_forwarded_for);
        assert_eq!(cfg.pairing.ttl_secs, 600);
        assert_eq!(cfg.pairing.max_pending_per_bucket, 32);
        assert_eq!(cfg.limits.max_records_per_bucket, 100_000);
        assert_eq!(cfg.limits.max_bucket_ct_bytes, 268_435_456);
        assert_eq!(cfg.queue.queue_ttl_secs, 604_800);
        assert_eq!(cfg.queue.max_queue_per_recipient, 256);
    }

    #[test]
    fn legacy_config_with_only_bind_and_db_path_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(
            &p,
            "bind = \"127.0.0.1:7000\"\ndb_path = \"/data/rvault.db\"\n",
        )
        .unwrap();
        let cfg = Config::load(&cli_with(Some(p), None, None)).unwrap();
        assert!(matches!(cfg.tls.mode, TlsMode::Plain));
        assert_eq!(cfg.pairing.ttl_secs, 600);
    }

    #[test]
    fn tls_static_requires_cert_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[tls]\nmode = \"static\"\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("cert_file") && err.contains("key_file"));
    }

    #[test]
    fn tls_acme_requires_domains() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[tls]\nmode = \"acme\"\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("acme") && err.contains("domain"));
    }

    #[test]
    fn pairing_ttl_secs_above_one_year_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[pairing]\nttl_secs = 40000000\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("ttl_secs"));
    }

    #[test]
    fn pairing_max_pending_per_bucket_zero_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[pairing]\nmax_pending_per_bucket = 0\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("max_pending_per_bucket"));
    }

    #[test]
    fn limits_max_records_per_bucket_zero_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[limits]\nmax_records_per_bucket = 0\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("max_records_per_bucket"));
    }

    #[test]
    fn limits_max_bucket_ct_bytes_zero_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[limits]\nmax_bucket_ct_bytes = 0\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("max_bucket_ct_bytes"));
    }

    #[test]
    fn queue_ttl_secs_zero_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[queue]\nqueue_ttl_secs = 0\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("queue_ttl_secs"));
    }

    #[test]
    fn queue_ttl_secs_above_thirty_days_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[queue]\nqueue_ttl_secs = 3000000\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("queue_ttl_secs"));
    }

    #[test]
    fn queue_max_queue_per_recipient_zero_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(&p, "[queue]\nmax_queue_per_recipient = 0\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(err.contains("max_queue_per_recipient"));
    }

    #[test]
    fn unknown_key_in_queue_subsection_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        // `queue_ttl` is a plausible typo for `queue_ttl_secs`.
        std::fs::write(&p, "[queue]\nqueue_ttl = 604800\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(
            err.contains("queue_ttl"),
            "error should name the offending key: {err}"
        );
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        // `bind_addr` is a plausible typo for `bind`; it must be rejected at
        // startup rather than silently ignored (leaving the real `bind` at its
        // default).
        std::fs::write(&p, "bind_addr = \"127.0.0.1:7000\"\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(
            err.contains("bind_addr"),
            "error should name the offending key: {err}"
        );
    }

    #[test]
    fn unknown_key_in_subsection_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        // `ttl_sec` is a plausible typo for `ttl_secs`.
        std::fs::write(&p, "[pairing]\nttl_sec = 600\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(
            err.contains("ttl_sec"),
            "error should name the offending key: {err}"
        );
    }

    #[test]
    fn unknown_key_in_limits_subsection_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        // `max_records` is a plausible typo for `max_records_per_bucket`.
        std::fs::write(&p, "[limits]\nmax_records = 100000\n").unwrap();
        let err = Config::load(&cli_with(Some(p), None, None)).unwrap_err();
        assert!(
            err.contains("max_records"),
            "error should name the offending key: {err}"
        );
    }

    #[test]
    fn tls_static_full_config_parses() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("server.toml");
        std::fs::write(
            &p,
            "[tls]\nmode = \"static\"\ncert_file = \"/etc/rvault/cert.pem\"\nkey_file = \"/etc/rvault/key.pem\"\n",
        )
        .unwrap();
        let cfg = Config::load(&cli_with(Some(p), None, None)).unwrap();
        assert!(matches!(cfg.tls.mode, TlsMode::Static));
        assert_eq!(
            cfg.tls.cert_file.as_deref(),
            Some(std::path::Path::new("/etc/rvault/cert.pem"))
        );
    }
}
