// SPDX-License-Identifier: AGPL-3.0-or-later
//! `rvault-server`: the blind, zero-knowledge sync server binary.
//!
//! Serves the `/v1/bucket*` HTTP API (see [`rvault_server::app`]). TLS is
//! terminated in-process, selected by `[tls] mode`:
//!   - `plain`  — plain HTTP. Payloads are already end-to-end encrypted, so
//!     this is correct behind a TLS-terminating reverse proxy or on a
//!     trusted LAN/loopback. Serving plain HTTP off-loopback is warned about
//!     loudly because bucket capabilities are URL-borne bearer credentials.
//!   - `static` — an operator-provided PEM certificate and key.
//!   - `acme`   — an automatically obtained and renewed Let's Encrypt
//!     certificate via the TLS-ALPN-01 challenge on the same listener.
//!
//! Only non-secret configuration (bind address, database path, TLS mode,
//! ACME domains/events) is ever logged; capabilities, ciphertext,
//! signatures, and request paths are never logged by this binary or by
//! [`rvault_server::app`]'s access-log middleware.

use clap::Parser;
use rvault_server::config::{Cli, Config, TlsMode};
use rvault_server::{app, BlobStore, SqliteStore, StoreOptions};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

#[tokio::main]
async fn main() -> ExitCode {
    // Honor `RUST_LOG` (so the systemd unit's `Environment="RUST_LOG=info"`
    // and any operator override actually take effect, and TLS/ACME `debug!`
    // diagnostics are reachable), defaulting to `info`. The plain `.init()`
    // builder pins a hard INFO floor and ignores `RUST_LOG`; `EnvFilter`
    // does not. This only changes verbosity — nothing here or downstream ever
    // logs a capability, ciphertext, key, or request path.
    tracing_subscriber::fmt()
        .with_target(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let config = match Config::load(&cli) {
        Ok(config) => config,
        Err(e) => {
            tracing::error!(error = %e, "failed to load configuration");
            return ExitCode::FAILURE;
        }
    };

    let store_opts = StoreOptions {
        pairing_ttl_secs: config.pairing.ttl_secs,
        max_pending_per_bucket: config.pairing.max_pending_per_bucket,
        max_records_per_bucket: config.limits.max_records_per_bucket,
        max_bucket_ct_bytes: config.limits.max_bucket_ct_bytes,
        queue_ttl_secs: config.queue.queue_ttl_secs,
        max_queue_per_recipient: config.queue.max_queue_per_recipient,
        pairbox_max_slots: config.pairbox.max_slots,
    };
    let store = match SqliteStore::open_with_options(&config.db_path, store_opts) {
        Ok(store) => store,
        Err(e) => {
            tracing::error!(error = %e, db_path = %config.db_path.display(), "failed to open store");
            return ExitCode::FAILURE;
        }
    };

    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(listener) => listener,
        Err(e) => {
            tracing::error!(error = %e, bind = %config.bind, "failed to bind listener");
            return ExitCode::FAILURE;
        }
    };

    // Install the process-wide rustls crypto provider once, before any TLS
    // use. Matches the "ring" feature enabled on rustls/tokio-rustls/rustls-acme.
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Bucket capabilities are bearer credentials carried in request URLs. On
    // plain HTTP off-loopback they would travel in cleartext — warn loudly.
    // (A legitimate deployment is plain + non-loopback behind a trusted
    // TLS-terminating reverse proxy, so this is a warning, not a hard error.)
    if config.tls.mode == TlsMode::Plain && !config.bind.ip().is_loopback() {
        tracing::warn!(
            bind = %config.bind,
            "SERVING PLAIN HTTP ON A NON-LOOPBACK ADDRESS: bucket capabilities are bearer \
             credentials carried in URLs and will be sent in cleartext. Use tls.mode=\"acme\" or \
             tls.mode=\"static\", or run behind a TLS-terminating reverse proxy."
        );
    }

    tracing::info!(bind = %config.bind, db_path = %config.db_path.display(), "rvault-server listening");

    let store: Arc<dyn BlobStore> = Arc::new(store);

    let limiters = if config.rate_limit.enabled {
        Some(rvault_server::ratelimit::Limiters::from_config(
            &config.rate_limit,
        ))
    } else {
        None
    };
    // A single background sweep task, ticking once a minute, does a few
    // pieces of unrelated-but-all-cheap housekeeping:
    //   - GCs pairing deposits past their TTL (`config.pairing.ttl_secs`,
    //     default 600s) so undelivered X3DH invites don't accumulate in the
    //     store forever and stop counting against the per-bucket pending
    //     cap once expired.
    //   - GCs relay-queue deltas past their TTL (queue_ttl_secs, default 7
    //     days) so a permanently-offline recipient's queue doesn't
    //     accumulate forever and stops counting against the
    //     per-recipient cap once expired.
    //   - Evicts idle per-IP rate-limit keys so that keyed state can't grow
    //     unbounded over the server's lifetime as distinct client IPs are
    //     seen.
    // Folded into one task (rather than several) since all are cheap enough
    // to run every 60s and there's no reason to pay for extra timers/tasks.
    // Never logs or inspects a capability, recipient pubkey, ciphertext, or
    // IP — only counts.
    {
        let store = store.clone();
        let limiters = limiters.clone();
        tokio::spawn(async move {
            const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
            let mut interval = tokio::time::interval(SWEEP_INTERVAL);
            interval.tick().await; // skip the immediate first tick
            loop {
                interval.tick().await;
                match store.gc_expired_pairings() {
                    Ok(n) if n > 0 => {
                        tracing::info!(deleted = n, "swept expired pairing deposits")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "pairing GC failed"),
                }
                match store.gc_expired_queue() {
                    Ok(n) if n > 0 => {
                        tracing::info!(deleted = n, "swept expired queue deltas")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "queue GC failed"),
                }
                if let Some(l) = &limiters {
                    l.retain_recent();
                }
            }
        });
    }

    let app = app(store, limiters, config.rate_limit.trust_forwarded_for);
    match config.tls.mode {
        TlsMode::Plain => {
            tracing::info!(bind = %config.bind, "TLS disabled (plain HTTP)");
            let svc = app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(listener, svc).await {
                tracing::error!(error = %e, "server error");
                return ExitCode::FAILURE;
            }
        }
        TlsMode::Static => {
            let cert = config.tls.cert_file.as_deref().expect("validated present");
            let key = config.tls.key_file.as_deref().expect("validated present");
            let server_config = match rvault_server::tls::load_static_server_config(cert, key) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(error = %e, "failed to load static TLS config");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = rvault_server::tls::serve_tls_static(listener, app, server_config).await
            {
                tracing::error!(error = %e, "server error");
                return ExitCode::FAILURE;
            }
        }
        TlsMode::Acme => {
            if let Err(e) = rvault_server::tls::serve_tls_acme(listener, app, &config.tls).await {
                tracing::error!(error = %e, "server error");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}
