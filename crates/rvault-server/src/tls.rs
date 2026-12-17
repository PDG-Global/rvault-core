// SPDX-License-Identifier: AGPL-3.0-or-later
//! TLS termination for rvault-server: static PEM certs and automatic ACME
//! (Let's Encrypt, TLS-ALPN-01) on a single listener. Plain HTTP is handled
//! by the caller (main.rs) via `axum::serve` and never reaches this module.
//!
//! Nothing here logs key material, capabilities, ciphertext, or request
//! paths — only non-secret operational facts (TLS mode, ACME domains/events,
//! counts).
//!
//! ## Connect-info invariant
//! Every request handed to the axum app carries `ConnectInfo(SocketAddr)` of
//! the real TCP peer, in both serve paths. axum's
//! `into_make_service_with_connect_info` derives that address from an
//! `IncomingStream` (a raw `TcpStream`), which no longer exists once the
//! stream is wrapped in TLS. So instead we inject `ConnectInfo(peer)` as a
//! per-connection request extension; the `ConnectInfo` extractor reads it
//! from the request extensions, so downstream middleware (e.g. rate
//! limiting) sees the true peer identically to the plain-HTTP path.

use crate::config::TlsConfig;
use anyhow::Context as _;
use axum::extract::ConnectInfo;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::service::TowerToHyperService;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

/// How long a client has to complete the TLS handshake after the TCP accept
/// before we drop the connection. Bounds slowloris-style handshake stalls.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client has, after a completed TLS handshake, to send the full
/// HTTP/1 request head. Without this, a peer that finishes the handshake and
/// then dribbles (or never finishes) its request headers — or parks an idle
/// keep-alive — ties up a task + FD indefinitely: the HTTP-layer analogue of
/// the handshake-stage slowloris the `HANDSHAKE_TIMEOUT` already bounds.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Ceiling on TLS handshakes in flight at once. Beyond this, new connections
/// are dropped (not queued) so a flood of half-open handshakes can't exhaust
/// memory/tasks. The accept loop itself never blocks on this.
const MAX_INFLIGHT_HANDSHAKES: usize = 512;
/// Pause after an `accept()` error before retrying, so transient fd
/// exhaustion (EMFILE) doesn't hot-spin the CPU.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Load a static server certificate chain + private key (PEM) into a rustls
/// `ServerConfig` with no client auth. Returns an operator-facing error
/// string on any parse/read failure.
///
/// Uses an explicit ring crypto provider so this succeeds regardless of
/// whether a process-wide default provider has been installed.
pub fn load_static_server_config(
    cert: &Path,
    key: &Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let cert_pem = std::fs::read(cert).map_err(|e| format!("reading cert_file: {e}"))?;
    let key_pem = std::fs::read(key).map_err(|e| format!("reading key_file: {e}"))?;

    let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parsing cert_file: {e}"))?;
    if certs.is_empty() {
        return Err("cert_file contained no certificates".into());
    }
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| format!("parsing key_file: {e}"))?
        .ok_or_else(|| "key_file contained no private key".to_string())?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("configuring TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("building TLS config: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Serve `app` over TLS on `listener` using a static server config. Each
/// accepted connection is handshaken and served independently; a handshake
/// failure on one connection is logged and never brings down the loop.
pub async fn serve_tls_static(
    listener: TcpListener,
    app: Router,
    server_config: Arc<rustls::ServerConfig>,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(server_config);
    let handshake_slots = Arc::new(Semaphore::new(MAX_INFLIGHT_HANDSHAKES));
    tracing::info!(mode = "static", "TLS termination via static certificate");
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "TCP accept failed");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        // Cap concurrent in-flight handshakes: acquire a permit before
        // spawning, drop the connection (never queue) if we're at the ceiling.
        let permit = match Arc::clone(&handshake_slots).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::debug!("handshake concurrency cap reached; dropping connection");
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            // Hold `permit` only across the handshake (ok/err/timeout), then
            // release it before serving so a long-lived connection doesn't
            // occupy a handshake slot.
            let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!("TLS handshake timed out");
                    return;
                }
            };
            drop(permit);
            serve_connection(stream, with_connect_info(app, peer)).await;
        });
    }
}

/// Serve `app` over TLS on `listener`, obtaining and renewing a Let's Encrypt
/// certificate automatically via the ACME TLS-ALPN-01 challenge on this same
/// listener. A background task drives issuance + renewal for the lifetime of
/// the process.
///
/// The single listener carries both live traffic and the TLS-ALPN-01
/// challenge: we peek the ClientHello ALPN per connection. `acme-tls/1`
/// ClientHellos are handshaken with the challenge config and then dropped;
/// everything else is served with the live config.
pub async fn serve_tls_acme(
    listener: TcpListener,
    app: Router,
    tls: &TlsConfig,
) -> anyhow::Result<()> {
    use futures_util::StreamExt as _;
    use rustls_acme::{caches::DirCache, is_tls_alpn_challenge, AcmeConfig};
    use tokio_rustls::LazyConfigAcceptor;

    if tls.acme_domains.is_empty() {
        anyhow::bail!("ACME mode requires at least one domain");
    }

    tokio::fs::create_dir_all(&tls.acme_cache_dir)
        .await
        .with_context(|| {
            format!(
                "creating ACME cache directory {:?} (the account key and certs must persist across restarts)",
                tls.acme_cache_dir
            )
        })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The ACME account key + issued cert private key live here; keep them
        // owner-only regardless of the process umask (Docker/manual runs).
        let _ =
            std::fs::set_permissions(&tls.acme_cache_dir, std::fs::Permissions::from_mode(0o700));
    }

    // Fresh install into production is the one moment a config mistake can
    // burn Let's Encrypt's 5-failed-authorizations-per-hour budget in
    // minutes. Warn loudly at exactly that moment.
    let cache_is_empty = acme_cache_is_empty(&tls.acme_cache_dir).await;
    tracing::info!(
        mode = "acme",
        domains = ?tls.acme_domains,
        staging = tls.acme_staging,
        "TLS termination via ACME (Let's Encrypt)"
    );
    if tls.acme_staging {
        tracing::warn!(
            "ACME staging directory in use — issued certificates will NOT be trusted by browsers"
        );
    } else if cache_is_empty {
        tracing::warn!(
            domains = ?tls.acme_domains,
            "ACME first-time PRODUCTION issuance: if the TLS-ALPN-01 challenge fails 5 times in \
             an hour, Let's Encrypt locks this hostname out for 60 minutes. For first-time setup, \
             set [tls] staging = true first — the staging environment has no rate limits."
        );
    }

    let mut state = AcmeConfig::new(tls.acme_domains.clone())
        .contact(tls.acme_contacts.iter().cloned())
        .cache(DirCache::new(tls.acme_cache_dir.clone()))
        .directory_lets_encrypt(!tls.acme_staging)
        .state();

    // rustls-acme yields TWO server configs sharing one resolver:
    //   - `challenge_rustls_config` advertises `acme-tls/1` and is used only
    //     for TLS-ALPN-01 challenge ClientHellos.
    //   - `default_rustls_config` serves live traffic; once issuance finishes
    //     the real cert is served here with no restart.
    let challenge = state.challenge_rustls_config();
    let default = state.default_rustls_config();

    // Drive the ACME state machine forever: initial issuance, TLS-ALPN-01
    // challenges, and periodic renewal. Errors are logged and the loop keeps
    // going — a transient Let's Encrypt failure must not tear down TLS.
    tokio::spawn(async move {
        loop {
            match state.next().await {
                Some(Ok(ok)) => tracing::info!(event = ?ok, "ACME event"),
                Some(Err(err)) => {
                    // Downgrade Let's Encrypt rate-limit responses from ERROR
                    // to a single WARN — rustls-acme retries with its own
                    // backoff, and the full Debug chain adds noise without
                    // changing behavior.
                    //
                    // NOTE: this classification is a substring scan over
                    // rustls-acme 0.13's error `Debug` output. It is coupled to
                    // that crate's private error formatting; if rustls-acme
                    // changes its error type/format, revisit this (ideally match
                    // a typed error variant instead of scanning the string).
                    let msg = format!("{err:?}");
                    if msg.contains("rateLimited") || msg.contains("429") {
                        tracing::warn!(
                            "ACME rate-limited by Let's Encrypt; rustls-acme will retry with \
                             backoff (see https://letsencrypt.org/docs/rate-limits/)"
                        );
                    } else {
                        tracing::error!(error = %msg, "ACME error");
                    }
                }
                None => {
                    tracing::warn!("ACME state stream ended; no further renewals will run");
                    break;
                }
            }
        }
    });

    let handshake_slots = Arc::new(Semaphore::new(MAX_INFLIGHT_HANDSHAKES));
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "TCP accept failed");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        // Cap concurrent in-flight handshakes: acquire a permit before
        // spawning, drop the connection (never queue) if we're at the ceiling.
        let permit = match Arc::clone(&handshake_slots).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::debug!("handshake concurrency cap reached; dropping connection");
                continue;
            }
        };
        let challenge = challenge.clone();
        let default = default.clone();
        let app = app.clone();
        tokio::spawn(async move {
            // The ClientHello read + TLS-ALPN dispatch + handshake all count as
            // "the handshake": bound the whole sequence with one timeout, and
            // hold `permit` across it, releasing before any live serving.
            let handshake = async {
                let start = match LazyConfigAcceptor::new(Default::default(), tcp).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(error = %e, "reading TLS ClientHello failed");
                        return None;
                    }
                };
                if is_tls_alpn_challenge(&start.client_hello()) {
                    tracing::debug!("ACME TLS-ALPN-01 challenge handshake");
                    match start.into_stream(challenge).await {
                        Ok(mut tls) => {
                            use tokio::io::AsyncWriteExt as _;
                            tls.shutdown().await.ok();
                        }
                        Err(e) => tracing::debug!(error = %e, "ACME challenge handshake failed"),
                    }
                    return None;
                }
                match start.into_stream(default).await {
                    Ok(stream) => Some(stream),
                    Err(e) => {
                        tracing::debug!(error = %e, "TLS handshake failed");
                        None
                    }
                }
            };
            let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
                Ok(maybe_stream) => maybe_stream,
                Err(_) => {
                    tracing::debug!("TLS handshake timed out");
                    return;
                }
            };
            drop(permit);
            if let Some(stream) = stream {
                serve_connection(stream, with_connect_info(app, peer)).await;
            }
        });
    }
}

/// Wrap `app` so every request it receives carries `ConnectInfo(peer)` as a
/// request extension — mirroring what `into_make_service_with_connect_info`
/// does for the plain-HTTP path, but keyed off the real TCP peer we captured
/// before the TLS handshake (the raw `TcpStream` is gone by serve time).
fn with_connect_info(
    app: Router,
    peer: SocketAddr,
) -> tower::util::MapRequest<
    Router,
    impl FnMut(
            axum::http::Request<hyper::body::Incoming>,
        ) -> axum::http::Request<hyper::body::Incoming>
        + Clone,
> {
    tower::ServiceBuilder::new()
        .map_request(move |mut req: axum::http::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            req
        })
        .service(app)
}

/// Drive one already-handshaken stream through hyper into the tower `service`
/// (an axum router carrying the per-connection `ConnectInfo`). Serves HTTP/1
/// and HTTP/2 with upgrade support; a per-connection error is logged, never
/// propagated.
async fn serve_connection<IO, S>(stream: IO, service: S)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: tower::Service<
            axum::http::Request<hyper::body::Incoming>,
            Response = axum::response::Response,
        > + Clone
        + Send
        + 'static,
    S::Future: Send,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let hyper_service = TowerToHyperService::new(service);
    let mut builder = ConnBuilder::new(TokioExecutor::new());
    // Bound the HTTP request-header read so a client that completes the TLS
    // handshake but then dribbles (or withholds) its request head — or parks
    // an idle keep-alive — cannot pin a task + FD forever (HTTP-layer
    // slowloris). `header_read_timeout` requires a timer to be installed, and
    // panics without one, so set the Tokio timer alongside it. Applies to both
    // the static and ACME serve paths, which both funnel through here.
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    if let Err(e) = builder
        .serve_connection_with_upgrades(TokioIo::new(stream), hyper_service)
        .await
    {
        tracing::debug!(error = %e, "connection closed with error");
    }
}

/// Return true if the ACME cache directory holds no files, used to detect
/// first-time issuance so the operator gets a rate-limit heads-up before
/// their first production attempt. A missing/unreadable dir counts as empty
/// so we still warn.
async fn acme_cache_is_empty(dir: &Path) -> bool {
    match tokio::fs::read_dir(dir).await {
        Ok(mut entries) => matches!(entries.next_entry().await, Ok(None)),
        Err(_) => true,
    }
}
