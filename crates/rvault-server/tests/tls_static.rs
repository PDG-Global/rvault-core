// SPDX-License-Identifier: AGPL-3.0-or-later
//! End-to-end: boot rvault-server with a static self-signed cert over TLS,
//! then hit the bucket API via HTTPS with a client that trusts exactly that
//! cert. Proves the static-TLS serve path handshakes and routes requests.

use std::net::SocketAddr;
use std::sync::Arc;

#[tokio::test]
async fn static_tls_serves_the_bucket_api_over_https() {
    // 1. Generate a self-signed cert for "localhost".
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    // 2. Build the store + TLS server config.
    let db_path = dir.path().join("s.db");
    let store = rvault_server::SqliteStore::open(&db_path).unwrap();
    let store: Arc<dyn rvault_server::BlobStore> = Arc::new(store);
    let server_cfg = rvault_server::tls::load_static_server_config(&cert_path, &key_path).unwrap();

    // 3. Bind an ephemeral port and serve TLS in the background.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = rvault_server::app(store, None, false);
    tokio::spawn(async move {
        rvault_server::tls::serve_tls_static(listener, app, server_cfg)
            .await
            .unwrap();
    });

    // 4. HTTPS client trusting our self-signed cert, resolving "localhost" to
    //    the ephemeral 127.0.0.1 port we actually bound.
    let ca = reqwest::Certificate::from_pem(cert.cert.pem().as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(ca)
        .resolve("localhost", addr)
        .build()
        .unwrap();

    // 5. Hit a trivial route over HTTPS. `GET /v1/bucket/<bogus>/records`
    //    returns a clean 4xx (not a transport error) → the TLS handshake and
    //    routing both worked.
    let url = format!(
        "https://localhost:{}/v1/bucket/BOGUS/records?since=0",
        addr.port()
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .expect("HTTPS request should complete (handshake ok)");
    assert!(resp.status().is_client_error() || resp.status().is_success());
}
