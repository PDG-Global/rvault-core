<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Deploying rvault-server

`rvault-server` is a blind, zero-knowledge sync server: it stores only
opaque ciphertext blobs, device public keys, signatures, and monotonic
version counters. It never sees plaintext, vault keys, or passwords. There
is no web UI — the server is a headless HTTP(S) API, configured and
operated entirely via `server.toml` and the CLI flags below.

This directory contains everything needed to run it in production:

- `server.toml.example` — annotated example config (copy to
  `/etc/rvault-server/server.toml` and edit).
- `systemd/rvault-server.service` — hardened systemd unit.
- `install-systemd.sh` — installer that wires up the user, directories,
  binary, and unit.
- `Dockerfile` — multi-stage image build.
- `rookd.rvault.toml` — example rook config for running rook in front of
  the server (TLS, slow-client limits, rate limiting at the edge; access
  log redacts the bearer capabilities in bucket/pairbox paths). Pair with
  `[tls] mode = "plain"` and `[rate_limit] trust_forwarded_for = true` in
  server.toml — only with rook as the loopback peer.

## Running the binary directly

```sh
cargo build --release -p rvault-server
./rvault/target/release/rvault-server --config deploy/server.toml.example --bind 127.0.0.1:8787
```

`--config <path>` loads a TOML file; `--bind` and `--db-path` are CLI flags
that override the corresponding fields in the config file if both are
given. With no config file and no flags, the server binds `127.0.0.1:8787`
and stores its database at `rvault-server.db` in the working directory.

## A word on TLS: bucket capabilities are bearer credentials

Every request to `rvault-server` is scoped by a *bucket capability* — an
unguessable token carried in the request URL. Anyone who obtains that URL
(e.g. by reading it off the wire) can act as that bucket for as long as the
capability is valid. **The payloads themselves are end-to-end encrypted, so
even `tls.mode = "plain"` never exposes vault contents** — but the
capability itself is not encrypted by the application layer, so:

- On **loopback** (`bind = "127.0.0.1:..."`) or on a **trusted private
  network**, plain HTTP is fine.
- On any **non-loopback, untrusted-network** deployment, use TLS — either
  the server's own built-in TLS (`static` or `acme` mode) or a
  TLS-terminating reverse proxy in front of a `plain`-mode server. The
  server logs a loud startup warning if it detects `tls.mode = "plain"`
  bound to a non-loopback address.

## Recipe 1: behind an existing reverse proxy (`tls.mode = "plain"`)

Use this if you already run nginx, Caddy, Traefik, or similar in front of
your services and want it to terminate TLS.

```toml
bind = "127.0.0.1:8787"
db_path = "/var/lib/rvault-server/rvault-server.db"

[tls]
mode = "plain"
```

Point your reverse proxy at `127.0.0.1:8787` and terminate TLS there. If
your proxy forwards the real client IP via `X-Forwarded-For`, and you want
per-IP rate limiting to key off that instead of the proxy's own address,
set `rate_limit.trust_forwarded_for = true` — but only if the proxy is the
sole way to reach the server (see the rate-limit section below).

## Recipe 2: direct with Let's Encrypt (`tls.mode = "acme"`)

Use this for a standalone deployment with a public DNS name and port 443
reachable from the internet (required for the TLS-ALPN-01 challenge).

```toml
bind = "0.0.0.0:443"
db_path = "/var/lib/rvault-server/rvault-server.db"

[tls]
mode = "acme"
domains  = ["vault.example.com"]
contacts = ["mailto:ops@example.com"]
cache_dir = "/var/lib/rvault-server/acme-cache"
staging = true   # start here — see "ACME first-run" below
```

**ACME first-run note:** the ACME issuance path in this server has not been
exercised against a real Let's Encrypt endpoint in this project's own test
suite (no network-integration test covers it end-to-end). Before pointing
this at production, validate it yourself:

1. Set `staging = true` and confirm the server obtains and serves a
   (browser-untrusted) Let's Encrypt **staging** certificate successfully,
   or test against a local [Pebble](https://github.com/letsencrypt/pebble)
   ACME test server.
2. Only once that succeeds — DNS resolves, port 443 is reachable, the
   challenge completes — flip to `staging = false` for a real certificate.
3. Let's Encrypt's production endpoint enforces a **5-failures-per-hour**
   lockout on a given (account, domain) pair. Repeated failed attempts
   against production (bad DNS, blocked port, wrong domain) will lock you
   out for the rest of the hour — another reason to shake out issues on
   staging first.
4. `cache_dir` **must** persist across restarts (put it on the same
   persistent volume as `db_path`) or the server will re-issue a new
   certificate — and burn a rate-limit attempt — every restart.

## Recipe 3: direct with your own certificate (`tls.mode = "static"`)

Use this if you already hold a certificate (e.g. from an internal CA, a
wildcard cert, or a cert issued out-of-band).

```toml
bind = "0.0.0.0:443"
db_path = "/var/lib/rvault-server/rvault-server.db"

[tls]
mode = "static"
cert_file = "/etc/rvault-server/cert.pem"
key_file  = "/etc/rvault-server/key.pem"
```

Both `cert_file` and `key_file` are required in `static` mode (PEM
format); the server refuses to start otherwise. You are responsible for
renewing the certificate and restarting (or reloading) the service before
it expires.

**Lock down the private key's permissions yourself:** `chmod 600 key.pem`
(owner read/write only) before pointing the server at it or bind-mounting
it. Only the `acme` mode's cache directory is force-`0700`'d in-process (it
holds the ACME account key and auto-issued key); a `static` key's on-disk
permissions are entirely the operator's responsibility — the server reads
it but never changes its mode.

## Rate limiting

```toml
[rate_limit]
enabled = true
per_ip_per_minute = 120
per_ip_burst = 60
bucket_create_per_hour = 10
bucket_create_burst = 5
trust_forwarded_for = false
```

- `per_ip_per_minute` / `per_ip_burst` bound ordinary per-IP request rates.
- `bucket_create_per_hour` / `bucket_create_burst` are a separate, much
  stricter quota on `POST /v1/bucket` (unauthenticated bucket creation),
  since that endpoint is the most abuse-sensitive one exposed.
- `trust_forwarded_for` makes the server key rate limits off the rightmost
  `X-Forwarded-For` entry instead of the TCP peer address. **Only enable
  this if the server is unreachable except through a reverse proxy you
  control.** `X-Forwarded-For` is client-supplied and spoofable; trusting
  it without such a proxy lets an attacker forge a fresh IP per request and
  evade every per-IP limit entirely.
- None of these numeric fields have an enforced upper bound — only "greater
  than zero when enabled" is validated. Setting one absurdly high is a
  valid (if unusual) way to effectively disable that particular limit;
  it will not be rejected, so be deliberate.

## Pairing deposit TTL

```toml
[pairing]
ttl_secs = 600
max_pending_per_bucket = 32
```

`ttl_secs` bounds how long an undelivered X3DH pairing deposit stays
fetchable before a background sweep (runs every 60s) deletes it; it must be
in `1..=31536000` (1 year) — the server rejects `0` and anything larger at
startup. `max_pending_per_bucket` bounds simultaneously-pending deposits
per bucket to limit disk abuse; it must be greater than `0`.

## Docker

Build from the **repository root** (the Dockerfile's `COPY` paths assume
that context):

```sh
docker build -f deploy/Dockerfile -t rvault-server .
```

Run it with a mounted config and a persistent data volume:

```sh
docker run -d \
  --name rvault-server \
  -p 443:443 \
  -v /path/to/server.toml:/etc/rvault-server/server.toml:ro \
  -v rvault-server-data:/var/lib/rvault-server \
  rvault-server
```

The image runs as a non-root `rvault` user, ships only `ca-certificates` on
top of `debian:bookworm-slim`, and exposes `443` and `8787`. The data
volume (`/var/lib/rvault-server`) holds the SQLite database and, if using
`tls.mode = "acme"`, the ACME cache — mount it as a named volume or bind
mount so certificates and vault data survive container recreation.

**Inside a container, `bind` MUST be `0.0.0.0:<port>`, not loopback.** The
default in `server.toml.example` is `bind = "127.0.0.1:8787"`, which binds
only the container's own loopback interface — unreachable from outside the
container *even with `-p`*, since Docker's port publishing forwards to the
container's external interface, not its loopback. Change `bind` to
`0.0.0.0:<port>` (e.g. `0.0.0.0:8787` or `0.0.0.0:443`) in the config you
mount, and let Docker's `-p host:container` handle host-side exposure.

**If you bind-mount a `static` key**, `chmod 600 key.pem` on the host before
mounting it — the container reads it but does not adjust its permissions
(see Recipe 3 above); only the `acme` cache dir is auto-`0700`'d in-process.

**Binding `:443` inside the container (`acme` or `static` mode):** the
container runs as the non-root `rvault` user with no ambient capabilities,
so a config with `bind = "0.0.0.0:443"` fails with `EACCES` — ports below
1024 need a privilege the container doesn't have. **Do not "fix" this by
running the container as root**; that throws away the non-root hardening
for no good reason. Instead, pick one of:

- Grant the container the one capability it needs, and let Linux allow
  unprivileged binds to low ports:
  ```sh
  docker run -d \
    --name rvault-server \
    --cap-add NET_BIND_SERVICE \
    --sysctl net.ipv4.ip_unprivileged_port_start=443 \
    -p 443:443 \
    -v /path/to/server.toml:/etc/rvault-server/server.toml:ro \
    -v rvault-server-data:/var/lib/rvault-server \
    rvault-server
  ```
- Or avoid the low port entirely: bind a high port in the container
  (e.g. `bind = "0.0.0.0:8443"` in `server.toml`) and map it to `443` on
  the host:
  ```sh
  docker run -d \
    --name rvault-server \
    -p 443:8443 \
    -v /path/to/server.toml:/etc/rvault-server/server.toml:ro \
    -v rvault-server-data:/var/lib/rvault-server \
    rvault-server
  ```

The systemd deployment path (below) doesn't need either workaround — the
unit already grants exactly `AmbientCapabilities=CAP_NET_BIND_SERVICE` to
the non-root `rvault-server` service user.

## systemd

From the repository root, after building the release binary:

```sh
cargo build --release -p rvault-server
sudo ./deploy/install-systemd.sh
```

This creates a dedicated `rvault-server` system user, installs the binary
to `/usr/local/bin/rvault-server`, installs
`deploy/systemd/rvault-server.service`, and installs
`deploy/server.toml.example` to `/etc/rvault-server/server.toml` if no
config exists there yet. It is idempotent — re-running it updates the
binary and unit but never overwrites an existing config.

The unit runs with least privilege: `AmbientCapabilities=CAP_NET_BIND_SERVICE`
only (needed to bind `:443` as a non-root user), no `CAP_NET_ADMIN` or
`CAP_NET_RAW` (this is a plain HTTPS API, not a network tunnel),
`NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, a
`ReadWritePaths=/var/lib/rvault-server` carve-out for the database and ACME
cache, and the usual kernel/namespace/memory hardening
(`ProtectKernelTunables`, `RestrictNamespaces`, `MemoryDenyWriteExecute`,
etc.).

After installing:

```sh
sudo "${EDITOR:-nano}" /etc/rvault-server/server.toml
sudo systemctl enable --now rvault-server
sudo systemctl status rvault-server
sudo journalctl -u rvault-server -f
```
