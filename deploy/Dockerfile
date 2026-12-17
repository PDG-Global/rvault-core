# SPDX-License-Identifier: AGPL-3.0-or-later
#
# rvault-server — multi-stage build for a minimal, non-root runtime image.
#
# Build context MUST be the repo root (the directory containing both
# `rvault/` and `deploy/`), e.g.:
#   docker build -f deploy/Dockerfile .

FROM rust:1.85-bookworm AS builder
WORKDIR /app
COPY rvault/Cargo.toml rvault/Cargo.lock ./
COPY rvault/crates/ ./crates/
RUN cargo build --release -p rvault-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -r -s /sbin/nologin -M rvault \
    && mkdir -p /etc/rvault-server /var/lib/rvault-server \
    && chown -R rvault:rvault /var/lib/rvault-server
COPY --from=builder /app/target/release/rvault-server /usr/local/bin/
EXPOSE 443/tcp 8787/tcp
VOLUME ["/var/lib/rvault-server"]
USER rvault
CMD ["rvault-server", "--config", "/etc/rvault-server/server.toml"]
