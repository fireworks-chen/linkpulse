# syntax=docker/dockerfile:1.7

FROM rust:1.85-bookworm AS builder
WORKDIR /app

# Copy workspace manifest and server/proto sources only so Docker builds stay lean and cacheable.
COPY Cargo.toml Cargo.lock ./
COPY crates/linkpulse-proto ./crates/linkpulse-proto
COPY server ./server

# Trim workspace manifest to the server dependency closure for fast isolated builds.
RUN printf '%s\n' \
    '[workspace]' \
    'resolver = "2"' \
    'members = ["server", "crates/linkpulse-proto"]' \
    > /tmp/workspace_head.toml \
    && awk '/^\[workspace\.package\]/{flag=1} flag' Cargo.toml \
       | grep -vE '^(linkpulse-core|linkpulse-player-native) =' \
       >> /tmp/workspace_head.toml \
    && mv /tmp/workspace_head.toml Cargo.toml

RUN cargo build --release --package linkpulse-server

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home linkpulse \
    && mkdir -p /data \
    && chown -R linkpulse:linkpulse /data

COPY --from=builder /app/target/release/linkpulse-server /usr/local/bin/linkpulse-server

USER linkpulse
WORKDIR /data

ENV LINKPULSE_BIND_ADDR=0.0.0.0:8787
ENV LINKPULSE_DB_PATH=/data/linkpulse.db
ENV RUST_LOG=linkpulse_server=info,tower_http=info

EXPOSE 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/health || exit 1

ENTRYPOINT ["/usr/local/bin/linkpulse-server"]
