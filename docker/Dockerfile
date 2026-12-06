# ==============================================================================
# Project Eleva (ELV) — Multi-Stage Reproducible Node & CLI Container Image
# ==============================================================================
# EXPERIMENTAL RESEARCH SOFTWARE — TESTNET / DEVNET USE ONLY.
# Not audited for production or mainnet value custody.
#
# Build from repository root:
#   docker build -f docker/Dockerfile -t eleva-node:testnet .
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Reproducible Rust release builder (respects pinned rust-toolchain.toml)
# ------------------------------------------------------------------------------
FROM rust:1-bookworm AS builder

WORKDIR /build

# Install minimal native build tooling required by aws-lc-sys (rustls/QUIC).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        cmake \
        pkg-config \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Cache the exact pinned Rust toolchain declared in rust-toolchain.toml before copying sources.
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain

# Copy workspace manifests, lockfile, and crate sources.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Compile release binaries strictly against pinned Cargo.lock (`overflow-checks = true`
# remains enabled per [profile.release] in workspace Cargo.toml).
RUN cargo build --release --locked --bin elevad --bin eleva-cli

# ------------------------------------------------------------------------------
# Stage 2: Minimal non-root Debian Bookworm runtime image
# ------------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="Project Eleva Node (Experimental Testnet)" \
      org.opencontainers.image.description="Post-Quantum ML-DSA-87 + SHA-384 Layer 1 Blockchain Node (Experimental Research Testnet Only)" \
      org.opencontainers.image.licenses="Apache-2.0 OR MIT"

# Install only TLS root certificates and curl (for container healthchecks against GET /health).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 eleva \
    && useradd --system --uid 10001 --gid eleva --home-dir /data --shell /usr/sbin/nologin eleva \
    && mkdir -p /data /keys \
    && chown -R eleva:eleva /data /keys \
    && chmod 0700 /keys

COPY --from=builder --chmod=0755 /build/target/release/elevad /usr/local/bin/elevad
COPY --from=builder --chmod=0755 /build/target/release/eleva-cli /usr/local/bin/eleva-cli

USER eleva:eleva
WORKDIR /data

# 8545: HTTP REST / JSON-RPC 2.0 / WebSocket API
# 9000/tcp: libp2p TCP+Noise+Yamux
# 9000/udp: libp2p QUIC (TLS 1.3)
EXPOSE 8545/tcp 9000/tcp 9000/udp

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=5 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8545/health"]

ENTRYPOINT ["/usr/local/bin/elevad"]
CMD ["--help"]
