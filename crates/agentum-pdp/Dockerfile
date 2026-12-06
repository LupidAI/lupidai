# syntax=docker/dockerfile:1.7
#
# ── PDP sidecar build — cargo-chef + BuildKit cache mounts ───────────────────
#
# Same approach as the root Dockerfile: cargo-chef gives a stable recipe layer
# that survives source-only changes, and BuildKit cache mounts persist target/
# and the cargo registry across builds.
#
# This build context is the workspace root (../..), not crates/agentum-pdp/.
# The build is invoked as:
#   docker build -f crates/agentum-pdp/Dockerfile .
# or via docker-bake.hcl. Build context contains the full workspace so cargo
# can resolve dependencies across crates; the Dockerfile selects the
# `agentum-pdp` binary from the workspace build.

FROM rust:1.95-slim-bookworm AS chef
WORKDIR /src

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
    pkg-config libssl-dev g++ cmake curl nasm

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo install cargo-chef --locked --version ^0.1

# ── Stage 2: planner ──────────────────────────────────────────────────────────
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ── Stage 3: builder ──────────────────────────────────────────────────────────
FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json

# Neutralise target-cpu=native from .cargo/config.toml so the binary runs
# on any host, not just the build machine's CPU microarchitecture.
ENV RUSTFLAGS=""
# Cedar / Cargo-chef does not need sqlx-offline (no DB queries in PDP) but
# setting it harmless and makes the env identical to the root Dockerfile.
ENV SQLX_OFFLINE=true

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=agentum-pdp-target,target=/src/target,sharing=locked \
    cargo chef cook --release --recipe-path recipe.json --bin agentum-pdp

COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=agentum-pdp-target,target=/src/target,sharing=locked \
    cargo build --release --bin agentum-pdp && \
    cp target/release/agentum-pdp /usr/local/bin/agentum-pdp

# ── Stage 4: runtime ──────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
    ca-certificates curl

WORKDIR /app

COPY --from=builder /usr/local/bin/agentum-pdp /usr/local/bin/agentum-pdp

# Non-root user — the PDP only needs network access, no filesystem writes.
RUN useradd -u 1001 -r -s /sbin/nologin agentum-pdp && \
    chown agentum-pdp:agentum-pdp /app

USER agentum-pdp

# Defaults — all can be overridden at runtime via environment variables or
# docker run flags. See config.rs for the full list.
#
# GR-22: the image declares TCP intent (EXPOSE 7080 + a TCP healthcheck
# below), but the L08 listener gate (config.rs:335-343,374-385) rejects the
# legacy PDP_BIND/PDP_PORT TCP request at boot unless PDP_ALLOW_TCP=1 is
# opted in. Without this the image is unbootable as shipped. The TCP
# service-token gate (config.rs:279-288) still applies — supplied by the
# deployment (see docker-compose.yml).
# PASS2-PDP-01 item B: the R22 proxy plane ships built-in upstreams for
# openai / anthropic / deepseek / cohere / gemini / mistral (proxy.rs
# `builtin_upstream`). Any other provider — including Amazon Bedrock — must be
# pointed at an upstream explicitly via `PDP_PROXY_UPSTREAM_<PROVIDER>` (e.g.
# `PDP_PROXY_UPSTREAM_BEDROCK=https://bedrock-runtime.<region>.amazonaws.com`).
# Bedrock additionally requires AWS SigV4 request signing, which the R22 proxy
# does NOT yet perform — the env override only sets the base URL; SigV4 support
# is a follow-up. Do not point unauthenticated traffic at Bedrock expecting it
# to work end-to-end.
ENV PDP_BIND=0.0.0.0 \
    PDP_PORT=7080 \
    PDP_ALLOW_TCP=1 \
    PDP_SYNC_INTERVAL=60 \
    AGENTUM_OPERATOR_ROLE=operator

EXPOSE 7080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -sf http://localhost:7080/v1/health | grep -q '"status":"ok"' || exit 1

ENTRYPOINT ["/usr/local/bin/agentum-pdp"]
