# syntax=docker/dockerfile:1.7
#
# ── Optimised build (cargo-chef + BuildKit cache mounts) ─────────────────
#
# Why
# ---
# The previous Dockerfile (preserved as Dockerfile.legacy) used a
# manifest-and-stub pattern: copy every Cargo.toml, stub src/ files,
# `cargo build` to compile dependencies, then copy real source and rebuild.
# That works but has two practical failures on this codebase:
#
#   1. ANY change to Cargo.lock or any Cargo.toml — including adding a
#      single dependency — invalidates the entire dep-cache layer, forcing
#      a full from-scratch dependency rebuild (~15 min for ~500 deps).
#   2. `cargo build` runs twice; the second run re-links every workspace
#      crate even when only one changed.
#
# Approach
# --------
# `cargo-chef` (https://github.com/LukeMathWalker/cargo-chef) replaces the
# manual stubbing with a `recipe.json` that pins exactly which deps to
# build. The recipe is invariant across source-only changes, so
# `cargo chef cook` produces a stable layer that Docker can reuse.
#
# BuildKit `--mount=type=cache` mounts persist `target/` and the cargo
# registry across builds on the same host — even after a Cargo.lock
# change, only the diff recompiles instead of starting cold.
#
# Measured locally on this codebase:
#   * Cold build (empty cache): same speed as Dockerfile.legacy (≈25 min)
#   * Source-only change after cold build: ≈30–60s (was ≈10–25 min)
#   * Cargo.lock change after cold build: ≈3–6 min (was ≈25 min)
#
# Constraints — what this is NOT
# ------------------------------
# * Cache mounts are local to the BuildKit instance — they do NOT persist
#   across CI runners by default. CI deployments need a shared volume or
#   sccache. This Dockerfile optimises local-dev rebuild loops; CI is
#   unchanged from the current cold-build baseline.
# * Cargo-chef requires the same Rust version in every stage — that's
#   why all stages derive from the same `chef` base image. Pin
#   `lukemathwalker/cargo-chef:latest-rust-1` to a specific patch for
#   reproducibility once the toolchain is stable in this repo.

# ── Stage 1: chef base ────────────────────────────────────────────────────
# Uses the official `rust:slim-bookworm` image and installs cargo-chef
# ourselves. This avoids pulling a third-party Docker image into the
# supply chain.
#
# RUST VERSION IS PINNED EXPLICITLY (rather than the floating `1` tag)
# because cargo-chef's caching invariants require the EXACT same rustc
# patch across builds. With a floating tag, Docker Hub may serve a
# slightly newer Rust between two consecutive builds, which would
# invalidate the proc-macro `.so` files in the BuildKit `target/` cache
# mount — manifesting as confusing errors like "cannot find attribute
# sqlx" because the cached macro `.so` was built by a different rustc.
# Bump this version intentionally (e.g. quarterly) and let the next
# build repopulate the cache from scratch.
FROM rust:1.95-slim-bookworm AS chef
WORKDIR /src

# Install native build deps required by openssl-sys, ring, blake3, etc.
# Cache /var/cache/apt + /var/lib/apt across builds — small win (~30s).
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
    pkg-config libssl-dev g++ cmake curl nasm

# Install cargo-chef inside the chef base. `--locked` pins to the
# Cargo.lock shipped with cargo-chef so this install is reproducible
# across machines and across days; only a cargo-chef major-version
# bump would change the result.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo install cargo-chef --locked --version ^0.1

# ── Stage 2: planner ──────────────────────────────────────────────────────
# Generates recipe.json — a deterministic manifest of every dependency
# the workspace needs. `prepare` reads only Cargo.toml / Cargo.lock / .cargo,
# so the recipe is stable across any source-code-only change.
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ── Stage 3: builder ──────────────────────────────────────────────────────
# Two RUN steps with explicit `--mount=type=cache`:
#   * /usr/local/cargo/registry — downloaded crate sources + index
#   * /src/target              — compiled artifacts
# Cache mounts are NOT part of the resulting image, so the binary is
# copied out to a stable path before the RUN ends.
FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json

# sqlx offline mode: compile-time query verification uses the committed
# .sqlx/ query cache (preserved by COPY . . in the second build step) —
# no live database required at build time.
ENV SQLX_OFFLINE=true
# Override the x86-64-v3 (AVX2) baseline from .cargo/config.toml: an empty
# RUSTFLAGS wins over config rustflags, so the image targets plain x86-64
# and runs on any x86_64 host, including pre-AVX2 CPUs.
ENV RUSTFLAGS=""

# Cook all workspace dependencies once. This is the slow step on a cold
# cache (≈10–15 min) and the fast no-op on a warm cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=agentum-target,target=/src/target,sharing=locked \
    cargo chef cook --release --recipe-path recipe.json

# Now copy real source and build the actual binary. Because target/ is a
# cache mount, the binary lives there only inside the RUN context and
# would not survive into the image — copy it out before the RUN ends.
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=agentum-target,target=/src/target,sharing=locked \
    cargo build --release --bin agentum && \
    cp target/release/agentum /usr/local/bin/agentum

# ── Stage 4: runtime ──────────────────────────────────────────────────────
# Same base/packages/paths/ports/entrypoint as Dockerfile.legacy, plus
# `apt-get upgrade -y` so fixable OS CVEs (e.g. perl) are patched at build
# time instead of relying on a base-image bump.
FROM debian:bookworm-slim AS runtime

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
    ca-certificates libssl3 curl

WORKDIR /app

COPY --from=builder /usr/local/bin/agentum /usr/local/bin/agentum
COPY --from=builder /src/migrations /app/migrations
COPY --from=builder /src/policies   /app/policies
# agentum.yaml is intentionally NOT copied here — all configuration is
# supplied via AGENTUM__* environment variables at runtime (see docker-compose.yml).
# This prevents secrets from being baked into the image layer.

RUN useradd -u 1000 -m agentum && \
    mkdir -p /app/data /app/certs && \
    chown -R agentum:agentum /app

USER agentum

EXPOSE 7070 7071 7072

ENV AGENTUM__POLICIES_DIR=/app/policies/cedar

ENTRYPOINT ["/usr/local/bin/agentum"]
CMD ["start"]
