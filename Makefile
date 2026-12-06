.PHONY: build test test-fast test-fast-all clippy fmt schema schema-check migrate dev clean docker docker-push up rebuild down logs ps

# ── Build ──────────────────────────────────────────────────────────────────────
build:
	cargo build --release --bin agentum

# ── Tests ─────────────────────────────────────────────────────────────────────
test:
	cargo test --workspace
	cargo test --test integration -p agentum-integration-tests

# --test-threads=2 caps shared-Postgres connection pressure across ~530
# DB-backed tests in agentum-api alone. Higher parallelism causes
# transient PoolTimedOut acquisition failures against the dev cluster's
# max_connections=100 budget. This flag trades ~1 min of wall time for
# deterministic green runs (was the source of the pre-existing tenant_*
# flakes called out in CLAUDE.md).
test-unit:
	cargo test --workspace --lib -- --test-threads=2

# ── Fast tests (cargo-nextest) ────────────────────────────────────────────────
# Process-per-test + parallel scheduling ACROSS all 35 test binaries (cargo test
# can only parallelise within one binary at a time) — commonly ~2-3x faster here.
# `.config/nextest.toml` pins the DB-heavy packages (agentum-api, integration)
# to a 4-thread group so they stay under the Postgres/Scylla/ClickHouse pool
# ceiling while the rest of the workspace runs at full parallelism — fast AND
# green (no global --test-threads=2 throttle needed). nextest does NOT run
# doctests, so we run those separately with `cargo test --doc`.
#   Requires: brew install cargo-nextest   (or: cargo install cargo-nextest --locked)
test-fast:
	cargo nextest run --workspace --lib
	cargo test --workspace --doc

# Units + integration via nextest (the `db-heavy` group covers both).
test-fast-all:
	cargo nextest run --workspace
	cargo test --workspace --doc

test-integration:
	cargo test --test integration -p agentum-integration-tests -- --nocapture --test-threads=2

# S1-BE-E2E-CI-GATE — identity-schema E2E test (S1-15).
#
# Runs the #[ignore]-gated identity_schema_e2e suite against the data tier
# brought up by `make data-up`. Requires Postgres + ClickHouse reachable
# on 127.0.0.1 and Node 20+ on PATH. The SDK harness binary at
# `crates/agentum-integration-tests/tests/sdk-harness/acme-copilot/`
# lazily builds its own node_modules on first run.
#
# Exposes a runnable target so a follow-up CI job (`identity-schema-e2e.yml`)
# has a single invocation point; operators can also run it locally
# end-to-end with:
#
#   make data-up && make test-e2e-identity && make data-down
#
# Each #[ignore] test auto-skips when env vars are missing, so this
# target is safe to invoke without datastores — it'll print "ignored,
# requires DATABASE_URL" and exit 0. To force a real run, set
# TEST_DATABASE_URL + CLICKHOUSE_URL.
test-e2e-identity:
	cargo test --test identity_schema_e2e -p agentum-integration-tests -- --ignored --nocapture --test-threads=1

# ── Lint / Format ─────────────────────────────────────────────────────────────
clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

# ── Policy schema (R23) ───────────────────────────────────────────────────────
# The Cedar schema and its console meta are generated from the fact model in
# crates/agentum-policy-model and checked in under that crate's schema/ dir.
# `schema` regenerates them; `schema-check` fails when they are stale.
schema:
	UPDATE_SCHEMA=1 cargo test -p agentum-policy-model schema_gate

schema-check:
	cargo test -p agentum-policy-model schema_gate

# ── Database ──────────────────────────────────────────────────────────────────
# WS-37 — Two-phase bootstrap to work around the mig 116 / mig 120 ordering
# defect (116 ALTERs alert_rules, which is first CREATEd at mig 120).
#
# Behavior:
#   * Fresh DB (no `alert_rules` yet): Phase 1 runs sqlx 0→115, Phase 2 runs
#     the shim (full mig-120 body), Phase 3 runs sqlx 116→tip.
#   * Existing DB (alert_rules already exists from a prior mig 120 apply):
#     Phase 1 + Phase 2 are SKIPPED (sqlx 0.8.6 errors when current > target,
#     so we cannot blindly call `--target-version 115` against an
#     already-migrated DB). Phase 3 is the only invocation — a normal
#     `sqlx migrate run` that applies any pending tail migrations.
#
# The detection probe runs against `pg_class` for `alert_rules` — its presence
# means mig 120 has already applied (so the WS-37 path is moot for this DB).
migrate:
	@DB_URL="$${DATABASE_URL:-postgres://agentum:agentum_secret@localhost:5432/agentum}" ; \
	if psql "$$DB_URL" -tAc "SELECT 1 FROM pg_class WHERE relname='alert_rules'" 2>/dev/null | grep -q 1 ; then \
	    echo "[ws37] alert_rules exists — skipping cold-bootstrap shim, running sqlx migrate normally" ; \
	    sqlx migrate run --database-url "$$DB_URL" ; \
	else \
	    echo "[ws37] alert_rules missing — running two-phase cold-bootstrap (sqlx→115, shim, sqlx→tip)" ; \
	    sqlx migrate run --target-version 115 --database-url "$$DB_URL" && \
	    psql "$$DB_URL" -v ON_ERROR_STOP=1 -f scripts/ws37_premigrate_alert_tables.sql && \
	    sqlx migrate run --database-url "$$DB_URL" ; \
	fi

migrate-dry:
	sqlx migrate info --database-url "${DATABASE_URL:-postgres://agentum:agentum_secret@localhost:5432/agentum}"

# ── Development server ────────────────────────────────────────────────────────
# Uses 'serve' (API only, port 7071). Production Docker image uses 'start'
# which additionally runs the gateway proxy (:7070) and MCP gateway (:7072).
dev:
	RUST_LOG=agentum=debug,tower_http=debug \
	cargo run --bin agentum -- serve

# ── Docker ────────────────────────────────────────────────────────────────────
docker:
	docker build -t agentum:dev .

docker-push: docker
ifndef DOCKER_REGISTRY
	$(error DOCKER_REGISTRY is not set. Example: make docker-push DOCKER_REGISTRY=ghcr.io/your-org)
endif
	docker tag agentum:dev $(DOCKER_REGISTRY)/agentum:latest
	docker push $(DOCKER_REGISTRY)/agentum:latest

docker-dev:
	docker compose up --build

docker-down:
	docker compose down

# ── Docker Compose ─────────────────────────────────────────────────────────────
up:
	docker compose up -d

# Data-tier only: postgres + clickhouse + redis + scylla. Skips agentum/frontend
# builds. Use this when running `make test-unit` (Rust tests run natively on the
# host and just need the DB tiers reachable on 127.0.0.1).
data-up:
	docker compose up -d postgres clickhouse redis scylla

# Full rebuild from scratch: wipe all volumes, stale credentials, and images,
# then rebuild and start. zitadel-setup will auto-bootstrap fresh credentials.
rebuild:
	docker compose down --volumes
	docker rmi agentum-frontend agentum-agentum 2>/dev/null || true
	mkdir -p frontend/data
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f

ps:
	docker compose ps

# ── Docker Build Cloud ─────────────────────────────────────────────────────────
# Builds all three images (agentum, frontend, pdp) on Docker Build Cloud with
# native multi-platform (linux/amd64 + linux/arm64). Cache is shared across
# team members through the cloud builder automatically.
#
# Pre-flight: docker buildx ls must show `cloud-5ku11-lupid` as available.
# To set it as the default for `docker compose build` as well:
#   docker buildx use cloud-5ku11-lupid
#
# Tag images via:    IMAGE_TAG=v1.2.3 make build-cloud
# Push after build:  make build-cloud-push
BUILDX_BUILDER ?= cloud-5ku11-lupid
IMAGE_TAG      ?= dev

build-cloud:
	docker buildx bake --builder $(BUILDX_BUILDER) --set "*.args.IMAGE_TAG=$(IMAGE_TAG)"

build-cloud-push:
	docker buildx bake --builder $(BUILDX_BUILDER) --push --set "*.args.IMAGE_TAG=$(IMAGE_TAG)"

# Single-target variants for iterative work:
build-cloud-agentum:
	docker buildx bake --builder $(BUILDX_BUILDER) agentum

build-cloud-frontend:
	docker buildx bake --builder $(BUILDX_BUILDER) frontend

build-cloud-pdp:
	docker buildx bake --builder $(BUILDX_BUILDER) pdp

.PHONY: up data-up rebuild down logs ps build-cloud build-cloud-push build-cloud-agentum build-cloud-frontend build-cloud-pdp

# ── Secrets generation helper ─────────────────────────────────────────────────
gen-secrets:
	@echo "AGENTUM_ENCRYPTION_KEY_HEX=$$(openssl rand -hex 32)"
	@echo "AGENTUM_CAPABILITY_SECRET_HEX=$$(openssl rand -hex 32)"
	@echo "AGENTUM_OPERATOR_SECRET_HEX=$$(openssl rand -hex 32)"

# ── Cleanup ───────────────────────────────────────────────────────────────────
clean:
	cargo clean
