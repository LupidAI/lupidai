# Contributing to Agentum

Thank you for your interest in contributing to Agentum. This document covers everything you need to know to go from idea to merged pull request.

---

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Ways to Contribute](#ways-to-contribute)
- [Development Setup](#development-setup)
- [Project Structure](#project-structure)
- [Making Changes](#making-changes)
- [Commit Messages](#commit-messages)
- [Pull Request Process](#pull-request-process)
- [Code Standards](#code-standards)
- [Testing Requirements](#testing-requirements)
- [Database Migrations](#database-migrations)
- [Documentation](#documentation)

---

## Code of Conduct

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md). Please read it before contributing.

---

## Ways to Contribute

- **Bug reports** — Open an issue using the bug report template
- **Feature requests** — Open an issue using the feature request template
- **Code contributions** — Fix bugs, implement features, improve performance
- **Documentation** — Improve or extend the `docs/` folder
- **Security** — See [SECURITY.md](SECURITY.md) for responsible disclosure

---

## Development Setup

### Prerequisites

| Tool | Version | Install |
|---|---|---|
| Rust | latest stable | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| Node.js | 20+ | [nodejs.org](https://nodejs.org) |
| Docker | 24+ | [docker.com](https://docker.com) |
| sqlx-cli | latest | `cargo install sqlx-cli --no-default-features --features postgres` |

### First-Time Setup

```bash
# 1. Fork and clone the repo
git clone https://github.com/<your-username>/agentum.git
cd agentum

# 2. Copy and configure environment
cp .env.example .env
# Edit .env — set AGENTUM_ENCRYPTION_KEY_HEX, AGENTUM_CAPABILITY_SECRET_HEX,
# AGENTUM_OPERATOR_SECRET_HEX (generate with: make gen-secrets)

# 3. Start infrastructure (PostgreSQL, Redis)
docker compose up -d postgres redis

# 4. Run database migrations
make migrate

# 5. Build and run the backend
cargo run --bin agentum

# 6. Install and run the frontend
cd frontend
cp .env.local.example .env.local
npm install
npm run dev
```

The API is at `http://localhost:7071`, gateway at `http://localhost:7070`, dashboard at `http://localhost:3000`.

---

## Project Structure

```
agentum/
├── crates/
│   ├── agentum/          # Main binary — Axum API + gateway wiring
│   ├── agentum-authn/    # JWT authentication middleware
│   ├── agentum-authz/    # Cedar authorization engine + HITL
│   ├── agentum-audit/    # FlightRecorder async audit writer
│   ├── agentum-gateway/  # HTTPS MITM proxy
│   ├── agentum-vault/    # Credential vault + lease tracker
│   ├── agentum-pdp/      # Local PDP sidecar (standalone binary)
│   └── agentum-sdk/      # Rust SDK (Tower middleware, SessionGuard)
├── frontend/             # Next.js 16 dashboard
├── migrations/           # sqlx migration files (numbered, sequential)
├── docs/                 # Project documentation
├── sdk/                  # Python + TypeScript SDKs
└── policies/cedar/       # Per-agent Cedar policy files
```

---

## Making Changes

### Branch Naming

```
feat/short-description       # New features
fix/issue-number-description # Bug fixes
docs/what-you-changed        # Documentation only
refactor/what-you-refactored # Refactoring without behavior change
perf/what-you-optimized      # Performance improvements
test/what-you-tested         # Tests only
```

### Workflow

```bash
# Create a branch from main
git checkout main && git pull origin main
git checkout -b feat/your-feature-name

# Make your changes, then run checks
make fmt        # Format Rust (cargo fmt --all)
make clippy     # Lint Rust, warnings are errors
(cd frontend && npm run lint)   # Lint the dashboard
make test       # Full test suite
make build      # Ensure it compiles

# Commit
git add <specific files>
git commit -m "feat(component): short description"

# Push and open PR
git push origin feat/your-feature-name
```

---

## Commit Messages

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short description>

[optional body]

[optional footer]
```

**Types:** `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `chore`, `ci`

**Scopes:** `gateway`, `authz`, `authn`, `audit`, `vault`, `pdp`, `sdk`, `frontend`, `api`, `db`, `deps`

**Examples:**

```
feat(authz): add batch Cedar evaluation endpoint
fix(gateway): correctly handle CONNECT tunnel for non-443 ports
perf(pdp): replace O(N) cache eviction with LRU eviction
docs(vault): document custom backend trait
test(authn): add JWT revocation integration tests
```

- Keep the subject line under 72 characters
- Use the imperative mood ("add" not "added")
- Reference issues in the footer: `Closes #123`

---

## Pull Request Process

1. **Open a draft PR early** — get feedback before finishing
2. **Fill out the PR template** — all sections are required
3. **Ensure CI passes** — all checks must be green before review
4. **Request a review** — tag a maintainer when ready
5. **Address feedback** — push new commits (do not force-push during review)
6. **Squash on merge** — maintainers will squash to keep history clean

### PR Requirements Checklist

- [ ] All existing tests pass (`make test`)
- [ ] New tests added for new behavior
- [ ] No `unwrap()` on error paths that can realistically fail
- [ ] No `println!` or `dbg!` left in production code (use `tracing::*`)
- [ ] Database migrations are additive (no destructive schema changes without discussion)
- [ ] Documentation updated if behavior changed
- [ ] `CHANGELOG.md` entry added under `[Unreleased]`

---

## Code Standards

### Rust

- **Edition:** 2021
- **Toolchain:** latest stable Rust (there is no pinned MSRV)
- **Formatter:** `rustfmt` (run `cargo fmt --all`)
- **Linter:** `clippy` with `cargo clippy --all-targets -- -D warnings`
- **Error handling:** Use `anyhow::Result` in binaries, `thiserror` for library error types
- **Async:** Tokio only; no `std::thread::sleep` on async paths
- **Logging:** `tracing` macros only (`tracing::info!`, `tracing::warn!`, etc.)
- **No unsafe:** Do not introduce `unsafe` blocks without maintainer discussion

### TypeScript / Next.js

- **Formatter:** Prettier (run `npm run format`)
- **Linter:** ESLint (run `npm run lint`)
- **Types:** Strict mode enabled — no `any` without justification
- **Components:** Server Components by default; use `"use client"` only when necessary
- **Data fetching:** TanStack Query for all client-side data fetching
- **Styling:** Tailwind CSS only — no inline styles, no CSS modules

### Licensing

Lupid is source-available, not open source. Everything in this repository is
licensed under the Lupid Personal and Internal Use License 1.0.0, except the
client SDKs in `sdk/` and the wire-protocol crate in
`crates/agentum-shield-tunnel-protocol/`, which are licensed under the Apache
License 2.0. The authoritative grant is the `LICENSE` file at the repository
root (and the `LICENSE` file in each Apache-2.0 directory), together with the
attribution notices in `NOTICE`.

In short: you may use and modify Lupid for personal use and for your company's
internal business operations. You may not sell it, redistribute it, or offer it
to others as a hosted or managed service.

- **Per-file headers are optional, not required.** This repository does not use
  per-file license headers, and no CI check enforces one; the root `LICENSE`
  covers the whole tree. You may add an SPDX header to a file you create
  (`// SPDX-License-Identifier: LicenseRef-Lupid-Personal-Internal-Use-1.0.0`, or
  `Apache-2.0` under `sdk/` and the wire-protocol crate) if you like, but
  please do not open a PR that backfills headers across the tree, and do not
  treat a missing header as a defect to fix in passing.
- **Do not remove, rename, or edit `LICENSE` or `NOTICE`,** and do not strip
  attribution notices from third-party code you vendor or adapt. If you add a
  dependency or adapt third-party code, add the required attribution to
  `NOTICE` in the same PR.
- **Contributions you choose to submit are licensed under Apache-2.0.** Any
  contribution you intentionally submit for inclusion in this work is licensed
  under the Apache License 2.0, with no additional conditions, unless you say
  otherwise in writing. That lets the maintainers ship it as part of Lupid
  under the project's license. There is no CLA.
- **Forks are for pull requests.** Forking this repository on GitHub to prepare
  a pull request is fine. Publishing or distributing a fork anywhere else is
  not. You may keep private changes for your own personal or internal use, and
  you are not obliged to contribute them back, though we hope you will.

### SQL / Migrations

- All queries use `sqlx::query!` or `sqlx::query_as!` macros (compile-time checked)
- Every query must include `WHERE tenant_id = $N`
- New tables must have `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE`
- New indexes must follow the composite pattern: `(tenant_id, <filter_column>)`

---

## Testing Requirements

| Layer | Tool | Command | Minimum |
|---|---|---|---|
| Rust unit tests | `cargo test` | `make test-unit` | All pass |
| Rust integration tests | `cargo test` | `make test-integration` | All pass |
| Frontend unit tests | Vitest | `npm test` | All pass |
| E2E tests | Playwright | `npx playwright test` in `frontend/` (needs a running stack) | All pass |
| Gateway benchmarks | `criterion` | `cargo bench -p agentum-gateway` | No regression |

New features must include tests. Bug fixes must include a regression test.

---

## Database Migrations

Migrations live in `migrations/` and are applied sequentially by `sqlx`.

```bash
# Create a new migration
sqlx migrate add <description>
# This creates: migrations/<timestamp>_<description>.sql

# Apply pending migrations
make migrate

# Revert the last migration (only in dev — never in production)
sqlx migrate revert
```

**Rules:**
- Migrations must be **additive** — do not drop columns or tables in a migration (add a deprecation issue instead)
- Always add `NOT NULL DEFAULT` for new columns on existing tables, or make them nullable
- Never modify a migration that has been merged to `main`
- Test your migration on a clean database: `make db-reset && make migrate`

---

## Documentation

- All public API changes must be reflected in `docs/api/`
- New components must have a corresponding `docs/components/` page
- New environment variables must be added to `docs/deployment/environment-variables.md`
- Add a `CHANGELOG.md` entry under `[Unreleased]` for every user-visible change

Documentation PRs are welcome and highly valued — they don't require code changes.

---

## Getting Help

- **GitHub Discussions** — for questions, ideas, and design discussions
- **GitHub Issues** — for confirmed bugs and feature requests
- **SUPPORT.md** — for more support options

We appreciate every contribution, no matter how small.
