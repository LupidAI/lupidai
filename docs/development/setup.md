# Development Setup

Set up a local development environment for contributing to Agentum.

---

## Prerequisites

| Tool | Version | Install |
|---|---|---|
| Rust | ≥ 1.78 stable | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| Node.js | ≥ 20 LTS | `nvm install 20` |
| pnpm | ≥ 9 | `npm install -g pnpm@9` |
| Docker | ≥ 24 | Docker Desktop or Docker Engine |
| Docker Compose | ≥ 2.20 | Included with Docker Desktop |
| sqlx-cli | Latest | `cargo install sqlx-cli --no-default-features --features postgres` |

---

## Local Setup Steps

### 1. Clone and Configure

```bash
git clone https://github.com/your-org/agentum.git
cd agentum

# Generate secrets
make gen-secrets  # Copy the three output values

# Configure backend
cp .env.example .env
# Edit .env: paste the three generated keys

# Configure frontend
cp frontend/.env.local.example frontend/.env.local
# Edit frontend/.env.local: paste AGENTUM_OPERATOR_SECRET (same hex as backend)
# Set NEXT_PUBLIC_API_BASE=http://localhost:7071 (not the Docker service name)
```

### 2. Start Infrastructure

Start only databases (not the app) in Docker:

```bash
docker compose up -d postgres redis clickhouse scylla zitadel
```

Wait for all to be healthy:
```bash
docker compose ps
```

### 3. Run Migrations

```bash
export DATABASE_URL="postgres://agentum:secret@localhost:5432/agentum"
cargo sqlx migrate run --source migrations/
```

### 4. Start Backend

```bash
make dev
# Equivalent to: cargo run --bin agentum -- start
# Starts API on :7071, Gateway on :7070, MCP on :7072
```

Or with cargo-watch for hot reload:
```bash
cargo install cargo-watch
cargo watch -x "run --bin agentum -- start"
```

### 5. Start Frontend

```bash
cd frontend
pnpm install
pnpm dev
# → http://localhost:3000 with hot reload
```

---

## Useful Development Commands

```bash
# Backend
make dev         # Run backend (debug mode)
make test        # Run all tests
make clippy      # Lint (Rust)
make fmt         # Format (Rust)
make migrate     # Run new migrations

# Frontend (from frontend/)
pnpm dev         # Dev server with hot reload
pnpm build       # Production build (check for errors)
pnpm lint        # ESLint
pnpm type-check  # TypeScript type checking

# Docker
docker compose up -d postgres redis   # Start only databases
docker compose logs -f agentum        # Stream backend logs
docker compose exec postgres psql -U agentum agentum  # PostgreSQL REPL
```

---

## IDE Setup

### VS Code

Install extensions:
- `rust-analyzer` — Rust language server
- `Even Better TOML` — Cargo.toml support
- `Tailwind CSS IntelliSense` — Tailwind CSS class completion
- `ESLint` — JavaScript/TypeScript linting
- `Prettier` — Code formatting

Add to `.vscode/settings.json`:
```json
{
  "rust-analyzer.cargo.features": "all",
  "editor.formatOnSave": true,
  "[rust]": {
    "editor.defaultFormatter": "rust-lang.rust-analyzer"
  }
}
```

### RustRover / CLion

Open the root `Cargo.toml` as the project root. RustRover automatically detects the workspace.

---

## Adding a New Migration

```bash
# Create a new migration file
sqlx migrate add --source migrations/ <description>
# e.g.: sqlx migrate add --source migrations/ add_agent_team_field

# This creates: migrations/029_add_agent_team_field.sql
# Edit the file, then run:
cargo sqlx migrate run --source migrations/ --database-url $DATABASE_URL
```

**Rules:**
1. **Never edit** an existing migration file — create a new one
2. Migration files must be idempotent where possible
3. Add a reverse migration as a comment at the bottom
4. Test both up and down paths before committing

---

## Project Layout for Developers

### Adding a New API Endpoint

1. **Add route handler** in `crates/agentum-api/src/routes/<module>.rs`
2. **Register route** in `crates/agentum-api/src/lib.rs` router
3. **Add request/response types** to handler file (or to `agentum-core/src/models/`)
4. **Add frontend API call** to `frontend/lib/api.ts`
5. **Add TypeScript types** to `frontend/lib/types.ts`
6. **Write tests** in `playwright/` and/or Rust `#[cfg(test)]` blocks

### Adding a New Dashboard Page

1. **Create page file:** `frontend/app/(dashboard)/<name>/page.tsx`
2. **Add to sidebar:** `frontend/components/sidebar.tsx`
3. **Write API calls** using TanStack Query pattern
4. **Add E2E test:** `frontend/tests/e2e/<name>.spec.ts`

### Adding a New Cedar Action Type

1. **Document** the new action string (e.g., `"s3.put"`)
2. **Update gateway enforcer** to map HTTP methods/paths to the new action
3. **Update the SDK** to expose the new action string as a constant
4. **Update documentation** in `docs/api/policies.md`

---

## Seeding Demo Data

```bash
python3 scripts/seed_demo_data.py
```

Creates:
- 10 demo agents (various statuses and trust levels)
- Sample Cedar policies
- 100 audit events spanning the last 7 days
- 5 alerts (various severities)
- 3 pending HITL requests
- Sample vault credentials and leases

---

## Environment Variables for Development

```env
# .env (development overrides)
RUST_LOG=agentum=debug,tower_http=debug,sqlx=warn
RUST_LOG_FORMAT=pretty  # Human-readable logs
AGENTUM_CORS_ORIGIN=http://localhost:3000
AGENTUM_RATE_LIMIT_RPM=10000  # Disable rate limiting for dev
```
