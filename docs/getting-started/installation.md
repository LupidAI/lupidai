# Installation

This guide covers all installation methods for Agentum: Docker Compose (recommended), bare metal, and development setup.

---

## Prerequisites

### Required
| Dependency | Version | Purpose |
|---|---|---|
| Docker | ≥ 24.0 | Container runtime |
| Docker Compose | ≥ 2.20 | Stack orchestration |
| Git | Any | Clone repository |

### For Bare Metal / Development
| Dependency | Version | Purpose |
|---|---|---|
| Rust | ≥ 1.78 (stable) | Backend compilation |
| Node.js | ≥ 20 LTS | Frontend build |
| pnpm | ≥ 9 | Frontend package manager |
| PostgreSQL | ≥ 15 | Primary database (required) |
| Redis | ≥ 7 | L2 cache (optional) |
| ClickHouse | ≥ 23 | Audit sink (optional) |
| ScyllaDB | ≥ 5.2 | Hot-path store (optional) |

### For eBPF Enforcement (Optional)
| Dependency | Version | Purpose |
|---|---|---|
| bpf-linker | Latest | BPF ELF linker (`cargo install bpf-linker`) |
| Rust nightly | Latest | Required for `-Z build-std=core` |
| Linux kernel | ≥ 4.18 | cgroup v2 BPF hook support |

---

## Endpoint installation

The endpoint deployment story differs by OS. The full per-OS matrix lives in
[`docs/deployment/endpoint-matrix.md`](../deployment/endpoint-matrix.md).
Quick paths:

### Linux — dev/demo (5 minutes, root-only, no persistence)

```bash
# Build the local agent
cargo build -p agentum-gateway

# Start (requires Docker stack running for DB)
sudo bash scripts/intercept.sh start          # auto: eBPF if available, else iptables
sudo bash scripts/intercept.sh start ebpf     # force eBPF cgroup hooks
sudo bash scripts/intercept.sh start iptables # force iptables REDIRECT

# Watch live interception
tail -f /tmp/agentum-intercept.log

# Status + cleanup
sudo bash scripts/intercept.sh status
sudo bash scripts/intercept.sh stop           # zero traces
```

The script:
- Auto-detects the best enforcement tier (eBPF cgroup/connect4+6 > iptables `OUTPUT REDIRECT`)
- Blocks QUIC (UDP:443 DROP) in both tiers — prevents HTTP/3 bypass
- Installs the Agentum CA into the system trust store + exports
  `NODE_EXTRA_CA_CERTS` so Node-based agents (Claude Code, Cursor, Vercel-AI,
  axios, undici) accept the intercepted TLS
- Coexists with EDR/DLP (CrowdStrike, SentinelOne, Carbon Black, Zscaler,
  Netskope, Palo Alto, Microsoft Defender)
- Removes ALL rules + CA cert on stop

### Linux / macOS / Windows — production endpoint (persistent, survives reboot)

Install the Shield daemon. On Linux it auto-supervises `intercept.sh`; on
macOS/Windows it does enrollment + CA install + system-proxy + MCP
auto-config + Cedar PDP + heartbeat + audit shipping (no kernel-level MITM
yet — see ISS-039 / Phase 7.3).

```bash
# Build
cargo build --release -p agentum-shield -p agentum-gateway

# macOS / Linux: launchd plist or systemd unit
sudo ./crates/agentum-shield/service/install-shield.sh \
    --gateway https://agentum.your-corp.com:7071 \
    --api-key <operator-key>

# Windows: Windows Service
.\crates\agentum-shield\service\install-shield.ps1 `
    -Gateway https://agentum.your-corp.com:7071 `
    -ApiKey <operator-key>
```

CLI flags on `agentum-shield shield` for advanced control:

| Flag | Default | Purpose |
|------|---------|---------|
| `--no-intercept` | off | Disable supervisor; you run gateway separately (via own systemd unit, intercept.sh in another shell, etc.) |
| `--intercept-script <path>` | auto-detect | Override the intercept.sh path (also reads `AGENTUM__INTERCEPT_SCRIPT` env) |
| `--intercept-tier <tier>` | `auto` | `auto`, `ebpf`, or `iptables` — passed verbatim to intercept.sh |

See also: [LLM Tool Call Filter](../components/llm-filter.md), [Endpoint Matrix](../deployment/endpoint-matrix.md).

---

## Option 1: Docker Compose (Recommended)

The fastest way to run the full Agentum stack.

### Step 1 — Clone the Repository

```bash
git clone https://github.com/your-org/agentum.git
cd agentum
```

### Step 2 — Generate Secrets

```bash
make gen-secrets
```

This generates three 32-byte cryptographic keys and prints them as hex. Copy the output.

Alternatively, generate manually:
```bash
# Generate a single 32-byte key as 64 hex chars
openssl rand -hex 32
```

### Step 3 — Configure Environment

```bash
cp .env.example .env
```

Edit `.env` and fill in the three required secrets:
```env
AGENTUM_ENCRYPTION_KEY_HEX=<64 hex chars>    # Agent private key encryption
AGENTUM_CAPABILITY_SECRET_HEX=<64 hex chars> # Capability token signing
AGENTUM_OPERATOR_SECRET_HEX=<64 hex chars>   # Dashboard API auth (HMAC)
```

> **Important:** All three secrets must be exactly 64 hex characters (32 bytes). The same `AGENTUM_OPERATOR_SECRET_HEX` must be set in both the backend `.env` and `frontend/.env.local`.

### Step 4 — Configure Frontend

```bash
cp frontend/.env.local.example frontend/.env.local
```

Edit `frontend/.env.local`:
```env
NEXT_PUBLIC_API_BASE=http://agentum:7071
AGENTUM_OPERATOR_SECRET=<same 64 hex as backend>
NEXTAUTH_SECRET=<any string ≥ 32 chars>
NEXTAUTH_URL=http://localhost:3000
ZITADEL_ISSUER=http://zitadel:8080
```

### Step 5 — Build and Start

```bash
make rebuild
```

This runs:
1. `docker compose down --volumes` — clear any previous state
2. `docker compose up --build -d` — build all images and start all services

First build takes ~5–8 minutes (Rust compilation). Subsequent builds are faster due to Docker layer caching.

### Step 6 — Verify

```bash
# Check all services are healthy
docker compose ps

# Expected output:
# NAME          STATUS       PORTS
# postgres      healthy      5432/tcp
# redis         healthy      6379/tcp
# clickhouse    healthy      8123/tcp
# scylla        healthy      9042/tcp
# zitadel       healthy      8080/tcp
# agentum       healthy      7070/tcp, 7071/tcp, 7072/tcp
# frontend      healthy      3000/tcp
```

Open **http://localhost:3000** and log in with the default operator credentials (set in your `.env`).

---

## Option 2: Bare Metal

For production deployments without Docker.

### Step 1 — Install Rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup default stable
rustup update
```

### Step 2 — Install Node.js + pnpm

```bash
# Using nvm (recommended)
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.0/install.sh | bash
nvm install 20
nvm use 20

# Install pnpm
npm install -g pnpm@9
```

### Step 3 — Database Setup

#### PostgreSQL

```bash
# Ubuntu/Debian
sudo apt-get install postgresql-15

# Create database and user
sudo -u postgres psql <<EOF
CREATE USER agentum WITH PASSWORD 'your_password';
CREATE DATABASE agentum OWNER agentum;
GRANT ALL PRIVILEGES ON DATABASE agentum TO agentum;
EOF
```

#### Redis (optional)

```bash
sudo apt-get install redis-server
sudo systemctl enable redis-server
```

### Step 4 — Build the Backend

```bash
# Install sqlx-cli for migrations
cargo install sqlx-cli --no-default-features --features postgres

# Run database migrations
export DATABASE_URL=postgres://agentum:your_password@localhost/agentum
cargo sqlx migrate run --source migrations/

# Build in release mode
cargo build --release --bin agentum
# Binary: target/release/agentum
```

### Step 5 — Configure the Backend

```bash
cp agentum.example.yaml agentum.yaml
```

Edit `agentum.yaml`:
```yaml
database_url: "postgres://agentum:your_password@localhost:5432/agentum"
redis_url: "redis://localhost:6379"             # optional
clickhouse_url: "http://localhost:8123"         # optional
scylla_nodes: ["127.0.0.1:9042"]               # optional

# Ports
api_port: 7071
gateway_port: 7070
mcp_port: 7072

# Secrets (from environment variables or inline)
encryption_key_hex: "${AGENTUM_ENCRYPTION_KEY_HEX}"
capability_secret_hex: "${AGENTUM_CAPABILITY_SECRET_HEX}"
operator_secret_hex: "${AGENTUM_OPERATOR_SECRET_HEX}"
```

### Step 6 — Start the Backend

```bash
AGENTUM_ENCRYPTION_KEY_HEX=<key> \
AGENTUM_CAPABILITY_SECRET_HEX=<key> \
AGENTUM_OPERATOR_SECRET_HEX=<key> \
./target/release/agentum start
```

### Step 7 — Build and Start the Frontend

```bash
cd frontend

# Install dependencies
pnpm install

# Build for production
pnpm build

# Start the production server
pnpm start
# → http://localhost:3000
```

---

## Option 3: Development Mode

For contributing to Agentum or making local changes.

### Step 1 — Start Infrastructure Only

```bash
# Start only databases, not the app
docker compose up -d postgres redis clickhouse scylla zitadel
```

### Step 2 — Run Backend in Dev Mode

```bash
# Backend (auto-reloads with cargo-watch)
cargo install cargo-watch
cargo watch -x "run --bin agentum -- start"
```

Or without auto-reload:
```bash
make dev
```

### Step 3 — Run Frontend in Dev Mode

```bash
cd frontend
pnpm dev
# → http://localhost:3000 with hot reload
```

---

## Running Migrations

Migrations run automatically on startup in Docker. For bare metal:

```bash
# Run all pending migrations
cargo sqlx migrate run --source migrations/ --database-url $DATABASE_URL

# Check migration status
cargo sqlx migrate info --source migrations/ --database-url $DATABASE_URL

# Revert last migration (development only)
cargo sqlx migrate revert --source migrations/ --database-url $DATABASE_URL
```

---

## Verifying Installation

### Check API Health

```bash
curl http://localhost:7071/api/v1/health
# {"status":"ok","version":"0.1.0","uptime_secs":42}
```

### Check Gateway

```bash
curl http://localhost:7071/api/v1/health
# Returns 200 OK if gateway is running
```

### Check Prometheus Metrics

```bash
curl http://localhost:7071/metrics
# Returns Prometheus text format with request counters, latency histograms
```

### Check Swagger UI

Open **http://localhost:7071/swagger-ui** for the interactive API documentation.

---

## Ports Reference

| Port | Service | Protocol |
|---|---|---|
| 3000 | Next.js Dashboard | HTTP |
| 7070 | HTTPS Gateway (MITM) | HTTPS |
| 7071 | REST API | HTTP |
| 7072 | MCP Gateway | HTTP/JSON-RPC |
| 7080 | Local PDP Sidecar | HTTP |
| 5432 | PostgreSQL | TCP |
| 6379 | Redis | TCP |
| 8123 | ClickHouse HTTP | HTTP |
| 9042 | ScyllaDB CQL | TCP |
| 8080 | Zitadel (OIDC) | HTTP |

---

## Makefile Targets

```bash
make rebuild      # Full rebuild: down + rm volumes + up --build
make dev          # Run backend in development mode
make test         # Run full test suite (Rust + frontend)
make migrate      # Run SQLx migrations
make gen-secrets  # Generate new random secrets
make clippy       # Rust linting
make fmt          # Rust + frontend formatting
make bench        # Run gateway performance benchmarks
```

---

## Troubleshooting

### `make rebuild` fails on first run

Check that Docker has enough memory (≥ 8 GB recommended for full stack including Rust compilation).

```bash
# Increase Docker Desktop memory limit to 8 GB in settings
docker stats  # Monitor memory usage
```

### Frontend can't reach backend

In `frontend/.env.local`, use the Docker service name (`agentum`) instead of `localhost` when running inside Docker:

```env
# Inside Docker Compose:
NEXT_PUBLIC_API_BASE=http://agentum:7071

# Local dev (frontend running on host, backend in Docker):
NEXT_PUBLIC_API_BASE=http://localhost:7071
```


### Zitadel setup fails

The `zitadel-setup` service runs once after Zitadel starts. If it fails:

```bash
docker compose logs zitadel-setup
# Check for connection errors; Zitadel may need more time to start

docker compose restart zitadel-setup
```

### Database migration errors

```bash
# Check current migration state
docker compose exec agentum cargo sqlx migrate info

# If checksum mismatch (you edited a migration file):
# Never edit existing migration files — create a new one instead
```

### Rust build fails: `linker cc not found`

```bash
# Ubuntu/Debian
sudo apt-get install build-essential pkg-config libssl-dev

# macOS
xcode-select --install
```
