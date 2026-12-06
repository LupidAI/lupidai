# Agentum Playwright Test Suite

Full end-to-end test coverage for the Agentum API server and Dashboard.

## Test Structure

```
playwright/
├── playwright.config.ts         # Playwright configuration
├── package.json                 # Dependencies
└── tests/
    ├── helpers.ts               # Shared fixtures: registerAgent(), startSession()
    ├── api/
    │   ├── 01-health.spec.ts    # /health, /health/live, /health/ready, /metrics
    │   ├── 02-agents.spec.ts    # CRUD + lifecycle state machine
    │   ├── 03-sessions.spec.ts  # Session start/end/replay, JWT TTL validation
    │   ├── 04-tokens-capabilities.spec.ts  # Capability tokens + delegation
    │   ├── 05-policies.spec.ts  # Cedar policy simulate, load, reload, per-agent
    │   ├── 06-audit.spec.ts     # Audit log query, per-agent, prune
    │   ├── 07-alerts.spec.ts    # Alert create, list, ack, DLQ
    │   ├── 08-hitl.spec.ts      # Human-in-the-loop approval requests
    │   ├── 09-shadow-orphans.spec.ts  # Shadow detection + orphan management
    │   ├── 10-compliance.spec.ts      # SOC2, PCI-DSS, HIPAA reports
    │   ├── 11-openapi.spec.ts         # Swagger UI + OpenAPI JSON spec
    │   └── 12-full-flow.spec.ts       # Complete E2E happy path
    ├── ui/
    │   └── dashboard.spec.ts    # Dashboard pages, HTMX polling, UI interactions
    └── security/
        ├── auth-security.spec.ts    # Auth bypass, injection, XSS, token security
        └── performance.spec.ts      # Latency benchmarks vs spec requirements
```

## Prerequisites

1. **Start the Agentum server:**
   ```bash
   cd /path/to/agentum
   cargo run --bin agentum -- serve --port 7071
   ```
   Wait for: `Listening on 0.0.0.0:7071`

2. **Install Node.js 18+**

## Installation

```bash
cd playwright/
npm install
npx playwright install chromium  # for UI tests only
```

## Running Tests

```bash
# All tests
npm test

# API tests only (no browser)
npm run test:api

# Dashboard UI tests (requires Chrome)
npm run test:ui

# Security + performance tests
npm run test:security

# Watch mode with HTML report
npx playwright test --reporter=html

# Run with custom server URL
BASE_URL=http://localhost:8080 npm test
```

## Test Coverage

| Category | Tests | Coverage |
|----------|-------|---------|
| Health endpoints | 4 | /health, /health/live, /health/ready, /metrics |
| Agent management | 14 | Registration, CRUD, all 5 lifecycle states |
| Session management | 9 | Start, get, delete, replay, JWT validation |
| Tokens & delegation | 10 | Issue, elevate, verify, delegation chain depth |
| Policy management | 7 | Simulate, load, reload, per-agent CRUD |
| Audit log | 8 | Query, filter, per-agent, prune |
| Alerts | 8 | Create, list, filter, ack, DLQ |
| HITL approvals | 4 | List, get, decide (error cases) |
| Shadow & orphans | 7 | Record, promote, orphan detection |
| Compliance reports | 8 | SOC2, PCI-DSS, HIPAA structure + controls |
| OpenAPI/Swagger | 3 | Spec valid, required paths, Swagger UI |
| Full E2E flow | 2 | Complete lifecycle, all three compliance frameworks |
| Security | 15 | Auth bypass, injection, XSS, token tampering |
| Performance | 10 | Latency vs spec (<1ms Cedar, <3s kill switch) |
| Dashboard UI | 15 | All pages load, HTMX polling, form interactions |
| **Total** | **124** | |

## Key Spec Requirements Validated

| Requirement | Test Location | Target |
|-------------|--------------|--------|
| Cedar policy eval | performance.spec.ts | <1ms (50ms round-trip) |
| JWT verify | auth-security.spec.ts | Tampered tokens rejected |
| Kill switch | performance.spec.ts | <3 seconds |
| Trust-level TTL | sessions.spec.ts | high=15m, medium=30m, low=60m |
| Delegation depth | tokens-capabilities.spec.ts | Max depth 3 enforced |
| Session replay | sessions.spec.ts | Returns audit events |
| Compliance SOC2 | compliance.spec.ts | CC6.1, CC7.2 controls present |
| Revocation blocklist | auth-security.spec.ts | O(1) HashSet check |
| Versioned API parity | auth-security.spec.ts | /api/v1 == bare path |

## Debugging Failures

```bash
# Run with browser visible
npx playwright test --headed

# Open last HTML report
npx playwright show-report

# Capture traces for debugging
npx playwright test --trace on
npx playwright show-trace trace.zip

# Run single test file
npx playwright test tests/api/02-agents.spec.ts

# Run with verbose output
npx playwright test --reporter=list tests/api/02-agents.spec.ts
```
