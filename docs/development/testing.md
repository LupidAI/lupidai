# Testing

Agentum has comprehensive test coverage across multiple test suites.

---

## Test Suites Overview

| Suite | Count | Location | Command |
|---|---|---|---|
| Rust unit tests | ~200+ | `crates/*/src/*.rs` (inline) | `cargo test` |
| Rust integration tests | ~50 | `crates/agentum-integration-tests/` | `cargo test -p agentum-integration-tests` |
| PDP sidecar tests | 43 | `crates/agentum-pdp/tests/integration.rs` | `cargo test -p agentum-pdp` |
| Gateway benchmarks | 6 | `crates/agentum-gateway/benches/` | `cargo bench -p agentum-gateway` |
| Frontend E2E (Playwright) | 181 | `frontend/tests/e2e/` | `cd frontend && npx playwright test` |
| API E2E (Playwright) | 92 | `playwright/` | `npx playwright test` |

**Target:** 180/181 frontend E2E tests passing (1 skipped by design — requires specific external service).

---

## Running Rust Tests

```bash
# All unit tests (excludes integration tests that need a database)
cargo test --workspace --exclude agentum-integration-tests --exclude agentum-cli

# Specific crate
cargo test -p agentum-authz
cargo test -p agentum-pdp

# With output (don't capture stdout)
cargo test -- --nocapture

# Run a specific test by name
cargo test test_cedar_permit_all

# Integration tests (requires PostgreSQL)
export DATABASE_URL="postgres://agentum:secret@localhost:5432/agentum"
cargo test -p agentum-integration-tests
```

---

## Running Frontend E2E Tests (Playwright)

```bash
cd frontend

# Install Playwright browsers (first time only)
npx playwright install --with-deps chromium

# Run all tests (requires running backend + frontend)
npx playwright test

# Run specific project
npx playwright test --project=admin       # Admin role tests
npx playwright test --project=unauthenticated  # Login page tests
npx playwright test --project=setup       # Auth setup

# Run specific test file
npx playwright test tests/e2e/vault.spec.ts

# Run with UI (headed mode for debugging)
npx playwright test --ui

# View last test report
npx playwright show-report
```

**Test projects:**
- `setup` — Creates authenticated sessions
- `admin` — Tests with admin role (most tests)
- `unauthenticated` — Tests that don't require login

---

## Running API E2E Tests

```bash
# From repository root (requires running backend)
npx playwright test --config playwright/playwright.config.ts

# Specific test file
npx playwright test playwright/agents.spec.ts

# View report
npx playwright show-report playwright/test-results/
```

The API tests:
- Use `makeAdminOperatorHeader()` to auto-compute HMAC headers
- Test actual HTTP requests against the running Rust API
- Cover all 58 endpoints

---

## Writing Tests

### Rust Unit Tests (Inline)

```rust
// In the same file as the code
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cedar_permit_all_allows() {
        let engine = LocalEngine::new();
        engine.load("permit(principal, action, resource);").unwrap();

        let result = engine.authorize("agent-uuid", "http.get", "api.example.com");
        assert_eq!(result.decision, "allow");
    }

    #[tokio::test]
    async fn test_async_operation() {
        // Use tokio::test for async tests
    }
}
```

### Rust Integration Tests

```rust
// crates/agentum-integration-tests/src/lib.rs
#[sqlx::test(migrations = "../../migrations")]
async fn test_agent_registration(pool: PgPool) -> sqlx::Result<()> {
    // sqlx::test provides a clean DB with migrations run
    let agent = create_agent(&pool, "test-agent", "dev@example.com").await?;
    assert_eq!(agent.status, "active");
    Ok(())
}
```

### Frontend Playwright Tests

```typescript
// frontend/tests/e2e/vault.spec.ts
import { test, expect } from '@playwright/test';

test.describe('Vault', () => {
  test('should store and list credentials', async ({ page }) => {
    await page.goto('/vault');

    // Open store dialog
    await page.getByRole('button', { name: 'Store Credential' }).click();

    // Fill form
    await page.getByLabel('Service Name').fill('openai');
    await page.getByLabel('Value').fill('sk-test-key');
    await page.getByRole('button', { name: 'Store' }).click();

    // Verify success
    await expect(page.getByText('openai')).toBeVisible();
  });
});
```

### API Playwright Tests

```typescript
// playwright/agents.spec.ts
import { test, expect } from '@playwright/test';
import { makeAdminOperatorHeader } from './helpers';

test('should register and list agents', async ({ request }) => {
  const header = makeAdminOperatorHeader();

  // Register
  const create = await request.post('http://localhost:7071/api/v1/agents', {
    headers: { 'X-Agentum-Operator': header },
    data: { name: 'test-agent', owner_email: 'dev@example.com' },
  });
  expect(create.ok()).toBe(true);
  const agent = await create.json();

  // List
  const list = await request.get('http://localhost:7071/api/v1/agents', {
    headers: { 'X-Agentum-Operator': header },
  });
  expect(list.ok()).toBe(true);
  const body = await list.json();
  expect(body.items.some((a: any) => a.agent_id === agent.agent_id)).toBe(true);
});
```

---

## Gateway Benchmarks

```bash
# Run Criterion benchmarks (generates HTML report)
cargo bench --features bench-internals -p agentum-gateway

# Open report
open target/criterion/report/index.html

# Run stress test (50M iterations, 32 workers)
cargo run --bin stress -p agentum-gateway --release -- \
    --workers 32 \
    --iterations 50000000
```

**Benchmark suite (`benches/`):**
- `simd_header_end_search` — SIMD vs naive header search
- `http_parsing` — Single-pass HTTP parser throughput
- `buffer_pool_acquire` — Lock-free buffer pool performance
- `upstream_pool_acquire` — Connection pool lookup
- `cedar_evaluation` — Cedar policy evaluation latency
- `jwt_verification` — JWT verify + bloom filter check

---

## CI Pipeline

GitHub Actions runs on every PR (`.github/workflows/ci.yml`):

```yaml
jobs:
  rust:
    - cargo fmt --check
    - cargo clippy -- -D warnings
    - cargo test --workspace

  frontend:
    - pnpm lint
    - pnpm type-check
    - pnpm build

  # E2E tests run on main branch only (require full stack)
  e2e:
    - docker compose up -d
    - cargo sqlx migrate run
    - npx playwright test
```

---

## Test Coverage Targets

| Component | Target Coverage | Current |
|---|---|---|
| Cedar evaluation engine | >95% | ~95% |
| JWT authentication | >90% | ~90% |
| API route handlers | >85% | ~88% |
| Frontend pages | >90% (E2E) | ~97% |
| PDP sidecar | >90% | ~92% |
