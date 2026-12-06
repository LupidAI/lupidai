# Contributing

Guidelines for contributing to Agentum.

---

## Code Conventions

### Rust

- **Formatting:** `cargo fmt` (enforced in CI)
- **Linting:** `cargo clippy -- -D warnings` (all warnings are errors in CI)
- **Error handling:** Use `anyhow::Result<T>` in application code; `thiserror` for library errors
- **Async:** All I/O must be async (Tokio). Never use `std::thread::sleep` in async code.
- **Logging:** Use `tracing::info!`, `tracing::debug!`, etc. — not `println!`
- **Tests:** Unit tests in `#[cfg(test)]` blocks in the same file as the code

**Style:**
```rust
// Good: descriptive function names, early return for errors
pub async fn authorize(agent_id: &str, action: &str) -> anyhow::Result<AuthzResult> {
    let policy = self.policy.load();
    let Some(loaded) = policy.as_ref() else {
        return Ok(deny_with_reason("no policy loaded"));
    };
    // ...
}

// Avoid: nested match chains, long functions
```

### TypeScript (Frontend)

- **Formatting:** Prettier (run with `pnpm format`)
- **Linting:** ESLint (run with `pnpm lint`)
- **Type safety:** TypeScript strict mode — no `any` without justification
- **Components:** Functional components only — no class components
- **Imports:** Use `@/` alias for local imports (`@/lib/api`, `@/components/ui/button`)

**React Query pattern:**
```typescript
// All server state through React Query
const { data, isLoading, error } = useQuery({
  queryKey: ["agents", filter],
  queryFn: () => fetchAgents(filter),
  refetchInterval: 5000,
  staleTime: 3000,
});

// Mutations always invalidate related queries
const mutation = useMutation({
  mutationFn: killAgent,
  onSuccess: () => queryClient.invalidateQueries({ queryKey: ["agents"] }),
});
```

---

## Database Migration Guidelines

1. **Never edit** existing migration files — create a new one
2. **Naming:** `NNN_description_in_snake_case.sql` (increment NNN by 1)
3. **Idempotent where possible:** Use `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`
4. **Always add indexes** for new `tenant_id` columns and common query patterns
5. **Test both directions:** Verify the migration applies cleanly on a fresh database
6. **Include a rollback comment:**
   ```sql
   -- Up: Add team column to agents
   ALTER TABLE agents ADD COLUMN team TEXT;

   -- Rollback: ALTER TABLE agents DROP COLUMN team;
   ```

---

## Git Workflow

### Branch Naming

```
feat/short-description       # New feature
fix/short-description        # Bug fix
refactor/short-description   # Code restructuring
docs/short-description       # Documentation
chore/short-description      # Build, deps, tooling
```

### Commit Messages

Follow Conventional Commits:

```
type(scope): short description

feat(vault): add Azure Key Vault backend
fix(gateway): resolve TLS handshake timeout
docs(api): update agents endpoint examples
chore(deps): upgrade cedar-policy to 4.0
refactor(engine): replace O(N) eviction with CLOCK algorithm
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `perf`

### PR Requirements

- [ ] CI passes (fmt, clippy, tests, frontend build)
- [ ] Tests added for new features
- [ ] Documentation updated (if adding/changing behavior)
- [ ] No decrease in test coverage
- [ ] PR description explains *why*, not just *what*

---

## Architecture Principles

### Don't Break the Hot Path

The gateway's request-handling path must remain sub-millisecond. Any change to `agentum-gateway/src/enforcer.rs` requires a benchmark comparison before/after.

### Fail Safe

Authorization failures should always **deny** rather than allow. When in doubt about what to return on error: deny.

### Async Everywhere

All I/O operations (database, network, file) must be async. Blocking I/O in an async context starves the Tokio runtime.

### Tenant Isolation

Every new database query must include `WHERE tenant_id = $N`. Never omit the tenant filter.

---

## Adding a New Crate

If adding a new Rust crate:

1. Create `crates/agentum-<name>/` with `Cargo.toml` and `src/`
2. Add to workspace `Cargo.toml` under `[workspace] members`
3. Add workspace-level dependencies to `[workspace.dependencies]` (don't version-pin in each crate)
4. Export public API via `src/lib.rs`
5. Add integration tests to `tests/integration.rs` or `crates/agentum-integration-tests/`

---

## Documentation Standards

- New API endpoints: add to `docs/api/<module>.md`
- New components: update `docs/components/`
- New configuration options: update `docs/getting-started/configuration.md` AND `docs/deployment/environment-variables.md`
- Architecture changes: update `ARCHITECTURE.md` at repo root and `docs/architecture/`

---

## Getting Help

- Open an issue with `[Question]` prefix for questions
- Use the `[Bug]` prefix for bug reports (include reproduction steps)
- Use the `[Feature]` prefix for feature requests
