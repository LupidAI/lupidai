## Summary

<!-- What does this PR do? 2-3 bullet points is ideal. -->

-
-

Closes #<!-- issue number, if applicable -->

---

## Type of Change

- [ ] Bug fix (non-breaking — fixes an issue)
- [ ] New feature (non-breaking — adds functionality)
- [ ] Breaking change (fix or feature that changes existing behavior)
- [ ] Performance improvement
- [ ] Refactor (no behavior change)
- [ ] Documentation only
- [ ] Test only
- [ ] CI / build / infrastructure

---

## How Was This Tested?

<!-- Describe what you tested and how. Include relevant commands. -->

- [ ] Ran `make test` — all tests pass
- [ ] Ran `make lint` — no warnings or errors
- [ ] Tested manually — describe steps:
  1.
  2.

---

## Checklist

- [ ] My branch is up to date with `main`
- [ ] No `unwrap()` on error paths that can realistically fail
- [ ] No `println!` / `dbg!` left in production code (uses `tracing::*`)
- [ ] All database queries include `WHERE tenant_id = $N`
- [ ] New migrations are additive (no dropped columns or tables)
- [ ] Tests added for new behavior
- [ ] Regression test added for bug fixes
- [ ] Docs updated (`docs/`) if behavior or API changed
- [ ] `CHANGELOG.md` entry added under `[Unreleased]`
- [ ] `docs/deployment/environment-variables.md` updated if new env vars added

---

## Breaking Changes

<!-- If this is a breaking change, describe what breaks and the migration path. -->

None / <!-- describe here -->

---

## Screenshots (if UI change)

<!-- Before / after screenshots for any dashboard or frontend changes -->
