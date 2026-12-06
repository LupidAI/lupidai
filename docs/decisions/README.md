# Decisions Log (ADRs)

Architecture Decision Records — the deliberate-design-choice log. ADRs document choices that are non-obvious, hard to reverse, or have been (or could be) misread as bugs. They are *not* documentation of how things work — that lives in [`docs/architecture/`](../architecture/) — they are documentation of *why* things are the way they are.

When you're tempted to undo something, read the relevant ADR first.

## Index

| # | Title | Status | Tags |
| --- | --- | --- | --- |
| [0001](ADR-0001-clickhouse-audit-store.md) | Audit store is ClickHouse, not Postgres or Scylla | accepted | `audit`, `storage`, `compliance` |
| [0002](ADR-0002-sdk-post-flight-enforcement.md) | SDK enforcement is post-flight (response rewrite), not pre-flight (request block) | accepted | `sdk`, `enforcement`, `ux` |
| [0003](ADR-0003-default-permit-policy-on-register.md) | Default per-agent policy on first register is permit-all (progressive narrowing) | accepted | `policy`, `onboarding`, `cedar` |
| [0004](ADR-0004-cedar-fail-closed-on-context-parse.md) | Cedar evaluation is fail-CLOSED on context-parse failure | accepted | `policy`, `cedar`, `security` |
| [0005](ADR-0005-body-cap-and-tls-splice.md) | Body cap on shield-proxy is 4 MiB; non-LLM hosts are TLS-spliced | accepted | `gateway`, `mitm`, `performance` |
| [0006](ADR-0006-two-plane-parity.md) | SDK and gateway kept in parity with different action shapes | accepted — broadened by 0010 + MCP canonical shape | `sdk`, `gateway`, `enforcement` |
| [0007](ADR-0007-default-deployment-posture.md) | Default deployment posture is enforce-mode + DLP-block at high/critical (observe-mode opt-in) | accepted — D4 flip landed | `defaults`, `deployment`, `compliance` |
| [0008](ADR-0008-device-policy-fail-open.md) | Device-policy fail-open for unregistered devices | accepted | `gateway`, `device`, `enforcement` |
| [0009](ADR-0009-cedar-policy-postgres-store.md) | Cedar policies move from filesystem to Postgres (cross-replica NOTIFY reload) | accepted | `cedar`, `policy`, `storage` |
| [0010](ADR-0010-enforcement-plane-taxonomy.md) | Enforcement plane taxonomy and customer-shape matrix | accepted — amended 2026-06-12 (endpoint first-class, R22 plane) | `architecture`, `enforcement`, `interception` |
| [0011](ADR-0011-trusted-forward-proxy-scope.md) | Trusted forward proxy is in-scope; system-wide TLS-MITM scope | accepted — partially superseded 2026-06-12 (endpoint first-class) | `architecture`, `enforcement`, `proxy`, `mitm`, `scope` |
| [0012](ADR-0012-agent-scoped-api-keys-default.md) | Agent-scoped API keys as a first-class option of agent registration | accepted | `auth`, `api-keys`, `sdk`, `lifecycle` |
| [0013](ADR-0013-custom-alert-rules-engine.md) | Custom alert rules — a compiled two-plane engine on ClickHouse, no ELK | accepted | `alerting`, `lifecycle`, `clickhouse`, `dsl` |
| [0014](ADR-0014-decision-source-vocabulary.md) | `decision_source` vocabulary — canonicalize to 0010's seven plane IDs | accepted | `audit`, `decision-source`, `vocabulary` |
| [0015](ADR-0015-cedar-capability-syntax.md) | Cedar capability check syntax — `principal.capabilities.contains("cap.X")` is canonical | accepted | `cedar`, `capabilities`, `policy` |
| [0016](ADR-0016-printer-version-pinning.md) | Canonical-printer `printer_version` pinning + append-only contract | accepted | `audit`, `canonical-printer`, `versioning` |
| [0017](ADR-0017-pdp-default-opt-in.md) | PDP is opt-in via `AGENTUM_PDP_URL` | accepted | `pdp`, `config`, `enforcement` |
| [0018](ADR-0018-workspace-soft-delete-project-filter.md) | Workspace soft-delete cascades via `projects.deleted_at`, not `agents.status` | accepted | `workspaces`, `soft-delete`, `lifecycle` |
| [0019](ADR-0019-addon-version-increment-protocol.md) | `addon_version` increment protocol (deferred until first breaking change) | accepted | `addons`, `versioning` |
| [0020](ADR-0020-pgpool-migration.md) | Migrate `AppState.pool` from `sqlx::AnyPool` to `sqlx::PgPool` | proposed | `database`, `sqlx`, `refactor` |
| [0021](ADR-0021-workspaces-projects-groups.md) | Workspaces, Projects, and Groups | accepted | `workspaces`, `projects`, `groups` |
| [0022](ADR-0022-feature-scope-placement.md) | Feature scope-level placement (tenant / workspace / project) × agent-type | accepted | `scope`, `workspaces`, `projects` |
| [0023](ADR-0023-service-catalog-vision.md) | Service Catalog Vision — "Agentum as AWS for AI Agents" | accepted — renumbered from 0022 (ID collision) | `product-strategy`, `tiering`, `monetization` |

## Conventions

- Filenames: `ADR-NNNN-kebab-case-title.md`. NNNN is contiguous; never skip.
- Status values: `proposed`, `accepted`, `superseded`, `deprecated`. Most ADRs start `accepted`; use `proposed` for a not-yet-ratified decision (e.g. ADR-0020).
- An ADR that supersedes another names the predecessor in its frontmatter and the predecessor's status is updated.
- ADRs are append-only. Material updates go in a new ADR that supersedes the old one.
- If you find yourself wanting to put implementation detail in an ADR, it belongs in [`docs/architecture/`](../architecture/) instead.
