//! R42 Phase 6 — ingest-time endpoint-identity resolver round-trip.
//!
//! Exercises the central-side resolver introduced in Phase 5
//! (`crates/agentum-api/src/routes/endpoint_logs.rs::resolve_agent_ids` and
//! `find_or_create_agent`) against a real Postgres so the full
//! create-on-first-sight / idempotent-on-second-sight /
//! tier-driven-quarantine / skip-on-pre-resolved / skip-on-missing-hash
//! contract is anchored at the workspace integration level.
//!
//! All tests are `#[ignore = "requires DATABASE_URL"]` to mirror the
//! pattern from `tests/triage_actions.rs` — they skip cleanly in local
//! `cargo test` runs that don't have a Postgres up, and run under the
//! same `cargo test -p agentum-integration-tests -- --ignored` invocation
//! the rest of the integration suite uses.
//!
//! Phase 5 widened `resolve_agent_ids` and `find_or_create_agent` from
//! `pub(crate)` to `pub` so this crate can call them without driving the
//! full Axum router. No behavior change versus Phase 5; the visibility
//! relaxation is the only Phase-5-file edit Phase 6 makes.
//!
//! Note on `device_id` shape: Phase 5's `find_or_create_agent` writes
//! `device_id` straight into the `agents.device_id TEXT` column without
//! parsing it as a UUID, so we use opaque per-test string keys (the
//! `device_id` is namespaced under a unique `tenant_id` so cross-test
//! collisions are impossible). The unit tests in `endpoint_logs.rs` use
//! the same convention.
//!
//! Cleanup: every DB-touching test issues a final
//! `DELETE FROM agents WHERE tenant_id = $1` + `DELETE FROM tenants
//! WHERE tenant_id = $1` so re-runs against the same Postgres stay
//! deterministic.

use agentum_api::routes::endpoint_logs::{find_or_create_agent, resolve_agent_ids};
use agentum_audit::endpoint::event::{AuditEvent, EventKind};

/// Build an `AnyPool` against `DATABASE_URL` or `TEST_DATABASE_URL`,
/// skipping cleanly when neither is set or the `agents` table isn't
/// migrated. Mirrors the `pg_any_or_skip` helper in
/// `endpoint_logs.rs::tests` so the gating semantics stay identical
/// between the unit tests and this integration suite.
async fn pg_any_or_skip() -> Option<sqlx::AnyPool> {
    let url = std::env::var("DATABASE_URL")
        .ok()
        .or_else(|| std::env::var("TEST_DATABASE_URL").ok())?;
    agentum_core::install_db_drivers();
    match sqlx::any::AnyPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(2))
        .connect(&url)
        .await
    {
        Ok(p) => {
            if sqlx::query("SELECT 1 FROM agents LIMIT 1")
                .execute(&p)
                .await
                .is_err()
            {
                eprintln!("[r42-integration] agents table missing — skipping");
                return None;
            }
            Some(p)
        }
        Err(e) => {
            eprintln!("[r42-integration] Postgres unreachable: {e} — skipping");
            None
        }
    }
}

/// Insert a `tenants` row at the requested tier. Best-effort — repeated
/// runs `ON CONFLICT DO NOTHING` so a leaked row from a prior run never
/// blocks a retest.
async fn seed_tenant(pool: &sqlx::AnyPool, tenant_id: &str, tier: &str) {
    let name = format!("r42-int-{}", &tenant_id[..tenant_id.len().min(12)]);
    let _ = sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(name)
    .bind(tier)
    .execute(pool)
    .await;
}

async fn cleanup(pool: &sqlx::AnyPool, tenant_id: &str) {
    let _ = sqlx::query("DELETE FROM agents WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM devices WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(pool)
        .await;
    let _ = sqlx::query(
        "DELETE FROM projects WHERE tenant_id = $1; \
         DELETE FROM workspaces WHERE tenant_id = $1; \
         DELETE FROM api_keys WHERE tenant_id = $1; \
         DELETE FROM tenants WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .execute(pool)
    .await;
}

/// R42-PROJECT-BIND test helper — seed the full device→enrol_token→project
/// chain so `resolve_device_project_binding` resolves cleanly. Returns
/// the new `(device_id, project_id)`.
///
/// Layout produced:
///   workspaces        : 1 row (workspace_id)
///   projects          : 1 row, kind='endpoint', agent_id=placeholder
///   api_keys          : 1 row, purpose='launcher_enrol',
///                       workspace_id + project_id linked
///   devices           : 1 row, enrol_token_id = api_keys.id
async fn seed_enrolled_device(pool: &sqlx::AnyPool, tenant_id: &str) -> (String, uuid::Uuid) {
    let workspace_id = uuid::Uuid::new_v4();
    let project_id = uuid::Uuid::new_v4();
    let enrol_token_id = uuid::Uuid::new_v4().to_string();
    let device_id = format!("dev-{}", uuid::Uuid::new_v4());
    let placeholder_agent = uuid::Uuid::new_v4().to_string();

    let _ = sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .bind("r42-int@example.com")
    .execute(pool)
    .await;

    let _ = sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, \
                               agent_id, kind, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, 'endpoint', $7) \
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{}", &project_id.to_string()[..8]))
    .bind(format!("proj-{}", &project_id.to_string()[..8]))
    .bind(placeholder_agent)
    .bind("r42-int@example.com")
    .execute(pool)
    .await;

    // api_keys.id is TEXT (mig 033); fingerprint columns and key bytes
    // can be empty for tests — only the linkage fields matter here.
    let _ = sqlx::query(
        "INSERT INTO api_keys (id, tenant_id, purpose, workspace_id, project_id, \
                               revoked_at, created_at) \
         VALUES ($1, $2, 'launcher_enrol', $3::uuid, $4::uuid, NULL, NOW()) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&enrol_token_id)
    .bind(tenant_id)
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .execute(pool)
    .await;

    let _ = sqlx::query(
        "INSERT INTO devices (device_id, tenant_id, machine_hostname, platform, \
                              enrol_token_id) \
         VALUES ($1, $2, 'r42-int-host', 'linux', $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&device_id)
    .bind(tenant_id)
    .bind(&enrol_token_id)
    .execute(pool)
    .await;

    (device_id, project_id)
}

/// Phase 6 case 1 — full create-on-first-sight, idempotent-on-second-sight,
/// distinct-on-different-launcher behavior of `find_or_create_agent`.
///
/// Step A: first call with `(tenant, device, /usr/bin/node, hash, claude)`
///   ⇒ INSERT, `created = true`, exactly one row in `agents` with
///   `quarantine_status = 'active'` because the tenant is `pro` tier.
/// Step B: repeat with the identical tuple ⇒ UPDATE, `created = false`,
///   same `agent_id`, still one row.
/// Step C: vary `parent_launcher = codex` ⇒ new INSERT, different
///   `agent_id`, two rows.
#[tokio::test]
#[ignore = "requires DATABASE_URL"]
async fn resolve_creates_agent_on_first_sight() {
    let Some(pool) = pg_any_or_skip().await else {
        return;
    };
    let tenant = format!("r42-int-create-{}", uuid::Uuid::new_v4());
    seed_tenant(&pool, &tenant, "pro").await;
    let (device, project_id) = seed_enrolled_device(&pool, &tenant).await;

    let exec_path = "/usr/bin/node";
    let exec_hash = format!("b3-{}", uuid::Uuid::new_v4());

    // Step A — first sight, claude launcher.
    let (claude_id_a, created_a) = find_or_create_agent(
        &pool, &tenant, &device, exec_path, &exec_hash, "claude", "pro", project_id,
    )
    .await
    .expect("first find_or_create must succeed");
    assert!(created_a, "first call must INSERT");

    use sqlx::Row as _;
    let row = sqlx::query(
        "SELECT exec_path, exec_hash, parent_launcher, quarantine_status \
         FROM agents WHERE agent_id = $1",
    )
    .bind(claude_id_a.to_string())
    .fetch_one(&pool)
    .await
    .expect("agent row readable after first sight");
    assert_eq!(
        row.try_get::<String, _>("exec_path").expect("exec_path"),
        exec_path
    );
    assert_eq!(
        row.try_get::<String, _>("exec_hash").expect("exec_hash"),
        exec_hash
    );
    assert_eq!(
        row.try_get::<String, _>("parent_launcher")
            .expect("parent_launcher"),
        "claude"
    );
    assert_eq!(
        row.try_get::<String, _>("quarantine_status")
            .expect("quarantine_status"),
        "active",
        "pro tier must mint active, not quarantined"
    );

    // Step B — repeat the same tuple. Must resolve to the same id and
    // must not duplicate the row.
    let (claude_id_b, created_b) = find_or_create_agent(
        &pool, &tenant, &device, exec_path, &exec_hash, "claude", "pro", project_id,
    )
    .await
    .expect("second find_or_create must succeed");
    assert!(!created_b, "second call must UPDATE, not INSERT");
    assert_eq!(claude_id_a, claude_id_b, "same tuple ⇒ same agent_id");

    let claude_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM agents \
         WHERE tenant_id = $1 AND device_id = $2 AND parent_launcher = 'claude'",
    )
    .bind(&tenant)
    .bind(&device)
    .fetch_one(&pool)
    .await
    .expect("count(claude rows)");
    assert_eq!(claude_count.0, 1, "no duplicate claude row");

    // Step C — vary only the parent_launcher. Must mint a fresh agent.
    let (codex_id, codex_created) = find_or_create_agent(
        &pool, &tenant, &device, exec_path, &exec_hash, "codex", "pro", project_id,
    )
    .await
    .expect("codex find_or_create must succeed");
    assert!(codex_created, "new launcher must INSERT a new row");
    assert_ne!(
        claude_id_a, codex_id,
        "claude and codex must be distinct agents"
    );

    let total_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM agents WHERE tenant_id = $1 AND device_id = $2",
    )
    .bind(&tenant)
    .bind(&device)
    .fetch_one(&pool)
    .await
    .expect("total count");
    assert_eq!(total_count.0, 2, "exactly two agents after step C");

    cleanup(&pool, &tenant).await;
}

/// Phase 6 case 2 — Enterprise tier must mint endpoint agents with
/// `quarantine_status = 'quarantined'` (and `status` mirrored). Mirrors
/// the §3.4 tier-knob and the unit test
/// `find_or_create_agent_sets_quarantine_for_enterprise` at the
/// integration layer, but routed through this crate's dependency graph
/// so a regression in the public surface (e.g. accidentally narrowing
/// visibility back to `pub(crate)`) trips here too.
#[tokio::test]
#[ignore = "requires DATABASE_URL"]
async fn resolve_quarantines_for_enterprise_tier() {
    let Some(pool) = pg_any_or_skip().await else {
        return;
    };
    let tenant = format!("r42-int-ent-{}", uuid::Uuid::new_v4());
    seed_tenant(&pool, &tenant, "enterprise").await;
    let (device, project_id) = seed_enrolled_device(&pool, &tenant).await;
    let exec_hash = format!("b3-{}", uuid::Uuid::new_v4());

    let (agent_id, created) = find_or_create_agent(
        &pool,
        &tenant,
        &device,
        "/usr/bin/node",
        &exec_hash,
        "claude",
        "enterprise",
        project_id,
    )
    .await
    .expect("find_or_create must succeed on enterprise tier");
    assert!(created, "first call must INSERT");

    use sqlx::Row as _;
    let row = sqlx::query("SELECT quarantine_status, status FROM agents WHERE agent_id = $1")
        .bind(agent_id.to_string())
        .fetch_one(&pool)
        .await
        .expect("agent row readable");
    assert_eq!(
        row.try_get::<String, _>("quarantine_status")
            .expect("quarantine_status"),
        "quarantined",
        "enterprise tier must quarantine on first sight"
    );
    assert_eq!(
        row.try_get::<String, _>("status").expect("status"),
        "quarantined",
        "status must mirror quarantine_status so dashboards filtering on \
         either column see a coherent first-sight state"
    );

    cleanup(&pool, &tenant).await;
}

/// Phase 6 case 3 — pre-resolved events (e.g. shield-proxy's
/// env-injected `AGENTUM__AGENT_ID` path) MUST NOT be touched by the
/// resolver. Pure in-process — no DB roundtrip. The DATABASE_URL gate is
/// kept anyway so the test only runs in the same conditions as the
/// rest of the suite, mirroring the unit test
/// `resolve_agent_ids_skips_events_with_agent_id`.
#[tokio::test]
#[ignore = "requires DATABASE_URL"]
async fn resolver_skips_events_with_existing_agent_id() {
    let Some(pool) = pg_any_or_skip().await else {
        return;
    };

    let pre_resolved = uuid::Uuid::new_v4().to_string();
    let mut pre_ev = AuditEvent::new(
        "tenant-pre",
        "device-pre",
        EventKind::AuditGap { lost_count: 0 },
    );
    pre_ev.agent_id = Some(pre_resolved.clone());
    // Populate the identity tuple too — the resolver MUST NOT consult
    // it when `agent_id` is already set.
    pre_ev.exec_path = Some("/usr/bin/node".into());
    pre_ev.exec_hash = Some("hash-should-not-matter".into());
    pre_ev.parent_launcher = Some("claude".into());

    let unresolved_tenant = format!("r42-int-mixed-{}", uuid::Uuid::new_v4());
    seed_tenant(&pool, &unresolved_tenant, "pro").await;
    // R42-PROJECT-BIND — the needs-resolve event now requires a seeded
    // device + enrol_token + endpoint project so the resolver can derive
    // (workspace_id, project_id) for the new agents row.
    let (unresolved_device, _project_id) = seed_enrolled_device(&pool, &unresolved_tenant).await;
    let unresolved_hash = format!("b3-{}", uuid::Uuid::new_v4());
    let mut needs_resolve_ev = AuditEvent::new(
        unresolved_tenant.clone(),
        unresolved_device.clone(),
        EventKind::AuditGap { lost_count: 0 },
    );
    needs_resolve_ev.exec_path = Some("/usr/bin/node".into());
    needs_resolve_ev.exec_hash = Some(unresolved_hash.clone());
    needs_resolve_ev.parent_launcher = Some("claude".into());

    let mut events = vec![pre_ev, needs_resolve_ev];
    resolve_agent_ids(&pool, &mut events, "pro", None)
        .await
        .expect("resolver must not error on a mixed batch");

    // Pre-resolved event's agent_id is untouched.
    assert_eq!(
        events[0].agent_id.as_deref(),
        Some(pre_resolved.as_str()),
        "pre-resolved event must not be mutated"
    );
    // The second event was minted by the resolver.
    let resolved = events[1]
        .agent_id
        .as_deref()
        .expect("needs-resolve event got an agent_id");
    assert_ne!(
        resolved, pre_resolved,
        "resolver must mint a fresh id, not reuse the pre-resolved one"
    );
    let _ = uuid::Uuid::parse_str(resolved).expect("resolved agent_id must be a parseable UUID");

    // A first-sight discovery event must have been appended for the
    // second event (one event in, two events out: the original plus
    // the discovery side-channel).
    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, EventKind::EndpointAgentFirstSight { .. })),
        "first-sight discovery event must be appended for the unresolved arm"
    );

    cleanup(&pool, &unresolved_tenant).await;
}

/// Phase 6 case 4 — events arriving without `exec_hash` cannot be
/// content-addressed. The resolver must leave `agent_id = None` and
/// append exactly one `EndpointIdentityUnresolved` discovery event so
/// the operator can triage the affected device. No `agents` row is
/// minted in this path — verify the DB is untouched too.
#[tokio::test]
#[ignore = "requires DATABASE_URL"]
async fn resolver_skips_events_missing_exec_hash() {
    let Some(pool) = pg_any_or_skip().await else {
        return;
    };
    let tenant = format!("r42-int-nohash-{}", uuid::Uuid::new_v4());
    seed_tenant(&pool, &tenant, "pro").await;
    let device = format!("dev-{}", uuid::Uuid::new_v4());

    let mut ev = AuditEvent::new(
        tenant.clone(),
        device.clone(),
        EventKind::AuditGap { lost_count: 0 },
    );
    ev.exec_path = Some("/usr/bin/somebin".into());
    ev.parent_launcher = Some("claude".into());
    // exec_hash deliberately left `None`.

    let mut events = vec![ev];
    resolve_agent_ids(&pool, &mut events, "pro", None)
        .await
        .expect("resolver must not error when hash is missing");

    assert!(
        events[0].agent_id.is_none(),
        "no exec_hash ⇒ resolver leaves agent_id unresolved"
    );
    assert_eq!(events.len(), 2, "exactly one discovery event appended");
    match &events[1].kind {
        EventKind::EndpointIdentityUnresolved {
            exec_path,
            parent_launcher,
            ..
        } => {
            assert_eq!(
                exec_path.as_deref(),
                Some("/usr/bin/somebin"),
                "discovery event must carry the original exec_path for triage"
            );
            assert_eq!(
                parent_launcher.as_deref(),
                Some("claude"),
                "discovery event must carry the original parent_launcher"
            );
        }
        other => panic!("expected EndpointIdentityUnresolved, got {other:?}"),
    }

    // Confirm no `agents` row was minted for this tenant — the
    // missing-hash arm must not touch the DB.
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*)::bigint FROM agents WHERE tenant_id = $1")
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .expect("count agents");
    assert_eq!(count.0, 0, "missing-hash path must not mint any agents row");

    cleanup(&pool, &tenant).await;
}
