//! Integration tests for the S3-11 toggle write path.
//!
//! Exercises [`toggle_capability`] + [`reset_override`] end-to-end against a
//! live Postgres reachable via `DATABASE_URL` with migrations through 165
//! applied. When `DATABASE_URL` is unset or the server is unreachable, each
//! test logs a `skipping` line and returns — same contract as
//! `tests/registry.rs` (S3-07), `tests/closure.rs` (S3-08), and
//! `tests/cache.rs` (S3-10), per `.claude/rules/tests.md`.
//!
//! Verification targets (mirrors the S3-11 spec § Verification):
//!   1. Happy path — toggle a default-on visible cap to off; new effective set
//!      excludes it; `from_state = default_enabled`, `to_state = explicit_disabled`;
//!      side-effects empty; audit event captured; `capability_toggle_history`
//!      row materialised.
//!   2. Cascading disable — toggle the parent off; `side_effects.descendants_now_effective_off`
//!      lists the children.
//!   3. Reset override — explicit disable, then reset; effective set returns to
//!      catalog default; `capability_toggle_history` records both transitions.
//!   4. `customer_visible = false` → [`CapabilityError::NotCustomerVisible`].
//!   5. Unknown `capability_id` → [`CapabilityError::NotFound`].
//!   6. `requires_caps` dep effective-OFF on enable → [`CapabilityError::RequiresNotSatisfied`].
//!   7. Audit emit — mock [`AuditEmit`] captures the event shape per call.

use agentum_capabilities::cache::{EffectiveSetCache, ScopeKey};
use agentum_capabilities::error::CapabilityError;
use agentum_capabilities::registry::{insert_revision_capabilities, Capability};
use agentum_capabilities::toggle::{
    reset_override, toggle_capability, toggle_capability_in_tx, Actor, AuditEmit,
    CapabilityToggledEvent, ToggleVia,
};
use chrono::{DateTime, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

// ─── Pool helper ────────────────────────────────────────────────────────────

async fn try_pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL").ok()?;
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(2))
        .connect(&url)
        .await
        .ok()
}

// ─── Mock AuditEmit ─────────────────────────────────────────────────────────

#[derive(Default)]
struct CapturingAudit {
    events: Mutex<Vec<CapabilityToggledEvent>>,
}

impl CapturingAudit {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn events(&self) -> Vec<CapabilityToggledEvent> {
        self.events.lock().expect("audit lock").clone()
    }
}

impl AuditEmit for CapturingAudit {
    fn emit_capability_toggled(&self, event: CapabilityToggledEvent) {
        self.events.lock().expect("audit lock").push(event);
    }
}

// ─── Seed helpers (mirrors tests/registry.rs) ───────────────────────────────

async fn seed_project(pool: &PgPool, tenant_uuid: Uuid) -> Uuid {
    let tenant_text = tenant_uuid.to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_text = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, 's3-11-test', 'free') \
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(&tenant_text)
    .execute(pool)
    .await
    .expect("seed tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1, $2, 'ws', $3, 'test@example.com')",
    )
    .bind(workspace_id)
    .bind(&tenant_text)
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("seed workspace");

    sqlx::query(
        "INSERT INTO projects ( \
            project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, \
            created_by_email \
         ) VALUES ($1, $2, $3, 'proj', $4, 'orchestrator', $5, 'test@example.com')",
    )
    .bind(project_id)
    .bind(workspace_id)
    .bind(&tenant_text)
    .bind(format!("proj-{}", &project_id.to_string()[..8]))
    .bind(&agent_text)
    .execute(pool)
    .await
    .expect("seed project");

    project_id
}

async fn seed_live_revision(pool: &PgPool, tenant_id: Uuid, agent_id: Uuid, revision_id: Uuid) {
    sqlx::query(
        "INSERT INTO agent_revisions ( \
            revision_id, tenant_id, agent_id, state, manifest_yaml, manifest_hash, \
            printer_version, binding_mode, submitted_by, is_live, proposed_via \
         ) VALUES ($1, $2, $3, 'live', 'apiVersion: lupid.dev/v1\n', $4, 1, \
                   'orchestrator', $5, TRUE, 'test')",
    )
    .bind(revision_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(vec![0u8; 32])
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .expect("seed agent_revision");
}

#[allow(clippy::too_many_arguments)]
fn fixture_cap(
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    agent_name: &str,
    capability_id: &str,
    parent_id: Option<&str>,
    default_enabled: bool,
    customer_visible: bool,
    requires_caps: Vec<String>,
    display_order: i32,
) -> Capability {
    Capability {
        tenant_id,
        project_id,
        agent_name: agent_name.to_string(),
        revision_id,
        capability_id: capability_id.to_string(),
        parent_id: parent_id.map(|s| s.to_string()),
        display: Some(capability_id.to_string()),
        description: None,
        customer_visible,
        default_enabled,
        risk: "low".to_string(),
        irreversible_when_disabled: false,
        tools: vec![],
        requires_caps,
        display_order,
        declared_at: DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH),
    }
}

async fn insert_caps(pool: &PgPool, caps: &[Capability]) {
    let mut tx = pool.begin().await.expect("tx");
    insert_revision_capabilities(&mut tx, caps)
        .await
        .expect("bulk insert");
    tx.commit().await.expect("commit");
}

async fn cleanup(pool: &PgPool, tenant_uuid: Uuid) {
    let tenant_text = tenant_uuid.to_string();
    let _ = sqlx::query("DELETE FROM customer_effective_capabilities WHERE tenant_id = $1")
        .bind(tenant_uuid)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM capability_toggle_history WHERE tenant_id = $1")
        .bind(tenant_uuid)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1")
        .bind(tenant_uuid)
        .execute(pool)
        .await;
    let _ = sqlx::query(
        "DELETE FROM workspaces WHERE tenant_id = $1 \
         OR workspace_id IN (SELECT workspace_id FROM projects WHERE tenant_id = $1)",
    )
    .bind(&tenant_text)
    .execute(pool)
    .await;
    let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
        .bind(&tenant_text)
        .execute(pool)
        .await;
}

fn actor() -> Actor {
    Actor {
        id: "user@example.com".to_string(),
        role: "admin".to_string(),
    }
}

fn scope_key(tenant_id: Uuid, agent_name: &str) -> ScopeKey {
    ScopeKey {
        tenant_id,
        agent_name: agent_name.to_string(),
        scope_dimension: "tenant".to_string(),
        scope_value: "scope-a".to_string(),
    }
}

async fn history_count(pool: &PgPool, tenant: Uuid, agent: &str) -> i64 {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM capability_toggle_history \
         WHERE tenant_id = $1 AND agent_name = $2",
    )
    .bind(tenant)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("history count");
    count
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn happy_path_toggle_default_on_cap_to_off() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    insert_caps(
        &pool,
        &[fixture_cap(
            tenant_id,
            project_id,
            revision_id,
            &agent,
            "cap.read",
            None,
            true,
            true,
            vec![],
            0,
        )],
    )
    .await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    let outcome = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "cap.read",
        false,
        &actor(),
        ToggleVia::Console,
        Some("disabling for test"),
    )
    .await
    .expect("toggle");

    assert_eq!(outcome.from_state, "default_enabled");
    assert_eq!(outcome.to_state, "explicit_disabled");
    assert!(!outcome.new_effective_set.contains("cap.read"));
    assert!(outcome
        .side_effects
        .descendants_now_effective_off
        .is_empty());
    assert!(outcome.side_effects.dependents_now_effective_off.is_empty());

    assert_eq!(history_count(&pool, tenant_id, &agent).await, 1);

    let events = audit.events();
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.capability_id, "cap.read");
    assert_eq!(ev.from_state, "default_enabled");
    assert_eq!(ev.to_state, "explicit_disabled");
    assert_eq!(ev.via, "console");
    assert_eq!(ev.reason.as_deref(), Some("disabling for test"));

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn cascading_disable_lists_descendants_in_side_effects() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    // Parent + two children; all default-on + customer-visible.
    insert_caps(
        &pool,
        &[
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "parent",
                None,
                true,
                true,
                vec![],
                0,
            ),
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "child.a",
                Some("parent"),
                true,
                true,
                vec![],
                1,
            ),
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "child.b",
                Some("parent"),
                true,
                true,
                vec![],
                2,
            ),
        ],
    )
    .await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    let outcome = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "parent",
        false,
        &actor(),
        ToggleVia::Api,
        None,
    )
    .await
    .expect("toggle parent off");

    assert_eq!(outcome.from_state, "default_enabled");
    assert_eq!(outcome.to_state, "explicit_disabled");
    assert!(!outcome.new_effective_set.contains("parent"));
    assert!(!outcome.new_effective_set.contains("child.a"));
    assert!(!outcome.new_effective_set.contains("child.b"));

    let descendants = &outcome.side_effects.descendants_now_effective_off;
    assert!(
        descendants.iter().any(|c| c == "child.a"),
        "child.a should be in descendants_now_effective_off (got {:?})",
        descendants,
    );
    assert!(
        descendants.iter().any(|c| c == "child.b"),
        "child.b should be in descendants_now_effective_off (got {:?})",
        descendants,
    );

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn reset_override_returns_capability_to_default() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    insert_caps(
        &pool,
        &[fixture_cap(
            tenant_id,
            project_id,
            revision_id,
            &agent,
            "cap.x",
            None,
            true,
            true,
            vec![],
            0,
        )],
    )
    .await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    // Step 1: explicit disable.
    let disable = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "cap.x",
        false,
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect("disable");
    assert_eq!(disable.to_state, "explicit_disabled");
    assert!(!disable.new_effective_set.contains("cap.x"));

    // Step 2: reset back to default.
    let reset = reset_override(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "cap.x",
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect("reset");
    assert_eq!(reset.from_state, "explicit_disabled");
    assert_eq!(reset.to_state, "default_enabled");
    assert!(reset.new_effective_set.contains("cap.x"));

    // Both transitions are in history.
    assert_eq!(history_count(&pool, tenant_id, &agent).await, 2);

    // The customer_capability_state row was deleted by reset.
    let (override_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM customer_capability_state \
         WHERE tenant_id = $1 AND project_id = $2 \
            AND scope_dimension = $3 AND scope_value = $4 AND capability_id = $5",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(&key.scope_dimension)
    .bind(&key.scope_value)
    .bind("cap.x")
    .fetch_one(&pool)
    .await
    .expect("override count");
    assert_eq!(override_count, 0, "reset should DELETE the override row");

    // Audit captured two events with matching transitions.
    let events = audit.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].to_state, "explicit_disabled");
    assert_eq!(events[1].from_state, "explicit_disabled");
    assert_eq!(events[1].to_state, "default_enabled");

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn customer_invisible_capability_is_rejected() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    insert_caps(
        &pool,
        &[fixture_cap(
            tenant_id,
            project_id,
            revision_id,
            &agent,
            "cap.internal",
            None,
            true,
            false, // customer_visible = false
            vec![],
            0,
        )],
    )
    .await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    let err = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "cap.internal",
        false,
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect_err("toggle on invisible cap must reject");

    assert!(
        matches!(err, CapabilityError::NotCustomerVisible(ref id) if id == "cap.internal"),
        "expected NotCustomerVisible(\"cap.internal\"), got {:?}",
        err,
    );

    // No audit event, no history row.
    assert!(audit.events().is_empty());
    assert_eq!(history_count(&pool, tenant_id, &agent).await, 0);

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn unknown_capability_id_returns_not_found() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    // Note: NO capabilities inserted for this revision.

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    let err = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "cap.ghost",
        true,
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect_err("toggle on unknown cap must reject");

    assert!(
        matches!(err, CapabilityError::NotFound(ref id) if id == "cap.ghost"),
        "expected NotFound(\"cap.ghost\"), got {:?}",
        err,
    );

    assert!(audit.events().is_empty());

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn enable_with_unsatisfied_requires_dep_is_rejected() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    // dep is default-OFF; dependent requires it. Enabling the dependent
    // without first enabling the dep must reject — bulk enable is S3-13's job.
    insert_caps(
        &pool,
        &[
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "dep",
                None,
                false,
                true,
                vec![],
                0,
            ),
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "dependent",
                None,
                false,
                true,
                vec!["dep".to_string()],
                1,
            ),
        ],
    )
    .await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    let err = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "dependent",
        true,
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect_err("enable with unsatisfied dep must reject");

    assert!(
        matches!(
            err,
            CapabilityError::RequiresNotSatisfied { ref cap, ref missing }
                if cap == "dependent" && missing == "dep"
        ),
        "expected RequiresNotSatisfied(dependent, dep), got {:?}",
        err,
    );

    assert!(audit.events().is_empty());
    assert_eq!(history_count(&pool, tenant_id, &agent).await, 0);

    cleanup(&pool, tenant_id).await;
}

// ─── OPEN-04: parent-OFF rejection + bulk atomicity ─────────────────────────

async fn override_count(pool: &PgPool, tenant: Uuid, project: Uuid) -> i64 {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM customer_capability_state \
         WHERE tenant_id = $1 AND project_id = $2",
    )
    .bind(tenant)
    .bind(project)
    .fetch_one(pool)
    .await
    .expect("override count");
    count
}

/// Invariant 3: enabling a child while its parent is effective-OFF must be
/// rejected at the toggle write — the child cannot lift the parent gate.
#[tokio::test]
async fn parent_off_rejects_child_enable() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    // parent default-OFF; child default-OFF, parent_id = "parent".
    insert_caps(
        &pool,
        &[
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "parent",
                None,
                false,
                true,
                vec![],
                0,
            ),
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "child",
                Some("parent"),
                false,
                true,
                vec![],
                1,
            ),
        ],
    )
    .await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    let err = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "child",
        true,
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect_err("enable child under parent-OFF must reject");

    assert!(
        matches!(
            err,
            CapabilityError::ParentOff { ref child, ref parent }
                if child == "child" && parent == "parent"
        ),
        "expected ParentOff(child, parent), got {:?}",
        err,
    );

    // Rejected write leaves no override row, no history, no audit.
    assert!(audit.events().is_empty());
    assert_eq!(history_count(&pool, tenant_id, &agent).await, 0);
    assert_eq!(override_count(&pool, tenant_id, project_id).await, 0);

    cleanup(&pool, tenant_id).await;
}

/// Invariant 3 (positive): once the parent is effective-ON, enabling the child
/// is accepted and the child appears in the new effective set.
#[tokio::test]
async fn parent_on_allows_child_enable() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    insert_caps(
        &pool,
        &[
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "parent",
                None,
                false,
                true,
                vec![],
                0,
            ),
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "child",
                Some("parent"),
                false,
                true,
                vec![],
                1,
            ),
        ],
    )
    .await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let audit = CapturingAudit::new();
    let key = scope_key(tenant_id, &agent);

    // Enable parent first.
    toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "parent",
        true,
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect("enable parent");

    // Now the child enable is accepted.
    let outcome = toggle_capability(
        &pool,
        &cache,
        audit.clone(),
        project_id,
        &key,
        "child",
        true,
        &actor(),
        ToggleVia::Console,
        None,
    )
    .await
    .expect("enable child under parent-ON");

    assert!(outcome.new_effective_set.contains("parent"));
    assert!(outcome.new_effective_set.contains("child"));

    cleanup(&pool, tenant_id).await;
}

/// Invariant 10: a bulk batch is all-or-nothing. Three entries — valid, valid,
/// invalid (unknown cap id). The mid-batch error rolls the whole transaction
/// back, leaving zero override rows.
#[tokio::test]
async fn bulk_rolls_back_on_mid_batch_error() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    insert_caps(
        &pool,
        &[
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "cap.a",
                None,
                true,
                true,
                vec![],
                0,
            ),
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "cap.b",
                None,
                true,
                true,
                vec![],
                1,
            ),
        ],
    )
    .await;

    let key = scope_key(tenant_id, &agent);

    // Single transaction wrapping all three entries — mirrors post_bulk.
    let mut tx = pool.begin().await.expect("begin");
    // Entry 1: valid (disable cap.a).
    toggle_capability_in_tx(
        &mut tx,
        &pool,
        project_id,
        &key,
        "cap.a",
        false,
        &actor(),
        ToggleVia::Bulk,
        None,
    )
    .await
    .expect("entry 1 valid");
    // Entry 2: valid (disable cap.b).
    toggle_capability_in_tx(
        &mut tx,
        &pool,
        project_id,
        &key,
        "cap.b",
        false,
        &actor(),
        ToggleVia::Bulk,
        None,
    )
    .await
    .expect("entry 2 valid");
    // Entry 3: invalid (unknown cap id) → error.
    let err = toggle_capability_in_tx(
        &mut tx,
        &pool,
        project_id,
        &key,
        "cap.ghost",
        false,
        &actor(),
        ToggleVia::Bulk,
        None,
    )
    .await
    .expect_err("entry 3 unknown cap must reject");
    assert!(matches!(err, CapabilityError::NotFound(ref id) if id == "cap.ghost"));

    // Drop the tx without committing → ROLLBACK.
    drop(tx);

    // All-or-nothing: zero override rows and zero history rows committed.
    assert_eq!(override_count(&pool, tenant_id, project_id).await, 0);
    assert_eq!(history_count(&pool, tenant_id, &agent).await, 0);

    cleanup(&pool, tenant_id).await;
}

/// Invariant 10 (positive): a batch of two valid entries commits atomically;
/// both override rows and both history rows land in the single transaction.
#[tokio::test]
async fn bulk_succeeds_atomically() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let agent_id = Uuid::new_v4();
    let revision_id = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);

    seed_live_revision(&pool, tenant_id, agent_id, revision_id).await;
    insert_caps(
        &pool,
        &[
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "cap.a",
                None,
                true,
                true,
                vec![],
                0,
            ),
            fixture_cap(
                tenant_id,
                project_id,
                revision_id,
                &agent,
                "cap.b",
                None,
                true,
                true,
                vec![],
                1,
            ),
        ],
    )
    .await;

    let key = scope_key(tenant_id, &agent);

    let mut tx = pool.begin().await.expect("begin");
    toggle_capability_in_tx(
        &mut tx,
        &pool,
        project_id,
        &key,
        "cap.a",
        false,
        &actor(),
        ToggleVia::Bulk,
        None,
    )
    .await
    .expect("entry 1");
    toggle_capability_in_tx(
        &mut tx,
        &pool,
        project_id,
        &key,
        "cap.b",
        false,
        &actor(),
        ToggleVia::Bulk,
        None,
    )
    .await
    .expect("entry 2");
    tx.commit().await.expect("commit");

    // Both overrides + both history rows committed in the one transaction.
    assert_eq!(override_count(&pool, tenant_id, project_id).await, 2);
    assert_eq!(history_count(&pool, tenant_id, &agent).await, 2);

    cleanup(&pool, tenant_id).await;
}
