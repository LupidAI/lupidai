//! WS-10a item 1 — live-Postgres integration tests for the effective add-on
//! resolver (`crates/agentum-core/src/addons/resolver.rs`).
//!
//! These cover three invariants that have no plausible unit-test surface
//! because the resolver issues raw SQL against three sibling state tables:
//!
//! 1. **Layer walk (`resolver_all_four_layers`)** — incrementally seed
//!    catalog default → tenant → workspace → project and assert the
//!    resolver's `source` enum walks accordingly.
//! 2. **NULL inheritance (`resolver_null_enabled_inherits`)** — a state row
//!    with `enabled = NULL` falls through to the next scope up.
//! 3. **Mandatory short-circuit (DRIFT 10 defense-in-depth)** — even if a
//!    direct-SQL writer sets `tenant_addon_state.enabled = FALSE` for a
//!    Mandatory addon, the resolver returns `enabled=true,
//!    source=CatalogDefault`.
//!
//! Requires a live Postgres reachable at `TEST_DATABASE_URL` (or the default
//! dev URL). Marked `#[ignore]` so the workspace suite doesn't fail on dev
//! machines without Postgres; run with
//! `cargo test -p agentum-integration-tests --test ws10_addons_resolver -- --ignored`.

use agentum_core::addons::resolver::{effective_all_for_project, effective_for_project};
use agentum_core::models::{AddOnSource, Archetype, ProjectKind};
use sqlx::postgres::PgPool;
use uuid::Uuid;

fn test_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string())
}

async fn make_pg_pool() -> PgPool {
    PgPool::connect(&test_database_url())
        .await
        .expect("connect to TEST_DATABASE_URL")
}

/// Per-test fresh tenant/workspace/project. Avoids cross-test pollution.
/// The tenant is fully self-contained (UUID-as-tenant-id), and the workspace
/// + project cascade on tenant delete (FK ON DELETE CASCADE).
struct TestScope {
    tenant_id: String,
    workspace_id: Uuid,
    project_id: Uuid,
}

async fn fresh_scope(pool: &PgPool) -> TestScope {
    // Tenant id is a fresh UUID so two parallel tests cannot collide.
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws10a-test-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1, $2, $3, $4, 'ws10a@example.com')",
    )
    .bind(workspace_id)
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1, $2, $3, $4, $5, 'custom', $6, 'ws10a@example.com')",
    )
    .bind(project_id)
    .bind(workspace_id)
    .bind(&tenant_id)
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(Uuid::new_v4().to_string())
    .execute(pool)
    .await
    .expect("insert project");

    TestScope {
        tenant_id,
        workspace_id,
        project_id,
    }
}

async fn cleanup(pool: &PgPool, scope: &TestScope) {
    // FK ON DELETE CASCADE on workspaces.tenant_id, projects.workspace_id, and
    // all three *_addon_state tables drops everything in one shot.
    let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
        .bind(&scope.tenant_id)
        .execute(pool)
        .await;
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn resolver_all_four_layers() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // Use a non-Mandatory, non-archetype-recommended addon so the catalog
    // default for `Archetype::Custom` is FALSE — that gives us a clean
    // baseline (source=CatalogDefault, enabled=false) to start from.
    let addon_id = "addon.policy.hitl";

    // Layer 0 — no state rows. Source must be CatalogDefault.
    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve layer 0");
    assert!(matches!(s.source, AddOnSource::CatalogDefault), "layer 0");
    assert!(!s.enabled, "Custom + DefaultOff → enabled=false");

    // Layer 1 — tenant row, enabled=true. Source must be Tenant.
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled) VALUES ($1, $2, TRUE)",
    )
    .bind(&scope.tenant_id)
    .bind(addon_id)
    .execute(&pool)
    .await
    .expect("insert tenant row");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve layer 1");
    assert!(matches!(s.source, AddOnSource::Tenant), "layer 1");
    assert!(s.enabled, "tenant=true");

    // Layer 2 — workspace row, enabled=false. Workspace explicit overrides
    // tenant. Source must be Workspace.
    sqlx::query(
        "INSERT INTO workspace_addon_state (workspace_id, addon_id, enabled) \
         VALUES ($1, $2, FALSE)",
    )
    .bind(scope.workspace_id)
    .bind(addon_id)
    .execute(&pool)
    .await
    .expect("insert workspace row");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve layer 2");
    assert!(matches!(s.source, AddOnSource::Workspace), "layer 2");
    assert!(!s.enabled, "workspace=false overrides tenant=true");

    // Layer 3 — project row, enabled=true. Project explicit overrides
    // workspace. Source must be Project.
    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled) \
         VALUES ($1, $2, TRUE)",
    )
    .bind(scope.project_id)
    .bind(addon_id)
    .execute(&pool)
    .await
    .expect("insert project row");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve layer 3");
    assert!(matches!(s.source, AddOnSource::Project), "layer 3");
    assert!(s.enabled, "project=true overrides workspace=false");

    cleanup(&pool, &scope).await;
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn resolver_null_enabled_inherits() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let addon_id = "addon.policy.hitl";

    // Tenant row says TRUE. Workspace row says NULL (inherit). Project row
    // says NULL (inherit). The effective answer must walk to tenant.
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled) VALUES ($1, $2, TRUE)",
    )
    .bind(&scope.tenant_id)
    .bind(addon_id)
    .execute(&pool)
    .await
    .expect("insert tenant row");

    sqlx::query(
        "INSERT INTO workspace_addon_state (workspace_id, addon_id, enabled) \
         VALUES ($1, $2, NULL)",
    )
    .bind(scope.workspace_id)
    .bind(addon_id)
    .execute(&pool)
    .await
    .expect("insert workspace row with NULL enabled");

    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled) \
         VALUES ($1, $2, NULL)",
    )
    .bind(scope.project_id)
    .bind(addon_id)
    .execute(&pool)
    .await
    .expect("insert project row with NULL enabled");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve NULL-inherit chain");

    assert!(
        matches!(s.source, AddOnSource::Tenant),
        "expected source=Tenant after NULL→NULL→tenant chain, got {:?}",
        s.source
    );
    assert!(s.enabled, "tenant explicit TRUE survives the inherit chain");

    cleanup(&pool, &scope).await;
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn mandatory_resolver_short_circuit_defense_in_depth() {
    // DRIFT 10: a direct-SQL writer sets `tenant_addon_state.enabled=FALSE`
    // for a Mandatory addon. WS-11's PATCH gate would refuse, but raw SQL
    // bypasses it. The resolver MUST still report enabled=true to keep the
    // Mandatory invariant.
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let addon_id = "addon.audit.core"; // Mandatory.

    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled, config) \
         VALUES ($1, $2, FALSE, '{}'::jsonb)",
    )
    .bind(&scope.tenant_id)
    .bind(addon_id)
    .execute(&pool)
    .await
    .expect("direct-SQL bypass insert");

    // Single-row resolver.
    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve mandatory");

    assert!(s.enabled, "Mandatory short-circuits to enabled=true");
    assert!(
        matches!(s.source, AddOnSource::CatalogDefault),
        "Mandatory short-circuit must report source=CatalogDefault, got {:?}",
        s.source
    );
    assert_eq!(s.addon_id, addon_id);

    // Bulk resolver — same short-circuit logic must apply (WS-10a item 3
    // mirrors the single-row contract byte-for-byte).
    let all = effective_all_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
    )
    .await
    .expect("bulk resolve");

    let mandatory = all
        .iter()
        .find(|s| s.addon_id == addon_id)
        .expect("bulk includes Mandatory addon row");
    assert!(mandatory.enabled, "bulk path mirrors short-circuit");
    assert!(
        matches!(mandatory.source, AddOnSource::CatalogDefault),
        "bulk path reports source=CatalogDefault for Mandatory"
    );

    cleanup(&pool, &scope).await;
}

// ─── WS-FE-BACKEND-PREREQS Section D — inheritance split ────────────────────
//
// `EffectiveAddOnState` now carries `inherited_config` and `override_config`
// for the "Override at project" drawer UX. Three cases:
//
// 1. **Inherited-only** — workspace row has config, no project row. The
//    resolver returns `override_config = None` and `inherited_config =
//    Some(workspace config)`.
// 2. **Overridden** — workspace row has config + project row has different
//    config. `override_config = Some(project config literal)` and
//    `inherited_config` is the workspace-only merge.
// 3. **No inheritance** — no state rows at any scope. Both fields are
//    `Some(empty object)` because `deep_merge_configs(None, None, None)`
//    returns an empty JSON object (the catalog stores `config_schema`, not
//    `default_config` — see `deep_merge_configs` docstring).

use serde_json::json;

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn inheritance_split_workspace_only() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let addon_id = "addon.policy.hitl";

    // Workspace row with config; no project row.
    sqlx::query(
        "INSERT INTO workspace_addon_state (workspace_id, addon_id, enabled, config) \
         VALUES ($1, $2, TRUE, $3::jsonb)",
    )
    .bind(scope.workspace_id)
    .bind(addon_id)
    .bind(json!({"approvers": ["ws@example.com"]}).to_string())
    .execute(&pool)
    .await
    .expect("seed workspace row");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve");

    assert!(
        s.override_config.is_none(),
        "no project row → override_config must be None; got {:?}",
        s.override_config
    );
    let inherited = s.inherited_config.expect("inherited_config populated");
    assert_eq!(
        inherited,
        json!({"approvers": ["ws@example.com"]}),
        "inherited_config must mirror workspace config"
    );

    cleanup(&pool, &scope).await;
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn inheritance_split_project_override() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let addon_id = "addon.policy.hitl";

    sqlx::query(
        "INSERT INTO workspace_addon_state (workspace_id, addon_id, enabled, config) \
         VALUES ($1, $2, TRUE, $3::jsonb)",
    )
    .bind(scope.workspace_id)
    .bind(addon_id)
    .bind(json!({"approvers": ["ws@example.com"]}).to_string())
    .execute(&pool)
    .await
    .expect("seed workspace row");

    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled, config) \
         VALUES ($1, $2, TRUE, $3::jsonb)",
    )
    .bind(scope.project_id)
    .bind(addon_id)
    .bind(json!({"approvers": ["pj@example.com"]}).to_string())
    .execute(&pool)
    .await
    .expect("seed project row");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve");

    // Override path — both fields populated.
    let inherited = s.inherited_config.expect("inherited_config populated");
    let override_cfg = s.override_config.expect("override_config populated");
    assert_eq!(
        inherited,
        json!({"approvers": ["ws@example.com"]}),
        "inherited_config = workspace alone (no project layer)"
    );
    assert_eq!(
        override_cfg,
        json!({"approvers": ["pj@example.com"]}),
        "override_config = project row's `config` verbatim"
    );
    // Final merged config wins on conflicting keys (project beats workspace).
    assert_eq!(
        s.config,
        json!({"approvers": ["pj@example.com"]}),
        "final config = project override"
    );

    cleanup(&pool, &scope).await;
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn inheritance_split_no_state_rows() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let addon_id = "addon.policy.hitl";

    // No state rows at any scope.
    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        addon_id,
    )
    .await
    .expect("resolve");

    assert!(
        s.override_config.is_none(),
        "no project row → override_config must be None"
    );
    // `inherited_config` is `Some(empty object)` — the resolver always
    // computes the merge, even when every input layer is absent (the
    // result is `{}` per `deep_merge_configs` semantics).
    let inherited = s.inherited_config.expect("inherited_config populated");
    assert_eq!(
        inherited,
        json!({}),
        "no rows → inherited_config = empty object"
    );

    cleanup(&pool, &scope).await;
}

// ─── WS-MC-05 — kind filter (resolver-level) ─────────────────────────────────

/// Negative case: `effective_for_project` with `kind=Agent` MUST reject an
/// Endpoint-only addon (`addon.enforcement.endpoint-shield`) via the typed
/// `EffectiveResolveError::KindMismatch` variant. This is the resolver's
/// read-side guard that mirrors the route-layer 400 — direct-SQL writers
/// cannot smuggle a cross-plane addon into a project.
#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn ws_mc_05_kind_mismatch_rejects_endpoint_addon_on_agent_project() {
    use agentum_core::addons::resolver::EffectiveResolveError;
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let res = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.enforcement.endpoint-shield",
    )
    .await;

    match res {
        Err(EffectiveResolveError::KindMismatch { addon_id, kind }) => {
            assert_eq!(addon_id, "addon.enforcement.endpoint-shield");
            assert!(matches!(kind, ProjectKind::Agent));
        }
        other => panic!("expected KindMismatch, got {other:?}"),
    }

    cleanup(&pool, &scope).await;
}

/// Negative case (symmetric): an Agent-plane addon
/// (`addon.enforcement.forward-proxy`) MUST be rejected on a `kind=Endpoint`
/// project.
#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn ws_mc_05_kind_mismatch_rejects_agent_addon_on_endpoint_project() {
    use agentum_core::addons::resolver::EffectiveResolveError;
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let res = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Endpoint,
        "addon.enforcement.forward-proxy",
    )
    .await;

    assert!(
        matches!(res, Err(EffectiveResolveError::KindMismatch { .. })),
        "expected KindMismatch for forward-proxy on Endpoint project, got {res:?}"
    );

    cleanup(&pool, &scope).await;
}

/// Positive case: cross-plane neutrals (`addon.audit.core`, `addon.policy.hitl`)
/// MUST resolve successfully for both `Agent` and `Endpoint` kinds.
#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn ws_mc_05_cross_plane_neutrals_resolve_for_both_kinds() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    for kind in [ProjectKind::Agent, ProjectKind::Endpoint] {
        for addon_id in ["addon.audit.core", "addon.policy.hitl"] {
            let s = effective_for_project(
                &pool,
                scope.project_id,
                scope.workspace_id,
                &scope.tenant_id,
                Archetype::Custom,
                kind,
                addon_id,
            )
            .await
            .unwrap_or_else(|e| {
                panic!("cross-plane neutral {addon_id} must resolve for {kind:?}: {e:?}")
            });
            assert_eq!(s.addon_id, addon_id);
        }
    }

    cleanup(&pool, &scope).await;
}

/// Bulk path — `effective_all_for_project` with a real project_id and
/// `kind=Agent` MUST filter out the three Endpoint-only entries.
#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn ws_mc_05_bulk_filters_endpoint_addons_on_agent_project() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let all = effective_all_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
    )
    .await
    .expect("bulk resolve");

    let ids: Vec<&str> = all.iter().map(|s| s.addon_id.as_str()).collect();
    assert!(
        !ids.contains(&"addon.enforcement.endpoint-shield"),
        "Agent project must not include endpoint-shield; got {ids:?}"
    );
    assert!(
        !ids.contains(&"addon.enforcement.endpoint-ebpf"),
        "Agent project must not include endpoint-ebpf; got {ids:?}"
    );
    assert!(
        !ids.contains(&"addon.observability.endpoint-audit"),
        "Agent project must not include observability.endpoint-audit; got {ids:?}"
    );
    // Cross-plane neutrals still present.
    assert!(
        ids.contains(&"addon.audit.core"),
        "Agent project must include cross-plane audit.core; got {ids:?}"
    );

    cleanup(&pool, &scope).await;
}

/// Bulk path symmetric — `kind=Endpoint` MUST filter out F-series Agent-only
/// entries.
#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn ws_mc_05_bulk_filters_agent_addons_on_endpoint_project() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    let all = effective_all_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Endpoint,
    )
    .await
    .expect("bulk resolve");

    let ids: Vec<&str> = all.iter().map(|s| s.addon_id.as_str()).collect();
    assert!(
        !ids.contains(&"addon.enforcement.forward-proxy"),
        "Endpoint project must not include forward-proxy; got {ids:?}"
    );
    assert!(
        !ids.contains(&"addon.enforcement.framework-hooks"),
        "Endpoint project must not include framework-hooks; got {ids:?}"
    );
    // Endpoint-only entries present.
    assert!(
        ids.contains(&"addon.enforcement.endpoint-shield"),
        "Endpoint project must include endpoint-shield; got {ids:?}"
    );

    cleanup(&pool, &scope).await;
}
