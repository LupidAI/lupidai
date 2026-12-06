//! Obs-Risk RBAC integration coverage (Tasks 5.1 + 5.2 of the 2026-06-06
//! risk-driven observability plan).
//!
//! Cedar gates on `/risk` routes (per
//! `crates/agentum-api/src/routes/observability_risk.rs:593-626`):
//!   - `/api/v1/tenant/risk`                            → `TenantAuditReadCrossWorkspace`
//!   - `/api/v1/workspaces/{ws}/risk`                   → `WorkspaceAuditRead`
//!   - `/api/v1/workspaces/{ws}/projects/{p}/risk`      → `WorkspaceAuditRead`
//!   - `/api/v1/workspaces/{ws}/projects/{p}/fleets/{f}/risk` → `WorkspaceAuditRead`
//!
//! Roles relied on (per `crates/agentum-api/src/middleware/scope_access.rs`):
//!   - `TenantOwner` (tenant-scoped) grants `TenantAuditReadCrossWorkspace` — see :442.
//!   - `WorkspaceViewer` (workspace-scoped) grants `WorkspaceAuditRead` — see :549-557.
//!
//! All cases are gated `#[ignore]` per `.claude/rules/tests.md`: they
//! require live Postgres + ClickHouse + Scylla. Run via:
//!   `cargo test -p agentum-integration-tests --test obs_risk_rbac -- --ignored --nocapture`
//!
//! The default `cargo test -p agentum-integration-tests --test obs_risk_rbac`
//! must report 0 ran / 4 ignored — that is the green bar without infra.

#![cfg(test)]

mod ws_v2_05_common;

#[allow(unused_imports)]
use ws_v2_05_common::{
    make_tenant_header, seed_operator, seed_project, seed_role_grant, seed_workspace, start_server,
    test_state_and_tenant,
};

/// PII / event-body field names that must never appear in any `/risk`
/// JSON payload. Task 5.2 invariant.
///
/// The risk surface aggregates *counts and bands* only; raw request /
/// response bodies, decrypted prompts and user emails belong on the
/// audit-event detail surface, not here. If any of these strings shows
/// up in `to_string()`-serialised JSON, the handler has leaked PII
/// upstream — surface the leak; do not relax the assertion.
const FORBIDDEN_FIELDS: &[&str] = &[
    "raw_request_body",
    "raw_response_body",
    "decrypted_prompt",
    "email",
];

// ────────────────────────────────────────────────────────────────────────
// Task 5.1 — RBAC matrix
// ────────────────────────────────────────────────────────────────────────

/// Admin reaches `/api/v1/tenant/risk` → 200.
///
/// `TenantOwner` (tenant-scoped grant) carries
/// `TenantAuditReadCrossWorkspace`, the action gated by the route.
#[tokio::test]
#[ignore = "requires live PG + ClickHouse + Scylla"]
async fn tenant_risk_allowed_for_admin() {
    let (state, tenant_id) = test_state_and_tenant("obsrisk_tenant").await;
    let admin = "obsrisk-tenant-admin@example.com";
    seed_operator(&state, &tenant_id, admin).await;
    seed_role_grant(
        &state,
        &tenant_id,
        admin,
        "TenantOwner",
        "tenant",
        &tenant_id,
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(admin, "admin", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/risk"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /tenant/risk");
    assert_eq!(
        resp.status().as_u16(),
        200,
        "TenantOwner with TenantAuditReadCrossWorkspace must reach /tenant/risk"
    );
}

/// Workspace-scoped Viewer reaches `/api/v1/workspaces/{ws}/risk` (own
/// workspace) → 200.
#[tokio::test]
#[ignore = "requires live PG + ClickHouse + Scylla"]
async fn workspace_risk_allowed_for_workspace_member_viewer() {
    let (state, tenant_id) = test_state_and_tenant("obsrisk_ws_ok").await;
    let viewer = "obsrisk-ws-viewer@example.com";
    seed_operator(&state, &tenant_id, viewer).await;

    let ws = seed_workspace(&state, &tenant_id, "obsrisk-ws-ok", false).await;
    seed_role_grant(
        &state,
        &tenant_id,
        viewer,
        "WorkspaceViewer",
        "workspace",
        &ws.to_string(),
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(viewer, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/workspaces/{ws}/risk"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /workspaces/{ws}/risk");
    assert_eq!(
        resp.status().as_u16(),
        200,
        "WorkspaceViewer with WorkspaceAuditRead must reach own workspace /risk"
    );
}

/// Non-member viewer hitting another workspace's `/risk` → 403.
///
/// Same tenant, different workspace, no workspace-scoped grant. The
/// workspace exists in-tenant (so the middleware resolves a tenant-bound
/// resource and does NOT 404), but `require_action(WorkspaceAuditRead)`
/// fails because the operator's effective action set on `ws_other` is
/// empty.
#[tokio::test]
#[ignore = "requires live PG + ClickHouse + Scylla"]
async fn workspace_risk_denied_for_non_member_viewer() {
    let (state, tenant_id) = test_state_and_tenant("obsrisk_ws_deny").await;
    let outsider = "obsrisk-ws-outsider@example.com";
    seed_operator(&state, &tenant_id, outsider).await;

    // Two workspaces in the SAME tenant. Outsider has a grant on `ws_own`
    // only — the request hits `ws_other` and must 403, not 404.
    let ws_own = seed_workspace(&state, &tenant_id, "obsrisk-own", false).await;
    let ws_other = seed_workspace(&state, &tenant_id, "obsrisk-other", false).await;
    seed_role_grant(
        &state,
        &tenant_id,
        outsider,
        "WorkspaceViewer",
        "workspace",
        &ws_own.to_string(),
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    // Use the lowest-privilege HMAC role so no tenant-plane cascade
    // accidentally satisfies the action gate.
    let header = make_tenant_header(outsider, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/workspaces/{ws_other}/risk"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /workspaces/{ws_other}/risk");
    assert_eq!(
        resp.status().as_u16(),
        403,
        "non-member viewer on another workspace must 403, not 404 or 200"
    );
}

// ────────────────────────────────────────────────────────────────────────
// Task 5.2 — PII / event-body leak guard
// ────────────────────────────────────────────────────────────────────────

/// Operator hits `/api/v1/workspaces/{ws}/risk`; serialised body must
/// contain none of the forbidden field names.
///
/// The risk surface is a counts + bands aggregate — it has no business
/// surfacing `raw_request_body`, `raw_response_body`, `decrypted_prompt`
/// or `email`. If any appears, the handler is leaking PII upstream and
/// the assertion must surface that, not be relaxed.
#[tokio::test]
#[ignore = "requires live PG + ClickHouse + Scylla"]
async fn risk_response_contains_no_event_bodies_or_pii() {
    let (state, tenant_id) = test_state_and_tenant("obsrisk_pii").await;
    let operator = "obsrisk-pii-operator@example.com";
    seed_operator(&state, &tenant_id, operator).await;

    let ws = seed_workspace(&state, &tenant_id, "obsrisk-pii", false).await;
    // Seed a project too so the workspace `/risk` response has at least
    // one populated child slot to scan.
    let _project = seed_project(&state, ws, &tenant_id, "obsrisk-pii-proj", operator).await;

    seed_role_grant(
        &state,
        &tenant_id,
        operator,
        "WorkspaceViewer",
        "workspace",
        &ws.to_string(),
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(operator, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/workspaces/{ws}/risk"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /workspaces/{ws}/risk");
    assert_eq!(resp.status().as_u16(), 200, "PII guard test must 200 first");

    let body: serde_json::Value = resp.json().await.expect("json");
    let serialised = body.to_string();

    for forbidden in FORBIDDEN_FIELDS {
        assert!(
            !serialised.contains(forbidden),
            "/risk response must not contain `{forbidden}`; serialised body was: {serialised}",
        );
    }
}
