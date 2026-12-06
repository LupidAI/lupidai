//! WS-V2-05 — property test: the project-access SQL's cascade set MUST
//! equal the set `scope_access.rs::effective_actions` (the authoritative
//! resolver) admits as cascade into the project.
//!
//! This guards the two-sources-of-truth risk: the hand-written cascade
//! SQL in `routes/projects.rs::get_project_access` duplicates the
//! resolver's cascade rules. If the two drift, this test fails.
//!
//! ## Parity predicate
//!
//! For each sampled operator (whose grants are ALL non-project, so any
//! project access they have arrives strictly via cascade), the resolver
//! "admits the operator as cascade into the project" iff:
//!   1. `effective_actions(project)` contains a PROJECT-plane action
//!      (derived rules 1 & 2: WorkspaceOwner/Admin always; WorkspaceEditor
//!      only if they created the project), OR
//!   2. the operator holds a TENANT-scope grant AND the workspace has
//!      `cascade_tenant_admins = TRUE` — exactly the resolver's
//!      `cascade_allowed(Tenant, Project)` gate. The resolver expresses
//!      tenant access at a project as tenant-plane actions (it never
//!      promotes a tenant role to a project role), so this disjunct
//!      reconstructs the resolver's own tenant→project applicability
//!      rule rather than the SQL's.
//!
//! Both disjuncts are the RESOLVER's logic, not a re-derivation of the
//! SQL. A WorkspaceEditor who did not create the project, and a
//! WorkspaceViewer with no project grant, are admitted by NEITHER — so
//! they must be absent from the SQL cascade set too.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`.

#![cfg(test)]

mod ws_v2_05_common;

use std::collections::HashSet;

use agentum_api::middleware::scope_access::{effective_actions, Action, ResourceRef};
use agentum_core::models::role_grant::ScopeKind;
use uuid::Uuid;
use ws_v2_05_common::{
    make_tenant_header, seed_operator, seed_project, seed_role_grant, seed_workspace, start_server,
    test_state_and_tenant,
};

/// Does the resolver admit `email` as cascade into `(workspace,
/// project)`? See the module doc-comment for the predicate.
async fn resolver_admits_cascade(
    state: &agentum_api::AppState,
    tenant_id: &str,
    email: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    cascade_flag: bool,
    has_tenant_grant: bool,
) -> bool {
    let resource = ResourceRef::Project {
        tenant_id: tenant_id.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins: cascade_flag,
    };
    let actions = effective_actions(&state.pool, email, tenant_id, &resource)
        .await
        .expect("effective_actions resolves");

    // Disjunct 1 — a project-plane action arrived via cascade.
    let has_project_action = actions.iter().any(|a| a.plane() == ScopeKind::Project);
    // Disjunct 2 — tenant grant admitted by cascade_allowed(Tenant, Project).
    let tenant_cascade = has_tenant_grant && cascade_flag;
    // Sanity: a tenant grant that cascades must surface tenant-plane
    // actions at the project (the resolver extends the tenant role's
    // static set). Asserts the resolver actually processed the grant.
    if tenant_cascade {
        assert!(
            actions.iter().any(|a| a.plane() == ScopeKind::Tenant),
            "tenant cascade must surface tenant-plane actions at the project for {email}"
        );
    }
    let _ = Action::ProjectRead; // keep the import meaningful + documented

    has_project_action || tenant_cascade
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_05_cascade_matches_resolver() {
    let (state, tenant_id) = test_state_and_tenant("wsv205_parity").await;

    // Caller — direct ProjectAdmin so it can read the access panel.
    let admin = "wsv205-parity-admin@example.com";
    // Sampled operators, none of which hold a direct/group PROJECT grant.
    let ws_owner = "wsv205-parity-wsowner@example.com"; // admitted (proj action)
    let ws_admin = "wsv205-parity-wsadmin@example.com"; // admitted (proj action)
    let editor_creator = "wsv205-parity-editor-yes@example.com"; // admitted (proj action)
    let editor_noncreator = "wsv205-parity-editor-no@example.com"; // NOT admitted
    let ws_viewer = "wsv205-parity-wsviewer@example.com"; // NOT admitted (no proj grant)
    let tenant_admin = "wsv205-parity-tadmin@example.com"; // admitted (tenant cascade)
    let tenant_viewer = "wsv205-parity-tviewer@example.com"; // admitted (tenant cascade)

    for e in [
        admin,
        ws_owner,
        ws_admin,
        editor_creator,
        editor_noncreator,
        ws_viewer,
        tenant_admin,
        tenant_viewer,
    ] {
        seed_operator(&state, &tenant_id, e).await;
    }

    let cascade_flag = true;
    let ws = seed_workspace(&state, &tenant_id, "parity", cascade_flag).await;
    let project = seed_project(&state, ws, &tenant_id, "parity-1", editor_creator).await;
    let pid = project.to_string();
    let wsid = ws.to_string();

    seed_role_grant(&state, &tenant_id, admin, "ProjectAdmin", "project", &pid).await;

    seed_role_grant(
        &state,
        &tenant_id,
        ws_owner,
        "WorkspaceOwner",
        "workspace",
        &wsid,
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        ws_admin,
        "WorkspaceAdmin",
        "workspace",
        &wsid,
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        editor_creator,
        "WorkspaceEditor",
        "workspace",
        &wsid,
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        editor_noncreator,
        "WorkspaceEditor",
        "workspace",
        &wsid,
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        ws_viewer,
        "WorkspaceViewer",
        "workspace",
        &wsid,
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        tenant_admin,
        "TenantAdmin",
        "tenant",
        &tenant_id,
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        tenant_viewer,
        "TenantViewer",
        "tenant",
        &tenant_id,
    )
    .await;

    // ── SQL side: emails the project-access endpoint returns as cascade ──
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(admin, "viewer", &tenant_id);
    let resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{ws}/projects/{project}/access"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET projects/{p}/access");
    assert_eq!(resp.status().as_u16(), 200);
    let v: serde_json::Value = resp.json().await.expect("json");
    let sql_cascade: HashSet<String> = v["rows"]
        .as_array()
        .expect("rows array")
        .iter()
        .filter(|r| r["source"].as_str() == Some("cascade"))
        .filter_map(|r| r["email"].as_str().map(str::to_string))
        .collect();

    // ── Resolver side: emails the authoritative resolver admits ──
    let candidates: &[(&str, bool)] = &[
        (ws_owner, false),
        (ws_admin, false),
        (editor_creator, false),
        (editor_noncreator, false),
        (ws_viewer, false),
        (tenant_admin, true),
        (tenant_viewer, true),
    ];
    let mut resolver_cascade: HashSet<String> = HashSet::new();
    for (email, has_tenant_grant) in candidates {
        if resolver_admits_cascade(
            &state,
            &tenant_id,
            email,
            ws,
            project,
            cascade_flag,
            *has_tenant_grant,
        )
        .await
        {
            resolver_cascade.insert(email.to_string());
        }
    }

    assert_eq!(
        sql_cascade, resolver_cascade,
        "project-access SQL cascade set must equal the resolver's cascade-admitted set\n\
         SQL: {sql_cascade:?}\nresolver: {resolver_cascade:?}"
    );

    // Spot-check the fidelity-critical members are on the agreed side.
    assert!(sql_cascade.contains(ws_owner));
    assert!(sql_cascade.contains(editor_creator));
    assert!(sql_cascade.contains(tenant_viewer));
    assert!(!sql_cascade.contains(editor_noncreator));
    assert!(!sql_cascade.contains(ws_viewer));
}
