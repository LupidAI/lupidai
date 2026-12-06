//! WS-V2-05 — `GET /workspaces/{ws}/projects/{p}/access` four arms.
//!
//! Exercises all four UNION arms, with the load-bearing assertion being
//! the WorkspaceEditor creator-gating fidelity (derived rule 2): a
//! WorkspaceEditor who did NOT create the project does NOT appear in the
//! cascade; one who DID create it appears as `ProjectAdmin`.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`.

#![cfg(test)]

mod ws_v2_05_common;

use ws_v2_05_common::{
    make_tenant_header, seed_group, seed_group_membership, seed_group_role_grant, seed_operator,
    seed_project, seed_role_grant, seed_workspace, start_server, test_state_and_tenant,
};

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_05_project_access_four_arms() {
    let (state, tenant_id) = test_state_and_tenant("wsv205_pj_arms").await;

    let admin = "wsv205-pj-admin@example.com"; // caller (direct ProjectAdmin)
    let direct_viewer = "wsv205-pj-direct@example.com"; // Arm 1
    let group_member = "wsv205-pj-group@example.com"; // Arm 2
    let ws_owner = "wsv205-pj-wsowner@example.com"; // Arm 3 (always)
    let editor_creator = "wsv205-pj-editor-yes@example.com"; // Arm 3 (creator-gated, present)
    let editor_noncreator = "wsv205-pj-editor-no@example.com"; // Arm 3 (creator-gated, absent)
    let tenant_admin = "wsv205-pj-tadmin@example.com"; // Arm 4 (tenant cascade)
    for e in [
        admin,
        direct_viewer,
        group_member,
        ws_owner,
        editor_creator,
        editor_noncreator,
        tenant_admin,
    ] {
        seed_operator(&state, &tenant_id, e).await;
    }

    // cascade_tenant_admins = TRUE so Arm 4 fires.
    let ws = seed_workspace(&state, &tenant_id, "pj-arms", true).await;
    // The project is CREATED BY editor_creator.
    let project = seed_project(&state, ws, &tenant_id, "pj-arms-1", editor_creator).await;
    let pid = project.to_string();

    // Caller — direct ProjectAdmin so it can read the access panel.
    seed_role_grant(&state, &tenant_id, admin, "ProjectAdmin", "project", &pid).await;

    // Arm 1 — direct project grant.
    seed_role_grant(
        &state,
        &tenant_id,
        direct_viewer,
        "ProjectViewer",
        "project",
        &pid,
    )
    .await;

    // Arm 2 — group-mediated project grant.
    let group = seed_group(&state, &tenant_id, "pj-arms-grp").await;
    seed_group_membership(&state, group, group_member).await;
    seed_group_role_grant(&state, &tenant_id, group, "ProjectEditor", "project", &pid).await;

    // Arm 3 — workspace cascades.
    seed_role_grant(
        &state,
        &tenant_id,
        ws_owner,
        "WorkspaceOwner",
        "workspace",
        &ws.to_string(),
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        editor_creator,
        "WorkspaceEditor",
        "workspace",
        &ws.to_string(),
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        editor_noncreator,
        "WorkspaceEditor",
        "workspace",
        &ws.to_string(),
    )
    .await;

    // Arm 4 — tenant cascade (all roles when flag set).
    seed_role_grant(
        &state,
        &tenant_id,
        tenant_admin,
        "TenantAdmin",
        "tenant",
        &tenant_id,
    )
    .await;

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
    assert_eq!(
        v["workspace_id"].as_str(),
        Some(ws.to_string().as_str()),
        "ProjectAccessResponse carries the parent workspace_id"
    );
    let rows = v["rows"].as_array().expect("rows array");

    let find = |email: &str, source: &str| -> Vec<serde_json::Value> {
        rows.iter()
            .filter(|r| r["email"].as_str() == Some(email) && r["source"].as_str() == Some(source))
            .cloned()
            .collect()
    };

    // Arm 1.
    assert_eq!(find(direct_viewer, "direct").len(), 1, "Arm 1 direct row");
    assert_eq!(find(direct_viewer, "direct")[0]["role"], "ProjectViewer");

    // Arm 2.
    assert_eq!(find(group_member, "group").len(), 1, "Arm 2 group row");
    assert_eq!(find(group_member, "group")[0]["role"], "ProjectEditor");

    // Arm 3 — WorkspaceOwner cascades as ProjectAdmin (always).
    let owner_cascade = find(ws_owner, "cascade");
    assert_eq!(owner_cascade.len(), 1, "Arm 3 WorkspaceOwner cascade");
    assert_eq!(owner_cascade[0]["role"], "ProjectAdmin");

    // Arm 3 fidelity — the editor who CREATED the project is present as
    // ProjectAdmin.
    let creator_cascade = find(editor_creator, "cascade");
    assert_eq!(
        creator_cascade.len(),
        1,
        "creator WorkspaceEditor must appear in cascade; got {creator_cascade:?}"
    );
    assert_eq!(creator_cascade[0]["role"], "ProjectAdmin");

    // Arm 3 fidelity — the editor who did NOT create the project is
    // ABSENT (no cascade row at all).
    assert!(
        find(editor_noncreator, "cascade").is_empty(),
        "non-creator WorkspaceEditor must NOT cascade into the project"
    );

    // Arm 4 — tenant cascade carries the raw tenant role.
    let tenant_cascade = find(tenant_admin, "cascade");
    assert_eq!(tenant_cascade.len(), 1, "Arm 4 tenant cascade");
    assert_eq!(tenant_cascade[0]["role"], "TenantAdmin");
}
