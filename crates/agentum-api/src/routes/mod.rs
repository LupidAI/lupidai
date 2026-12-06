/// 308 deprecation shim for renamed tenant-scoped route groups.
///
/// Returns `308 Permanent Redirect` with the canonical new `Location` and an
/// `x-deprecated: true` marker. 308 preserves the request method and body, so
/// existing callers (frontend `fetch`, browsers) keep working until they are
/// repointed. `new_path` is a static, fully-qualified path (e.g.
/// `/api/v1/tenant/operators`); the 5 renamed groups have no dynamic segment
/// to reconstruct, so a static target is sufficient.
pub fn deprecated_redirect(new_path: &'static str) -> axum::response::Response {
    use axum::http::{header, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    let mut resp = (StatusCode::PERMANENT_REDIRECT, "").into_response();
    resp.headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(new_path));
    resp.headers_mut()
        .insert("x-deprecated", HeaderValue::from_static("true"));
    resp
}

pub mod addons;
pub mod admin_approval_keys;
pub mod admin_bootstrap;
pub mod admin_demo;
pub mod admin_keys;
pub mod agents;
pub mod alert_rules;
pub mod alerts;
pub mod analytics;
pub mod audit;
pub mod audit_ingest;
pub mod auth;
pub mod breach_investigation;
pub mod capabilities;
pub mod compliance;
pub mod customer_posture;
pub mod customer_tier;
pub mod data_subject_erasure;
pub mod data_subjects;
pub(crate) mod datetime_helpers;
pub mod delegation;
pub mod device;
pub mod device_health;
pub mod dlp_config;
pub mod endpoint_activity;
pub mod endpoint_allow_commands;
pub mod endpoint_logs;
pub mod endpoint_observed_commands;
pub mod endpoint_simulate_shell;
pub mod engine_dist;
pub mod engine_policy;
pub mod events;
pub mod firing_correlations;
pub mod firings;
pub mod fleets;
pub mod flight_recorder;
pub mod groups;
pub mod health;
pub mod hitl;
pub mod identity_models;
pub mod incident_snapshots;
pub mod k8s;
pub mod launcher;
pub mod mcp;
pub mod mcp_access;
pub mod mcp_proposal;
pub mod mcp_servers;
pub mod meta;
pub mod metrics;
pub mod observability_risk;
pub mod operators;
pub mod orphans;
pub mod policies;
pub mod policy_bundle;
pub mod policy_distribution;
pub mod policy_proposals;
pub mod posture_series;
pub mod projects;
pub mod projects_alerts;
pub mod projects_audit;
pub mod projects_devices_timeline;
pub mod projects_sessions;
pub mod prompt_blocklist;
pub mod push_principals;
pub mod push_token;
pub mod quota;
pub mod retention;
pub mod revisions;
pub mod schema;
pub mod scopes;
pub mod sdk;
pub mod search;
pub mod sessions;
pub mod shadow;
pub mod shell_catalog;
pub mod shell_catalog_overrides;
pub mod siem;
pub mod signup;
pub mod superadmin;
pub mod suppression_rules;
pub mod templates;
pub mod tenant_audit;
pub mod tenant_audit_keys;
pub mod tenant_break_glass;
pub mod tenant_classifications;
pub mod tenant_freeze;
pub mod tenant_idp;
pub mod tenant_settings;
pub mod tenant_usage;
pub mod tenant_webhooks;
pub mod tenants;
pub mod tokens;
pub mod tool_descriptors;
pub mod users;
pub mod vault;
pub mod webauthn;
pub mod whoami;
pub mod workspace_alerts;
pub mod workspace_alerts_heatmap;
pub mod workspace_alerts_stream;
pub mod workspace_audit;
pub mod workspace_posture;
pub mod workspaces;
