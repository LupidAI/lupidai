use utoipa::OpenApi;

/// The master OpenAPI document for agentum-api.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Agentum API",
        version = "0.1.0",
        description = "Agent identity, authentication, and policy enforcement API",
        license(name = "Lupid Personal and Internal Use License 1.0.0"),
    ),
    paths(
        // `register_agent` and its utoipa path were deleted; atomic create
        // via `POST /workspaces/:ws/projects` is the only supported way to
        // mint a project + its agent. The SDK plane keeps its own
        // `routes::sdk::sdk_register` for `POST /sdk/register`.
        crate::routes::agents::list_workspace_agents,
        crate::routes::agents::list_project_agents,
        crate::routes::agents::get_agent,
        crate::routes::agents::update_agent,
        crate::routes::agents::update_agent_status,
        crate::routes::agents::kill_agent,
        crate::routes::agents::rotate_credentials,
        crate::routes::agents::suspend_agent,
        crate::routes::agents::activate_agent,
        crate::routes::agents::quarantine_agent,
        crate::routes::sessions::start_session,
        crate::routes::sessions::get_session,
        crate::routes::health::health,
        crate::routes::health::liveness,
        crate::routes::health::readiness,
        crate::routes::tokens::issue_token,
        crate::routes::tokens::elevate_token,
        crate::routes::capabilities::issue_capability,
        crate::routes::capabilities::verify_capability,
        crate::routes::audit::query_audit,
        crate::routes::audit::query_audit_for_agent,
        crate::routes::audit::prune_audit_log,
        crate::routes::alerts::list_alerts,
        crate::routes::alerts::create_alert,
        crate::routes::alerts::ack_alert,
        crate::routes::alerts::get_alerts_dlq,
        crate::routes::hitl::list_pending,
        crate::routes::hitl::get_request,
        crate::routes::hitl::decide_request,
        crate::routes::shadow::list_shadow,
        crate::routes::shadow::record_shadow,
        crate::routes::shadow::promote_shadow,
        crate::routes::orphans::list_orphans,
        crate::routes::orphans::detect_and_alert_orphans,
        crate::routes::delegation::issue_delegation,
        crate::routes::delegation::verify_delegation,
        crate::routes::compliance::generate_report,
        crate::routes::compliance::soc2_report,
        crate::routes::compliance::pci_dss_report,
        crate::routes::compliance::hipaa_report,
        crate::routes::policies::simulate_policy,
        crate::routes::policies::load_policy_inline,
        crate::routes::policies::reload_policies,
        crate::routes::policies::list_policies,
        crate::routes::policies::get_agent_policy,
        crate::routes::policies::update_agent_policy,
        crate::routes::customer_tier::list_customer_tier,
        crate::routes::customer_tier::put_customer_tier,
        crate::routes::capabilities::list_for_scope,
        crate::routes::capabilities::put_toggle,
        crate::routes::tenant_settings::get_tenant_settings,
        crate::routes::agents::get_engine_health,
    ),
    // W4-B7 (D2 Slice-2): the first `components(schemas(...))` block. Before
    // this, the served OpenAPI document carried zero component schemas, so
    // `openapi-typescript` codegen emitted zero usable payload types (proven by
    // the B6 DIFF). These are behavior-preserving derives — `ToSchema` +
    // `#[utoipa::path(... body = T)]` are compile-time metadata only; handler
    // return types and byte-level serialization are unchanged. The
    // `EnforcementBundle` mirror for `get_agent_policy` is deferred to W4-B7b
    // (its canonical shape is a 30-field `json!` literal already drifting from
    // `agentum-pdp::EnforcementBundle`; a partial mirror = false confidence).
    components(schemas(
        crate::routes::audit::AuditEventResponse,
        crate::routes::audit::AuditQueryResponse,
        crate::routes::customer_tier::TierRow,
        crate::routes::customer_tier::TierView,
        crate::routes::capabilities::CapabilityNode,
        crate::routes::capabilities::ScopeIdentity,
        crate::routes::capabilities::CapabilityListResponse,
        crate::routes::capabilities::ToggleResponse,
        crate::routes::tenant_settings::TenantSettingsRecord,
        crate::routes::tenant_settings::ComplianceWarning,
        crate::routes::agents::EngineHealthResponse,
        crate::routes::policy_bundle::BundleSyncResponse,
    )),
    tags(
        (name = "agents", description = "Agent registration and management"),
        (name = "sessions", description = "Session lifecycle"),
        (name = "health", description = "Health and readiness probes"),
        (name = "tokens", description = "Capability token issuance and elevation"),
        (name = "capabilities", description = "Capability token issuance and verification"),
        (name = "audit", description = "Audit event querying and pruning"),
        (name = "alerts", description = "Alert management and dead letter queue"),
        (name = "hitl", description = "Human-in-the-loop approval requests"),
        (name = "shadow", description = "Shadow agent detection and promotion"),
        (name = "orphans", description = "Orphan agent detection"),
        (name = "delegation", description = "Agent delegation token issuance and verification"),
        (name = "compliance", description = "Compliance evidence reports"),
        (name = "policies", description = "Policy management and simulation"),
    ),
)]
pub struct ApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    /// W4-B7 (D2 Slice-2) prove-first evidence: the served OpenAPI document now
    /// carries the trust-bearing response schemas AND the annotated paths carry a
    /// `body` ref, so `openapi-typescript` codegen produces real payload types
    /// (the B6 DIFF proved it previously emitted zero). Fully self-contained — no
    /// server, no DB.
    #[test]
    fn openapi_registers_trust_bearing_schemas_and_body_refs() {
        let doc = ApiDoc::openapi();
        let json = serde_json::to_value(&doc).expect("openapi serializes");

        // 1. All new component schemas are present.
        let schemas = json
            .get("components")
            .and_then(|c| c.get("schemas"))
            .and_then(|s| s.as_object())
            .expect("components.schemas object exists");

        for name in [
            "AuditEventResponse",
            "AuditQueryResponse",
            "TierRow",
            "TierView",
            "CapabilityNode",
            "ScopeIdentity",
            "CapabilityListResponse",
            "ToggleResponse",
            "TenantSettingsRecord",
            "ComplianceWarning",
            "EngineHealthResponse",
            "BundleSyncResponse",
        ] {
            assert!(
                schemas.contains_key(name),
                "components.schemas missing {name}"
            );
        }

        // 2. The annotated 200 responses carry a `$ref` body pointing at a schema.
        //    Serialize the whole document to a string and assert the ref exists —
        //    utoipa emits `#/components/schemas/<Type>` for a `body = Type`.
        let doc_str = serde_json::to_string(&json).expect("stringify");
        for reffed in [
            "#/components/schemas/AuditQueryResponse",
            "#/components/schemas/TierView",
            "#/components/schemas/CapabilityListResponse",
            "#/components/schemas/ToggleResponse",
            "#/components/schemas/TenantSettingsRecord",
            "#/components/schemas/EngineHealthResponse",
        ] {
            assert!(
                doc_str.contains(reffed),
                "no path response references {reffed}"
            );
        }

        // 3. `TierRow` is referenced as an array body on the tier-list path.
        assert!(
            doc_str.contains("#/components/schemas/TierRow"),
            "TierRow not referenced by any path body"
        );
    }
}
