//! Project primitive.
//!
//! A `Project` belongs to exactly one workspace and holds exactly one agent
//! (1:1; `agent_id` set once via the dedicated `/onboard-agent` route). Schema
//! lives in `migrations/108_projects.sql`; the `agent_id` FK is attached in
//! `migrations/113_agents_attach_project.sql`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{error::AgentumError, DbPool};

/// Project archetype.
///
/// v1 wizard surfaces the first four; the remaining variants are reserved
/// for v1.5+ but accepted at the schema layer to avoid future migration
/// churn. Stored as `TEXT` per `migrations/108_projects.sql:11`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum Archetype {
    // v1 — wizard shows these.
    InternalCopilot,
    ProprietaryOrchestrator,
    PermissionAwareGraph,
    Custom,
    // Reserved (v1.5+) — wizard does NOT show but schema accepts.
    AgentNativeOnPrem,
    MultiAgentOrchestrator,
    VendorRuntimeCustomerBuilds,
    VendorFrameworkCustomerDeploys,
    OssMultiUserChat,
}

/// Mode-choice the operator picked in the project-creation wizard.
///
/// Stored on `projects.kind` per migration 134. Default `Agent`. Immutable
/// after first enrol (`projects.kind_locked_at IS NOT NULL`). The lock flip
/// happens in the enrol handler; this crate owns the type + the idempotent
/// helper.
///
/// * `Agent` — SDK-plane project. Agent is registered via `/sdk/register`
///   or the atomic create-project mint. No device binding.
/// * `Endpoint` — Endpoint-plane project. Agent is bound to a `devices` row
///   at enrol time via `/device/enroll` or `/launcher/enroll`.
/// * `Infra` — Infra/K8s agent-class project (Wave 3). Behaviourally inert
///   in this slice: it is a first-class, storable kind that behaves EXACTLY
///   like `Agent` everywhere. Enrol remains closed for `Infra` (W3-S3 opens
///   it); Infra-specific runtime paths land in later slices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum ProjectKind {
    #[default]
    Agent,
    Endpoint,
    Infra,
}

/// Endpoint-mode target platform. Linux ships v1; macOS/Windows are
/// "Coming soon" placeholders carried in the schema so they ship without
/// another migration. The API layer rejects mac/Windows in `target_platforms`
/// with 422 `endpoint_platform_unsupported` until the daemon stubs ship.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum TargetPlatform {
    Linux,
    Macos,
    Windows,
}

/// Operator hint for the Linux endpoint deployment tier. `Auto`
/// (default) lets the daemon auto-detect eBPF viability per device. `Ebpf`
/// installs eBPF where viable + audit-trails fallback on incompatible
/// devices. `Iptables` forces the classic tier even where eBPF would work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum LinuxTierPreference {
    Auto,
    Ebpf,
    Iptables,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct Project {
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub tenant_id: String,
    pub name: String,
    pub slug: String,
    pub archetype: Archetype,
    /// `None` until onboarded; immutable post-onboarding.
    pub agent_id: Option<String>,
    /// Mode-choice (SDK-plane vs endpoint-plane). Defaults to
    /// `Agent` for legacy rows + wizard payloads that omit `kind`.
    #[serde(default)]
    pub kind: ProjectKind,
    /// When the kind became immutable. NULL until the enrol handler
    /// flips it on first successful enrol.
    #[serde(default)]
    pub kind_locked_at: Option<DateTime<Utc>>,
    pub created_by_email: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub delete_purge_after: Option<DateTime<Utc>>,
    /// Cascade-RBAC self-approve threshold for Revisions in this
    /// project. `Owner` (default, strictest) means only Owners can self-
    /// approve their own Revision. `Admin` (cascade enabled) lets Owners
    /// AND Admins self-approve. Operators NEVER self-approve regardless
    /// of this value; that invariant lives in `approval.rs::check_sod`.
    ///
    /// Stored as a TEXT column with a CHECK constraint
    /// (`approval_threshold_role IN ('Owner', 'Admin')`) — see
    /// migration 161.
    #[serde(default = "default_approval_threshold_role")]
    pub approval_threshold_role: String,
}

fn default_approval_threshold_role() -> String {
    "Owner".to_string()
}

/// Flip `kind_locked_at` from NULL to the current time exactly once.
///
/// Idempotent: the `WHERE kind_locked_at IS NULL` guard makes a second call a
/// no-op. Called from the `/sdk/register` and `/device/enroll` handlers after
/// the first successful enrol against a given project. No-op when the project
/// does not exist (caller has already validated scope).
///
/// The timestamp is bound from `Utc::now().to_rfc3339()` rather than via
/// `NOW()` so the query stays portable across `AnyPool` backends (matches
/// the convention in `crates/agentum-api/src/routes/projects.rs`).
pub async fn lock_kind_after_enrol(pool: &DbPool, project_id: Uuid) -> Result<(), AgentumError> {
    sqlx::query(
        "UPDATE projects \
            SET kind_locked_at = $1::timestamptz \
          WHERE project_id = $2::uuid \
            AND kind_locked_at IS NULL",
    )
    .bind(Utc::now().to_rfc3339())
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(AgentumError::Database)
}

/// The agent half of an atomic create-project request.
///
/// Every project is born with an agent (`projects.agent_id` is NOT NULL),
/// so the create endpoint mints the agent in the same transaction. Only
/// `name` is required; everything else mirrors the `/onboard-agent` wizard's
/// optional fields. `owner_email` is backfilled from the authenticated
/// operator when blank (matches `onboard_agent`).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct CreateProjectAgentPayload {
    pub name: String,
    /// Backfilled from the operator's email when left blank — matches the
    /// `onboard_agent` convention so the wizard need not collect it.
    #[serde(default)]
    pub owner_email: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub framework: String,
    #[serde(default)]
    pub declared_tools: Vec<String>,
    #[serde(default)]
    pub data_classes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateProjectRequest {
    pub name: String,
    pub slug: Option<String>,
    /// Optional. Required for `kind = "agent"` (validated in the handler);
    /// MUST be `None` for `kind = "endpoint"`.
    #[serde(default)]
    pub archetype: Option<Archetype>,
    /// Mode-choice from the wizard. Defaults to `Agent` for backward compat:
    /// older wizard clients omit the field, so defaulting to `Agent` matches
    /// the historical SDK-plane behavior.
    #[serde(default)]
    pub kind: ProjectKind,
    /// Endpoint-only: target platforms. Required for endpoint kind
    /// (validated in handler). Linux is the only platform that ships v1; the
    /// handler returns 422 `endpoint_platform_unsupported` for mac/Windows.
    #[serde(default)]
    pub target_platforms: Option<Vec<TargetPlatform>>,
    /// Endpoint-only: Linux deployment tier hint. Required when
    /// Linux ∈ target_platforms (validated in handler). Defaults left to the
    /// frontend; the API does not auto-default it.
    #[serde(default)]
    pub linux_tier_preference: Option<LinuxTierPreference>,
    /// Optional: enable a set of add-ons at creation time (recommended per
    /// archetype).
    pub initial_addons: Option<Vec<String>>,
    /// Required agent payload. Orphan projects (no agent) are now
    /// unrepresentable: the create endpoint mints this agent in the same
    /// transaction that inserts the project row.
    pub agent: CreateProjectAgentPayload,
}

/// `PATCH /api/v1/workspaces/{ws_id}/projects/{p_id}`.
///
/// `archetype` and `agent_id` are NOT updatable here — archetype is set at
/// creation; `agent_id` is set exactly once via the dedicated `/onboard-agent`
/// route and is immutable thereafter.
#[derive(Clone, Debug, Deserialize)]
pub struct UpdateProjectRequest {
    pub name: Option<String>,
    pub slug: Option<String>,
}

/// The canonical scope tuple for a request. Used by the scope-resolution
/// middleware and agent resolver. Request-scoped, never persisted.
#[derive(Clone, Debug)]
pub struct ProjectScope {
    pub tenant_id: String,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_project() -> Project {
        Project {
            project_id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            tenant_id: "tenant-a".into(),
            name: "Sales Copilot".into(),
            slug: "sales-copilot".into(),
            archetype: Archetype::InternalCopilot,
            agent_id: None,
            kind: ProjectKind::Agent,
            kind_locked_at: None,
            created_by_email: "admin@lupid.local".into(),
            created_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            updated_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            deleted_at: None,
            delete_purge_after: None,
            approval_threshold_role: default_approval_threshold_role(),
        }
    }

    #[test]
    fn project_serde_round_trip() {
        let p = sample_project();
        let json = serde_json::to_string(&p).unwrap();
        let parsed: Project = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.project_id, p.project_id);
        assert_eq!(parsed.archetype, Archetype::InternalCopilot);
        assert_eq!(parsed.agent_id, None);
    }

    #[test]
    fn archetype_snake_case_on_wire() {
        let json = serde_json::to_string(&Archetype::InternalCopilot).unwrap();
        assert_eq!(json, "\"internal_copilot\"");
        let json = serde_json::to_string(&Archetype::PermissionAwareGraph).unwrap();
        assert_eq!(json, "\"permission_aware_graph\"");
        let json = serde_json::to_string(&Archetype::OssMultiUserChat).unwrap();
        assert_eq!(json, "\"oss_multi_user_chat\"");

        let parsed: Archetype = serde_json::from_str("\"custom\"").unwrap();
        assert_eq!(parsed, Archetype::Custom);
    }

    #[test]
    fn create_request_parses_archetype_and_addons() {
        let req: CreateProjectRequest = serde_json::from_str(
            r#"{"name":"Bot","archetype":"internal_copilot","initial_addons":["pii_masking"],
                "agent":{"name":"bot-agent"}}"#,
        )
        .unwrap();
        assert_eq!(req.archetype, Some(Archetype::InternalCopilot));
        assert_eq!(
            req.initial_addons.as_deref(),
            Some(&["pii_masking".into()][..])
        );
        assert_eq!(req.agent.name, "bot-agent");
        // Optional agent fields default when omitted from the wire payload.
        assert!(req.agent.owner_email.is_empty());
        assert!(req.agent.declared_tools.is_empty());
        // `kind` defaults to `Agent` when omitted from the wire payload
        // (older wizard clients).
        assert_eq!(req.kind, ProjectKind::Agent);
    }

    /// `kind: "endpoint"` round-trip on the wire payload. The wizard emits
    /// `kind` explicitly; older clients continue to omit it (covered by the
    /// test above).
    #[test]
    fn create_request_round_trips_endpoint_kind() {
        let req: CreateProjectRequest = serde_json::from_str(
            r#"{"name":"Endpoint","archetype":"internal_copilot","kind":"endpoint",
                "agent":{"name":"endpoint-agent"}}"#,
        )
        .unwrap();
        assert_eq!(req.kind, ProjectKind::Endpoint);
        assert_eq!(req.agent.name, "endpoint-agent");
    }

    #[test]
    fn update_request_all_fields_optional() {
        let req: UpdateProjectRequest = serde_json::from_str("{}").unwrap();
        assert!(req.name.is_none());
        assert!(req.slug.is_none());
    }

    #[test]
    fn project_scope_carries_all_three_dims() {
        let s = ProjectScope {
            tenant_id: "tenant-a".into(),
            workspace_id: Uuid::nil(),
            project_id: Uuid::nil(),
        };
        // Just exercise Clone + field access.
        let s2 = s.clone();
        assert_eq!(s.tenant_id, s2.tenant_id);
    }

    #[test]
    #[ignore = "requires live Postgres; covered in integration tests once WS-07 lands"]
    fn project_from_row_smoke() {}

    #[test]
    fn target_platform_serde_lowercase_round_trip() {
        let json = serde_json::to_string(&TargetPlatform::Linux).unwrap();
        assert_eq!(json, "\"linux\"");
        let json = serde_json::to_string(&TargetPlatform::Macos).unwrap();
        assert_eq!(json, "\"macos\"");
        let json = serde_json::to_string(&TargetPlatform::Windows).unwrap();
        assert_eq!(json, "\"windows\"");

        let parsed: TargetPlatform = serde_json::from_str("\"linux\"").unwrap();
        assert_eq!(parsed, TargetPlatform::Linux);
    }

    #[test]
    fn linux_tier_preference_serde_lowercase_round_trip() {
        let json = serde_json::to_string(&LinuxTierPreference::Auto).unwrap();
        assert_eq!(json, "\"auto\"");
        let json = serde_json::to_string(&LinuxTierPreference::Ebpf).unwrap();
        assert_eq!(json, "\"ebpf\"");
        let json = serde_json::to_string(&LinuxTierPreference::Iptables).unwrap();
        assert_eq!(json, "\"iptables\"");

        let parsed: LinuxTierPreference = serde_json::from_str("\"auto\"").unwrap();
        assert_eq!(parsed, LinuxTierPreference::Auto);
    }

    // ProjectKind round-trip + default-on-missing-key behavior.
    //
    // Default on missing key is intentional: older wizard payloads will omit
    // `kind`, and existing rows backfilled by migration 134 default to
    // `agent`. Defaulting to `agent` matches today's behavior.
    #[test]
    fn project_kind_serde_lowercase_round_trip() {
        let json = serde_json::to_string(&ProjectKind::Agent).unwrap();
        assert_eq!(json, "\"agent\"");
        let json = serde_json::to_string(&ProjectKind::Endpoint).unwrap();
        assert_eq!(json, "\"endpoint\"");
        // W3-S1: Infra round-trips to the lowercase `"infra"` wire/DB form.
        let json = serde_json::to_string(&ProjectKind::Infra).unwrap();
        assert_eq!(json, "\"infra\"");

        let parsed: ProjectKind = serde_json::from_str("\"agent\"").unwrap();
        assert_eq!(parsed, ProjectKind::Agent);
        let parsed: ProjectKind = serde_json::from_str("\"endpoint\"").unwrap();
        assert_eq!(parsed, ProjectKind::Endpoint);
        let parsed: ProjectKind = serde_json::from_str("\"infra\"").unwrap();
        assert_eq!(parsed, ProjectKind::Infra);
    }

    #[test]
    fn project_kind_default_is_agent() {
        assert_eq!(ProjectKind::default(), ProjectKind::Agent);
    }

    /// Endpoint-shape payload omits archetype and carries
    /// target_platforms + linux_tier_preference.
    #[test]
    fn create_request_parses_endpoint_dimensions() {
        let req: CreateProjectRequest = serde_json::from_str(
            r#"{
                "name": "Endpoint Fleet",
                "kind": "endpoint",
                "target_platforms": ["linux"],
                "linux_tier_preference": "auto",
                "agent": {"name": "fleet-agent"}
            }"#,
        )
        .unwrap();
        assert_eq!(req.kind, ProjectKind::Endpoint);
        assert!(req.archetype.is_none());
        assert_eq!(
            req.target_platforms.as_deref(),
            Some(&[TargetPlatform::Linux][..])
        );
        assert_eq!(req.linux_tier_preference, Some(LinuxTierPreference::Auto));
    }

    /// Agent-shape payload keeps archetype required (validated at handler),
    /// and target_platforms / linux_tier_preference default to None.
    #[test]
    fn create_request_agent_shape_defaults_endpoint_fields_to_none() {
        let req: CreateProjectRequest = serde_json::from_str(
            r#"{
                "name": "SDK Bot",
                "archetype": "internal_copilot",
                "agent": {"name": "bot"}
            }"#,
        )
        .unwrap();
        assert_eq!(req.archetype, Some(Archetype::InternalCopilot));
        assert!(req.target_platforms.is_none());
        assert!(req.linux_tier_preference.is_none());
    }

    #[test]
    fn create_request_rejects_unknown_target_platform() {
        let json =
            r#"{"name":"x","kind":"endpoint","target_platforms":["freebsd"],"agent":{"name":"a"}}"#;
        let err = serde_json::from_str::<CreateProjectRequest>(json);
        assert!(
            err.is_err(),
            "unknown target_platform must fail to deserialize"
        );
    }

    #[test]
    fn project_default_kind_when_absent_from_wire() {
        // Older callers do not send `kind` / `kind_locked_at`.
        // The Project struct must deserialize cleanly with defaults.
        let wire = serde_json::json!({
            "project_id": Uuid::nil(),
            "workspace_id": Uuid::nil(),
            "tenant_id": "tenant-a",
            "name": "Legacy",
            "slug": "legacy",
            "archetype": "internal_copilot",
            "agent_id": null,
            "created_by_email": "admin@lupid.local",
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z",
            "deleted_at": null,
            "delete_purge_after": null,
        });
        let p: Project = serde_json::from_value(wire).unwrap();
        assert_eq!(p.kind, ProjectKind::Agent);
        assert!(p.kind_locked_at.is_none());
    }
}
