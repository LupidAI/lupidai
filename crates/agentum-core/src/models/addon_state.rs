//! Add-on state primitives.
//!
//! Three sibling tables — `tenant_addon_state`,
//! `workspace_addon_state`, `project_addon_state` — model per-scope opt-in
//! state for the static add-on catalog. Schema lives in
//! `migrations/111_addon_state.sql`. Effective resolution
//! (project ∪ workspace ∪ tenant ∪ catalog default) and the catalog default
//! values (`AddOn`, `AddOnKind`, `ADDON_CATALOG`) live elsewhere. This module
//! is just the per-row type plumbing.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct TenantAddOnState {
    pub tenant_id: String,
    pub addon_id: String,
    pub addon_version: i32,
    pub enabled: bool,
    pub config: JsonValue,
    pub enabled_at: Option<DateTime<Utc>>,
    pub enabled_by_email: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct WorkspaceAddOnState {
    pub workspace_id: Uuid,
    pub addon_id: String,
    pub addon_version: i32,
    /// `None` means "inherit from tenant".
    pub enabled: Option<bool>,
    pub config: JsonValue,
    pub enabled_at: Option<DateTime<Utc>>,
    pub enabled_by_email: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct ProjectAddOnState {
    pub project_id: Uuid,
    pub addon_id: String,
    pub addon_version: i32,
    /// `None` means "inherit from workspace".
    pub enabled: Option<bool>,
    pub config: JsonValue,
    pub enabled_at: Option<DateTime<Utc>>,
    pub enabled_by_email: Option<String>,
    pub updated_at: DateTime<Utc>,
}

/// Result of effective resolution.
#[derive(Clone, Debug, Serialize)]
pub struct EffectiveAddOnState {
    pub addon_id: String,
    pub enabled: bool,
    pub config: JsonValue,
    /// Where the decision came from.
    pub source: AddOnSource,

    // Inheritance split for the "Override at project" drawer UX.
    /// The merged config that would be in effect from the tenant +
    /// workspace layers alone — i.e., what `config` would be if no
    /// project-scope row existed. `None` only at non-project scopes
    /// (workspace-effective / tenant-effective endpoints where there is
    /// no inheritance to compute).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited_config: Option<JsonValue>,
    /// The project row's `config` JSON, verbatim — `None` when no
    /// project-scope row exists and the effective state is wholly
    /// inherited. The frontend renders the diff between
    /// `inherited_config` and `config` when this is `Some`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_config: Option<JsonValue>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddOnSource {
    Project,
    Workspace,
    Tenant,
    /// The frontend type
    /// (`frontend/lib/types.ts AddonEffectiveSource`) expects the wire string
    /// `"catalog"`, not the default `"catalog_default"` that `snake_case`
    /// would produce. Keep the Rust variant name explicit (`CatalogDefault`)
    /// for clarity at the call site.
    #[serde(rename = "catalog")]
    CatalogDefault,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ts() -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()
    }

    #[test]
    fn tenant_state_serde_round_trip() {
        let s = TenantAddOnState {
            tenant_id: "tenant-a".into(),
            addon_id: "pii_masking".into(),
            addon_version: 1,
            enabled: true,
            config: json!({"strategy": "redact"}),
            enabled_at: Some(ts()),
            enabled_by_email: Some("admin@lupid.local".into()),
            updated_at: ts(),
        };
        let parsed: TenantAddOnState =
            serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(parsed.tenant_id, s.tenant_id);
        assert_eq!(parsed.addon_id, s.addon_id);
        assert!(parsed.enabled);
        assert_eq!(parsed.config["strategy"], "redact");
    }

    #[test]
    fn workspace_state_inherit_is_null() {
        let s = WorkspaceAddOnState {
            workspace_id: Uuid::nil(),
            addon_id: "pii_masking".into(),
            addon_version: 1,
            enabled: None, // inherit from tenant
            config: json!({}),
            enabled_at: None,
            enabled_by_email: None,
            updated_at: ts(),
        };
        let json = serde_json::to_string(&s).unwrap();
        let parsed: WorkspaceAddOnState = serde_json::from_str(&json).unwrap();
        assert!(parsed.enabled.is_none());
    }

    #[test]
    fn project_state_inherit_is_null() {
        let s = ProjectAddOnState {
            project_id: Uuid::nil(),
            addon_id: "pii_masking".into(),
            addon_version: 1,
            enabled: None, // inherit from workspace
            config: json!({}),
            enabled_at: None,
            enabled_by_email: None,
            updated_at: ts(),
        };
        let parsed: ProjectAddOnState =
            serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert!(parsed.enabled.is_none());
    }

    /// `CatalogDefault` serializes as `"catalog"` (NOT
    /// `"catalog_default"`) to match the frontend type
    /// `AddonEffectiveSource = "project" | "workspace" | "tenant" | "catalog"`.
    #[test]
    fn effective_state_source_catalog_wire_alias() {
        let e = EffectiveAddOnState {
            addon_id: "pii_masking".into(),
            enabled: true,
            config: json!({}),
            source: AddOnSource::CatalogDefault,
            inherited_config: None,
            override_config: None,
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(
            json.contains("\"source\":\"catalog\""),
            "unexpected wire form: {json}"
        );
    }

    #[test]
    fn addon_source_variants_wire_format() {
        assert_eq!(
            serde_json::to_string(&AddOnSource::Project).unwrap(),
            "\"project\""
        );
        assert_eq!(
            serde_json::to_string(&AddOnSource::Workspace).unwrap(),
            "\"workspace\""
        );
        assert_eq!(
            serde_json::to_string(&AddOnSource::Tenant).unwrap(),
            "\"tenant\""
        );
        // Aliased to `"catalog"` for the frontend.
        assert_eq!(
            serde_json::to_string(&AddOnSource::CatalogDefault).unwrap(),
            "\"catalog\""
        );
    }

    #[test]
    #[ignore = "requires live Postgres; covered in integration tests"]
    fn addon_state_from_row_smoke() {}
}
