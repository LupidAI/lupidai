//! Workspace primitive.
//!
//! A `Workspace` is owned by a Lupid tenant and contains projects.
//! Sovereignty model: the workspace creator becomes `WorkspaceOwner`;
//! tenant admins do not auto-cascade unless `cascade_tenant_admins = true`.
//! Schema lives in `migrations/107_workspaces.sql`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct Workspace {
    pub workspace_id: Uuid,
    pub tenant_id: String,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub cascade_tenant_admins: bool,
    pub template_id: Option<String>,
    pub created_by_email: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub delete_purge_after: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateWorkspaceRequest {
    pub name: String,
    /// Auto-slugified from `name` if absent.
    pub slug: Option<String>,
    pub description: Option<String>,
    /// Defaults to `false`.
    pub cascade_tenant_admins: Option<bool>,
    pub template_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateWorkspaceRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub cascade_tenant_admins: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_workspace() -> Workspace {
        Workspace {
            workspace_id: Uuid::nil(),
            tenant_id: "tenant-a".into(),
            name: "Acme Pilot".into(),
            slug: "acme-pilot".into(),
            description: Some("pilot ws".into()),
            cascade_tenant_admins: false,
            template_id: None,
            created_by_email: "admin@lupid.local".into(),
            created_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            updated_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            deleted_at: None,
            delete_purge_after: None,
        }
    }

    #[test]
    fn workspace_serde_round_trip() {
        let ws = sample_workspace();
        let json = serde_json::to_string(&ws).unwrap();
        let parsed: Workspace = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.workspace_id, ws.workspace_id);
        assert_eq!(parsed.tenant_id, ws.tenant_id);
        assert_eq!(parsed.slug, ws.slug);
        assert_eq!(parsed.cascade_tenant_admins, ws.cascade_tenant_admins);
        assert_eq!(parsed.description, ws.description);
    }

    #[test]
    fn create_request_accepts_minimal_body() {
        let req: CreateWorkspaceRequest =
            serde_json::from_str(r#"{"name":"Acme Pilot"}"#).unwrap();
        assert_eq!(req.name, "Acme Pilot");
        assert!(req.slug.is_none());
        assert!(req.description.is_none());
        assert!(req.cascade_tenant_admins.is_none());
        assert!(req.template_id.is_none());
    }

    #[test]
    fn update_request_all_fields_optional() {
        let req: UpdateWorkspaceRequest = serde_json::from_str("{}").unwrap();
        assert!(req.name.is_none());
        assert!(req.description.is_none());
        assert!(req.cascade_tenant_admins.is_none());
    }

    // FromRow against a live Postgres pool is exercised in
    // `crates/agentum-integration-tests/`. Inline test here would require a
    // live DB.
    #[test]
    #[ignore = "requires live Postgres; covered in integration tests once WS-07 lands"]
    fn workspace_from_row_smoke() {}
}
