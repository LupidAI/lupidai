//! Unified role-grant primitive.
//!
//! A single `RoleGrant` row covers both operator and group grantees; the
//! UNION resolution is performed in the scope-resolution middleware. Schema
//! lives in `migrations/110_role_grants.sql`.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// PG enum `grantee_kind_t` (`'operator' | 'group'`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "grantee_kind_t", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum GranteeKind {
    Operator,
    Group,
}

/// PG enum `scope_kind_t` (`'tenant' | 'workspace' | 'project'`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "scope_kind_t", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum ScopeKind {
    Tenant,
    Workspace,
    Project,
}

/// Closed role vocabulary (13 named roles).
///
/// Custom roles are explicitly v1.5+. Stored as `TEXT` in `role_grants.role`
/// (`migrations/110_role_grants.sql:12`); this enum binds the closed set.
/// Serde and sqlx both serialize via `rename_all = "PascalCase"` so the
/// on-disk values match exactly (`TenantSuperAdmin`, `WorkspaceOwner`, …).
///
/// Cross-field `(role, scope_kind)` validation is owned by the scope-resolution
/// middleware — e.g. granting `ProjectAdmin` at `scope_kind = Tenant` compiles
/// but is a runtime logic error that must be rejected at grant time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "PascalCase")]
#[serde(rename_all = "PascalCase")]
pub enum Role {
    // Tenant plane.
    TenantSuperAdmin,
    TenantOwner,
    TenantAdmin,
    TenantOperator,
    TenantViewer,
    TenantAuditor,
    // Workspace plane.
    WorkspaceOwner,
    WorkspaceAdmin,
    WorkspaceEditor,
    WorkspaceViewer,
    // Project plane.
    ProjectAdmin,
    ProjectEditor,
    ProjectViewer,
}

/// Error returned by `<Role as FromStr>::from_str` when the input does not
/// match any closed-vocabulary variant. Carries the offending string so
/// callers can include it in WARN logs without re-borrowing the input.
#[derive(Debug, thiserror::Error)]
#[error("invalid role: {0}")]
pub struct ParseRoleError(pub String);

impl FromStr for Role {
    type Err = ParseRoleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Delegate to the existing serde derive — single source of truth
        // for the PascalCase mapping. `IntoDeserializer<serde::de::value::Error>`
        // borrows the `&str` and is zero-allocation on the happy path.
        use serde::de::IntoDeserializer;
        Self::deserialize(<&str as IntoDeserializer<serde::de::value::Error>>::into_deserializer(s))
            .map_err(|_| ParseRoleError(s.to_owned()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct RoleGrant {
    pub grant_id: Uuid,
    pub tenant_id: String,
    pub grantee_kind: GranteeKind,
    pub grantee_id: String,
    pub role: Role,
    pub scope_kind: ScopeKind,
    pub scope_id: String,
    pub granted_by_email: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_grant() -> RoleGrant {
        RoleGrant {
            grant_id: Uuid::nil(),
            tenant_id: "tenant-a".into(),
            grantee_kind: GranteeKind::Operator,
            grantee_id: "alice@example.com".into(),
            role: Role::WorkspaceOwner,
            scope_kind: ScopeKind::Workspace,
            scope_id: Uuid::nil().to_string(),
            granted_by_email: "admin@lupid.local".into(),
            granted_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            expires_at: None,
        }
    }

    #[test]
    fn grant_serde_round_trip() {
        let g = sample_grant();
        let json = serde_json::to_string(&g).unwrap();
        let parsed: RoleGrant = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.grant_id, g.grant_id);
        assert_eq!(parsed.grantee_kind, GranteeKind::Operator);
        assert_eq!(parsed.scope_kind, ScopeKind::Workspace);
        assert_eq!(parsed.role, Role::WorkspaceOwner);
    }

    #[test]
    fn grantee_kind_lowercase_on_wire() {
        assert_eq!(
            serde_json::to_string(&GranteeKind::Operator).unwrap(),
            "\"operator\""
        );
        assert_eq!(
            serde_json::to_string(&GranteeKind::Group).unwrap(),
            "\"group\""
        );
        let parsed: GranteeKind = serde_json::from_str("\"group\"").unwrap();
        assert_eq!(parsed, GranteeKind::Group);
    }

    #[test]
    fn scope_kind_lowercase_on_wire() {
        assert_eq!(
            serde_json::to_string(&ScopeKind::Tenant).unwrap(),
            "\"tenant\""
        );
        assert_eq!(
            serde_json::to_string(&ScopeKind::Workspace).unwrap(),
            "\"workspace\""
        );
        assert_eq!(
            serde_json::to_string(&ScopeKind::Project).unwrap(),
            "\"project\""
        );
        let parsed: ScopeKind = serde_json::from_str("\"project\"").unwrap();
        assert_eq!(parsed, ScopeKind::Project);
    }

    #[test]
    fn role_pascal_case_on_wire_for_all_13() {
        // Verifies the closed vocabulary byte-for-byte.
        let cases = [
            (Role::TenantSuperAdmin, "\"TenantSuperAdmin\""),
            (Role::TenantOwner, "\"TenantOwner\""),
            (Role::TenantAdmin, "\"TenantAdmin\""),
            (Role::TenantOperator, "\"TenantOperator\""),
            (Role::TenantViewer, "\"TenantViewer\""),
            (Role::TenantAuditor, "\"TenantAuditor\""),
            (Role::WorkspaceOwner, "\"WorkspaceOwner\""),
            (Role::WorkspaceAdmin, "\"WorkspaceAdmin\""),
            (Role::WorkspaceEditor, "\"WorkspaceEditor\""),
            (Role::WorkspaceViewer, "\"WorkspaceViewer\""),
            (Role::ProjectAdmin, "\"ProjectAdmin\""),
            (Role::ProjectEditor, "\"ProjectEditor\""),
            (Role::ProjectViewer, "\"ProjectViewer\""),
        ];
        for (role, expected) in cases {
            let got = serde_json::to_string(&role).unwrap();
            assert_eq!(got, expected, "role {:?} did not round-trip", role);
            let parsed: Role = serde_json::from_str(expected).unwrap();
            assert_eq!(parsed, role);
        }
    }

    #[test]
    #[ignore = "requires live Postgres; covered in integration tests once WS-07 lands"]
    fn role_grant_from_row_smoke() {}

    #[test]
    fn role_from_str_round_trip_all_13() {
        // `Role::FromStr` is the single source of truth for the PascalCase
        // mapping (delegates to the serde derive). Cover every
        // variant + a couple of negative cases so future enum growth is
        // detected by a one-sided change here.
        let cases = [
            Role::TenantSuperAdmin,
            Role::TenantOwner,
            Role::TenantAdmin,
            Role::TenantOperator,
            Role::TenantViewer,
            Role::TenantAuditor,
            Role::WorkspaceOwner,
            Role::WorkspaceAdmin,
            Role::WorkspaceEditor,
            Role::WorkspaceViewer,
            Role::ProjectAdmin,
            Role::ProjectEditor,
            Role::ProjectViewer,
        ];
        for r in cases {
            let s = serde_json::to_string(&r).unwrap();
            let trimmed = s.trim_matches('"');
            assert_eq!(trimmed.parse::<Role>().unwrap(), r);
        }
        assert!("WokspaceAdmin".parse::<Role>().is_err());
        assert!("".parse::<Role>().is_err());
        assert!("tenantadmin".parse::<Role>().is_err()); // lowercase rejected
    }
}
