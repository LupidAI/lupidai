//! `GET /whoami` — return the caller's resolved identity.
//!
//! Used by the SDK's `AgentumAgentAdminClient` to validate at construction
//! time that the provided `apiKey` is scoped to the expected `agentId`.
//! Any authenticated caller may invoke this endpoint; the response echoes
//! the middleware-resolved `OperatorIdentity` minus fields that are not
//! needed by clients.
//!
//! # Response shape
//! ```json
//! {
//!   "email": "alice@example.com",
//!   "role": "admin",
//!   "tenant_id": "t-uuid",
//!   "agent_scope": "a-uuid" | null,
//!   "scope_features": ["read_only"] | null,
//!   "expires_at": "2026-05-01T00:00:00Z" | null
//! }
//! ```
//!
//! `ip_allow_cidrs` is intentionally omitted — exposing the allowlist back
//! to a caller provides no client-side value and is mildly sensitive
//! information-disclosure.

use std::sync::Arc;

use axum::{extract::Extension, Json};
use serde::Serialize;

use crate::{
    middleware::{OperatorIdentity, PlatformRole},
    state::AppState,
};

#[derive(Debug, Serialize)]
pub struct WhoAmIResponse {
    pub email: String,
    pub role: String,
    pub tenant_id: String,
    pub agent_scope: Option<String>,
    pub scope_features: Option<Vec<String>>,
    pub expires_at: Option<String>,
    /// Orthogonal platform authority (RBAC-03). Present only for platform
    /// operators (`support` / `auditor` / `superadmin`); absent for ordinary
    /// tenant operators (`PlatformRole::None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_role: Option<String>,
}

pub async fn whoami(Extension(op): Extension<OperatorIdentity>) -> Json<WhoAmIResponse> {
    let platform_role = match op.platform_role {
        PlatformRole::None => None,
        other => Some(other.as_str().to_string()),
    };
    Json(WhoAmIResponse {
        email: op.email,
        role: op.role.as_str().to_string(),
        tenant_id: op.tenant_id,
        agent_scope: op.agent_scope,
        scope_features: op.scope_features,
        expires_at: op.expires_at.map(|t| t.to_rfc3339()),
        platform_role,
    })
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new().route("/whoami", get(whoami))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::OperatorRole;

    fn op_with(role: OperatorRole, platform_role: PlatformRole) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.test".into(),
            role,
            platform_role,
            tenant_id: "t-1".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    fn whoami_body(op: OperatorIdentity) -> serde_json::Value {
        let platform_role = match op.platform_role {
            PlatformRole::None => None,
            other => Some(other.as_str().to_string()),
        };
        serde_json::to_value(WhoAmIResponse {
            email: op.email,
            role: op.role.as_str().to_string(),
            tenant_id: op.tenant_id,
            agent_scope: op.agent_scope,
            scope_features: op.scope_features,
            expires_at: op.expires_at.map(|t| t.to_rfc3339()),
            platform_role,
        })
        .expect("serialize")
    }

    #[test]
    fn whoami_surfaces_platform_role_for_support() {
        // RBAC-03b (D13): a Support identity (platform_role=Support, role=Viewer)
        // returns platform_role: "support".
        let body = whoami_body(op_with(OperatorRole::Viewer, PlatformRole::Support));
        assert_eq!(body["platform_role"], "support");
    }

    #[test]
    fn whoami_omits_platform_role_for_tenant_operator() {
        // A tenant operator (PlatformRole::None) must NOT carry a platform_role.
        let body = whoami_body(op_with(OperatorRole::Admin, PlatformRole::None));
        assert!(
            body.get("platform_role").is_none(),
            "platform_role must be absent for tenant operators, got: {body}"
        );
    }

    #[test]
    fn whoami_surfaces_superadmin() {
        let body = whoami_body(op_with(OperatorRole::SuperAdmin, PlatformRole::SuperAdmin));
        assert_eq!(body["platform_role"], "superadmin");
    }
}
