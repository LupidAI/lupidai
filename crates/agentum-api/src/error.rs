use axum::{
    extract::rejection::JsonRejection,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use agentum_core::AgentumError;

/// Wrapper that converts AgentumError into a JSON HTTP response.
#[derive(Debug)]
pub struct ApiError(pub AgentumError);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // Handle structured variants first so they can carry extra body fields
        // beyond the generic `{"error": message}` envelope.
        if let AgentumError::RoleInsufficient { required, actual } = &self.0 {
            let body = json!({
                "error": self.0.to_string(),
                "code": "role_insufficient",
                "required": required,
                "actual": actual,
            });
            return (StatusCode::FORBIDDEN, Json(body)).into_response();
        }

        // Bundle-mode 423 surfaces a typed `code` so SDKs can
        // distinguish it from the proposal-mode 423 (different remediation).
        if let AgentumError::BundleReadOnly(msg) = &self.0 {
            let body = json!({
                "error": msg,
                "code": "bundle_read_only",
            });
            return (StatusCode::LOCKED, Json(body)).into_response();
        }

        // Schema-install error envelopes carry structured payloads. The
        // variant payload is `serde_json::Value` directly; no `from_str`
        // round-trip and no `unwrap_or_else(|_| json!([]))` fallback that
        // could silently mask a serialisation-stage bug.
        if let AgentumError::SchemaIncompatibleWithPolicy(diagnostics) = &self.0 {
            let body = json!({
                "error": "schema incompatible with active policy",
                "code": "schema_incompatible_with_policy",
                "diagnostics": diagnostics,
            });
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response();
        }
        // POLR-7 (defense-in-depth): a policy save referenced a capability id
        // that the agent's live registry doesn't declare. 422 with a
        // structured `code` + the offending id so callers can pinpoint the typo.
        if let AgentumError::UnknownCapabilityId(cap_id) = &self.0 {
            let body = json!({
                "error": self.0.to_string(),
                "code": "unknown_capability_id",
                "capability_id": cap_id,
            });
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response();
        }
        if let AgentumError::DataLossNotAllowed {
            dim,
            last_seen_within_days,
        } = &self.0
        {
            let body = json!({
                "error": self.0.to_string(),
                "code": "data_loss_not_allowed",
                "dim": dim,
                "last_seen_within_days": last_seen_within_days,
            });
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }
        if let AgentumError::CodecChangeRejected { dim, reason } = &self.0 {
            let body = json!({
                "error": self.0.to_string(),
                "code": "codec_change_rejected",
                "dim": dim,
                "reason": reason,
            });
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }
        // Tenant-wide ClickHouse column cap breach.
        if let AgentumError::TenantColumnBudgetExceeded {
            cap,
            total,
            tenant_id,
        } = &self.0
        {
            let body = json!({
                "error": "tenant_column_budget_exceeded",
                "code": "tenant_column_budget_exceeded",
                "details": {
                    "cap": cap,
                    "total": total,
                    "tenant_id": tenant_id,
                },
            });
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }

        // Mode-aware enrol-guard rejection. The frontend wizard
        // matches on the `code` field; keep it byte-identical with
        // `crate::routes::projects::PROJECT_KIND_MISMATCH_SENTINEL`. The body
        // carries the route, the requested kind (what the plane expects),
        // and the project's current kind so the wizard can render an
        // actionable error without a second round-trip.
        if let AgentumError::ProjectKindMismatch {
            project_id,
            requested_kind,
            project_kind,
            route,
        } = &self.0
        {
            let body = json!({
                "error": self.0.to_string(),
                "code": crate::routes::projects::PROJECT_KIND_MISMATCH_SENTINEL,
                "project_id": project_id,
                "project_kind": project_kind,
                "requested_kind": requested_kind,
                "route": route,
            });
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }

        // Enrol DTO validation: project_id supplied without
        // workspace_id. 400 + `workspace_id_required_with_project_id` code.
        if let AgentumError::WorkspaceIdRequiredWithProjectId { route } = &self.0 {
            let body = json!({
                "error": self.0.to_string(),
                "code": "workspace_id_required_with_project_id",
                "route": route,
            });
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }

        // Kind-conditional invariant failures.
        if let AgentumError::BadRequest(code) = &self.0 {
            let body = json!({
                "error": self.0.to_string(),
                "code": code,
            });
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }
        if let AgentumError::Unprocessable(code) = &self.0 {
            let body = json!({
                "error": self.0.to_string(),
                "code": code,
            });
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response();
        }

        // Addon-level kind mismatch (catalog `allowed_kinds` gate).
        if let AgentumError::AddonKindMismatch {
            addon_id,
            project_id,
            project_kind,
        } = &self.0
        {
            let body = json!({
                "error": self.0.to_string(),
                "code": crate::routes::addons::ADDON_KIND_MISMATCH_SENTINEL,
                "addon_id": addon_id,
                "project_id": project_id,
                "project_kind": project_kind,
            });
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }

        let (status, message) = match &self.0 {
            AgentumError::AgentNotFound(_) => (StatusCode::NOT_FOUND, self.0.to_string()),
            AgentumError::NotFound(_) => (StatusCode::NOT_FOUND, self.0.to_string()),
            AgentumError::Gone(msg) => {
                // Soft-deleted scope grants and restore-after-purge
                // surface 410 GONE with a structured `error` body (no extra
                // `code` field today; the message prefix carries the reason
                // discriminator, e.g. `scope_purge_window:` /
                // `project_purge_window_expired:`).
                (StatusCode::GONE, msg.clone())
            }
            AgentumError::AgentNotActive(_) => (StatusCode::FORBIDDEN, self.0.to_string()),
            AgentumError::InvalidToken(_) | AgentumError::TokenRevoked(_) => {
                (StatusCode::UNAUTHORIZED, self.0.to_string())
            }
            AgentumError::KeyExpired => (StatusCode::UNAUTHORIZED, self.0.to_string()),
            AgentumError::KeyIpDenied => (StatusCode::UNAUTHORIZED, self.0.to_string()),
            AgentumError::EmptyTenantOnDbKey => (StatusCode::UNAUTHORIZED, self.0.to_string()),
            AgentumError::AuthenticationRequired { .. } => {
                // Public/authenticated gate on start_session.
                (StatusCode::UNAUTHORIZED, self.0.to_string())
            }
            AgentumError::InvalidStateTransition { .. } => {
                (StatusCode::UNPROCESSABLE_ENTITY, self.0.to_string())
            }
            AgentumError::Config(msg) => {
                // Strip "config error: " prefix for API responses — it's an implementation detail
                (StatusCode::UNPROCESSABLE_ENTITY, msg.clone())
            }
            AgentumError::InvalidKey(msg) => {
                // Strip "invalid key: " prefix for validation errors
                (StatusCode::UNPROCESSABLE_ENTITY, msg.clone())
            }
            AgentumError::AuditQuery(msg) if msg.contains("unknown event_type") => (
                StatusCode::BAD_REQUEST,
                format!("invalid event_type filter: {msg}"),
            ),
            // V01a — dim-filter validation errors. Surface with stable
            // `code` strings so the Lupid console can render targeted
            // remediation copy (e.g. "this dimension hasn't been
            // materialised yet — re-trigger schema apply") instead of a
            // generic 400.
            AgentumError::UnknownDimension(_) => {
                let body = json!({
                    "error": self.0.to_string(),
                    "code": "unknown_dimension",
                });
                return (StatusCode::BAD_REQUEST, Json(body)).into_response();
            }
            AgentumError::DimensionNotMaterialized { dim_name } => {
                let body = json!({
                    "error": self.0.to_string(),
                    "code": "dimension_not_materialized",
                    "dim_name": dim_name,
                });
                return (StatusCode::BAD_REQUEST, Json(body)).into_response();
            }
            AgentumError::DimensionLimitExceeded { limit, got } => {
                let body = json!({
                    "error": self.0.to_string(),
                    "code": "too_many_dimension_filters",
                    "limit": limit,
                    "got": got,
                });
                return (StatusCode::BAD_REQUEST, Json(body)).into_response();
            }
            AgentumError::PolicyParse(_) => (StatusCode::BAD_REQUEST, self.0.to_string()),
            AgentumError::RateLimited(_) => (StatusCode::TOO_MANY_REQUESTS, self.0.to_string()),
            AgentumError::RateLimitedStructured { retry_after_secs } => {
                // Add Retry-After header for SDK exponential-backoff.
                let mut response = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": format!("rate limited: retry after {retry_after_secs}s"),
                    })),
                )
                    .into_response();
                response
                    .headers_mut()
                    .insert("Retry-After", retry_after_secs.to_string().parse().unwrap());
                return response;
            }
            AgentumError::PermissionDenied(_) => {
                // Surface a stable `code` field so SDKs and
                // tenant-scope tests can distinguish this from other 403s
                // (PolicyDenied, AgentNotActive). Operator contract.
                let body = json!({
                    "error": self.0.to_string(),
                    "code": "permission_denied",
                });
                return (StatusCode::FORBIDDEN, Json(body)).into_response();
            }
            AgentumError::Unauthorized { reason } => (StatusCode::UNAUTHORIZED, reason.to_string()),
            AgentumError::PolicyDenied { .. } => (StatusCode::FORBIDDEN, self.0.to_string()),
            AgentumError::ResourceNotFound { resource_kind, id } => (
                StatusCode::NOT_FOUND,
                format!("{resource_kind} not found: {id}"),
            ),
            AgentumError::Conflict(msg) => {
                // Strip "conflict: " prefix for cleaner API errors
                (StatusCode::CONFLICT, msg.clone())
            }
            AgentumError::ProposalRequired(msg) => {
                // 423 Locked — tenant requires policy proposals; direct writes
                // are refused and callers must POST /policies/proposals.
                (StatusCode::LOCKED, msg.clone())
            }
            AgentumError::NotImplemented(msg) => {
                // 501 Not Implemented — feature or backend isn't shipped yet.
                // Surfaces this for the reserved project types
                // (`endpoint`, `cluster`) and the not-yet-shipped archetypes.
                (StatusCode::NOT_IMPLEMENTED, msg.clone())
            }
            _ => {
                tracing::error!(error = ?self.0, "unhandled API error → 500");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_string(),
                )
            }
        };

        (status, Json(json!({"error": message}))).into_response()
    }
}

impl From<AgentumError> for ApiError {
    fn from(e: AgentumError) -> Self {
        Self(e)
    }
}

/// Convert Axum's JSON extraction rejection into a JSON error response.
/// This ensures missing/invalid fields return {"error": "..."} instead of plain text.
impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        Self(AgentumError::Config(rejection.body_text()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    /// `NotImplemented` maps to HTTP 501. The create-project path uses
    /// this for reserved `ProjectType` values and not-yet-shipped
    /// archetypes; the response body is the `{"error": "..."}` envelope
    /// the rest of the API uses.
    #[tokio::test]
    async fn not_implemented_maps_to_501() {
        let err = ApiError(AgentumError::NotImplemented(
            "project type Endpoint is not yet available".into(),
        ));
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);

        let body = to_bytes(response.into_body(), 4096).await.expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let msg = json
            .get("error")
            .and_then(|v| v.as_str())
            .expect("error message");
        assert!(
            msg.contains("Endpoint"),
            "expected message to carry the type name, got: {msg}"
        );
    }

    /// `AuthenticationRequired` is the gate fired by `start_session` on
    /// an `auth_mode = authenticated` agent that receives no user
    /// binding (HTTP 401).
    #[tokio::test]
    async fn authentication_required_maps_to_401() {
        let err = ApiError(AgentumError::AuthenticationRequired {
            agent_id: "00000000-0000-0000-0000-000000000000".into(),
            message: "this agent requires authenticated access".into(),
        });
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // Body shape: `{"error": "...agent_id...message..."}` envelope.
        let body = to_bytes(response.into_body(), 4096).await.expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let msg = json
            .get("error")
            .and_then(|v| v.as_str())
            .expect("error message");
        assert!(
            msg.contains("authentication required"),
            "expected auth-required message, got: {msg}"
        );
        assert!(
            msg.contains("00000000-0000-0000-0000-000000000000"),
            "expected agent_id in message, got: {msg}"
        );
    }
}
