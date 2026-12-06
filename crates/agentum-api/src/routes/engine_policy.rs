//! R09 (issue #9 / WS4) — endpoint-engine version policy and the device's
//! signed upgrade target.
//!
//! Operator routes (behind `api_key_middleware`, RBAC via `require_action`):
//! * `GET  /workspaces/:ws/projects/:p/engine-policy`            → ProjectDevicesRead
//! * `PUT  /workspaces/:ws/projects/:p/engine-policy`            → ProjectDevicesWrite
//! * `PUT  /workspaces/:ws/projects/:p/fleets/:fleet_id/engine-policy` → ProjectDevicesWrite
//!
//! A policy is `{target_version, min_version, auto_upgrade}`. A fleet's
//! non-NULL fields override its project's. `target_version` is what devices
//! should run (auto-upgrade moves them there); `min_version` is the floor the
//! console flags.
//!
//! Device route (device key only; allowlisted in `device_key_route_allowed`):
//! * `GET /device/engine/target?platform=linux-<arch>` — the effective policy
//!   plus the release record for the version to install, Ed25519-signed with
//!   central's policy-publisher key, which every engine already pins (the
//!   TOFU'd `publisher.pubkey.hex` the signed policy puller uses). The engine
//!   verifies the signature before it downloads anything, so a tampered record
//!   (proxy, CDN, compromised mirror) cannot steer an upgrade.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    middleware as axum_middleware,
    routing::{get, put},
    Extension, Json, Router,
};
use serde::Deserialize;
use uuid::Uuid;

use agentum_core::engine_target::{
    EnginePolicy, EngineTarget, EngineTargetResponse, SignedRelease, ENGINE_TARGET_FORMAT_VERSION,
};
use agentum_core::engine_version::EngineVersion;
use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{require_action, Action};
use crate::state::AppState;

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/engine-policy",
            get(get_project_policy).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectDevicesRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/engine-policy",
            put(put_project_policy).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectDevicesWrite),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/fleets/:fleet_id/engine-policy",
            put(put_fleet_policy).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectDevicesWrite),
            )),
        )
        .route("/device/engine/target", get(device_engine_target))
}

/// Body of the policy PUTs. A missing or `null` field clears it (inherit /
/// unset); `auto_upgrade` absent on a fleet means "inherit the project".
#[derive(Debug, Default, Deserialize)]
pub struct EnginePolicyBody {
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub auto_upgrade: Option<bool>,
}

/// R09 — validate + normalise a policy body. Versions must parse; when both
/// are set the minimum may not exceed the target.
pub(crate) fn validate_policy(body: &EnginePolicyBody) -> Result<(), AgentumError> {
    let parse = |label: &str, v: &Option<String>| -> Result<Option<EngineVersion>, AgentumError> {
        match v.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(s) => EngineVersion::parse(s).map(Some).ok_or_else(|| {
                AgentumError::BadRequest(format!("{label} is not a valid engine version: {s}"))
            }),
        }
    };
    let target = parse("target_version", &body.target_version)?;
    let min = parse("min_version", &body.min_version)?;
    if let (Some(t), Some(m)) = (&target, &min) {
        if m > t {
            return Err(AgentumError::BadRequest(
                "min_version must not be newer than target_version".into(),
            ));
        }
    }
    Ok(())
}

fn clean(v: &Option<String>) -> String {
    v.as_deref().map(str::trim).unwrap_or("").to_string()
}

/// Fleet overrides project, field by field.
pub(crate) fn effective_policy(
    project: &EnginePolicy,
    fleet_target: Option<String>,
    fleet_min: Option<String>,
    fleet_auto: Option<bool>,
) -> EnginePolicy {
    EnginePolicy {
        target_version: fleet_target.or_else(|| project.target_version.clone()),
        min_version: fleet_min.or_else(|| project.min_version.clone()),
        auto_upgrade: fleet_auto.unwrap_or(project.auto_upgrade),
    }
}

async fn load_project_policy(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Result<EnginePolicy, ApiError> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT engine_target_version, engine_min_version, \
                CASE WHEN engine_auto_upgrade THEN 1 ELSE 0 END AS auto \
           FROM projects \
          WHERE project_id = $1::uuid AND workspace_id = $2::uuid AND tenant_id = $3 \
            AND deleted_at IS NULL",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| ApiError(AgentumError::NotFound(format!("project {project_id}"))))?;
    Ok(EnginePolicy {
        target_version: row
            .try_get::<Option<String>, _>("engine_target_version")
            .ok()
            .flatten(),
        min_version: row
            .try_get::<Option<String>, _>("engine_min_version")
            .ok()
            .flatten(),
        auto_upgrade: row.try_get::<i32, _>("auto").unwrap_or(0) == 1,
    })
}

async fn get_project_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let policy = load_project_policy(&state, &op.tenant_id, workspace_id, project_id).await?;
    let latest = latest_available();
    Ok(Json(serde_json::json!({
        "target_version": policy.target_version,
        "min_version": policy.min_version,
        "auto_upgrade": policy.auto_upgrade,
        "latest_available": latest,
    })))
}

/// Newest bundle per platform in `AGENTUM_ENGINE_DIST_DIR`, for the console.
fn latest_available() -> serde_json::Value {
    let Some(dir) = agentum_core::env_non_empty("AGENTUM_ENGINE_DIST_DIR") else {
        return serde_json::json!({});
    };
    let dir = std::path::PathBuf::from(dir);
    let mut out = serde_json::Map::new();
    for p in agentum_core::engine_version::PLATFORMS {
        if let Some(r) = crate::routes::engine_dist::choose_release(
            crate::routes::engine_dist::scan_releases(&dir, p),
            None,
        ) {
            out.insert(p.to_string(), serde_json::json!(r.version.as_str()));
        }
    }
    serde_json::Value::Object(out)
}

async fn put_project_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<EnginePolicyBody>,
) -> Result<Json<EnginePolicy>, ApiError> {
    validate_policy(&body).map_err(ApiError)?;
    let res = sqlx::query(
        "UPDATE projects SET engine_target_version = NULLIF($1, ''), \
                engine_min_version = NULLIF($2, ''), \
                engine_auto_upgrade = ($3 = 1) \
          WHERE project_id = $4::uuid AND workspace_id = $5::uuid AND tenant_id = $6 \
            AND deleted_at IS NULL",
    )
    .bind(clean(&body.target_version))
    .bind(clean(&body.min_version))
    .bind(i32::from(body.auto_upgrade.unwrap_or(false)))
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "project {project_id}"
        ))));
    }
    tracing::info!(%project_id, operator = %op.email, ?body, "engine policy updated (project)");
    Ok(Json(
        load_project_policy(&state, &op.tenant_id, workspace_id, project_id).await?,
    ))
}

async fn put_fleet_policy(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, fleet_id)): Path<(Uuid, Uuid, Uuid)>,
    Json(body): Json<EnginePolicyBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_policy(&body).map_err(ApiError)?;
    // Project must be in the caller's tenant + workspace (404 otherwise).
    let project = load_project_policy(&state, &op.tenant_id, workspace_id, project_id).await?;
    let auto: i32 = match body.auto_upgrade {
        None => -1,
        Some(false) => 0,
        Some(true) => 1,
    };
    let res = sqlx::query(
        "UPDATE fleets SET engine_target_version = NULLIF($1, ''), \
                engine_min_version = NULLIF($2, ''), \
                engine_auto_upgrade = CASE WHEN $3 < 0 THEN NULL ELSE ($3 = 1) END \
          WHERE id = $4::uuid AND project_id = $5::uuid AND tenant_id = $6",
    )
    .bind(clean(&body.target_version))
    .bind(clean(&body.min_version))
    .bind(auto)
    .bind(fleet_id.to_string())
    .bind(project_id.to_string())
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "fleet {fleet_id}"
        ))));
    }
    let effective = effective_policy(
        &project,
        Some(clean(&body.target_version)).filter(|s| !s.is_empty()),
        Some(clean(&body.min_version)).filter(|s| !s.is_empty()),
        body.auto_upgrade,
    );
    tracing::info!(%fleet_id, operator = %op.email, ?body, "engine policy updated (fleet)");
    Ok(Json(serde_json::json!({
        "fleet_id": fleet_id,
        "target_version": body.target_version,
        "min_version": body.min_version,
        "auto_upgrade": body.auto_upgrade,
        "effective": effective,
    })))
}

#[derive(Debug, Deserialize)]
pub struct TargetQuery {
    pub platform: String,
    /// Ask for the signed record of this exact published version (an
    /// operator-driven `agentum-shield upgrade --to <v>`); default: the
    /// policy target, else the newest published.
    #[serde(default)]
    pub version: Option<String>,
    /// R09b — the device's fresh random nonce (hex, 16–128 chars), echoed
    /// inside the signed target to defeat replay.
    #[serde(default)]
    pub nonce: Option<String>,
}

/// R09b — accept only a hex nonce of sane length.
pub(crate) fn valid_nonce(n: &str) -> bool {
    (16..=128).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn device_engine_target(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    scope: Option<Extension<crate::middleware::DeviceScope>>,
    Query(q): Query<TargetQuery>,
) -> Result<Json<EngineTargetResponse>, ApiError> {
    use sqlx::Row;
    let Some(Extension(scope)) = scope else {
        return Err(ApiError(AgentumError::PermissionDenied(
            "this route requires a per-device credential".into(),
        )));
    };
    if let Some(n) = q.nonce.as_deref() {
        if !valid_nonce(n) {
            return Err(ApiError(AgentumError::BadRequest(
                "nonce must be 16-128 hex characters".into(),
            )));
        }
    }
    if let Some(v) = q.version.as_deref() {
        if EngineVersion::parse(v).is_none() {
            return Err(ApiError(AgentumError::BadRequest(format!(
                "not a valid engine version: {v}"
            ))));
        }
    }
    if !agentum_core::engine_version::PLATFORMS.contains(&q.platform.as_str()) {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "unsupported platform {}",
            q.platform
        ))));
    }
    // Device → (project policy, fleet override). The device agent carries the
    // project; the device row carries the fleet.
    let row = sqlx::query(
        "SELECT p.engine_target_version AS p_target, p.engine_min_version AS p_min, \
                CASE WHEN p.engine_auto_upgrade THEN 1 ELSE 0 END AS p_auto, \
                f.engine_target_version AS f_target, f.engine_min_version AS f_min, \
                CASE WHEN f.engine_auto_upgrade IS NULL THEN -1 \
                     WHEN f.engine_auto_upgrade THEN 1 ELSE 0 END AS f_auto \
           FROM devices d \
           LEFT JOIN agents a ON a.device_id = d.device_id AND a.framework = 'device' \
           LEFT JOIN projects p ON p.project_id = a.project_id AND p.deleted_at IS NULL \
           LEFT JOIN fleets f ON f.id = d.fleet_id \
          WHERE d.device_id = $1 AND d.tenant_id = $2 \
          LIMIT 1",
    )
    .bind(&scope.device_id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| ApiError(AgentumError::NotFound("device".into())))?;
    let s = |c: &str| {
        row.try_get::<Option<String>, _>(c)
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
    };
    let project = EnginePolicy {
        target_version: s("p_target"),
        min_version: s("p_min"),
        auto_upgrade: row.try_get::<i32, _>("p_auto").unwrap_or(0) == 1,
    };
    let f_auto = match row.try_get::<i32, _>("f_auto").unwrap_or(-1) {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    };
    let policy = effective_policy(&project, s("f_target"), s("f_min"), f_auto);

    let release = agentum_core::env_non_empty("AGENTUM_ENGINE_DIST_DIR").and_then(|dir| {
        let all =
            crate::routes::engine_dist::scan_releases(std::path::Path::new(&dir), &q.platform);
        let wanted = q.version.clone().or_else(|| policy.target_version.clone());
        let rel = match wanted.as_deref() {
            Some(w) => crate::routes::engine_dist::choose_release(all, Some(w)),
            None => crate::routes::engine_dist::choose_release(all, None),
        }?;
        let url = agentum_core::env_non_empty("AGENTUM_ENGINE_DIST_URL").map(|b| {
            crate::routes::engine_dist::release_url(
                b.trim().trim_end_matches('/'),
                rel.version.as_str(),
                &rel.file,
            )
        });
        Some(SignedRelease {
            version: rel.version.as_str().to_string(),
            file: rel.file,
            sha256: rel.sha256,
            url,
        })
    });

    let target = EngineTarget {
        format_version: ENGINE_TARGET_FORMAT_VERSION,
        tenant_id: op.tenant_id.clone(),
        device_id: scope.device_id.clone(),
        platform: q.platform,
        policy,
        release,
        issued_at: chrono::Utc::now().timestamp(),
        nonce: q.nonce.clone(),
    };
    let bytes = target
        .signed_bytes()
        .map_err(|e| ApiError(AgentumError::Config(format!("engine target encode: {e}"))))?;
    let signature = crate::routes::policy_distribution::policy_store(&state).sign_bytes_hex(&bytes);
    Ok(Json(EngineTargetResponse { target, signature }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_validation() {
        let ok = EnginePolicyBody {
            target_version: Some("2.1.0".into()),
            min_version: Some("2.0.0".into()),
            auto_upgrade: Some(true),
        };
        assert!(validate_policy(&ok).is_ok());
        assert!(validate_policy(&EnginePolicyBody::default()).is_ok());
        let bad = EnginePolicyBody {
            target_version: Some("latest".into()),
            ..Default::default()
        };
        assert!(validate_policy(&bad).is_err());
        let inverted = EnginePolicyBody {
            target_version: Some("2.0.0".into()),
            min_version: Some("2.1.0".into()),
            auto_upgrade: None,
        };
        assert!(validate_policy(&inverted).is_err());
    }

    #[test]
    fn nonce_validation() {
        assert!(valid_nonce(&"a".repeat(32)));
        assert!(!valid_nonce("abc"));
        assert!(!valid_nonce(&"z".repeat(32)));
        assert!(!valid_nonce(&"a".repeat(129)));
    }

    #[test]
    fn fleet_overrides_project_field_by_field() {
        let project = EnginePolicy {
            target_version: Some("2.0.0".into()),
            min_version: Some("1.9.0".into()),
            auto_upgrade: false,
        };
        let e = effective_policy(&project, Some("2.1.0".into()), None, None);
        assert_eq!(e.target_version.as_deref(), Some("2.1.0"));
        assert_eq!(e.min_version.as_deref(), Some("1.9.0"));
        assert!(!e.auto_upgrade);
        assert!(effective_policy(&project, None, None, Some(true)).auto_upgrade);
        assert_eq!(effective_policy(&project, None, None, None), project);
    }
}
