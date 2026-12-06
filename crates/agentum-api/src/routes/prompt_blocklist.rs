use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::HeaderMap,
    Json,
};
use serde::Deserialize;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};
use agentum_core::AgentumError;

// ─── List blocklist entries ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
    pub offset: Option<i64>,
}

fn default_limit() -> i64 {
    100
}

pub async fn list_blocklist(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;

    let limit = q.limit.clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);

    #[derive(sqlx::FromRow)]
    struct Row {
        hash: String,
        reason: String,
        added_by: String,
        added_at: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT hash, reason, added_by, added_at \
         FROM prompt_blocklist \
         WHERE tenant_id = $1 \
         ORDER BY added_at DESC \
         LIMIT $2 OFFSET $3",
    )
    .bind(&op.tenant_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let entries: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "hash":     r.hash,
                "reason":   r.reason,
                "added_by": r.added_by,
                "added_at": r.added_at,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({ "entries": entries })))
}

// ─── Add hash to blocklist ────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct AddRequest {
    pub hash: String,
    pub reason: Option<String>,
}

pub async fn add_to_blocklist(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<AddRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    // B3-P3: tenant policy-management action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantPolicyManage,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // Normalize to lowercase and validate SHA-256 hex format (64 chars).
    // Python's hashlib and other clients may produce uppercase hex.
    let hash = req.hash.to_lowercase();
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError(AgentumError::InvalidToken(
            "hash must be a 64-char SHA-256 hex string".into(),
        )));
    }

    let reason = req.reason.unwrap_or_default();
    let added_by = op.actor();

    sqlx::query(
        "INSERT INTO prompt_blocklist (hash, tenant_id, reason, added_by, added_at) \
         VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP) \
         ON CONFLICT (hash) DO UPDATE SET reason = $3, added_by = $4",
    )
    .bind(&hash)
    .bind(&op.tenant_id)
    .bind(&reason)
    .bind(&added_by)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({ "ok": true, "hash": hash })))
}

// ─── Remove hash from blocklist ───────────────────────────────────────────────

pub async fn remove_from_blocklist(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(hash): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    // B3-P3: tenant policy-management action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantPolicyManage,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    let result = sqlx::query("DELETE FROM prompt_blocklist WHERE hash = $1 AND tenant_id = $2")
        .bind(&hash)
        .bind(&op.tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "hash {hash} not in blocklist"
        ))));
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

// ─── Shared ETag helper ───────────────────────────────────────────────────────

/// Compute a stable `"<hex>"` ETag from a sorted hash list using SHA-256.
/// Two lists with the same hashes (regardless of order) produce the same ETag.
fn compute_etag(hashes: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<&str> = hashes.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    for h in &sorted {
        hasher.update(h.as_bytes());
        hasher.update(b",");
    }
    let digest = hasher.finalize();
    // 12 bytes (24 hex chars) is sufficient uniqueness for an ETag.
    format!("\"{}\"", hex::encode(&digest[..12]))
}

// ─── Download hash list for SDK caching ──────────────────────────────────────

pub async fn get_hashes(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    headers: HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    use axum::http::header;
    use axum::response::IntoResponse;

    require_role(&op, OperatorRole::Viewer)?;

    #[derive(sqlx::FromRow)]
    struct Row {
        hash: String,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT hash FROM prompt_blocklist WHERE tenant_id = $1 ORDER BY added_at DESC",
    )
    .bind(&op.tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let hashes: Vec<String> = rows.into_iter().map(|r| r.hash).collect();
    let etag = compute_etag(&hashes);

    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if inm == etag {
            return Ok((axum::http::StatusCode::NOT_MODIFIED, "").into_response());
        }
    }

    let updated_at = chrono::Utc::now().to_rfc3339();
    Ok((
        axum::http::StatusCode::OK,
        [
            (header::ETAG, etag),
            (header::CACHE_CONTROL, "max-age=60".to_string()),
        ],
        Json(serde_json::json!({ "hashes": hashes, "updated_at": updated_at })),
    )
        .into_response())
}

// ─── Router ───────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get};
    axum::Router::new()
        // Literal route MUST come before the parameterized /:hash route.
        // Axum's trie router greedily matches /:hash for any single segment,
        // making /hashes unreachable if declared after the param route.
        .route(
            "/tenant/prompt-blocklist",
            get(list_blocklist).post(add_to_blocklist),
        )
        .route("/tenant/prompt-blocklist/hashes", get(get_hashes))
        .route(
            "/tenant/prompt-blocklist/:hash",
            delete(remove_from_blocklist),
        )
}
