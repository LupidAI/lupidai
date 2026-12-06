//! Per-tenant custom field classification rules (migration 055).
//!
//! Tenants define domain-specific PII/PHI/PCI patterns (e.g. a healthcare
//! `PHI:MRN` regex, a finance `PCI:ROUTING` path-only rule) that flow into
//! the Stage-1 audit annotator on top of the built-in email / SSN / CC /
//! phone scanners. Each rule carries a classifier label; the masking mode
//! for each label is declared via `compliance_overrides.by_label` so
//! existing activation-time validation covers it.
//!
//! # Endpoints
//! * `GET    /admin/tenant-classifications/:tenant_id`              — list
//! * `POST   /admin/tenant-classifications/:tenant_id`              — create
//! * `PUT    /admin/tenant-classifications/:tenant_id/:id`          — update
//! * `DELETE /admin/tenant-classifications/:tenant_id/:id`          — delete
//! * `POST   /admin/tenant-classifications/:tenant_id/test`         — dry-run
//!   against a caller-supplied sample; returns per-field label hits so
//!   the dashboard can render "your rule would match N fields" previews.
//!
//! # Access
//! * `SuperAdmin` may manage any tenant's rules.
//! * `Admin` may manage their own tenant only (`op.tenant_id == :tenant_id`).
//! * Lower roles return `403 PermissionDenied`.
//!
//! # Validation
//! * `label` — non-empty, ≤ 64 chars. Convention: `CLASS:SPECIFIC`.
//! * `pattern` — optional regex. Compiled via `regex::Regex::new` at write
//!   time; invalid patterns return `400 Config`.
//! * `field_paths` — optional list of dotted paths. Either `pattern` or
//!   `field_paths` must be non-empty — a rule with neither is a no-op.
//! * `sensitivity` — one of `public` / `internal` / `pii` / `phi` / `pci`
//!   / `secret`. Defaults to `pii` on unknown strings at load time but
//!   the API rejects unknown values at write time for clarity.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    custom_classifications_provider::{parse_sensitivity, sensitivity_as_str},
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType, FieldSensitivity},
    AgentumError,
};

/// Label length cap. Long enough for `CLASS:SPECIFIC` conventions plus
/// sub-classifiers; short enough to keep the dashboard table tidy.
const MAX_LABEL_LEN: usize = 64;
/// Pattern length cap. Enough for practical regexes; protects against
/// paste-bomb / catastrophic-backtracking regex-DoS inputs.
const MAX_PATTERN_LEN: usize = 512;
/// Field-path length cap (per entry). Detail-key paths in practice are
/// small; 256 chars leaves headroom for deeply nested tenants without
/// permitting unbounded storage.
const MAX_FIELD_PATH_LEN: usize = 256;
/// Maximum field_paths entries per rule. Keeps the DB row size bounded.
const MAX_FIELD_PATHS: usize = 32;

// ─── Request / response types ────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CreateClassificationRequest {
    pub label: String,
    /// `null` / omitted means "path-only rule" — requires `field_paths`
    /// to be non-empty. Anything else is a regex compiled at write time.
    pub pattern: Option<String>,
    #[serde(default)]
    pub field_paths: Vec<String>,
    /// FieldSensitivity wire-name. Defaults to `pii` when absent.
    pub sensitivity: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateClassificationRequest {
    /// Uses `Option<Option<T>>` triple-state so PATCH-like partial
    /// updates don't clobber fields not mentioned in the body.
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub pattern: Option<Option<String>>,
    #[serde(default)]
    pub field_paths: Option<Vec<String>>,
    #[serde(default)]
    pub sensitivity: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ClassificationRecord {
    pub id: String,
    pub tenant_id: String,
    pub label: String,
    pub pattern: Option<String>,
    pub field_paths: Vec<String>,
    pub sensitivity: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct ClassificationListResponse {
    pub tenant_id: String,
    pub count: usize,
    pub classifications: Vec<ClassificationRecord>,
}

#[derive(Debug, Deserialize)]
pub struct TestClassificationRequest {
    /// JSON value the caller wants to classify. Usually the would-be
    /// `detail` body of an audit event.
    pub detail: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct TestClassificationResponse {
    pub tenant_id: String,
    /// One entry per field path that matched at least one rule.
    pub matches: Vec<ClassificationMatch>,
}

#[derive(Debug, Serialize)]
pub struct ClassificationMatch {
    /// Dotted path inside `detail`. Mirrors the key shape used elsewhere
    /// by `AuditEvent.field_sensitivity`.
    pub field_path: String,
    /// Labels that matched at this path. A single path may carry multiple
    /// labels when more than one rule fires; the masker picks the
    /// strongest mode across them.
    pub labels: Vec<String>,
    /// Effective (strongest) sensitivity across the matched labels.
    pub sensitivity: String,
}

// ─── Handlers ────────────────────────────────────────────────────────────────

pub async fn list_classifications(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<ClassificationListResponse>, ApiError> {
    ensure_tenant_access(&op, &tenant_id, true)?;
    ensure_tenant_exists(&state, &tenant_id).await?;

    let rows = sqlx::query_as::<
        _,
        (
            String,
            String,
            Option<String>,
            String,
            String,
            String,
            String,
        ),
    >(
        "SELECT id, label, pattern, field_paths, sensitivity, created_at, updated_at \
         FROM tenant_classifications WHERE tenant_id = $1 ORDER BY label",
    )
    .bind(&tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let classifications: Vec<ClassificationRecord> = rows
        .into_iter()
        .map(
            |(id, label, pattern, field_paths_raw, sensitivity, created_at, updated_at)| {
                let field_paths: Vec<String> =
                    serde_json::from_str(&field_paths_raw).unwrap_or_default();
                ClassificationRecord {
                    id,
                    tenant_id: tenant_id.clone(),
                    label,
                    pattern,
                    field_paths,
                    sensitivity,
                    created_at,
                    updated_at,
                }
            },
        )
        .collect();

    Ok(Json(ClassificationListResponse {
        tenant_id,
        count: classifications.len(),
        classifications,
    }))
}

pub async fn create_classification(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<CreateClassificationRequest>,
) -> Result<(StatusCode, Json<ClassificationRecord>), ApiError> {
    ensure_tenant_access(&op, &tenant_id, false)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    let label = validate_label(&req.label)?;
    let pattern = validate_pattern(req.pattern.as_deref())?;
    let field_paths = validate_field_paths(&req.field_paths)?;
    if pattern.is_none() && field_paths.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "rule requires either `pattern` or non-empty `field_paths`".into(),
        )));
    }
    let sensitivity_str = req.sensitivity.as_deref().unwrap_or("pii");
    let sensitivity = validate_sensitivity(sensitivity_str)?;

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let field_paths_json = serde_json::to_string(&field_paths)
        .map_err(|e| ApiError(AgentumError::Config(format!("field_paths: {e}"))))?;

    let insert_res = sqlx::query(
        "INSERT INTO tenant_classifications \
             (id, tenant_id, label, pattern, field_paths, sensitivity, created_at, updated_at) \
         VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $7)",
    )
    .bind(&id)
    .bind(&tenant_id)
    .bind(&label)
    .bind(pattern.as_deref().unwrap_or(""))
    .bind(&field_paths_json)
    .bind(sensitivity_as_str(sensitivity))
    .bind(&now)
    .execute(&state.pool)
    .await;

    if let Err(e) = &insert_res {
        if let Some(db_err) = e.as_database_error() {
            // Both PG and SQLite surface unique-violation via the same
            // error kind (sqlx normalises). Map to a 409-like 400 with a
            // clear message — every tenant can define the same label
            // once and only once.
            if matches!(db_err.kind(), sqlx::error::ErrorKind::UniqueViolation) {
                return Err(ApiError(AgentumError::Config(format!(
                    "label '{label}' is already in use for this tenant"
                ))));
            }
        }
    }
    insert_res.map_err(AgentumError::Database)?;

    state
        .custom_classifications
        .invalidate_and_reload(&tenant_id)
        .await;

    emit_lifecycle_event(
        &state,
        &tenant_id,
        &op,
        AuditEventType::ClassificationRuleCreated,
        &id,
        &label,
        pattern.as_deref(),
        &field_paths,
        sensitivity,
    )
    .await;

    let record = ClassificationRecord {
        id,
        tenant_id,
        label,
        pattern,
        field_paths,
        sensitivity: sensitivity_as_str(sensitivity).to_string(),
        created_at: now.clone(),
        updated_at: now,
    };
    Ok((StatusCode::CREATED, Json(record)))
}

pub async fn update_classification(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, id)): Path<(String, String)>,
    Json(req): Json<UpdateClassificationRequest>,
) -> Result<Json<ClassificationRecord>, ApiError> {
    ensure_tenant_access(&op, &tenant_id, false)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // Load the current row first so a partial PATCH keeps untouched fields.
    // Cross-tenant access returns 404 (existence hiding, same pattern as
    // admin_keys.rs) — matches the rest of the /admin/* surface.
    let current = load_classification(&state, &tenant_id, &id).await?;

    let label = match &req.label {
        Some(s) => validate_label(s)?,
        None => current.label.clone(),
    };
    let pattern = match &req.pattern {
        Some(Some(s)) => validate_pattern(Some(s))?,
        Some(None) => None,
        None => current.pattern.clone(),
    };
    let field_paths = match &req.field_paths {
        Some(paths) => validate_field_paths(paths)?,
        None => current.field_paths.clone(),
    };
    if pattern.is_none() && field_paths.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "rule requires either `pattern` or non-empty `field_paths`".into(),
        )));
    }
    let sensitivity = match req.sensitivity.as_deref() {
        Some(s) => validate_sensitivity(s)?,
        None => parse_sensitivity(&current.sensitivity),
    };

    let now = Utc::now().to_rfc3339();
    let field_paths_json = serde_json::to_string(&field_paths)
        .map_err(|e| ApiError(AgentumError::Config(format!("field_paths: {e}"))))?;

    let update_res = sqlx::query(
        "UPDATE tenant_classifications \
            SET label = $1, pattern = NULLIF($2, ''), field_paths = $3, \
                sensitivity = $4, updated_at = $5 \
          WHERE tenant_id = $6 AND id = $7",
    )
    .bind(&label)
    .bind(pattern.as_deref().unwrap_or(""))
    .bind(&field_paths_json)
    .bind(sensitivity_as_str(sensitivity))
    .bind(&now)
    .bind(&tenant_id)
    .bind(&id)
    .execute(&state.pool)
    .await;
    if let Err(e) = &update_res {
        if let Some(db_err) = e.as_database_error() {
            if matches!(db_err.kind(), sqlx::error::ErrorKind::UniqueViolation) {
                return Err(ApiError(AgentumError::Config(format!(
                    "label '{label}' is already in use for this tenant"
                ))));
            }
        }
    }
    update_res.map_err(AgentumError::Database)?;

    state
        .custom_classifications
        .invalidate_and_reload(&tenant_id)
        .await;

    emit_lifecycle_event(
        &state,
        &tenant_id,
        &op,
        AuditEventType::ClassificationRuleUpdated,
        &id,
        &label,
        pattern.as_deref(),
        &field_paths,
        sensitivity,
    )
    .await;

    Ok(Json(ClassificationRecord {
        id,
        tenant_id,
        label,
        pattern,
        field_paths,
        sensitivity: sensitivity_as_str(sensitivity).to_string(),
        created_at: current.created_at,
        updated_at: now,
    }))
}

pub async fn delete_classification(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    ensure_tenant_access(&op, &tenant_id, false)?;
    ensure_tenant_exists(&state, &tenant_id).await?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    let current = load_classification(&state, &tenant_id, &id).await?;

    let affected =
        sqlx::query("DELETE FROM tenant_classifications WHERE tenant_id = $1 AND id = $2")
            .bind(&tenant_id)
            .bind(&id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            .rows_affected();
    if affected == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "classification rule not found: {id}"
        ))));
    }

    state
        .custom_classifications
        .invalidate_and_reload(&tenant_id)
        .await;

    emit_lifecycle_event(
        &state,
        &tenant_id,
        &op,
        AuditEventType::ClassificationRuleDeleted,
        &id,
        &current.label,
        current.pattern.as_deref(),
        &current.field_paths,
        parse_sensitivity(&current.sensitivity),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_classification(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<TestClassificationRequest>,
) -> Result<Json<TestClassificationResponse>, ApiError> {
    ensure_tenant_access(&op, &tenant_id, true)?;
    ensure_tenant_exists(&state, &tenant_id).await?;

    // Run the same annotator path the masking pipeline uses. Build a
    // tenant-scoped event, feed it through `AuditPipeline::annotate`,
    // and surface `field_labels` back to the caller so the dashboard
    // can preview exactly what the runtime would flag. We deliberately
    // do NOT run the masking stage here — this endpoint is a
    // classification dry-run; callers don't need a masked body back.
    use agentum_audit::{AuditPipeline, MaskingPolicy, StaticKeyProvider, StaticPolicyProvider};

    // A pipeline that wraps the live AppState's custom classifications
    // provider but swaps in lightweight static policy / key providers
    // so we don't need per-tenant salt I/O to run the annotator.
    let pipeline = AuditPipeline::new(
        [0u8; 32],
        Arc::new(StaticPolicyProvider::new(MaskingPolicy::standard_default())),
        Arc::new(StaticKeyProvider::with_salt([0u8; 32])),
    )
    .with_custom_classifications(state.custom_classifications.clone());

    let mut event = AuditEvent {
        tenant_id: tenant_id.clone(),
        detail: req.detail,
        ..AuditEvent::default()
    };
    pipeline.annotate(&mut event);

    let mut matches: Vec<ClassificationMatch> = event
        .field_labels
        .iter()
        .map(|(path, labels)| {
            let sensitivity = event
                .field_sensitivity
                .get(path)
                .copied()
                .unwrap_or(FieldSensitivity::Pii);
            ClassificationMatch {
                field_path: path.clone(),
                labels: labels.clone(),
                sensitivity: sensitivity_as_str(sensitivity).to_string(),
            }
        })
        .collect();
    matches.sort_by(|a, b| a.field_path.cmp(&b.field_path));

    Ok(Json(TestClassificationResponse { tenant_id, matches }))
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/// `cross_tenant_read` (RBAC-03b): READ routes (list / test) pass `true` so a
/// platform operator (SuperAdmin/Support/Auditor) may read any tenant's
/// classifications — the platform-read bypass fires BEFORE the Admin rank
/// check, so Support/Auditor (Viewer) are admitted. WRITE routes (create /
/// update / delete) pass `false`, keeping the `require_role(Admin)` +
/// SuperAdmin-only cross-tenant gating (Support/Auditor excluded).
fn ensure_tenant_access(
    op: &OperatorIdentity,
    tenant_id: &str,
    cross_tenant_read: bool,
) -> Result<(), ApiError> {
    // Classifications are tenant-wide: an agent-scoped key never reads or
    // writes them, whatever its role or platform authority.
    reject_scoped_key(op)?;
    // Platform-read bypass for GET routes, ahead of the Admin rank gate.
    if cross_tenant_read && op.can_read_all_tenants() {
        return Ok(());
    }
    require_role(op, OperatorRole::Admin)?;
    // WRITE routes (`cross_tenant_read == false`): read-only keys never mutate.
    if !cross_tenant_read {
        reject_read_only_for_mutation(op)?;
    }
    if op.role.is_super_admin() {
        return Ok(());
    }
    if op.tenant_id != tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "tenant admin can only manage classifications for own tenant ({}), not {}",
            op.tenant_id, tenant_id,
        ))));
    }
    Ok(())
}

async fn ensure_tenant_exists(state: &Arc<AppState>, tenant_id: &str) -> Result<(), ApiError> {
    let count: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if count == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }
    Ok(())
}

async fn load_classification(
    state: &Arc<AppState>,
    tenant_id: &str,
    id: &str,
) -> Result<ClassificationRecord, ApiError> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            String,
            Option<String>,
            String,
            String,
            String,
            String,
        ),
    >(
        "SELECT id, label, pattern, field_paths, sensitivity, created_at, updated_at \
         FROM tenant_classifications WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let (id, label, pattern, field_paths_raw, sensitivity, created_at, updated_at) = row
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "classification rule not found: {id}"
            )))
        })?;
    let field_paths: Vec<String> = serde_json::from_str(&field_paths_raw).unwrap_or_default();
    Ok(ClassificationRecord {
        id,
        tenant_id: tenant_id.to_string(),
        label,
        pattern,
        field_paths,
        sensitivity,
        created_at,
        updated_at,
    })
}

fn validate_label(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError(AgentumError::Config("label is required".into())));
    }
    if trimmed.len() > MAX_LABEL_LEN {
        return Err(ApiError(AgentumError::Config(format!(
            "label exceeds maximum length of {MAX_LABEL_LEN} characters"
        ))));
    }
    // Reject control characters; label flows into serialised audit detail
    // and JSON responses, so anything that could break a downstream parser
    // or log-scrub pattern gets rejected early.
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ApiError(AgentumError::Config(
            "label cannot contain control characters".into(),
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_pattern(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_PATTERN_LEN {
        return Err(ApiError(AgentumError::Config(format!(
            "pattern exceeds maximum length of {MAX_PATTERN_LEN} characters"
        ))));
    }
    // Compile to surface malformed regexes as 400 instead of silently
    // skipping at load time.
    Regex::new(trimmed)
        .map_err(|e| ApiError(AgentumError::Config(format!("invalid regex: {e}"))))?;
    Ok(Some(trimmed.to_string()))
}

fn validate_field_paths(paths: &[String]) -> Result<Vec<String>, ApiError> {
    if paths.len() > MAX_FIELD_PATHS {
        return Err(ApiError(AgentumError::Config(format!(
            "too many field_paths (max {MAX_FIELD_PATHS})"
        ))));
    }
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_FIELD_PATH_LEN {
            return Err(ApiError(AgentumError::Config(format!(
                "field_path exceeds maximum length of {MAX_FIELD_PATH_LEN} characters"
            ))));
        }
        if trimmed.chars().any(|c| c.is_control()) {
            return Err(ApiError(AgentumError::Config(
                "field_paths cannot contain control characters".into(),
            )));
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

fn validate_sensitivity(raw: &str) -> Result<FieldSensitivity, ApiError> {
    match raw {
        "public" => Ok(FieldSensitivity::Public),
        "internal" => Ok(FieldSensitivity::Internal),
        "pii" => Ok(FieldSensitivity::Pii),
        "phi" => Ok(FieldSensitivity::Phi),
        "pci" => Ok(FieldSensitivity::Pci),
        "secret" => Ok(FieldSensitivity::Secret),
        other => Err(ApiError(AgentumError::Config(format!(
            "unknown sensitivity '{other}' — accepted: public / internal / pii / phi / pci / secret"
        )))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn emit_lifecycle_event(
    state: &Arc<AppState>,
    tenant_id: &str,
    op: &OperatorIdentity,
    event_type: AuditEventType,
    rule_id: &str,
    label: &str,
    pattern: Option<&str>,
    field_paths: &[String],
    sensitivity: FieldSensitivity,
) {
    let detail = serde_json::json!({
        "rule_id": rule_id,
        "label": label,
        "pattern": pattern,
        "field_paths": field_paths,
        "sensitivity": sensitivity_as_str(sensitivity),
    });
    let mut event = AuditEvent {
        event_type,
        tenant_id: tenant_id.to_string(),
        actor: op.actor(),
        tool: "tenant_classifications".into(),
        resource: format!("classification://{rule_id}"),
        resource_id: Some(rule_id.to_string()),
        user_email: Some(op.email.clone()),
        user_trust: Some("verified".into()),
        outcome: "success".into(),
        risk_score: 0.2,
        detail,
        ..AuditEvent::default()
    };
    event = event.with_default_sensitivity();
    state.audit_emitter.emit(event).await;
}

// ─── Router ────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post, put};
    axum::Router::new()
        .route(
            "/admin/tenant-classifications/:tenant_id",
            get(list_classifications).post(create_classification),
        )
        .route(
            "/admin/tenant-classifications/:tenant_id/:id",
            put(update_classification).delete(delete_classification),
        )
        .route(
            "/admin/tenant-classifications/:tenant_id/test",
            post(test_classification),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_label_rejects_empty() {
        assert!(validate_label("").is_err());
        assert!(validate_label("   ").is_err());
    }

    #[test]
    fn validate_label_rejects_too_long() {
        let long = "A".repeat(MAX_LABEL_LEN + 1);
        assert!(validate_label(&long).is_err());
    }

    #[test]
    fn validate_label_rejects_control_chars() {
        assert!(validate_label("PII\n:EMAIL").is_err());
    }

    #[test]
    fn validate_label_trims_and_accepts() {
        let got = validate_label("  PHI:MRN  ").ok().unwrap();
        assert_eq!(got, "PHI:MRN");
    }

    #[test]
    fn validate_pattern_accepts_none() {
        assert!(validate_pattern(None).ok().unwrap().is_none());
        assert!(validate_pattern(Some("")).ok().unwrap().is_none());
        assert!(validate_pattern(Some("   ")).ok().unwrap().is_none());
    }

    #[test]
    fn validate_pattern_rejects_invalid_regex() {
        assert!(validate_pattern(Some("[unterminated")).is_err());
    }

    #[test]
    fn validate_pattern_accepts_valid_regex() {
        let got = validate_pattern(Some(r"\bMRN-\d{8}\b")).ok().unwrap();
        assert_eq!(got.as_deref(), Some(r"\bMRN-\d{8}\b"));
    }

    #[test]
    fn validate_field_paths_trims_and_drops_empty() {
        let got = validate_field_paths(&[
            "  detail.foo  ".to_string(),
            "".to_string(),
            "detail.bar".to_string(),
        ])
        .ok()
        .unwrap();
        assert_eq!(got, vec!["detail.foo", "detail.bar"]);
    }

    #[test]
    fn validate_field_paths_caps_count() {
        let many = vec!["detail.x".to_string(); MAX_FIELD_PATHS + 1];
        assert!(validate_field_paths(&many).is_err());
    }

    #[test]
    fn validate_sensitivity_rejects_unknown() {
        assert!(validate_sensitivity("hipster").is_err());
    }

    #[test]
    fn validate_sensitivity_accepts_all_enum_variants() {
        for s in ["public", "internal", "pii", "phi", "pci", "secret"] {
            assert!(validate_sensitivity(s).is_ok());
        }
    }
}

#[cfg(test)]
mod scoped_and_read_only_key_tests {
    use super::*;

    fn admin(tenant: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: "admin@t.test".into(),
            role: OperatorRole::Admin,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: tenant.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn agent_scoped_key_cannot_read_or_write_classifications() {
        let mut op = admin("t1");
        op.agent_scope = Some("agent-1".into());
        assert!(ensure_tenant_access(&op, "t1", true).is_err());
        assert!(ensure_tenant_access(&op, "t1", false).is_err());
    }

    #[test]
    fn read_only_key_reads_but_cannot_write_classifications() {
        let mut op = admin("t1");
        op.scope_features = Some(vec!["read_only".into()]);
        assert!(ensure_tenant_access(&op, "t1", true).is_ok());
        let err = ensure_tenant_access(&op, "t1", false).expect_err("read_only write");
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "{err:?}"
        );
        assert!(ensure_tenant_access(&admin("t1"), "t1", false).is_ok());
    }
}
