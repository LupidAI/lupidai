//! Admin tooling — provision and lifecycle the per-tenant Ed25519
//! approval keypair.
//!
//! # Overview
//! `crates/agentum-revisions/src/dao/approval_keys.rs` holds the typed DAO
//! and migration `140_approval_keys.sql`. Without an operator path to mint
//! that first row, `POST /api/v1/revisions/:id/approve` always returns
//! `422 no_active_approval_key` on a fresh tenant
//! (see `routes/revisions.rs:1246`). This module closes that loop.
//!
//! # Endpoints
//! All mounted under `/api/v1/tenants/:tenant_id/approval-keys`:
//!
//! | Method | Path                           | Purpose                                |
//! | ------ | ------------------------------ | -------------------------------------- |
//! | GET    | `…`                            | List every key for the tenant          |
//! | POST   | `…/mint`                       | Mint the first / replacement key       |
//! | POST   | `…/rotate`                     | Atomic retire-and-mint                 |
//! | POST   | `…/:key_id/revoke`             | Mark a key as compromised              |
//!
//! # Auth & RBAC
//! Operator-session middleware (`Extension<OperatorIdentity>`). Floor role
//! `Admin`. A non-SuperAdmin caller targeting a tenant other than their own
//! receives `403 permission_denied`. SuperAdmins bypass the tenant guard.
//!
//! # Tenant invariants
//! At most one row per tenant has `(rotated_at IS NULL AND revoked_at IS NULL)`.
//! Enforced by the `approval_keys_active_idx` partial unique index; the DAO
//! surfaces the `23505` violation as
//! [`RevisionError::TenantAlreadyHasActiveApprovalKey`], which this module
//! maps to `409 Conflict { "error": "tenant_already_has_active_approval_key", … }`.
//!
//! # What this module does NOT do
//! - WebAuthn-bound or hardware-attested key registration.
//! - HSM integration.
//! - Per-agent (vs per-tenant) keys.
//! - Frontend UI (CLI-only at MVP-1).

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use agentum_core::AgentumError;
use agentum_revisions::dao::approval_keys::{KeyStatus, PgApprovalKeysDao, StoredApprovalKey};
use agentum_revisions::error::RevisionError;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
};

// ─── Wire types ──────────────────────────────────────────────────────────────

/// JSON shape returned for every approval key. The 32-byte Ed25519 public
/// key is hex-encoded for transport — `public_key_hex` is 64 ASCII chars,
/// always lowercase.
///
/// The encrypted private key is intentionally not surfaced. Anyone holding
/// the public key + a known canonical-bytes message can verify signatures
/// produced by this key via `agentum-revisions::signing::verify`; nobody
/// outside the DAO can produce new signatures.
#[derive(Debug, Serialize)]
pub struct ApprovalKeyWire {
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    /// Hex-encoded 32-byte Ed25519 verifying key.
    pub public_key_hex: String,
    /// Free-text KMS root identifier (`"local-aes-gcm"` for the MVP-1
    /// `LocalKmsProvider` stub; per-tenant ARN / Vault path under BYOK).
    pub kms_key_id: String,
    /// `"active"` | `"retired"` | `"revoked"`. See `KeyStatus`.
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<StoredApprovalKey> for ApprovalKeyWire {
    fn from(k: StoredApprovalKey) -> Self {
        let status = match k.status() {
            KeyStatus::Active => "active",
            KeyStatus::Retired => "retired",
            KeyStatus::Revoked => "revoked",
        };
        Self {
            key_id: k.key_id,
            tenant_id: k.tenant_id,
            public_key_hex: hex::encode(k.public_key),
            kms_key_id: k.kms_key_id,
            status: status.to_string(),
            created_at: k.created_at,
            rotated_at: k.rotated_at,
            revoked_at: k.revoked_at,
        }
    }
}

/// Minimal tenant-facing shape returned by
/// `GET /tenants/:tenant_id/approval-keys/current`. Carries the public
/// verifying key and a presentational 4-byte fingerprint suitable for
/// rendering on the approve page ("Signing key: a7b3c9d2").
///
/// Distinct from [`ApprovalKeyWire`] because:
/// - This shape is read by non-admin operators (Viewer floor).
/// - It is the *active* key only; retired / revoked rows are not surfaced.
/// - `fingerprint_hex` is a derived field for FE convenience — the FE could
///   recompute it from `public_key_hex` but we centralise the algorithm so
///   a future change to the slice (e.g. last-4 → last-6 bytes) is one
///   server edit.
#[derive(Debug, Serialize)]
pub struct CurrentApprovalKeyWire {
    pub key_id: Uuid,
    /// Hex-encoded 32-byte Ed25519 verifying key (lowercase, 64 chars).
    pub public_key_hex: String,
    /// Last 8 hex chars of `SHA-256(public_key)` (= last 4 bytes,
    /// lowercase hex). Stable for the lifetime of the key — rotating the
    /// key changes this value. Presentational only; do NOT use as a
    /// content-addressable identifier (use `key_id` for that).
    pub fingerprint_hex: String,
    pub created_at: DateTime<Utc>,
    /// Mirrors the `attestation_class` constraint on
    /// `revision_approval_decisions` (migration 141). At MVP the active
    /// key is always treated as `"client_attested"`; a later phase
    /// introduces `"server_attested"` and `"break_glass"`.
    pub attestation_class: &'static str,
}

/// Compute the presentational fingerprint for an Ed25519 verifying key.
///
/// Definition: `hex(sha256(public_key)[-4..])` — i.e. the last 4 bytes of
/// the SHA-256 digest, lowercase hex-encoded (8 ASCII chars).
///
/// Centralised here (rather than inlined in the handler) so the algorithm
/// is unit-testable without touching the DAO. The slice length is a
/// presentational choice; if a future style guide demands a different
/// length, change it here and the wire shape automatically follows.
pub(crate) fn fingerprint_for_public_key(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    hex::encode(&digest[digest.len() - 4..])
}

#[derive(Debug, Default, Deserialize)]
pub struct RevokeApprovalKeyRequest {
    /// Free-text rationale for the revocation. Currently not persisted on
    /// the `approval_keys` row (`_reason` slot on the DAO) but threaded into
    /// the `ApprovalKeyRevoked` audit row so operators can reconstruct
    /// "why was this key killed" forensics.
    #[serde(default)]
    pub reason: Option<String>,
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Parse the path tenant UUID into a typed `Uuid`. Surfaces 422 on a
/// malformed segment so the caller learns the shape before any DB work.
fn parse_tenant_id(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "invalid tenant_id in path: {raw}"
        )))
    })
}

/// Tenant-scope guard. Non-platform operators may only target the tenant
/// recorded on their session. Returns `403 permission_denied` on mismatch.
///
/// `cross_tenant_read` selects the platform predicate (RBAC-03b): READ routes
/// (list / public-key GET) pass `true` so Support/Auditor may inspect any
/// tenant; WRITE routes (mint / rotate / revoke) pass `false`, keeping
/// cross-tenant access SuperAdmin-only (Support/Auditor excluded).
///
/// Diverges from `admin_keys.rs` (which 404s to avoid enumeration leaks):
/// these endpoints take the tenant id as a path segment, so the caller
/// already knows the tenant exists — 403 is the honest answer.
///
/// WRITE routes also refuse agent-scoped keys (the tenant approval key signs
/// every revision decision — never an agent's business) and `read_only` keys,
/// before any platform bypass.
fn enforce_tenant_scope(
    op: &OperatorIdentity,
    path_tenant: Uuid,
    cross_tenant_read: bool,
) -> Result<(), ApiError> {
    if !cross_tenant_read {
        reject_scoped_key(op)?;
        reject_read_only_for_mutation(op)?;
    }
    let platform_cross_tenant = if cross_tenant_read {
        op.can_read_all_tenants()
    } else {
        op.role.is_super_admin()
    };
    if platform_cross_tenant {
        return Ok(());
    }
    let op_tenant = Uuid::parse_str(&op.tenant_id).map_err(|_| {
        // An operator session with a non-UUID tenant_id can only happen on
        // the legacy system-tenant path; treat as permission-denied rather
        // than 500 so the caller doesn't see internal-server-error on the
        // common mismatch case.
        ApiError(AgentumError::PermissionDenied(format!(
            "operator session has non-UUID tenant_id {} — cannot operate on tenant {}",
            op.tenant_id, path_tenant
        )))
    })?;
    if op_tenant != path_tenant {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "cannot manage approval keys for tenant {path_tenant}: caller is scoped to tenant {op_tenant}"
        ))));
    }
    Ok(())
}

/// Map a `RevisionError` into the API boundary. The conflict variant is the
/// load-bearing case for this module — the partial-unique violation must
/// surface as a typed `409` so the CLI can render
/// `tenant_already_has_active_approval_key` to the operator.
fn revision_error_to_api(err: RevisionError) -> ApiError {
    match err {
        RevisionError::TenantAlreadyHasActiveApprovalKey { tenant_id } => {
            ApiError(AgentumError::Conflict(format!(
                "tenant_already_has_active_approval_key: tenant {tenant_id}"
            )))
        }
        RevisionError::Sqlx(e) => ApiError(AgentumError::Database(e)),
        RevisionError::Encryption(msg) => {
            ApiError(AgentumError::Config(format!("encryption_failure: {msg}")))
        }
        // No other variants are reachable from the approval_keys DAO at
        // MVP-1, but route them through `Config` instead of panicking so a
        // future addition doesn't silently 500.
        other => ApiError(AgentumError::Config(other.to_string())),
    }
}

/// Build the shared DAO handle. The `PiiCipher` is resolved once at boot
/// on `AppState::revisions_cipher` so we do NOT construct a fresh cipher
/// per handler.
fn build_dao(state: &AppState) -> PgApprovalKeysDao {
    PgApprovalKeysDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    )
}

/// Emit a single tenant-level audit event. `workspace_id` / `project_id`
/// are intentionally `None` — approval keys are tenant-scoped and the rows
/// themselves carry no workspace/project columns.
async fn emit_approval_key_audit(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: Uuid,
    event_type: agentum_core::models::audit::AuditEventType,
    tool: &'static str,
    key_id: Uuid,
    extra_detail: serde_json::Value,
) {
    let platform_actor = op.role.is_super_admin() && tenant_id.to_string() != op.tenant_id;
    let mut detail = json!({
        "key_id": key_id,
        "platform_actor": platform_actor,
        "actor_tenant_id": op.tenant_id,
    });
    if let (Some(base), Some(extra)) = (detail.as_object_mut(), extra_detail.as_object()) {
        for (k, v) in extra {
            base.insert(k.clone(), v.clone());
        }
    }

    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type,
            ts: Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: tool.to_string(),
            resource: format!("approval_key://{key_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: if platform_actor { 0.5 } else { 0.3 },
            detail,
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(key_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
}

/// N26 — make sure `tenant_id` holds an ACTIVE approval key, minting one
/// when it does not. Idempotent: an existing active key is returned as-is
/// and nothing is written.
///
/// Called from tenant creation (`routes/tenants.rs::create_tenant`) and the
/// first-admin bootstrap (`first_admin_bootstrap::run_from_env`) so a fresh
/// tenant can approve its first revision without an operator first
/// discovering `POST /tenants/:id/approval-keys/mint`. Reuses the DAO's
/// race-safe `ensure_active_for_tenant` (a concurrent mint re-reads the
/// winner). When a key IS minted this logs at WARN and emits
/// `ApprovalKeyMinted` with `detail.bootstrap = true` and the given `actor`.
///
/// Fail-SOFT: any DAO error is logged and `None` is returned — a missing key
/// must never fail tenant creation or API boot; the approve path reports it
/// as `approval_key_missing` (422) and the console can mint on demand.
pub(crate) async fn ensure_tenant_approval_key(
    state: &AppState,
    tenant_id: &str,
    actor: &str,
) -> Option<Uuid> {
    let tenant_uuid = match Uuid::parse_str(tenant_id) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(tenant = %tenant_id, error = %e,
                "approval-key bootstrap: tenant id is not a UUID; skipped");
            return None;
        }
    };
    let dao = build_dao(state);
    match dao.get_active_for_tenant(tenant_uuid).await {
        Ok(Some(existing)) => return Some(existing.key_id),
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(tenant = %tenant_id, error = %e,
                "approval-key bootstrap: active-key lookup failed; skipped");
            return None;
        }
    }
    let key = match dao.ensure_active_for_tenant(tenant_uuid).await {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(tenant = %tenant_id, error = %e,
                "approval-key bootstrap: mint failed; approve will 422 approval_key_missing");
            return None;
        }
    };
    tracing::warn!(
        tenant = %tenant_id,
        key_id = %key.key_id,
        actor = %actor,
        "approval-key bootstrap: tenant had NO active approval key — minted one so \
         revisions can be approved"
    );
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::ApprovalKeyMinted,
            ts: Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: actor.to_string(),
            tool: "approval_key_mint".to_string(),
            resource: format!("approval_key://{}", key.key_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.3,
            detail: json!({
                "key_id": key.key_id,
                "kms_key_id": key.kms_key_id,
                "bootstrap": true,
                "actor_tenant_id": tenant_id,
            }),
            resource_id: Some(key.key_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
    Some(key.key_id)
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `GET /api/v1/tenants/:tenant_id/approval-keys` — list every key.
///
/// Returns the full key set including retired and revoked rows so the
/// operator can reason about historical signatures.
pub async fn list_approval_keys(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id_raw): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let tenant_id = parse_tenant_id(&tenant_id_raw)?;
    enforce_tenant_scope(&op, tenant_id, true)?;

    let dao = build_dao(&state);
    let rows = dao
        .list_for_tenant_with_status(tenant_id)
        .await
        .map_err(revision_error_to_api)?;
    let keys: Vec<ApprovalKeyWire> = rows
        .into_iter()
        .map(|(k, _status)| ApprovalKeyWire::from(k))
        .collect();
    let total = keys.len();
    Ok(Json(json!({ "keys": keys, "total": total })))
}

/// `POST /api/v1/tenants/:tenant_id/approval-keys/mint` — provision the
/// first active key (or replace one after a `revoke`).
///
/// Returns `201 Created` with the new `ApprovalKeyWire`. On collision with
/// an existing active key returns `409 Conflict` — the operator should call
/// `/rotate` instead, which retires the old row atomically.
pub async fn mint_approval_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id_raw): Path<String>,
) -> Result<(StatusCode, Json<ApprovalKeyWire>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let tenant_id = parse_tenant_id(&tenant_id_raw)?;
    enforce_tenant_scope(&op, tenant_id, false)?;

    let dao = build_dao(&state);
    let key = dao.create(tenant_id).await.map_err(revision_error_to_api)?;

    emit_approval_key_audit(
        &state,
        &op,
        tenant_id,
        agentum_core::models::audit::AuditEventType::ApprovalKeyMinted,
        "approval_key_mint",
        key.key_id,
        json!({ "kms_key_id": key.kms_key_id }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(ApprovalKeyWire::from(key))))
}

/// `POST /api/v1/tenants/:tenant_id/approval-keys/rotate` — atomic
/// retire + mint inside a single transaction.
///
/// Idempotent on a tenant with no active key (mints the first one).
pub async fn rotate_approval_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id_raw): Path<String>,
) -> Result<Json<ApprovalKeyWire>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let tenant_id = parse_tenant_id(&tenant_id_raw)?;
    enforce_tenant_scope(&op, tenant_id, false)?;

    let dao = build_dao(&state);
    // Capture the previous active key id (if any) BEFORE the rotation so
    // the audit row carries the linkage `{old_key_id, new_key_id}`. The
    // rotate path itself doesn't return the retired row.
    let old_active = dao
        .get_active_for_tenant(tenant_id)
        .await
        .map_err(revision_error_to_api)?;

    let new_key = dao.rotate(tenant_id).await.map_err(revision_error_to_api)?;

    emit_approval_key_audit(
        &state,
        &op,
        tenant_id,
        agentum_core::models::audit::AuditEventType::ApprovalKeyRotated,
        "approval_key_rotate",
        new_key.key_id,
        json!({
            "old_key_id": old_active.as_ref().map(|k| k.key_id.to_string()),
            "new_key_id": new_key.key_id,
            "kms_key_id": new_key.kms_key_id,
        }),
    )
    .await;

    Ok(Json(ApprovalKeyWire::from(new_key)))
}

/// `POST /api/v1/tenants/:tenant_id/approval-keys/:key_id/revoke` — mark a
/// key as compromised. Idempotent on an already-revoked row.
///
/// Cross-tenant safety: we look the key up first and assert
/// `key.tenant_id == path tenant_id`. A path-tenant / row-tenant mismatch
/// returns `404` so an operator can't probe foreign tenants by feeding
/// arbitrary key_ids under their own tenant prefix.
pub async fn revoke_approval_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((tenant_id_raw, key_id_raw)): Path<(String, String)>,
    body: Option<Json<RevokeApprovalKeyRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let tenant_id = parse_tenant_id(&tenant_id_raw)?;
    enforce_tenant_scope(&op, tenant_id, false)?;
    let key_id = Uuid::parse_str(&key_id_raw).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "invalid key_id in path: {key_id_raw}"
        )))
    })?;
    let reason = body
        .and_then(|Json(b)| b.reason)
        .unwrap_or_else(|| "operator-initiated revoke".to_string());

    let dao = build_dao(&state);

    // Load + check tenant ownership before the UPDATE so a foreign key id
    // cannot be revoked from under a different tenant.
    let row = dao
        .get_by_id(key_id)
        .await
        .map_err(revision_error_to_api)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "approval_key not found: {key_id}"
            )))
        })?;
    if row.tenant_id != tenant_id {
        // Don't leak existence of foreign-tenant keys — same 404 shape as
        // the "no such row" branch above.
        return Err(ApiError(AgentumError::NotFound(format!(
            "approval_key not found: {key_id}"
        ))));
    }

    let was_already_revoked = row.revoked_at.is_some();
    dao.revoke(key_id, &reason)
        .await
        .map_err(revision_error_to_api)?;

    // Re-read so the response carries the freshly-stamped revoked_at. On
    // the idempotent path the timestamp is the original one.
    let after = dao
        .get_by_id(key_id)
        .await
        .map_err(revision_error_to_api)?
        .ok_or_else(|| {
            ApiError(AgentumError::Config(format!(
                "approval_key {key_id} vanished between revoke and re-read"
            )))
        })?;

    // Only emit on the actual state transition so idempotent retries don't
    // flood the audit feed (mirrors `revoke_api_key`).
    if !was_already_revoked {
        emit_approval_key_audit(
            &state,
            &op,
            tenant_id,
            agentum_core::models::audit::AuditEventType::ApprovalKeyRevoked,
            "approval_key_revoke",
            key_id,
            json!({ "reason": reason }),
        )
        .await;
    }

    Ok(Json(json!({
        "key_id": key_id,
        "revoked": true,
        "revoked_at": after.revoked_at,
    })))
}

/// `GET /api/v1/tenants/:tenant_id/approval-keys/current` — fetch the
/// public side of the tenant's currently-active Ed25519 approval signing
/// key.
///
/// Surface read for the approve UI; admins use the bulk list at
/// `GET /tenants/:tenant_id/approval-keys` instead. Returns `404` with
/// `no_active_approval_key` if no active row exists.
///
/// # RBAC
/// Floor: [`OperatorRole::Viewer`]. The Ed25519 verifying key is
/// non-secret material (anyone with a signature + canonical bytes can
/// verify it), and the approve page that consumes this shape is reachable
/// by every operator role — so the floor here matches existing reads of
/// non-sensitive data (`routes/audit.rs` GETs, `routes/mcp_servers.rs`
/// GETs). The encrypted private key is never surfaced.
pub async fn get_current_approval_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id_raw): Path<String>,
) -> Result<Json<CurrentApprovalKeyWire>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let tenant_id = parse_tenant_id(&tenant_id_raw)?;
    enforce_tenant_scope(&op, tenant_id, true)?;

    let dao = build_dao(&state);
    let active = dao
        .get_active_for_tenant(tenant_id)
        .await
        .map_err(revision_error_to_api)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(
                "no_active_approval_key — provision via POST /approval-keys/mint".into(),
            ))
        })?;

    let fingerprint_hex = fingerprint_for_public_key(&active.public_key);

    Ok(Json(CurrentApprovalKeyWire {
        key_id: active.key_id,
        public_key_hex: hex::encode(active.public_key),
        fingerprint_hex,
        created_at: active.created_at,
        attestation_class: "client_attested",
    }))
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/tenants/:tenant_id/approval-keys", get(list_approval_keys))
        .route(
            "/tenants/:tenant_id/approval-keys/current",
            get(get_current_approval_key),
        )
        .route(
            "/tenants/:tenant_id/approval-keys/mint",
            post(mint_approval_key),
        )
        .route(
            "/tenants/:tenant_id/approval-keys/rotate",
            post(rotate_approval_key),
        )
        .route(
            "/tenants/:tenant_id/approval-keys/:key_id/revoke",
            post(revoke_approval_key),
        )
}

#[cfg(test)]
mod tests {
    //! Unit tests for the helpers that don't require a live Postgres. The
    //! DAO-touching handlers are exercised by the integration tests under
    //! `crates/agentum-integration-tests/` once a fresh Postgres + migration
    //! 140 is reachable.

    use super::*;

    fn make_op(role: OperatorRole, tenant: &str) -> OperatorIdentity {
        let platform_role = if role.is_super_admin() {
            crate::middleware::auth::PlatformRole::SuperAdmin
        } else {
            crate::middleware::auth::PlatformRole::None
        };
        make_op_with_platform(role, platform_role, tenant)
    }

    fn make_op_with_platform(
        role: OperatorRole,
        platform_role: crate::middleware::auth::PlatformRole,
        tenant: &str,
    ) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.test".into(),
            role,
            platform_role,
            tenant_id: tenant.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn parse_tenant_id_rejects_garbage() {
        let err = parse_tenant_id("not-a-uuid").expect_err("must reject");
        let msg = format!("{err:?}");
        assert!(msg.contains("invalid tenant_id"), "got: {msg}");
    }

    #[test]
    fn parse_tenant_id_accepts_valid_uuid() {
        let t = Uuid::new_v4();
        let parsed = parse_tenant_id(&t.to_string()).expect("must parse");
        assert_eq!(parsed, t);
    }

    #[test]
    fn enforce_tenant_scope_allows_super_admin_cross_tenant() {
        let op = make_op(OperatorRole::SuperAdmin, &Uuid::new_v4().to_string());
        let target = Uuid::new_v4();
        enforce_tenant_scope(&op, target, false).expect("SuperAdmin can target any tenant");
    }

    #[test]
    fn enforce_tenant_scope_allows_admin_same_tenant() {
        let target = Uuid::new_v4();
        let op = make_op(OperatorRole::Admin, &target.to_string());
        enforce_tenant_scope(&op, target, false).expect("matching tenant must pass");
    }

    #[test]
    fn enforce_tenant_scope_blocks_admin_cross_tenant() {
        let op = make_op(OperatorRole::Admin, &Uuid::new_v4().to_string());
        let other = Uuid::new_v4();
        let err = enforce_tenant_scope(&op, other, false)
            .expect_err("non-super_admin cross-tenant must be denied");
        // Surface check: 403 permission_denied path, not 404 / 500.
        let msg = format!("{err:?}");
        assert!(
            msg.contains("PermissionDenied"),
            "expected PermissionDenied variant, got: {msg}"
        );
    }

    #[test]
    fn enforce_tenant_scope_rejects_non_uuid_session_tenant() {
        // The legacy system-tenant path can carry a non-UUID tenant_id on
        // the operator session. We surface that as permission-denied (not
        // 500) when the operator targets a UUID-shaped tenant.
        let op = make_op(OperatorRole::Admin, "system");
        let target = Uuid::new_v4();
        let err =
            enforce_tenant_scope(&op, target, false).expect_err("non-UUID op tenant must deny");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("PermissionDenied"),
            "expected PermissionDenied, got: {msg}"
        );
    }

    #[test]
    fn enforce_tenant_scope_read_allows_platform_auditor_cross_tenant() {
        // RBAC-03b: an Auditor (platform_role=Auditor, role=Viewer) may pass
        // the cross-tenant guard on a READ route (cross_tenant_read=true) but
        // is denied on a WRITE route (cross_tenant_read=false).
        let op = make_op_with_platform(
            OperatorRole::Viewer,
            crate::middleware::auth::PlatformRole::Auditor,
            &Uuid::new_v4().to_string(),
        );
        let target = Uuid::new_v4();
        enforce_tenant_scope(&op, target, true)
            .expect("Auditor may read any tenant's approval keys");
        let err = enforce_tenant_scope(&op, target, false)
            .expect_err("Auditor must NOT pass the write-path cross-tenant guard");
        let msg = format!("{err:?}");
        assert!(msg.contains("PermissionDenied"), "got: {msg}");
    }

    #[test]
    fn enforce_tenant_scope_read_allows_platform_support_cross_tenant() {
        // RBAC-03b: Support (platform_role=Support, role=Viewer) reads any tenant.
        let op = make_op_with_platform(
            OperatorRole::Viewer,
            crate::middleware::auth::PlatformRole::Support,
            &Uuid::new_v4().to_string(),
        );
        let target = Uuid::new_v4();
        enforce_tenant_scope(&op, target, true).expect("Support may read any tenant");
        assert!(enforce_tenant_scope(&op, target, false).is_err());
    }

    #[test]
    fn revision_error_to_api_maps_conflict() {
        let tenant_id = Uuid::new_v4();
        let api =
            revision_error_to_api(RevisionError::TenantAlreadyHasActiveApprovalKey { tenant_id });
        let msg = format!("{api:?}");
        assert!(
            msg.contains("tenant_already_has_active_approval_key"),
            "got: {msg}"
        );
        assert!(msg.contains("Conflict"), "got: {msg}");
    }

    #[test]
    fn approval_key_wire_serialises_active_status() {
        let key = StoredApprovalKey {
            key_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            public_key: [7u8; 32],
            kms_key_id: "local-aes-gcm".into(),
            created_at: Utc::now(),
            rotated_at: None,
            revoked_at: None,
        };
        let wire = ApprovalKeyWire::from(key);
        assert_eq!(wire.status, "active");
        assert_eq!(wire.public_key_hex.len(), 64);
        assert!(wire.public_key_hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn approval_key_wire_serialises_retired_status() {
        let key = StoredApprovalKey {
            key_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            public_key: [0u8; 32],
            kms_key_id: "local-aes-gcm".into(),
            created_at: Utc::now(),
            rotated_at: Some(Utc::now()),
            revoked_at: None,
        };
        assert_eq!(ApprovalKeyWire::from(key).status, "retired");
    }

    #[test]
    fn fingerprint_for_public_key_matches_sha256_last_4_bytes() {
        // Recompute the digest independently of the helper so we're not
        // testing `Sha256` against itself — assert the exact byte-window
        // semantics the FE relies on.
        let key = [9u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        let expected = hex::encode(&digest[digest.len() - 4..]);

        let got = fingerprint_for_public_key(&key);
        assert_eq!(got, expected);
        assert_eq!(got.len(), 8, "fingerprint must be 8 hex chars (4 bytes)");
        assert!(got
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn fingerprint_for_public_key_is_deterministic() {
        let key = [0xABu8; 32];
        let a = fingerprint_for_public_key(&key);
        let b = fingerprint_for_public_key(&key);
        assert_eq!(a, b, "fingerprint must be a pure function of the input");
    }

    #[test]
    fn fingerprint_for_public_key_differs_for_distinct_inputs() {
        // Two keys differing in a single bit must produce different
        // fingerprints with overwhelming probability. Use known distinct
        // inputs so this is a deterministic assertion, not a probabilistic
        // one.
        let a = fingerprint_for_public_key(&[0u8; 32]);
        let b = fingerprint_for_public_key(&[1u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_for_public_key_known_vector() {
        // Pin the algorithm against a known SHA-256 output so a future
        // refactor (e.g. switching hash, capitalising hex) breaks loudly.
        // sha256(0x00 * 32) =
        //   66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
        // Last 4 bytes = 0d 5f 29 25 → "0d5f2925".
        let fp = fingerprint_for_public_key(&[0u8; 32]);
        assert_eq!(fp, "0d5f2925");
    }

    #[test]
    fn approval_key_wire_revoked_wins_over_retired() {
        let key = StoredApprovalKey {
            key_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            public_key: [0u8; 32],
            kms_key_id: "local-aes-gcm".into(),
            created_at: Utc::now(),
            // Both set: revoked takes precedence per `StoredApprovalKey::status`.
            rotated_at: Some(Utc::now()),
            revoked_at: Some(Utc::now()),
        };
        assert_eq!(ApprovalKeyWire::from(key).status, "revoked");
    }
}

#[cfg(test)]
mod scoped_and_read_only_key_tests {
    use super::*;

    fn admin(tenant: Uuid) -> OperatorIdentity {
        OperatorIdentity {
            email: "admin@t.test".into(),
            role: OperatorRole::Admin,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: tenant.to_string(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn agent_scoped_key_cannot_mint_rotate_or_revoke_approval_keys() {
        let t = Uuid::new_v4();
        let mut op = admin(t);
        op.agent_scope = Some("agent-1".into());
        let err = enforce_tenant_scope(&op, t, false).expect_err("scoped write");
        assert!(format!("{err:?}").contains("PermissionDenied"), "{err:?}");
    }

    #[test]
    fn agent_scoped_superadmin_key_is_refused_before_the_platform_bypass() {
        let t = Uuid::new_v4();
        let mut op = admin(Uuid::new_v4());
        op.role = OperatorRole::SuperAdmin;
        op.platform_role = crate::middleware::auth::PlatformRole::SuperAdmin;
        op.agent_scope = Some("agent-1".into());
        assert!(enforce_tenant_scope(&op, t, false).is_err());
    }

    #[test]
    fn read_only_key_can_read_but_not_write_approval_keys() {
        let t = Uuid::new_v4();
        let mut op = admin(t);
        op.scope_features = Some(vec!["read_only".into()]);
        assert!(enforce_tenant_scope(&op, t, true).is_ok());
        assert!(enforce_tenant_scope(&op, t, false).is_err());
        assert!(enforce_tenant_scope(&admin(t), t, false).is_ok());
    }
}
