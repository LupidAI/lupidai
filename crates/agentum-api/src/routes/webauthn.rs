//! CAPSTONE-WEBAUTHN — HTTP wiring for client-attested revision signing.
//!
//! Two WebAuthn ceremonies, both operator-authenticated:
//!
//! 1. **Registration** (one-time per operator+authenticator) — enrolls a
//!    passkey / hardware key bound to `(tenant_id, operator_subject)`.
//!      * `POST /api/v1/webauthn/credentials/register/begin`
//!      * `POST /api/v1/webauthn/credentials/register/finish`
//!      * `GET  /api/v1/webauthn/credentials`           (list)
//!      * `DELETE /api/v1/webauthn/credentials/:credential_pk` (revoke)
//!
//! 2. **Assertion** (every `client_attested` approval) — proves possession.
//!      * `POST /api/v1/revisions/:id/approve/webauthn/begin` (mint challenge)
//!      * verified inline by [`verify_approval_assertion`] when
//!        `POST /api/v1/revisions/:id/approve` carries
//!        `attestation_class == "client_attested"`.
//!
//! The cryptographic verification is delegated to the pool-free
//! [`agentum_revisions::webauthn`] engine; this module owns the DAO calls,
//! the SoD owner-binding, the sign-count anti-clone check, and the HTTP
//! status mapping. The operator subject (MVP-1) is the operator email —
//! the same synthetic-OIDC-subject seam the approve handler already uses to
//! mint `actor_pseudonyms`.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use uuid::Uuid;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use agentum_core::AgentumError;
use agentum_revisions::dao::webauthn_credentials::{
    CeremonyKind, NewWebauthnCredential, PgWebauthnDao, StoredWebauthnCredential,
};
use agentum_revisions::webauthn::{
    canonical_bytes_challenge_b64, enrolled_columns, operator_user_handle, passkey_from_json,
    WebauthnEngine,
};

use crate::error::ApiError;
use crate::middleware::auth::{
    reject_read_only_for_mutation, reject_scoped_key, OperatorIdentity, OperatorRole,
};
use crate::state::AppState;

// ───── Routers ────────────────────────────────────────────────────────────

/// Operator-authenticated credential-management routes. Mounted inside
/// `api_routes()` so `OperatorIdentity` is in request extensions.
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/webauthn/credentials/register/begin", post(register_begin))
        .route(
            "/webauthn/credentials/register/finish",
            post(register_finish),
        )
        .route("/webauthn/credentials", get(list_credentials))
        .route(
            "/webauthn/credentials/:credential_pk",
            delete(revoke_credential),
        )
        .route(
            "/revisions/:id/approve/webauthn/begin",
            post(approve_assertion_begin),
        )
}

// ───── Shared helpers ───────────────────────────────────────────────────────

/// MVP-1 operator subject = email (synthetic OIDC subject seam). When a real
/// OIDC subject lands on `OperatorIdentity`, switch this single accessor.
fn operator_subject(op: &OperatorIdentity) -> &str {
    &op.email
}

/// Every WebAuthn ceremony binds a passkey to (or proves possession for) the
/// HUMAN operator behind `op.email`. An agent-scoped API key carries its
/// creator's email but is not that human, and a read-only key must not mutate;
/// refuse both on every credential/assertion route.
fn reject_non_human_credential(op: &OperatorIdentity) -> Result<(), ApiError> {
    reject_scoped_key(op)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

/// Who may revoke a stored credential: its owner (the operator subject it is
/// bound to), or a tenant Admin+ (offboarding a lost key). Everyone else sees
/// the same 404 as an unknown credential.
fn may_revoke_credential(op: &OperatorIdentity, credential_owner_subject: &str) -> bool {
    credential_owner_subject == operator_subject(op) || op.role >= OperatorRole::Admin
}

/// Parse the caller's tenant header into a `Uuid`. Operator middleware has
/// already validated tenancy; a non-UUID here is a 422.
fn tenant_uuid(op: &OperatorIdentity) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id {:?} is not a valid UUID",
            op.tenant_id
        )))
    })
}

/// Resolve the configured `WebauthnEngine`, or a typed 422 when RP config is
/// unset / invalid. Fail-closed: `client_attested` never silently degrades.
fn engine(state: &AppState) -> Result<&Arc<WebauthnEngine>, ApiError> {
    state.webauthn.as_ref().ok_or_else(|| {
        ApiError(AgentumError::Config(
            "WebAuthn is not configured on this deployment (set \
             AGENTUM_WEBAUTHN_RP_ID / AGENTUM_WEBAUTHN_RP_ORIGIN); \
             client-attested approval is unavailable"
                .into(),
        ))
    })
}

fn dao(state: &AppState) -> PgWebauthnDao {
    PgWebauthnDao::new(state.workspaces_pg_pool.clone())
}

/// Map a `RevisionError` from the engine / DAO onto an HTTP status. WebAuthn
/// verification failures are 401 (a failed possession proof); malformed input
/// / unconfigured RP are 422; duplicate enrollment is 409.
fn webauthn_err_to_api(e: agentum_revisions::error::RevisionError) -> ApiError {
    use agentum_revisions::error::RevisionError as RE;
    match e {
        RE::Webauthn(msg) => {
            // Duplicate-enrollment collision is the one 409 case.
            if msg.contains("already enrolled") {
                ApiError(AgentumError::Conflict(msg))
            } else {
                ApiError(AgentumError::InvalidToken(format!(
                    "webauthn assertion rejected: {msg}"
                )))
            }
        }
        RE::WebauthnSignCountRegression { .. } => {
            ApiError(AgentumError::InvalidToken(e.to_string()))
        }
        RE::Sqlx(err) => ApiError(AgentumError::Database(err)),
        other => ApiError(AgentumError::Config(other.to_string())),
    }
}

// ───── Registration ─────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct CeremonyBeginResponse {
    /// Opaque handle the browser echoes back at finish.
    pub ceremony_id: Uuid,
    /// `PublicKeyCredentialCreationOptions` (register) or
    /// `PublicKeyCredentialRequestOptions` (assert), wrapped by webauthn-rs.
    #[serde(rename = "publicKey")]
    pub public_key: JsonValue,
}

/// `POST /webauthn/credentials/register/begin`.
async fn register_begin(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Response, ApiError> {
    reject_non_human_credential(&op)?;
    let engine = engine(&state)?;
    let tenant_id = tenant_uuid(&op)?;
    let subject = operator_subject(&op);
    let dao = dao(&state);

    // Exclude already-enrolled credentials so the authenticator refuses a
    // duplicate registration.
    let existing = dao
        .list_active_for_operator(tenant_id, subject)
        .await
        .map_err(webauthn_err_to_api)?;
    let exclude: Vec<webauthn_rs::prelude::CredentialID> = existing
        .iter()
        .map(|c| webauthn_rs::prelude::CredentialID::from(c.credential_id.clone()))
        .collect();
    let exclude = if exclude.is_empty() {
        None
    } else {
        Some(exclude)
    };

    let user_handle = operator_user_handle(tenant_id, subject);
    let (ccr, reg_state) = engine
        .start_registration(user_handle, subject, subject, exclude)
        .map_err(webauthn_err_to_api)?;

    let state_json = serde_json::to_value(&reg_state).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "serialising registration state: {e}"
        )))
    })?;
    let ceremony_id = dao
        .insert_ceremony(
            tenant_id,
            subject,
            CeremonyKind::Registration,
            None,
            &state_json,
        )
        .await
        .map_err(webauthn_err_to_api)?;

    // Return the inner PublicKeyCredentialCreationOptions directly under
    // `publicKey`. CreationChallengeResponse already serialises as
    // `{ "publicKey": { ... } }`, so serialising the whole `ccr` here would
    // double-nest (`publicKey.publicKey`) and the browser/decoder reads
    // `publicKey.challenge` as undefined. Unwrap to `.public_key`.
    let public_key = serde_json::to_value(&ccr.public_key).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "serialising creation challenge: {e}"
        )))
    })?;
    Ok((
        StatusCode::OK,
        Json(CeremonyBeginResponse {
            ceremony_id,
            public_key,
        }),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
pub struct RegisterFinishBody {
    pub ceremony_id: Uuid,
    /// The browser `navigator.credentials.create()` attestation response
    /// (`RegisterPublicKeyCredential` JSON shape).
    pub credential: RegisterPublicKeyCredential,
    /// Optional operator-set nickname for the key.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CredentialWire {
    pub credential_pk: Uuid,
    pub label: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub sign_count: i64,
}

impl From<&StoredWebauthnCredential> for CredentialWire {
    fn from(c: &StoredWebauthnCredential) -> Self {
        Self {
            credential_pk: c.credential_pk,
            label: c.label.clone(),
            created_at: c.created_at,
            last_used_at: c.last_used_at,
            sign_count: c.sign_count,
        }
    }
}

/// `POST /webauthn/credentials/register/finish`.
async fn register_finish(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    body: Result<Json<RegisterFinishBody>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    reject_non_human_credential(&op)?;
    let Json(body) = body.map_err(ApiError::from)?;
    let engine = engine(&state)?;
    let tenant_id = tenant_uuid(&op)?;
    let subject = operator_subject(&op);
    let dao = dao(&state);

    // Consume the single-use registration ceremony, scoped to this operator.
    let ceremony = dao
        .consume_ceremony(
            body.ceremony_id,
            tenant_id,
            subject,
            CeremonyKind::Registration,
        )
        .await
        .map_err(webauthn_err_to_api)?
        .ok_or_else(|| {
            ApiError(AgentumError::Config(
                "registration ceremony not found or expired; begin a new one".into(),
            ))
        })?;

    let reg_state: webauthn_rs::prelude::PasskeyRegistration =
        serde_json::from_value(ceremony.state_json).map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "stored registration state is malformed: {e}"
            )))
        })?;

    let passkey = engine
        .finish_registration(&body.credential, &reg_state)
        .map_err(webauthn_err_to_api)?;

    let cols = enrolled_columns(&passkey).map_err(webauthn_err_to_api)?;
    let new = NewWebauthnCredential {
        tenant_id,
        operator_subject: subject.to_string(),
        credential_id: cols.credential_id,
        cose_public_key: cols.cose_public_key,
        // Fresh enrollment starts at the authenticator's reported counter
        // baseline (0 for most passkeys); subsequent assertions must advance
        // it (or stay 0). The serialised Passkey holds the authoritative
        // counter the library will re-read.
        sign_count: 0,
        // AAGUID is not exposed via the public Passkey accessors at this
        // library version; the column stays NULL (it is nullable). The full
        // attestation lives inside credential_json.
        aaguid: None,
        transports: None,
        credential_json: cols.credential_json,
        label: body.label.clone(),
    };
    let stored = dao
        .insert_credential(&new)
        .await
        .map_err(webauthn_err_to_api)?;

    Ok((StatusCode::CREATED, Json(CredentialWire::from(&stored))).into_response())
}

/// `GET /webauthn/credentials` — the caller's enrolled (non-revoked) keys.
async fn list_credentials(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Response, ApiError> {
    let tenant_id = tenant_uuid(&op)?;
    let subject = operator_subject(&op);
    let creds = dao(&state)
        .list_active_for_operator(tenant_id, subject)
        .await
        .map_err(webauthn_err_to_api)?;
    let wire: Vec<CredentialWire> = creds.iter().map(CredentialWire::from).collect();
    Ok((StatusCode::OK, Json(json!({ "credentials": wire }))).into_response())
}

/// `DELETE /webauthn/credentials/:credential_pk` — revoke (soft-disable).
async fn revoke_credential(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(credential_pk): Path<Uuid>,
) -> Result<Response, ApiError> {
    reject_non_human_credential(&op)?;
    let tenant_id = tenant_uuid(&op)?;
    let dao = dao(&state);
    // Ownership: the DAO revoke is tenant-scoped only, so check the owner here.
    // A non-owner below Admin gets the same 404 as an unknown credential.
    let not_found = || {
        ApiError(AgentumError::NotFound(format!(
            "webauthn credential {credential_pk} not found or already revoked"
        )))
    };
    let existing = dao
        .get_credential_by_pk(tenant_id, credential_pk)
        .await
        .map_err(webauthn_err_to_api)?
        .ok_or_else(not_found)?;
    if !may_revoke_credential(&op, &existing.operator_subject) {
        return Err(not_found());
    }
    let revoked = dao
        .revoke_credential(tenant_id, credential_pk)
        .await
        .map_err(webauthn_err_to_api)?;
    if revoked {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        // Already revoked / unknown PK — idempotent 404 for unknown,
        // 204-equivalent for already-revoked. Surface 404 to keep the
        // contract simple (the FE removes the row optimistically).
        Err(ApiError(AgentumError::NotFound(format!(
            "webauthn credential {credential_pk} not found or already revoked"
        ))))
    }
}

// ───── Assertion (approval) ─────────────────────────────────────────────────

/// `POST /revisions/:id/approve/webauthn/begin` — mint an assertion
/// challenge bound to this revision and the caller's enrolled credentials.
///
/// RBAC (`ProjectRevisionApprove`) is enforced here, mirroring the approve
/// handler, so a caller who cannot approve cannot probe enrolled-credential
/// existence.
async fn approve_assertion_begin(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(revision_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    reject_non_human_credential(&op)?;
    let engine = engine(&state)?;
    let tenant_id = tenant_uuid(&op)?;
    let subject = operator_subject(&op);

    // Cross-tenant guard + RBAC: resolve the revision row, then require
    // ProjectRevisionApprove at its project scope (same gates the approve
    // handler runs).
    let row = crate::routes::revisions::load_and_authorize_pub(&state, &op, revision_id).await?;
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &row.agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectRevisionApprove,
    )
    .await
    .map_err(ApiError)?;

    let dao = dao(&state);
    let creds = dao
        .list_active_for_operator(tenant_id, subject)
        .await
        .map_err(webauthn_err_to_api)?;
    if creds.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "no enrolled security keys for this operator; enroll one under \
             account security settings before client-attested approval"
                .into(),
        )));
    }

    // Deserialize each stored Passkey for the library's allowCredentials set.
    let mut passkeys = Vec::with_capacity(creds.len());
    for c in &creds {
        passkeys.push(passkey_from_json(&c.credential_json).map_err(webauthn_err_to_api)?);
    }

    let (rcr, auth_state) = engine
        .start_authentication(&passkeys)
        .map_err(webauthn_err_to_api)?;
    let state_json = serde_json::to_value(&auth_state).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "serialising authentication state: {e}"
        )))
    })?;
    let ceremony_id = dao
        .insert_ceremony(
            tenant_id,
            subject,
            CeremonyKind::Assertion,
            Some(revision_id),
            &state_json,
        )
        .await
        .map_err(webauthn_err_to_api)?;

    // Unwrap to the inner PublicKeyCredentialRequestOptions (same reason as
    // register_begin: RequestChallengeResponse serialises as
    // `{ "publicKey": { ... } }`, double-nesting otherwise).
    let public_key = serde_json::to_value(&rcr.public_key).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "serialising assertion challenge: {e}"
        )))
    })?;
    Ok((
        StatusCode::OK,
        Json(CeremonyBeginResponse {
            ceremony_id,
            public_key,
        }),
    )
        .into_response())
}

/// Verified-assertion metadata returned to the approve handler so it can
/// embed it under the decision `detail.webauthn` key.
pub struct VerifiedAssertion {
    pub detail: JsonValue,
}

/// CAPSTONE-WEBAUTHN — verify a client-attested approval assertion.
///
/// Called by `approve_revision` (revisions.rs) ONLY when
/// `attestation_class == ClientAttested`, *after* the RBAC threshold gate
/// and *before* the decision is recorded. On any failure it returns a typed
/// `ApiError` (401 for a failed possession proof / sign-count regression /
/// SoD mismatch, 422 for missing/malformed input or unconfigured RP) so the
/// handler never falls through to the server-signing path on a bad assertion.
///
/// Verification steps (the library does the heavy crypto; we own the
/// storage-bound checks):
///   1. RP must be configured (else 422 — fail-closed).
///   2. The single-use assertion ceremony, scoped to `(tenant, operator)`,
///      must exist, be unexpired, and have been minted for THIS revision.
///   3. webauthn-rs verifies challenge / origin / rpIdHash / UP+UV flags /
///      signature against the stored COSE key.
///   4. SoD: the matched credential's owner MUST be the asserting operator.
///   5. sign-count anti-clone: the asserted counter must advance past the
///      stored counter (or both 0); the bump is a compare-and-set.
pub async fn verify_approval_assertion(
    state: &AppState,
    op: &OperatorIdentity,
    revision_id: Uuid,
    canonical_bytes: &[u8],
    assertion: &JsonValue,
    ceremony_id: Option<Uuid>,
) -> Result<VerifiedAssertion, ApiError> {
    let engine = engine(state)?;
    let tenant_id = tenant_uuid(op)?;
    let subject = operator_subject(op);
    let dao = dao(state);

    let ceremony_id = ceremony_id.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "client_attested approval requires webauthn_ceremony_id from \
             POST /revisions/:id/approve/webauthn/begin"
                .into(),
        ))
    })?;

    // 2. Consume the single-use assertion ceremony (scoped to this operator).
    let ceremony = dao
        .consume_ceremony(ceremony_id, tenant_id, subject, CeremonyKind::Assertion)
        .await
        .map_err(webauthn_err_to_api)?
        .ok_or_else(|| {
            ApiError(AgentumError::InvalidToken(
                "assertion ceremony not found or expired; begin a new one".into(),
            ))
        })?;

    // Revision binding: the ceremony must have been minted for THIS revision.
    if ceremony.revision_id != Some(revision_id) {
        return Err(ApiError(AgentumError::InvalidToken(
            "assertion ceremony was not issued for this revision".into(),
        )));
    }

    // Parse the browser assertion into the library wire type.
    let pk_cred: PublicKeyCredential = serde_json::from_value(assertion.clone()).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "webauthn_assertion is not a valid PublicKeyCredential: {e}"
        )))
    })?;

    let auth_state: webauthn_rs::prelude::PasskeyAuthentication =
        serde_json::from_value(ceremony.state_json).map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "stored assertion state is malformed: {e}"
            )))
        })?;

    // 3. Library-side verification (challenge / origin / rpId / flags / sig).
    let result = engine
        .finish_authentication(&pk_cred, &auth_state)
        .map_err(webauthn_err_to_api)?;

    // 4. SoD owner-binding: the matched credential must belong to the
    //    asserting operator (same tenant + operator_subject). This is the
    //    load-bearing SoD check — operator X cannot approve by replaying
    //    operator Y's authenticator output.
    let matched_cred_id: &[u8] = result.cred_id().as_ref();
    let stored = dao
        .get_active_by_credential_id(tenant_id, subject, matched_cred_id)
        .await
        .map_err(webauthn_err_to_api)?
        .ok_or_else(|| {
            ApiError(AgentumError::InvalidToken(
                "asserted credential is not enrolled to this operator (SoD)".into(),
            ))
        })?;

    // 5. sign-count anti-clone check (WebAuthn §sctn-verifying-assertion).
    //    A non-zero asserted counter must strictly exceed the stored one.
    //    Some authenticators always report 0 — that is spec-legal (both 0).
    let asserted: i64 = i64::from(result.counter());
    let stored_count = stored.sign_count;
    if asserted != 0 && asserted <= stored_count {
        return Err(webauthn_err_to_api(
            agentum_revisions::error::RevisionError::WebauthnSignCountRegression {
                credential_pk: stored.credential_pk,
                stored: stored_count,
                asserted,
            },
        ));
    }

    // Refresh the stored Passkey (counter / backup-state) the library way,
    // then persist the bumped counter via compare-and-set. The CAS guards
    // against two concurrent assertions both passing the regression check on
    // the same starting counter.
    let mut passkey = passkey_from_json(&stored.credential_json).map_err(webauthn_err_to_api)?;
    let _ = passkey.update_credential(&result);
    let updated_json = serde_json::to_value(&passkey).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "serialising updated passkey: {e}"
        )))
    })?;
    // When the authenticator reports a real counter, persist it; otherwise
    // (counter 0) keep the stored value but still stamp last_used_at via the
    // CAS on the unchanged value.
    let new_count = if asserted > stored_count {
        asserted
    } else {
        stored_count
    };
    let bumped = dao
        .bump_sign_count(stored.credential_pk, stored_count, new_count, &updated_json)
        .await
        .map_err(webauthn_err_to_api)?;
    if !bumped {
        // Lost the compare-and-set race (a concurrent assertion already
        // advanced the counter) — reject rather than risk a double-spend.
        return Err(ApiError(AgentumError::Conflict(
            "concurrent webauthn assertion advanced the credential counter; retry".into(),
        )));
    }

    // Auditable binding metadata (no secret material).
    let detail = json!({
        "credential_pk": stored.credential_pk,
        "credential_id_b64": base64_url(matched_cred_id),
        "sign_count": new_count,
        "user_verified": result.user_verified(),
        "rp_id": engine.rp_id(),
        "origin": engine.rp_origin(),
        "asserted_challenge_b64": canonical_bytes_challenge_b64(canonical_bytes),
    });
    Ok(VerifiedAssertion { detail })
}

/// base64url (no padding) — small local helper to avoid threading the
/// `base64` crate's `Engine` import through the route file.
fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webauthn_err_maps_duplicate_to_conflict() {
        let e = agentum_revisions::error::RevisionError::Webauthn(
            "this authenticator is already enrolled in the tenant".into(),
        );
        let api = webauthn_err_to_api(e);
        assert!(matches!(api.0, AgentumError::Conflict(_)));
    }

    #[test]
    fn webauthn_err_maps_verification_to_invalid_token() {
        let e = agentum_revisions::error::RevisionError::Webauthn("bad signature".into());
        let api = webauthn_err_to_api(e);
        assert!(matches!(api.0, AgentumError::InvalidToken(_)));
    }

    #[test]
    fn webauthn_err_maps_signcount_regression_to_invalid_token() {
        let e = agentum_revisions::error::RevisionError::WebauthnSignCountRegression {
            credential_pk: Uuid::nil(),
            stored: 5,
            asserted: 3,
        };
        let api = webauthn_err_to_api(e);
        assert!(matches!(api.0, AgentumError::InvalidToken(_)));
    }

    #[test]
    fn base64_url_round_trips_no_pad() {
        let s = base64_url(b"hello");
        assert!(!s.contains('='));
        assert_eq!(s, "aGVsbG8");
    }
}

#[cfg(test)]
mod credential_ownership_tests {
    use super::*;

    fn op(role: OperatorRole, email: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: email.into(),
            role,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: "00000000-0000-0000-0000-0000000000d1".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn operator_cannot_revoke_another_operators_credential() {
        assert!(!may_revoke_credential(
            &op(OperatorRole::Operator, "mallory@t.test"),
            "alice@t.test"
        ));
        assert!(!may_revoke_credential(
            &op(OperatorRole::Viewer, "mallory@t.test"),
            "alice@t.test"
        ));
    }

    #[test]
    fn owner_of_credential_and_tenant_admins_may_revoke() {
        assert!(may_revoke_credential(
            &op(OperatorRole::Operator, "alice@t.test"),
            "alice@t.test"
        ));
        assert!(may_revoke_credential(
            &op(OperatorRole::Admin, "admin@t.test"),
            "alice@t.test"
        ));
    }

    #[test]
    fn scoped_and_read_only_keys_cannot_run_ceremonies() {
        let mut scoped = op(OperatorRole::Admin, "creator@t.test");
        scoped.agent_scope = Some("agent-1".into());
        assert!(reject_non_human_credential(&scoped).is_err());
        let mut ro = op(OperatorRole::Admin, "admin@t.test");
        ro.scope_features = Some(vec!["read_only".into()]);
        assert!(reject_non_human_credential(&ro).is_err());
        assert!(reject_non_human_credential(&op(OperatorRole::Viewer, "v@t.test")).is_ok());
    }
}
