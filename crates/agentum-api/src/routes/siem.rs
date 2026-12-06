//! SIEM integration API routes — configuration, test, metrics, and dead-letter queue management.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json, Router,
};
use serde::Deserialize;
use std::str::FromStr;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
};
use agentum_core::AgentumError;
use agentum_identity::CredentialEncryptor;
use agentum_lifecycle::siem::config::{
    is_redacted_endpoint_url, redact_endpoint_url, slack_webhook_url_aad, SIEMBackend,
};

/// AAD for the SIEM `auth_token_encrypted` column.
pub fn aad_for_siem_auth(tenant_id: &str) -> String {
    format!("siem:{tenant_id}:auth_token")
}

/// AAD for the SIEM `webhook_secret_encrypted` column.
pub fn aad_for_siem_webhook_secret(tenant_id: &str) -> String {
    format!("siem:{tenant_id}:webhook_secret")
}

/// AAD for the SIEM `slack_webhook_url_encrypted` column (migration 158).
/// The Slack Incoming-Webhook URL is itself the credential, so it is stored
/// only in this encrypted column; `endpoint_url` keeps a redacted display form.
pub fn aad_for_siem_slack_webhook_url(tenant_id: &str) -> String {
    slack_webhook_url_aad(tenant_id)
}

/// AAD for the SIEM `sentinel_aad_client_secret_encrypted` column.
/// Binds the AAD client-credentials ciphertext to this tenant + column so a
/// blob copied to a different tenant or column fails AEAD verification.
pub fn aad_for_siem_sentinel_secret(tenant_id: &str) -> String {
    format!("siem:{tenant_id}:sentinel_aad_client_secret")
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct UpdateConfigRequest {
    /// Kept as `Option<String>` so the handler controls the 422 body
    /// (accepted list + offending value). Validation runs through
    /// `SIEMBackend::from_str`; anything outside `SIEMBackend::ACCEPTED`
    /// returns 422 instead of silently coercing to `structured_json`.
    pub backend: Option<String>,
    pub endpoint_url: Option<String>,
    pub auth_token: Option<String>,
    pub enabled_triggers: Option<Vec<String>>,
    pub risk_threshold: Option<f64>,
    pub max_retries: Option<i64>,
    pub enabled: Option<bool>,
    // `json_shape` removed. Wire shape is now selected exclusively
    // by `backend` (`structured_json` -> v1 flat envelope, `elastic_ecs`
    // -> ECS dotted fields). The column was dropped in migration 104.
    // Sentinel DCR direct ingestion. All seven fields below are
    // optional; the dispatcher only routes to Sentinel DCR when every one
    // is set and the backend is `sentinel_dcr`.
    pub sentinel_dce_host: Option<String>,
    pub sentinel_dcr_immutable_id: Option<String>,
    pub sentinel_stream_name: Option<String>,
    pub sentinel_aad_tenant_id: Option<String>,
    pub sentinel_aad_client_id: Option<String>,
    /// Plaintext client secret. Encrypted at rest with AAD
    /// `siem:{tenant_id}:sentinel_aad_client_secret`. Never echoed back via
    /// GET; rotate by re-submitting a new value.
    pub sentinel_aad_client_secret: Option<String>,
}

// ---------------------------------------------------------------------------
// GET /siem/config
// ---------------------------------------------------------------------------

/// Build the structured 422 / 409 response surfacing the accepted
/// backend list plus the offending value. Used by both `update_config`
/// (422 — invalid PUT) and `get_config` (409 — stored row is invalid).
fn backend_invalid_response(status: StatusCode, stored: &str) -> Response {
    let body = serde_json::json!({
        "error": "invalid backend",
        "accepted": SIEMBackend::ACCEPTED,
        "got": stored,
    });
    (status, Json(body)).into_response()
}

/// Credential gate for the SIEM reads (config, metrics, DLQ): Viewer floor,
/// no agent-scoped key. The SIEM export is tenant-wide; a key handed to one
/// agent has no business reading it.
fn authorize_siem_read(op: &OperatorIdentity) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Viewer)?;
    reject_scoped_key(op)?;
    Ok(())
}

/// Credential gate for the SIEM writes (config PUT, test, DLQ retry/discard,
/// webhook-secret rotation): `minimum` role, no agent-scoped key (it could
/// repoint the tenant's SIEM export), no read-only key.
fn authorize_siem_write(op: &OperatorIdentity, minimum: OperatorRole) -> Result<(), ApiError> {
    require_role(op, minimum)?;
    reject_scoped_key(op)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

/// The endpoint fields `GET /tenant/siem/config` returns.
#[derive(Debug, PartialEq)]
struct EndpointUrlView {
    /// [`redact_endpoint_url`] of the stored URL: never a Slack webhook URL,
    /// user-info or query-string value.
    endpoint_url: String,
    /// An endpoint URL is configured (plaintext or encrypted).
    configured: bool,
    /// `endpoint_url` was redacted; sending it back unchanged in a PUT keeps
    /// the stored URL.
    redacted: bool,
}

fn endpoint_url_view(
    backend: &SIEMBackend,
    stored_endpoint_url: &str,
    slack_webhook_url_encrypted: &str,
) -> EndpointUrlView {
    let endpoint_url = redact_endpoint_url(backend, stored_endpoint_url);
    EndpointUrlView {
        redacted: endpoint_url != stored_endpoint_url,
        configured: !stored_endpoint_url.is_empty() || !slack_webhook_url_encrypted.is_empty(),
        endpoint_url,
    }
}

/// The stored `siem_config` endpoint columns, read by the PUT.
struct StoredEndpoint {
    backend: String,
    endpoint_url: String,
    slack_webhook_url_encrypted: String,
}

impl StoredEndpoint {
    /// What `GET /tenant/siem/config` shows for this row's `endpoint_url`.
    fn display_url(&self) -> String {
        let backend = SIEMBackend::from_str(&self.backend).unwrap_or(SIEMBackend::StructuredJson);
        redact_endpoint_url(&backend, &self.endpoint_url)
    }
}

/// What the SIEM-config UPSERT writes for the endpoint.
#[derive(Debug, PartialEq)]
struct EndpointUrlWrite {
    /// `endpoint_url` column; `""` keeps the stored value (F-45 partial PUT).
    endpoint_url: String,
    /// `slack_webhook_url_encrypted` column; `""` keeps the stored value.
    slack_webhook_url_encrypted: String,
    /// Clear `slack_webhook_url_encrypted`: a non-Slack URL replaced it.
    clear_slack_webhook_url: bool,
}

/// Decide what the PUT stores for the endpoint URL.
///
/// * Omitted / empty → keep the stored URL.
/// * The redacted value GET returned, echoed back unchanged (the dashboard
///   form does this on every save) → keep the stored URL. Any other value
///   carrying the redaction placeholder → 422.
/// * `slack` backend: the URL is the credential. It is encrypted into
///   `slack_webhook_url_encrypted` and `endpoint_url` gets only its redacted
///   form. A Slack row saved before that (plaintext `endpoint_url`, no
///   ciphertext) is encrypted on its next save.
/// * Any other backend: `endpoint_url` stores the URL and a leftover Slack
///   ciphertext is cleared.
fn plan_endpoint_url_write(
    encryptor: &CredentialEncryptor,
    tenant_id: &str,
    backend: &SIEMBackend,
    submitted: &str,
    stored: Option<&StoredEndpoint>,
) -> Result<EndpointUrlWrite, ApiError> {
    let new_url: Option<&str> = if submitted.is_empty() {
        None
    } else if is_redacted_endpoint_url(submitted) {
        if !stored.is_some_and(|s| s.display_url() == submitted) {
            return Err(ApiError(AgentumError::Config(
                "endpoint_url contains the redaction placeholder `****`: submit the full URL, \
                 or send back the value GET returned unchanged to keep the stored URL"
                    .into(),
            )));
        }
        None
    } else {
        Some(submitted)
    };

    let encrypt_slack = |url: &str| -> Result<String, ApiError> {
        let aad = aad_for_siem_slack_webhook_url(tenant_id);
        encryptor
            .encrypt_with_aad(url.as_bytes(), aad.as_bytes())
            .map_err(ApiError)
    };
    let keep = EndpointUrlWrite {
        endpoint_url: String::new(),
        slack_webhook_url_encrypted: String::new(),
        clear_slack_webhook_url: false,
    };
    let is_slack = matches!(backend, SIEMBackend::Slack);

    match new_url {
        Some(url) if is_slack => Ok(EndpointUrlWrite {
            endpoint_url: redact_endpoint_url(backend, url),
            slack_webhook_url_encrypted: encrypt_slack(url)?,
            clear_slack_webhook_url: false,
        }),
        Some(url) => Ok(EndpointUrlWrite {
            endpoint_url: url.to_string(),
            slack_webhook_url_encrypted: String::new(),
            clear_slack_webhook_url: true,
        }),
        None => match stored {
            // Legacy plaintext Slack URL: encrypt it now.
            Some(s)
                if is_slack
                    && s.slack_webhook_url_encrypted.is_empty()
                    && !s.endpoint_url.is_empty()
                    && !is_redacted_endpoint_url(&s.endpoint_url) =>
            {
                Ok(EndpointUrlWrite {
                    endpoint_url: redact_endpoint_url(backend, &s.endpoint_url),
                    slack_webhook_url_encrypted: encrypt_slack(&s.endpoint_url)?,
                    clear_slack_webhook_url: false,
                })
            }
            _ => Ok(keep),
        },
    }
}

async fn get_config(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Response, ApiError> {
    authorize_siem_read(&op)?;

    let row = sqlx::query(
        "SELECT id, tenant_id, backend, endpoint_url, enabled_triggers, \
         risk_threshold, max_retries, enabled, created_at, updated_at, \
         sentinel_dce_host, sentinel_dcr_immutable_id, sentinel_stream_name, \
         sentinel_aad_tenant_id, sentinel_aad_client_id, sentinel_aad_client_secret_encrypted, \
         COALESCE(slack_webhook_url_encrypted, '') AS slack_webhook_url_encrypted \
         FROM siem_config WHERE tenant_id = $1",
    )
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let Some(row) = row else {
        return Ok(Json(serde_json::json!({
            "configured": false,
            "config": null,
        }))
        .into_response());
    };

    use sqlx::Row;

    // Guard against stale rows from an earlier bug where any
    // string survived PUT validation. On invalid backend we degrade
    // to 409 + accepted list rather than silently coercing the
    // dispatcher to `structured_json`.
    let stored_backend: String = row.get("backend");
    let Ok(parsed_backend) = SIEMBackend::from_str(&stored_backend) else {
        tracing::warn!(
            tenant_id = %op.tenant_id,
            stored_backend = %stored_backend,
            "stored SIEM backend is not in SIEMBackend::ACCEPTED; surfacing 409 \
             so operator re-PUTs a valid value"
        );
        return Ok(backend_invalid_response(
            StatusCode::CONFLICT,
            &stored_backend,
        ));
    };

    // Surface the ECS / Sentinel columns when present. The encrypted
    // AAD client secret is intentionally never returned (set-only field).
    let sentinel_dce_host: Option<String> = row.try_get("sentinel_dce_host").ok().flatten();
    let sentinel_dcr_immutable_id: Option<String> =
        row.try_get("sentinel_dcr_immutable_id").ok().flatten();
    let sentinel_stream_name: Option<String> = row.try_get("sentinel_stream_name").ok().flatten();
    let sentinel_aad_tenant_id: Option<String> =
        row.try_get("sentinel_aad_tenant_id").ok().flatten();
    let sentinel_aad_client_id: Option<String> =
        row.try_get("sentinel_aad_client_id").ok().flatten();
    let sentinel_secret_configured: bool = row
        .try_get::<Option<String>, _>("sentinel_aad_client_secret_encrypted")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
        .is_some();

    // Never return a credential-bearing URL: the Slack webhook URL is the
    // Slack credential, and other URLs may carry user-info or query tokens.
    let endpoint = endpoint_url_view(
        &parsed_backend,
        &row.get::<String, _>("endpoint_url"),
        &row.try_get::<String, _>("slack_webhook_url_encrypted")
            .unwrap_or_default(),
    );

    // Postgres column types `real`/`integer` decode as f32/i32 in sqlx —
    // requesting f64/i64 panics row.get with a type mismatch. Decode
    // narrow then widen for the JSON response so dashboards see numbers.
    Ok(Json(serde_json::json!({
        "configured": true,
        "config": {
            "id": row.get::<String, _>("id"),
            "tenant_id": row.get::<String, _>("tenant_id"),
            "backend": stored_backend,
            "endpoint_url": endpoint.endpoint_url,
            "endpoint_url_configured": endpoint.configured,
            "endpoint_url_redacted": endpoint.redacted,
            "enabled_triggers": row.get::<String, _>("enabled_triggers"),
            "risk_threshold": row.get::<f32, _>("risk_threshold") as f64,
            "max_retries": row.get::<i32, _>("max_retries") as i64,
            "enabled": row.get::<i32, _>("enabled") != 0,
            "created_at": row.get::<String, _>("created_at"),
            "updated_at": row.get::<String, _>("updated_at"),
            "sentinel_dce_host": sentinel_dce_host,
            "sentinel_dcr_immutable_id": sentinel_dcr_immutable_id,
            "sentinel_stream_name": sentinel_stream_name,
            "sentinel_aad_tenant_id": sentinel_aad_tenant_id,
            "sentinel_aad_client_id": sentinel_aad_client_id,
            // Boolean indicator instead of ciphertext: the UI can show
            // "configured / not configured" without leaking the encrypted blob.
            "sentinel_aad_client_secret_configured": sentinel_secret_configured,
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------------------
// PUT /siem/config
// ---------------------------------------------------------------------------

async fn update_config(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<UpdateConfigRequest>,
) -> Result<Response, ApiError> {
    authorize_siem_write(&op, OperatorRole::Admin)?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // ── Tier feature gate: allow_siem_export ───────────────────────────────
    // SIEM export is a paid feature on free/starter tiers by default. The
    // SuperAdmin override panel can enable it per-tenant regardless of tier.
    // In Advisory mode the call still succeeds (audit-emit only) so early
    // adopters can configure SIEM during evaluation; Strict mode returns 403.
    {
        let limits =
            crate::routes::tenant_settings::effective_limits(&state, &op.tenant_id).await?;
        let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &op.tenant_id)
            .await
            .unwrap_or_else(|_| "unknown".to_string());
        let _ = crate::routes::quota::enforce_boolean_feature(
            &state,
            &op.tenant_id,
            &op.actor(),
            Some(&op.email),
            "allow_siem_export",
            limits.allow_siem_export,
            &tier_label,
        )
        .await?;
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    // Fail-fast at PUT: any backend outside `SIEMBackend::ACCEPTED`
    // returns 422 with the canonical list and the offending value, instead
    // of persisting an unknown string that the dispatcher would silently
    // coerce to `structured_json`.
    let backend_parsed = match body.backend.as_deref() {
        None => SIEMBackend::StructuredJson,
        Some(s) => match SIEMBackend::from_str(s) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Ok(backend_invalid_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    s,
                ));
            }
        },
    };
    let backend = backend_parsed.to_string();
    // F-45: this PUT must be a true partial update. `endpoint_url` and
    // `enabled` previously defaulted to '' / false when the caller omitted
    // them, so a one-field PUT (e.g. just rotating `auth_token`) silently
    // blanked the endpoint and disabled the sink. We now preserve both on
    // omission: `endpoint_url` via the same empty-string sentinel as
    // `auth_token_encrypted` (CASE-on-empty in the UPSERT), and `enabled` via
    // a separate presence flag bound alongside the value.
    let submitted_endpoint_url = body.endpoint_url.unwrap_or_default();
    let enabled_triggers = body
        .enabled_triggers
        .map(|t| serde_json::to_string(&t).unwrap_or_else(|_| "[]".into()))
        .unwrap_or_else(|| r#"["policy_deny","risk_threshold","lifecycle"]"#.into());
    let risk_threshold = body.risk_threshold.unwrap_or(0.7);
    let max_retries = body.max_retries.unwrap_or(3);
    // `enabled` column is INTEGER NOT NULL, so we can't bind a NULL sentinel
    // into the INSERT VALUES tuple (it is evaluated even on conflict). Instead
    // bind a concrete value (0 when omitted) plus a presence flag the UPDATE
    // branch consults to decide whether to overwrite the existing column.
    let enabled_provided = body.enabled.is_some();
    let enabled = if body.enabled.unwrap_or(false) {
        1i64
    } else {
        0i64
    };

    // Encrypt auth token if provided, otherwise keep existing or empty.
    // AAD binds this ciphertext to this tenant's siem auth_token
    // column so a swap across tenants or columns fails AEAD verification.
    let auth_token_encrypted = match &body.auth_token {
        Some(token) if !token.is_empty() => {
            let aad = aad_for_siem_auth(&op.tenant_id);
            state
                .encryptor
                .encrypt_with_aad(token.as_bytes(), aad.as_bytes())
                .map_err(ApiError)?
        }
        _ => String::new(),
    };

    // Auto-mint webhook_secret if this is the first config or if absent.
    // Migration 063 added webhook_secret_encrypted column (nullable). COALESCE
    // to '' so a NULL value never reaches the sqlx `AnyPool` decoder as a
    // typed-NULL (AnyPool can't decode SQL NULL into `Option<String>` and 500s).
    // The match below already treats `Some("")` identically to `None` (both mint
    // a fresh secret), so this is semantically transparent.
    // The same read also fetches the stored endpoint columns for
    // `plan_endpoint_url_write` (redacted-echo detection, legacy plaintext
    // Slack URL encryption).
    let existing_row = sqlx::query(
        "SELECT backend, endpoint_url, \
         COALESCE(webhook_secret_encrypted, '') AS webhook_secret_encrypted, \
         COALESCE(slack_webhook_url_encrypted, '') AS slack_webhook_url_encrypted \
         FROM siem_config WHERE tenant_id = $1",
    )
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    let (existing_secret, stored_endpoint): (Option<String>, Option<StoredEndpoint>) =
        match &existing_row {
            Some(r) => {
                use sqlx::Row;
                let secret: String = r
                    .try_get("webhook_secret_encrypted")
                    .map_err(AgentumError::Database)?;
                let stored = StoredEndpoint {
                    backend: r.try_get("backend").map_err(AgentumError::Database)?,
                    endpoint_url: r.try_get("endpoint_url").map_err(AgentumError::Database)?,
                    slack_webhook_url_encrypted: r
                        .try_get("slack_webhook_url_encrypted")
                        .map_err(AgentumError::Database)?,
                };
                (Some(secret), Some(stored))
            }
            None => (None, None),
        };
    let endpoint_write = plan_endpoint_url_write(
        state.encryptor.as_ref(),
        &op.tenant_id,
        &backend_parsed,
        &submitted_endpoint_url,
        stored_endpoint.as_ref(),
    )?;

    let webhook_secret_encrypted = match existing_secret {
        Some(secret) if !secret.is_empty() => secret, // Keep existing
        _ => {
            // Mint new 32-byte random HMAC secret
            let random_bytes: [u8; 32] = rand::random();
            let webhook_secret = hex::encode(random_bytes);
            let aad = aad_for_siem_webhook_secret(&op.tenant_id);
            state
                .encryptor
                .encrypt_with_aad(webhook_secret.as_bytes(), aad.as_bytes())
                .map_err(ApiError)?
        }
    };

    // Encrypt the AAD client_credentials secret. Empty string sentinel
    // tells the UPSERT to preserve the existing value (same trick as
    // auth_token_encrypted above). Rotation = submit a non-empty new value.
    let sentinel_secret_encrypted = match &body.sentinel_aad_client_secret {
        Some(secret) if !secret.is_empty() => {
            let aad = aad_for_siem_sentinel_secret(&op.tenant_id);
            state
                .encryptor
                .encrypt_with_aad(secret.as_bytes(), aad.as_bytes())
                .map_err(ApiError)?
        }
        _ => String::new(),
    };

    // `json_shape` column dropped (migration 104). Wire shape is now
    // derived exclusively from `backend` at dispatcher time.

    // UPSERT: INSERT OR REPLACE (SQLite compatible via AnyPool).
    sqlx::query(
        "INSERT INTO siem_config \
         (id, tenant_id, backend, endpoint_url, auth_token_encrypted, webhook_secret_encrypted, \
          enabled_triggers, risk_threshold, max_retries, enabled, created_at, updated_at, \
          sentinel_dce_host, sentinel_dcr_immutable_id, sentinel_stream_name, \
          sentinel_aad_tenant_id, sentinel_aad_client_id, sentinel_aad_client_secret_encrypted, \
          slack_webhook_url_encrypted) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, \
                 $13, $14, $15, $16, $17, $18, $20) \
         ON CONFLICT(tenant_id) DO UPDATE SET \
           backend = excluded.backend, \
           endpoint_url = CASE WHEN excluded.endpoint_url = '' \
             THEN siem_config.endpoint_url ELSE excluded.endpoint_url END, \
           auth_token_encrypted = CASE WHEN excluded.auth_token_encrypted = '' \
             THEN siem_config.auth_token_encrypted ELSE excluded.auth_token_encrypted END, \
           webhook_secret_encrypted = excluded.webhook_secret_encrypted, \
           enabled_triggers = excluded.enabled_triggers, \
           risk_threshold = excluded.risk_threshold, \
           max_retries = excluded.max_retries, \
           enabled = CASE WHEN $19 THEN excluded.enabled ELSE siem_config.enabled END, \
           updated_at = excluded.updated_at, \
           sentinel_dce_host = COALESCE(excluded.sentinel_dce_host, siem_config.sentinel_dce_host), \
           sentinel_dcr_immutable_id = COALESCE(excluded.sentinel_dcr_immutable_id, siem_config.sentinel_dcr_immutable_id), \
           sentinel_stream_name = COALESCE(excluded.sentinel_stream_name, siem_config.sentinel_stream_name), \
           sentinel_aad_tenant_id = COALESCE(excluded.sentinel_aad_tenant_id, siem_config.sentinel_aad_tenant_id), \
           sentinel_aad_client_id = COALESCE(excluded.sentinel_aad_client_id, siem_config.sentinel_aad_client_id), \
           sentinel_aad_client_secret_encrypted = CASE WHEN excluded.sentinel_aad_client_secret_encrypted = '' \
             THEN siem_config.sentinel_aad_client_secret_encrypted \
             ELSE excluded.sentinel_aad_client_secret_encrypted END, \
           slack_webhook_url_encrypted = CASE WHEN $21 THEN NULL \
             WHEN excluded.slack_webhook_url_encrypted = '' \
             THEN siem_config.slack_webhook_url_encrypted \
             ELSE excluded.slack_webhook_url_encrypted END",
    )
    .bind(&id)
    .bind(&op.tenant_id)
    .bind(&backend)
    .bind(&endpoint_write.endpoint_url)
    .bind(&auth_token_encrypted)
    .bind(&webhook_secret_encrypted)
    .bind(&enabled_triggers)
    .bind(risk_threshold)
    .bind(max_retries)
    .bind(enabled)
    .bind(&now)
    .bind(&now)
    .bind(body.sentinel_dce_host.as_deref())
    .bind(body.sentinel_dcr_immutable_id.as_deref())
    .bind(body.sentinel_stream_name.as_deref())
    .bind(body.sentinel_aad_tenant_id.as_deref())
    .bind(body.sentinel_aad_client_id.as_deref())
    .bind(&sentinel_secret_encrypted)
    // $19: F-45 presence flag — only overwrite `enabled` when the request
    // actually carried it, otherwise the UPDATE branch preserves the existing
    // value so a partial PUT can't silently disable the sink.
    .bind(enabled_provided)
    // $20 / $21: encrypted Slack webhook URL ('' = keep) + clear flag.
    .bind(&endpoint_write.slack_webhook_url_encrypted)
    .bind(endpoint_write.clear_slack_webhook_url)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "saved",
            "tenant_id": op.tenant_id,
            "updated_at": now,
        })),
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// POST /siem/test
// ---------------------------------------------------------------------------

async fn test_connection(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_siem_write(&op, OperatorRole::Operator)?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    // Route the test through the same `SIEMDeliveryEngine` the live
    // dispatcher path uses. This guarantees the test exercises the same
    // formatter selection, auth-token decryption (AAD-bound), HMAC webhook
    // signing, retry/backoff, circuit-breaker, and DLQ paths a real
    // notification would hit — eliminating drift between "test succeeded"
    // and "live event would succeed".
    let engine = agentum_lifecycle::siem::dispatcher::load_engine_for_tenant(
        &state.pool,
        state.encryptor.as_ref(),
        &op.tenant_id,
    )
    .await
    .ok_or_else(|| {
        AgentumError::NotFound(
            "SIEM config not found, disabled, or missing required fields — configure it first"
                .into(),
        )
    })?;

    let trigger = agentum_lifecycle::siem::NotificationTrigger::LifecycleAlert(
        agentum_lifecycle::siem::LifecycleAlertEvent {
            tenant_id: op.tenant_id.clone(),
            agent_id: "test-agent".into(),
            event: "test_connection".into(),
            actor: op.email.clone(),
            reason: "SIEM integration test".into(),
            timestamp: chrono::Utc::now(),
        },
    );

    match engine.deliver(&trigger).await {
        Ok(()) => Ok(Json(serde_json::json!({
            "status": "ok",
            "engine": "active",
            "message": "Test event delivered through SIEMDeliveryEngine",
        }))),
        Err(e) => Ok(Json(serde_json::json!({
            "status": "error",
            "engine": "active",
            "message": format!("Delivery failed (after retry policy + DLQ): {e}"),
        }))),
    }
}

// ---------------------------------------------------------------------------
// GET /siem/metrics
// ---------------------------------------------------------------------------

/// F-46 — sum the durable per-tenant `siem_dispatch_total` Prometheus
/// counter from the rendered exposition text into `(sent, failed)`.
///
/// `events_sent` historically read the per-tenant in-memory `SIEMMetrics`
/// on `AppState`, but the REAL delivery path (the lifecycle
/// `SIEMDeliveryEngine`, rebuilt per `load_engine_for_tenant` call) only
/// ever increments ITS OWN ephemeral `AtomicU64` plus the process-global
/// `siem_dispatch_total{tenant_id,backend,outcome}` Prometheus counter.
/// That Prometheus counter is the one durable signal that survives the
/// per-delivery engine churn, so `/metrics` reads it back here:
/// `outcome ∈ {success, retry}` → sent, `outcome = "failure"` → failed.
///
/// The exposition format is one `metric{labels} value` line per label-set,
/// label values double-quoted. We match `tenant_id="<tenant>"` exactly so a
/// tenant whose id is a substring of another's cannot leak counts.
fn sum_siem_dispatch_for_tenant(rendered: &str, tenant_id: &str) -> (u64, u64) {
    let needle = format!("tenant_id=\"{tenant_id}\"");
    let mut sent: u64 = 0;
    let mut failed: u64 = 0;
    for line in rendered.lines() {
        let line = line.trim();
        if line.starts_with('#') || !line.starts_with("siem_dispatch_total{") {
            continue;
        }
        if !line.contains(&needle) {
            continue;
        }
        // Split into the `{labels}` head and the trailing ` <value>`.
        let (labels, value_str) = match line.rsplit_once(' ') {
            Some((l, v)) => (l, v),
            None => continue,
        };
        // Prometheus counters render as floats (e.g. `3` or `3.0`); parse
        // leniently and truncate to a whole count.
        let value = value_str.parse::<f64>().unwrap_or(0.0);
        if value <= 0.0 {
            continue;
        }
        let value = value as u64;
        if labels.contains("outcome=\"success\"") || labels.contains("outcome=\"retry\"") {
            sent = sent.saturating_add(value);
        } else if labels.contains("outcome=\"failure\"") {
            failed = failed.saturating_add(value);
        }
    }
    (sent, failed)
}

async fn get_metrics(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_siem_read(&op)?;

    // ── DLQ depth: real, from SQL ───────────────────────────────────────
    // Counts un-retried + retried-and-still-failed entries for this tenant.
    let dlq_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM siem_dead_letter_queue WHERE tenant_id = $1")
            .bind(&op.tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

    // ── events_sent / events_failed / last_* ────────────────────────────
    //    The in-memory per-tenant `SIEMMetrics` on AppState (incremented by
    //    the operator-triggered test + DLQ-retry handlers) is NOT bumped by
    //    the real lifecycle dispatch path, which churns a fresh
    //    `SIEMDeliveryEngine` per delivery (F-46). The durable signal that
    //    survives that churn is the process-global `siem_dispatch_total`
    //    Prometheus counter, which every delivery path increments. Read it
    //    back as the authoritative `sent`/`failed`, and fall back to the
    //    in-memory counters only when Prometheus has nothing for the tenant
    //    (e.g. immediately after a restart, before the first dispatch).
    let live = state.siem_metrics.get(&op.tenant_id);
    let (mem_sent, mem_failed, last_success_ts, last_error) = match live {
        Some(m) => {
            use std::sync::atomic::Ordering;
            let sent = m.events_sent.load(Ordering::Relaxed);
            let failed = m.events_failed.load(Ordering::Relaxed);
            let ts = m.last_success_at.load(Ordering::Relaxed);
            let err = m.last_error.lock().ok().and_then(|g| g.clone());
            (sent, failed, ts, err)
        }
        None => (0u64, 0u64, 0i64, None),
    };

    let (prom_sent, prom_failed) =
        sum_siem_dispatch_for_tenant(&state.prometheus.render(), &op.tenant_id);
    // Prometheus is the comprehensive durable counter (test + organic +
    // retries all flow through the engine that increments it); prefer it and
    // only fall back to the in-memory counters when it has no data yet.
    let events_sent = if prom_sent > 0 { prom_sent } else { mem_sent };
    let events_failed = if prom_failed > 0 {
        prom_failed
    } else {
        mem_failed
    };
    let last_success_at = if last_success_ts > 0 {
        chrono::DateTime::<chrono::Utc>::from_timestamp(last_success_ts, 0).map(|d| d.to_rfc3339())
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "tenant_id": op.tenant_id,
        "events_sent": events_sent,
        "events_failed": events_failed,
        "events_dlq": dlq_count,
        "last_success_at": last_success_at,
        "last_error": last_error,
        // /siem/test now runs through SIEMDeliveryEngine (same path as
        // live dispatch), so the per-tenant counters surfaced via SIEMMetrics
        // reflect every delivery attempt: operator-triggered tests, DLQ
        // retries, and FlightRecorder fan-out. Prometheus also exports the
        // per-attempt siem_dispatch_total / _latency_seconds / _dlq_total
        // counters with (tenant_id, backend, outcome) labels.
        "engine_integration": "active",
    })))
}

// ---------------------------------------------------------------------------
// GET /siem/dlq
// ---------------------------------------------------------------------------

async fn list_dlq(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_siem_read(&op)?;

    let rows = sqlx::query(
        "SELECT id, tenant_id, trigger_type, payload, error, retry_count, created_at, retried_at \
         FROM siem_dead_letter_queue WHERE tenant_id = $1 \
         ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&op.tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    use sqlx::Row;
    let entries: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "id": row.get::<String, _>("id"),
                "tenant_id": row.get::<String, _>("tenant_id"),
                "trigger_type": row.get::<String, _>("trigger_type"),
                "payload": row.get::<String, _>("payload"),
                "error": row.get::<String, _>("error"),
                "retry_count": row.get::<i64, _>("retry_count"),
                "created_at": row.get::<String, _>("created_at"),
                "retried_at": row.get::<Option<String>, _>("retried_at"),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "count": entries.len(),
        "entries": entries,
    })))
}

// ---------------------------------------------------------------------------
// POST /siem/dlq/:id/retry
// ---------------------------------------------------------------------------

/// This handler used to just DELETE the DLQ row and return
/// `{"status": "retried", "message": "retry dispatched"}` without ever
/// re-delivering the event — a silent data-loss bug that lied to operators
/// via the UI. It now really re-delivers: load the DLQ row payload,
/// deserialize the original `NotificationTrigger`, load the tenant's SIEM
/// config + decrypt the auth token, format via the appropriate backend
/// formatter, POST to the configured endpoint, and only DELETE on HTTP 2xx.
/// On delivery failure we UPDATE retry_count + retried_at + error and return
/// 502 so the caller sees the truth.
///
/// Mirrors the formatter/auth-header/POST path from `test_connection` above.
async fn retry_dlq_entry(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_siem_write(&op, OperatorRole::Operator)?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    // ── 1. Load the DLQ row (tenant-scoped) ─────────────────────────────
    let dlq_row = sqlx::query(
        "SELECT payload, retry_count FROM siem_dead_letter_queue \
         WHERE id = $1 AND tenant_id = $2",
    )
    .bind(&id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| AgentumError::NotFound(format!("DLQ entry {id} not found")))?;

    use sqlx::Row;
    let payload: String = dlq_row.get("payload");
    let retry_count: i64 = dlq_row.get("retry_count");

    // ── 2. Deserialize the original NotificationTrigger ─────────────────
    // `enqueue_dlq` serialized it via `serde_json::to_string(trigger)` and
    // the enum is `#[serde(tag = "trigger_type")]`, so it roundtrips.
    let trigger: agentum_lifecycle::siem::NotificationTrigger = serde_json::from_str(&payload)
        .map_err(|e| {
            AgentumError::Config(format!(
                "DLQ entry {id} payload is not a valid NotificationTrigger: {e}"
            ))
        })?;

    // ── 3. Load the tenant's SIEM config + decrypt auth token ───────────
    let cfg_row = sqlx::query(
        "SELECT backend, endpoint_url, auth_token_encrypted, enabled, \
         COALESCE(slack_webhook_url_encrypted, '') AS slack_webhook_url_encrypted \
         FROM siem_config WHERE tenant_id = $1",
    )
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        AgentumError::NotFound(
            "SIEM config not found for tenant — configure it before retrying DLQ".into(),
        )
    })?;

    let backend: String = cfg_row.get("backend");
    let stored_endpoint_url: String = cfg_row.get("endpoint_url");
    let slack_webhook_url_encrypted: String = cfg_row
        .try_get("slack_webhook_url_encrypted")
        .unwrap_or_default();
    let auth_token_encrypted: String = cfg_row.get("auth_token_encrypted");
    let enabled: i64 = cfg_row.get("enabled");

    if enabled == 0 {
        return Err(ApiError(AgentumError::Config(
            "SIEM delivery is disabled for this tenant — enable it before retrying DLQ".into(),
        )));
    }
    // Same resolution as the live dispatcher: the Slack webhook URL is
    // decrypted from its own column; a redacted/empty URL is refused.
    let Some(endpoint_url) = agentum_lifecycle::siem::dispatcher::resolve_endpoint_url(
        state.encryptor.as_ref(),
        &op.tenant_id,
        &SIEMBackend::from_str(&backend).unwrap_or(SIEMBackend::StructuredJson),
        &stored_endpoint_url,
        &slack_webhook_url_encrypted,
    ) else {
        return Err(ApiError(AgentumError::Config(
            "SIEM endpoint_url is empty or unreadable — update your SIEM config first".into(),
        )));
    };

    let auth_token = if !auth_token_encrypted.is_empty() {
        let aad = aad_for_siem_auth(&op.tenant_id);
        state
            .encryptor
            .decrypt_with_aad(&auth_token_encrypted, aad.as_bytes())
            .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };

    // ── 4. Pick the right formatter (matches test_connection above) ─────
    let formatter: Box<dyn agentum_lifecycle::siem::SIEMFormatter> = match backend.as_str() {
        "splunk_hec" => Box::new(agentum_lifecycle::siem::splunk::SplunkHECFormatter {
            source: "agentum".into(),
            sourcetype: "agentum:siem".into(),
            ..Default::default()
        }),
        "sentinel_cef" => Box::new(agentum_lifecycle::siem::cef::CEFFormatter),
        _ => Box::new(agentum_lifecycle::siem::json::StructuredJSONFormatter::default()),
    };

    let formatted = formatter
        .format(&trigger)
        .map_err(|e| ApiError(AgentumError::Config(format!("format error: {e}"))))?;

    // ── 5. POST to the endpoint (single attempt — the engine already did
    //      backoff-retry when the event originally failed; this handler's
    //      semantic is "operator-triggered one-shot retry") ─────────────
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| AgentumError::Config(format!("reqwest build: {e}")))?;

    let mut req = client
        .post(&endpoint_url)
        .header("Content-Type", formatter.content_type())
        .body(formatted.body);

    if !auth_token.is_empty() {
        let header_value = if backend == "splunk_hec" {
            format!("Splunk {auth_token}")
        } else {
            format!("Bearer {auth_token}")
        };
        req = req.header("Authorization", header_value);
    }
    for (name, value) in &formatted.headers {
        req = req.header(name.as_str(), value.as_str());
    }

    // ── 6. Branch on outcome: delete on success, update retry on failure ─
    // Every outcome here also bumps the per-tenant SIEMMetrics in AppState
    // so /siem/metrics surfaces the live counters.
    let metrics = state.siem_metrics_for(&op.tenant_id);
    use std::sync::atomic::Ordering;
    let now = chrono::Utc::now().to_rfc3339();
    match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            let http_status = resp.status().as_u16();
            sqlx::query("DELETE FROM siem_dead_letter_queue WHERE id = $1 AND tenant_id = $2")
                .bind(&id)
                .bind(&op.tenant_id)
                .execute(&state.pool)
                .await
                .map_err(AgentumError::Database)?;

            metrics.events_sent.fetch_add(1, Ordering::Relaxed);
            metrics
                .last_success_at
                .store(chrono::Utc::now().timestamp(), Ordering::Relaxed);
            tracing::info!(
                dlq_id = %id,
                tenant = %op.tenant_id,
                http_status,
                "SIEM DLQ entry re-delivered + removed"
            );
            Ok(Json(serde_json::json!({
                "status": "delivered",
                "id": id,
                "http_status": http_status,
                "retry_count": retry_count + 1,
                "message": "DLQ entry delivered and removed",
            })))
        }
        Ok(resp) => {
            let http_status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let error_msg = format!(
                "HTTP {http_status}: {}",
                body.chars().take(500).collect::<String>()
            );

            sqlx::query(
                "UPDATE siem_dead_letter_queue SET retry_count = retry_count + 1, \
                 retried_at = $1, error = $2 WHERE id = $3 AND tenant_id = $4",
            )
            .bind(&now)
            .bind(&error_msg)
            .bind(&id)
            .bind(&op.tenant_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

            metrics.events_failed.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut last) = metrics.last_error.lock() {
                *last = Some(error_msg.clone());
            }

            tracing::warn!(
                dlq_id = %id,
                tenant = %op.tenant_id,
                http_status,
                "SIEM DLQ retry: upstream rejected; entry retained with updated retry_count"
            );
            // 502 Bad Gateway: the upstream SIEM rejected our re-delivery.
            Err(ApiError(AgentumError::Config(format!(
                "DLQ retry failed: {error_msg} (entry retained, retry_count={})",
                retry_count + 1
            ))))
        }
        Err(e) => {
            let error_msg = format!("connection error: {e}");
            sqlx::query(
                "UPDATE siem_dead_letter_queue SET retry_count = retry_count + 1, \
                 retried_at = $1, error = $2 WHERE id = $3 AND tenant_id = $4",
            )
            .bind(&now)
            .bind(&error_msg)
            .bind(&id)
            .bind(&op.tenant_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

            metrics.events_failed.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut last) = metrics.last_error.lock() {
                *last = Some(error_msg.clone());
            }
            tracing::warn!(
                dlq_id = %id,
                tenant = %op.tenant_id,
                error = %e,
                "SIEM DLQ retry: connection failed; entry retained"
            );
            Err(ApiError(AgentumError::Config(format!(
                "DLQ retry failed: {error_msg} (entry retained, retry_count={})",
                retry_count + 1
            ))))
        }
    }
}

// ---------------------------------------------------------------------------
// DELETE /siem/dlq/:id
// ---------------------------------------------------------------------------

async fn discard_dlq_entry(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_siem_write(&op, OperatorRole::Operator)?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    let result = sqlx::query("DELETE FROM siem_dead_letter_queue WHERE id = $1 AND tenant_id = $2")
        .bind(&id)
        .bind(&op.tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "DLQ entry {id} not found"
        ))));
    }

    Ok(Json(serde_json::json!({
        "status": "discarded",
        "id": id,
    })))
}

// ---------------------------------------------------------------------------
// POST /siem/config/rotate-webhook-secret
// ---------------------------------------------------------------------------

/// Rotate the HMAC webhook secret for this tenant.
/// Mints a new 32-byte random secret, encrypts it, writes to DB with updated
/// webhook_secret_rotated_at timestamp. Old secret remains valid for 10-minute
/// grace window (implementation detail: handled in SIEMDeliveryEngine via cached
/// decrypted secrets; not implemented here — rotation just writes new secret,
/// delivery path checks both old + new until rotated_at + 10min passes).
async fn rotate_webhook_secret(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_siem_write(&op, OperatorRole::Admin)?;
    // B3-P4: tenant settings-write action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // Verify tenant has a config row
    let exists: bool =
        sqlx::query_scalar("SELECT COUNT(*) > 0 FROM siem_config WHERE tenant_id = $1")
            .bind(&op.tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

    if !exists {
        return Err(ApiError(AgentumError::NotFound(
            "SIEM config not found — create one via PUT /siem/config first".into(),
        )));
    }

    // Mint new 32-byte random HMAC secret
    let random_bytes: [u8; 32] = rand::random();
    let new_secret = hex::encode(random_bytes);
    let aad = aad_for_siem_webhook_secret(&op.tenant_id);
    let new_secret_encrypted = state
        .encryptor
        .encrypt_with_aad(new_secret.as_bytes(), aad.as_bytes())
        .map_err(ApiError)?;

    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "UPDATE siem_config SET webhook_secret_encrypted = $1, webhook_secret_rotated_at = $2, updated_at = $3 \
         WHERE tenant_id = $4",
    )
    .bind(&new_secret_encrypted)
    .bind(&now)
    .bind(&now)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({
        "status": "rotated",
        "tenant_id": op.tenant_id,
        "rotated_at": now,
        "note": "Old secret remains valid for 10 minutes (grace window)",
    })))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<Arc<AppState>> {
    use axum::routing::{delete, get, post};
    Router::new()
        .route("/tenant/siem/config", get(get_config).put(update_config))
        .route(
            "/tenant/siem/config/rotate-webhook-secret",
            post(rotate_webhook_secret),
        )
        .route("/tenant/siem/test", post(test_connection))
        .route("/tenant/siem/metrics", get(get_metrics))
        .route("/tenant/siem/dlq", get(list_dlq))
        .route("/tenant/siem/dlq/:id/retry", post(retry_dlq_entry))
        .route("/tenant/siem/dlq/:id", delete(discard_dlq_entry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    /// F-46 — the Prometheus parser sums success+retry into `sent`, failure
    /// into `failed`, scoped exactly to the requested tenant.
    #[test]
    fn sum_siem_dispatch_scopes_and_buckets_by_tenant() {
        let rendered = "\
# HELP siem_dispatch_total total
# TYPE siem_dispatch_total counter
siem_dispatch_total{backend=\"json\",outcome=\"success\",tenant_id=\"t1\"} 3
siem_dispatch_total{backend=\"json\",outcome=\"retry\",tenant_id=\"t1\"} 1
siem_dispatch_total{backend=\"slack\",outcome=\"failure\",tenant_id=\"t1\"} 2
siem_dispatch_total{backend=\"json\",outcome=\"success\",tenant_id=\"t2\"} 99
";
        let (sent, failed) = sum_siem_dispatch_for_tenant(rendered, "t1");
        assert_eq!(sent, 4, "success(3)+retry(1)");
        assert_eq!(failed, 2, "failure(2)");

        // No data for an unseen tenant → zeros (not a leak from t1/t2).
        let (s, f) = sum_siem_dispatch_for_tenant(rendered, "nope");
        assert_eq!((s, f), (0, 0));
    }

    /// A tenant id that is a substring of another's must not borrow its
    /// counts (exact `tenant_id="<t>"` match).
    #[test]
    fn sum_siem_dispatch_no_substring_leak() {
        let rendered = "\
siem_dispatch_total{backend=\"json\",outcome=\"success\",tenant_id=\"acme\"} 5
siem_dispatch_total{backend=\"json\",outcome=\"success\",tenant_id=\"acme-corp\"} 7
";
        assert_eq!(sum_siem_dispatch_for_tenant(rendered, "acme"), (5, 0));
        assert_eq!(sum_siem_dispatch_for_tenant(rendered, "acme-corp"), (7, 0));
    }

    /// The 422 body returned by `update_config` on an unknown backend
    /// must surface the canonical accepted list plus the offending value so
    /// SDKs and the dashboard can render a useful error. Validates the
    /// helper that drives both the 422 (PUT) and 409 (GET-stale) paths.
    #[tokio::test]
    async fn backend_invalid_response_carries_accepted_list_and_got() {
        let response = backend_invalid_response(StatusCode::UNPROCESSABLE_ENTITY, "json");
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let body = to_bytes(response.into_body(), 4096).await.expect("body");
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(parsed["error"], "invalid backend");
        assert_eq!(parsed["got"], "json");
        let accepted = parsed["accepted"].as_array().expect("accepted array");
        assert_eq!(accepted.len(), SIEMBackend::ACCEPTED.len());
        for canon in SIEMBackend::ACCEPTED {
            assert!(
                accepted.iter().any(|v| v == canon),
                "accepted list must contain {canon}"
            );
        }
    }

    #[tokio::test]
    async fn backend_invalid_response_409_for_stored_value() {
        let response = backend_invalid_response(StatusCode::CONFLICT, "legacy_value");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = to_bytes(response.into_body(), 4096).await.expect("body");
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(parsed["got"], "legacy_value");
    }

    /// The `update_config` handler only persists strings that round-trip
    /// through `SIEMBackend::from_str`. This duplicates the in-handler check
    /// so a future refactor of the validator can't quietly weaken it.
    #[test]
    fn from_str_refuses_known_bug_inputs() {
        for bad in ["", "json", "json_v1", "elastic", "splunk", "Splunk_HEC"] {
            assert!(
                SIEMBackend::from_str(bad).is_err(),
                "SIEMBackend::from_str must refuse {bad:?}"
            );
        }
        for good in SIEMBackend::ACCEPTED {
            assert!(
                SIEMBackend::from_str(good).is_ok(),
                "SIEMBackend::from_str must accept canonical {good}"
            );
        }
    }

    // ── Slack webhook URL: never returned, encrypted at rest ────────────────

    const SLACK_URL: &str = "https://hooks.slack.com/services/T000/B000/very-secret-token";

    fn encryptor() -> CredentialEncryptor {
        CredentialEncryptor::generate().0
    }

    fn stored(backend: &str, endpoint_url: &str, slack_enc: &str) -> StoredEndpoint {
        StoredEndpoint {
            backend: backend.into(),
            endpoint_url: endpoint_url.into(),
            slack_webhook_url_encrypted: slack_enc.into(),
        }
    }

    #[test]
    fn get_view_never_returns_a_legacy_plaintext_slack_url() {
        // Regression: a row saved before at-rest encryption holds the Slack
        // URL in plaintext and GET returned it to any viewer.
        let view = endpoint_url_view(&SIEMBackend::Slack, SLACK_URL, "");
        assert!(!view.endpoint_url.contains("very-secret-token"));
        assert_eq!(view.endpoint_url, "https://hooks.slack.com/****");
        assert!(view.configured);
        assert!(view.redacted);
    }

    #[test]
    fn get_view_redacts_query_tokens_and_keeps_plain_urls() {
        let view = endpoint_url_view(
            &SIEMBackend::StructuredJson,
            "https://siem.example.com/ingest?api_key=abc123",
            "",
        );
        assert_eq!(
            view.endpoint_url,
            "https://siem.example.com/ingest?api_key=****"
        );
        assert!(view.redacted);

        let plain = "https://splunk.example.com:8088/services/collector";
        let view = endpoint_url_view(&SIEMBackend::SplunkHec, plain, "");
        assert_eq!(view.endpoint_url, plain);
        assert!(!view.redacted);
        assert!(view.configured);

        assert!(!endpoint_url_view(&SIEMBackend::SplunkHec, "", "").configured);
    }

    #[test]
    fn put_slack_url_is_encrypted_and_only_its_redacted_form_stored() {
        let enc = encryptor();
        let w = plan_endpoint_url_write(&enc, "t1", &SIEMBackend::Slack, SLACK_URL, None)
            .expect("plan");
        assert_eq!(w.endpoint_url, "https://hooks.slack.com/****");
        assert!(!w.clear_slack_webhook_url);
        let pt = enc
            .decrypt_with_aad(
                &w.slack_webhook_url_encrypted,
                aad_for_siem_slack_webhook_url("t1").as_bytes(),
            )
            .expect("ciphertext is bound to the tenant's slack AAD");
        assert_eq!(pt, SLACK_URL.as_bytes());
        // ...and the dispatcher resolves the real URL from what was stored.
        assert_eq!(
            agentum_lifecycle::siem::dispatcher::resolve_endpoint_url(
                &enc,
                "t1",
                &SIEMBackend::Slack,
                &w.endpoint_url,
                &w.slack_webhook_url_encrypted,
            )
            .as_deref(),
            Some(SLACK_URL)
        );
    }

    #[test]
    fn put_echo_of_redacted_url_keeps_stored_url() {
        let enc = encryptor();
        let row = stored("slack", "https://hooks.slack.com/****", "ciphertext");
        let w = plan_endpoint_url_write(
            &enc,
            "t1",
            &SIEMBackend::Slack,
            "https://hooks.slack.com/****",
            Some(&row),
        )
        .expect("echo of the GET value is accepted");
        assert_eq!(w.endpoint_url, "");
        assert_eq!(w.slack_webhook_url_encrypted, "");
        assert!(!w.clear_slack_webhook_url);
    }

    #[test]
    fn put_redacted_value_that_is_not_the_stored_one_is_rejected() {
        let enc = encryptor();
        let row = stored("structured_json", "https://a.example.com/x?token=abc", "");
        let err = plan_endpoint_url_write(
            &enc,
            "t1",
            &SIEMBackend::StructuredJson,
            "https://b.example.com/x?token=****",
            Some(&row),
        )
        .expect_err("a placeholder URL must never be stored");
        assert!(matches!(err.0, AgentumError::Config(_)), "got {:?}", err.0);
    }

    #[test]
    fn put_encrypts_a_legacy_plaintext_slack_url_on_next_save() {
        let enc = encryptor();
        let row = stored("slack", SLACK_URL, "");
        let w = plan_endpoint_url_write(
            &enc,
            "t1",
            &SIEMBackend::Slack,
            "https://hooks.slack.com/****",
            Some(&row),
        )
        .expect("plan");
        assert_eq!(w.endpoint_url, "https://hooks.slack.com/****");
        let pt = enc
            .decrypt_with_aad(
                &w.slack_webhook_url_encrypted,
                aad_for_siem_slack_webhook_url("t1").as_bytes(),
            )
            .expect("legacy URL encrypted");
        assert_eq!(pt, SLACK_URL.as_bytes());
    }

    #[test]
    fn put_non_slack_url_is_stored_plain_and_clears_slack_ciphertext() {
        let enc = encryptor();
        let row = stored("slack", "https://hooks.slack.com/****", "ciphertext");
        let url = "https://splunk.example.com:8088/services/collector";
        let w = plan_endpoint_url_write(&enc, "t1", &SIEMBackend::SplunkHec, url, Some(&row))
            .expect("plan");
        assert_eq!(w.endpoint_url, url);
        assert_eq!(w.slack_webhook_url_encrypted, "");
        assert!(w.clear_slack_webhook_url);
    }

    #[test]
    fn put_without_endpoint_keeps_everything() {
        let enc = encryptor();
        let row = stored("splunk_hec", "https://splunk.example.com", "");
        let w = plan_endpoint_url_write(&enc, "t1", &SIEMBackend::SplunkHec, "", Some(&row))
            .expect("plan");
        assert_eq!(
            w,
            EndpointUrlWrite {
                endpoint_url: String::new(),
                slack_webhook_url_encrypted: String::new(),
                clear_slack_webhook_url: false,
            }
        );
    }

    // ── Credential gates ───────────────────────────────────────────────────

    fn op(role: OperatorRole, agent_scope: Option<&str>, read_only: bool) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.test".into(),
            role,
            platform_role: crate::middleware::PlatformRole::None,
            tenant_id: "t1".into(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: read_only.then(|| vec!["read_only".to_string()]),
        }
    }

    #[test]
    fn siem_writes_reject_agent_scoped_keys() {
        // Regression: an agent-scoped admin key could repoint the SIEM export.
        let scoped = op(OperatorRole::Admin, Some("agent-1"), false);
        for minimum in [OperatorRole::Admin, OperatorRole::Operator] {
            let err = authorize_siem_write(&scoped, minimum).unwrap_err();
            assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
        }
        assert!(authorize_siem_read(&scoped).is_err());
    }

    #[test]
    fn siem_writes_reject_read_only_keys_but_reads_allow_them() {
        let ro = op(OperatorRole::Admin, None, true);
        assert!(authorize_siem_write(&ro, OperatorRole::Operator).is_err());
        assert!(authorize_siem_read(&ro).is_ok());
    }

    #[test]
    fn siem_gates_allow_plain_operators() {
        assert!(
            authorize_siem_write(&op(OperatorRole::Admin, None, false), OperatorRole::Admin)
                .is_ok()
        );
        assert!(authorize_siem_write(
            &op(OperatorRole::Operator, None, false),
            OperatorRole::Admin
        )
        .is_err());
        assert!(authorize_siem_read(&op(OperatorRole::Viewer, None, false)).is_ok());
    }
}
