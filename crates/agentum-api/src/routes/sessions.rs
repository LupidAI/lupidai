use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;

use agentum_core::{
    models::agent::{AgentStatus, AuthMode},
    models::agent_user::{IdentityConfig, IdentityField},
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};
use agentum_identity::{SessionUser, TenantIdpConfig, UserTokenError, UserTrust};
use agentum_scylla::{ScyllaSessionStore, SESSION_KIND_AGENT};

use crate::{
    error::ApiError,
    middleware::{
        reject_scoped_key, require_agent_scope_match, require_role, OperatorIdentity, OperatorRole,
    },
    state::AppState,
};

/// Caller-asserted end-user identity (trusted mode). The API key tenant
/// binding keeps this scoped to the caller's own tenant — it cannot be used
/// to impersonate a user of another tenant.
#[derive(Debug, Deserialize)]
pub struct TrustedUser {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub attributes: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
pub struct StartSessionBody {
    pub agent_id: String,
    pub source_ip: Option<String>,
    /// Trusted-mode user assertion. Populated by SDKs that pass
    /// `ConnectOptions.user = {id, email, attributes?}`. Ignored when
    /// `user_token` is also set (see the user resolution algorithm).
    #[serde(default)]
    pub user: Option<TrustedUser>,
    /// Verified-mode user token. Populated by SDKs that pass
    /// `ConnectOptions.user = {token}`. Verified against the tenant's
    /// configured IdP (`tenant_idp_config`).
    #[serde(default)]
    pub user_token: Option<String>,
    /// Service-mode identity. Populated by SDKs that pass
    /// `ConnectOptions.user = {service: "github-webhook"}`. Describes a
    /// non-human session owner (webhook, scheduled task, CI bot). The caller
    /// asserts the service name; the API-key tenant boundary scopes the
    /// assertion. Cedar policies gate on `context.user.trust == "service"`.
    #[serde(default)]
    pub service: Option<String>,
    /// Optional free-form origin for the service identity (e.g.
    /// `"github.com/acme/repo"`, `"cron:nightly"`). Carried into
    /// `SessionUser::attributes.source` when `service` is set.
    #[serde(default)]
    pub service_source: Option<String>,
    /// Opaque application/browser-provided anonymous client id.
    /// Used as the canonical key on `auth_mode = public` agents when no
    /// `user`/`user_token`/`service` is supplied. Validated to ≤64 ASCII
    /// alphanumeric / hyphen characters before use. Tier ordering for
    /// canonical resolution: `anonymous_client_id` > source IP UUIDv5 >
    /// random UUIDv4 (last-resort, no aggregation).
    #[serde(default)]
    pub anonymous_client_id: Option<String>,
}

/// Apply the user resolution algorithm. Returns the `SessionUser` to bake
/// into `AgentClaims`, or `None` when no user binding was requested.
///
/// 1. Both set  → prefer verified, warn.
/// 2. `user_token` set → verify against tenant IdP, audit on success/reject.
/// 3. `user` set → accept as-is, emit trusted-assertion audit event.
/// 4. `service` set → non-human identity (webhook/cron/CI), audit the assertion.
/// 5. Neither   → return `None`.
async fn resolve_session_user(
    state: &Arc<AppState>,
    tenant_id: &str,
    op: &OperatorIdentity,
    body: &StartSessionBody,
) -> Result<Option<SessionUser>, ApiError> {
    // Case 1: both present. Design says prefer verified, warn, drop trusted.
    if body.user_token.is_some() && body.user.is_some() {
        tracing::warn!(
            tenant_id,
            agent_id = %body.agent_id,
            "both `user` and `user_token` set on /sessions; preferring verified (user_token)"
        );
    }

    // Case 2: verified mode.
    if let Some(token) = body.user_token.as_deref() {
        let cfg = match load_tenant_idp_config(state, tenant_id).await? {
            Some(c) => c,
            None => {
                // Verified mode requested but tenant has no IdP configured.
                emit_user_audit(
                    state,
                    tenant_id,
                    &body.agent_id,
                    op,
                    "session.user.rejected",
                    serde_json::json!({"reason": "tenant has no IdP configuration"}),
                    None,
                )
                .await;
                return Err(ApiError(AgentumError::Config(
                    "user_token_verification_failed: no IdP configured for tenant".into(),
                )));
            }
        };
        match state.user_token_verifier.verify(token, &cfg).await {
            Ok(user) => {
                emit_user_audit(
                    state,
                    tenant_id,
                    &body.agent_id,
                    op,
                    "session.user.verified",
                    serde_json::json!({"user_id": user.id, "user_email": user.email}),
                    Some(&user),
                )
                .await;
                return Ok(Some(user));
            }
            Err(err) => {
                // Log detailed reason; return opaque error to the client.
                tracing::warn!(error = %err, tenant_id, "user_token verification failed");
                emit_user_audit(
                    state,
                    tenant_id,
                    &body.agent_id,
                    op,
                    "session.user.rejected",
                    serde_json::json!({"reason": classify_user_error(&err)}),
                    None,
                )
                .await;
                return Err(ApiError(AgentumError::Config(format!(
                    "user_token_verification_failed: {}",
                    classify_user_error(&err)
                ))));
            }
        }
    }

    // Case 3: trusted mode.
    if let Some(tu) = body.user.as_ref() {
        let mut attrs = BTreeMap::new();
        if let Some(src) = tu.attributes.as_ref() {
            for (k, v) in src {
                attrs.insert(k.clone(), v.clone());
            }
        }
        let user = SessionUser {
            id: tu.id.clone(),
            email: tu.email.clone(),
            trust: UserTrust::Trusted,
            attributes: attrs,
        };
        emit_user_audit(
            state,
            tenant_id,
            &body.agent_id,
            op,
            "session.user.trusted_assertion",
            serde_json::json!({"user_id": user.id, "user_email": user.email}),
            Some(&user),
        )
        .await;
        return Ok(Some(user));
    }

    // Case 4: service-mode (non-human identity).
    if let Some(service_name) = body.service.as_deref() {
        let trimmed = service_name.trim();
        if trimmed.is_empty() {
            return Err(ApiError(AgentumError::Config(
                "service name must be non-empty".into(),
            )));
        }
        let mut attrs = BTreeMap::new();
        if let Some(src) = body.service_source.as_deref() {
            let src = src.trim();
            if !src.is_empty() {
                attrs.insert("source".into(), src.to_string());
            }
        }
        let user = SessionUser {
            id: trimmed.to_string(),
            email: String::new(),
            trust: UserTrust::Service,
            attributes: attrs,
        };
        emit_user_audit(
            state,
            tenant_id,
            &body.agent_id,
            op,
            "session.user.service_assertion",
            serde_json::json!({
                "service": user.id,
                "source": user.attributes.get("source").cloned(),
            }),
            Some(&user),
        )
        .await;
        return Ok(Some(user));
    }

    // Case 5: no binding.
    Ok(None)
}

/// Fetch the tenant IdP config (migration 034). Returns `Ok(None)` when the
/// tenant has no row — verified mode is simply unavailable for that tenant.
async fn load_tenant_idp_config(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<Option<TenantIdpConfig>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        tenant_id: String,
        issuer: String,
        jwks_uri: String,
        audience: String,
        algorithm: String,
    }
    let row: Option<Row> = sqlx::query_as::<_, Row>(
        "SELECT tenant_id, issuer, jwks_uri, audience, algorithm \
         FROM tenant_idp_config WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(row.map(|r| TenantIdpConfig {
        tenant_id: r.tenant_id,
        issuer: r.issuer,
        jwks_uri: r.jwks_uri,
        audience: r.audience,
        algorithm: r.algorithm,
    }))
}

fn classify_user_error(e: &UserTokenError) -> &'static str {
    match e {
        UserTokenError::BadHeader => "bad_header",
        UserTokenError::MissingKid => "missing_kid",
        UserTokenError::UnknownKid(_) => "unknown_kid",
        UserTokenError::UnsupportedAlgorithm(_) => "unsupported_algorithm",
        UserTokenError::AlgorithmMismatch { .. } => "algorithm_mismatch",
        UserTokenError::JwksFetch(_) => "jwks_fetch_failed",
        UserTokenError::JwksMalformed(_) => "jwks_malformed",
        UserTokenError::Validation(_) => "validation_failed",
        UserTokenError::MissingClaim(_) => "missing_claim",
    }
}

async fn emit_user_audit(
    state: &Arc<AppState>,
    tenant_id: &str,
    agent_id: &str,
    op: &OperatorIdentity,
    tool: &str,
    detail: serde_json::Value,
    resolved_user: Option<&SessionUser>,
) {
    // When a session user was resolved (trusted / verified / service), reflect
    // it in the top-level audit fields so downstream queries can filter by the
    // real session owner. For rejected tokens or operator-only events the
    // operator identity remains on the record (fallback below).
    let (user_id, user_email, user_trust) = match resolved_user {
        Some(u) => (
            Some(u.id.clone()),
            if u.email.is_empty() {
                None
            } else {
                Some(u.email.clone())
            },
            Some(u.trust.as_str().to_string()),
        ),
        None => (Some(op.email.clone()), Some(op.email.clone()), None),
    };
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: tool.to_string(),
            resource: format!("session:{agent_id}"),
            outcome: if tool == "session.user.rejected" {
                "deny"
            } else {
                "allow"
            }
            .to_string(),
            rule_id: None,
            risk_score: 0.0,
            detail,
            user_id,
            user_email,
            user_trust,
            ..AuditEvent::default()
        })
        .await;
}

/// Extract a validated IP address from request headers / connection info.
/// Checks X-Forwarded-For (first hop) → X-Real-IP → socket peer address.
/// Returns "unknown" if no valid IP can be determined.
fn extract_source_ip(
    headers: &axum::http::HeaderMap,
    conn: Option<&axum::extract::connect_info::ConnectInfo<std::net::SocketAddr>>,
) -> String {
    if let Some(xff) = headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            if let Ok(ip) = first.trim().parse::<std::net::IpAddr>() {
                return ip.to_string();
            }
        }
    }
    if let Some(real_ip) = headers.get("X-Real-IP").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = real_ip.trim().parse::<std::net::IpAddr>() {
            return ip.to_string();
        }
    }
    if let Some(axum::extract::connect_info::ConnectInfo(addr)) = conn {
        return addr.ip().to_string();
    }
    "unknown".to_string()
}

/// Inputs for the post-`find_or_start` hijack heuristic. Captured at the
/// call site so the spawned task owns its data and the synchronous request
/// path doesn't pay any latency for hijack detection.
struct HijackContext {
    agent_id: String,
    tenant_id: String,
    session_id: String,
    current_ip: String,
    actor: String,
    shared_user_model: bool,
    /// `Some(user.id)` for user-bound sessions, `None` for service /
    /// anonymous flows. Drives the per-user check on shared agents.
    current_user_id: Option<String>,
    /// `Some("trusted" | "verified" | "service")` when the session
    /// carries an end-user binding. Used only to weight `risk_score`.
    current_user_trust: Option<String>,
    /// When the calling route just rotated an existing per-user session
    /// row via `find_or_start`, this carries the ROW'S OLD `source_ip`
    /// from before the rotation. The hijack heuristic prefers this over
    /// the SQL prior-session lookup because rotation atomically
    /// overwrites the row's `source_ip` — without this hint, the SQL
    /// lookup excludes the (just-rotated) victim row via
    /// `WHERE session_id != $self` and returns no conflict, defeating
    /// the per-user IP-change signal entirely. `None` for the
    /// `Created` branch and for service / anonymous flows.
    rotated_from_ip: Option<String>,
}

/// Risk weighting by trust class. Verified users coming from a new IP are
/// the strongest signal — their identity is cryptographically grounded by
/// the tenant IdP, so an IP shift on the same identity is harder to
/// explain away as a different real human. Service identities are at the
/// bottom because legitimate service callers (CI runners, webhook
/// dispatchers) commonly rotate IPs.
fn risk_score_for_trust(trust: Option<&str>) -> f32 {
    match trust {
        Some("verified") => 0.95,
        Some("trusted") => 0.85,
        Some("service") => 0.70,
        _ => 0.85,
    }
}

/// SLA window inside which a "different IP for the same user_id" really
/// looks like a hijack (versus the user simply moving networks during a
/// long-running session that already ended). 5 minutes matches the
/// earlier in-process `SessionPool` reuse window and gives normal SDK
/// pool refresh cycles enough room to land on the same row.
const HIJACK_LOOKBACK_SECS: i64 = 5 * 60;

/// "Just-rotated" window. New session arriving within this window of an
/// existing same-`agent_id` session from a different IP is treated as a
/// `Suspect` rather than `Detected` — likely a mobile device / NAT
/// rotation race, not a stolen token. 30 s is conservative; raise via
/// future config knob if needed.
const HIJACK_RECENT_ROTATION_SECS: i64 = 30;

/// Single row shape returned by every hijack lookup branch. Keeps the
/// query responses uniform so the emit code below has one shape to
/// reason about.
#[derive(sqlx::FromRow, Debug)]
struct HijackPriorRow {
    source_ip: String,
    session_id: String,
    started_at: String,
    /// Empty string when the prior row has no user binding (service /
    /// anonymous). The `agent_select` and session schema both use
    /// COALESCE-to-empty-string for nullable text columns.
    user_id: String,
}

/// Run the post-`find_or_start` hijack heuristic and emit the
/// appropriate audit event. Always runs in a fire-and-forget task so
/// session creation latency is unaffected. All DB errors are swallowed
/// (with a warn log) — a hijack false-negative is preferable to taking
/// down session creation when the alerts subsystem is degraded.
async fn evaluate_hijack_heuristic(
    pool: sqlx::AnyPool,
    recorder: Arc<agentum_audit::AuditEmitter>,
    ctx: HijackContext,
) {
    use agentum_core::models::audit::AuditEventType;

    let cutoff =
        (chrono::Utc::now() - chrono::Duration::seconds(HIJACK_LOOKBACK_SECS)).to_rfc3339();

    // ── Step 0: rotation hint short-circuit ─────────────────────────────
    //
    // When `find_or_start` rotated an existing row, the route handler
    // captured the row's pre-rotation source_ip in `ctx.rotated_from_ip`.
    // That IS the prior — no SQL needed, and crucially the SQL lookup
    // would NOT find it (the row's current source_ip is now the new IP
    // and `WHERE session_id != $self` excludes it). We synthesize a
    // `HijackPriorRow` from the hint and skip straight to the
    // Detected/Suspect classification below.
    if let Some(prior_ip) = ctx.rotated_from_ip.as_deref() {
        if !prior_ip.is_empty() && prior_ip != ctx.current_ip {
            let synthetic_prior = HijackPriorRow {
                source_ip: prior_ip.to_string(),
                // Same session_id — rotation kept it stable. The detail
                // emit downstream uses this only for diagnostic JSON.
                session_id: ctx.session_id.clone(),
                // We don't know exactly when the row last accepted the
                // prior IP, but we can lower-bound by treating it as
                // "older than the rotation-recent window" so the
                // Detected branch fires (the rotated session was at
                // least active before this call's start_session ran,
                // which by definition is non-zero ms ago — and the
                // SDK's session pool reuse window on shared agents is
                // hours).
                started_at: (chrono::Utc::now()
                    - chrono::Duration::seconds(HIJACK_RECENT_ROTATION_SECS + 1))
                .to_rfc3339(),
                user_id: ctx.current_user_id.clone().unwrap_or_default(),
            };
            classify_and_emit(&recorder, &ctx, synthetic_prior).await;
            return;
        }
    }

    // ── Step 1: branch by agent shape ───────────────────────────────────
    //
    // For a *shared-user-model* agent we MUST scope the IP-difference
    // check to the same `user_id`, otherwise every legitimate new login
    // for a different human looks like a hijack. For a single-user agent
    // we keep the un-scoped check — there's no `user_id` to disambiguate
    // and IP rotation on the same agent is the canonical hijack signal.
    let prior: Option<HijackPriorRow> = if ctx.shared_user_model {
        match ctx.current_user_id.as_deref() {
            Some(uid) => sqlx::query_as::<_, HijackPriorRow>(
                "SELECT \
                    COALESCE(source_ip,'') AS source_ip, \
                    session_id, \
                    started_at, \
                    COALESCE(user_id,'')   AS user_id \
                 FROM sessions \
                 WHERE tenant_id = $1 \
                   AND agent_id = $2 \
                   AND status = 'active' \
                   AND session_id != $3 \
                   AND user_id = $4 \
                   AND source_ip IS NOT NULL \
                   AND source_ip != 'unknown' \
                   AND source_ip != $5 \
                   AND started_at > $6 \
                 ORDER BY started_at DESC \
                 LIMIT 1",
            )
            .bind(&ctx.tenant_id)
            .bind(&ctx.agent_id)
            .bind(&ctx.session_id)
            .bind(uid)
            .bind(&ctx.current_ip)
            .bind(&cutoff)
            .fetch_optional(&pool)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, agent_id = %ctx.agent_id,
                    "hijack heuristic: shared-agent same-user lookup failed");
                None
            }),
            None => {
                // Anonymous or service identity on a shared agent. The shared
                // agent's whole point is to fan a single registered identity
                // across many human users; a session that doesn't bind to one
                // is unusual enough to warrant a Suspect, but never Detected
                // because we have no per-user signal to confirm hijack.
                emit_hijack(
                    &recorder,
                    &ctx,
                    AuditEventType::SessionHijackSuspect,
                    None,
                    risk_score_for_trust(ctx.current_user_trust.as_deref()).min(0.6),
                    "anonymous_on_shared_agent",
                    "anonymous (no user binding) on a shared-user-model agent",
                )
                .await;
                return;
            }
        }
    } else {
        sqlx::query_as::<_, HijackPriorRow>(
            "SELECT \
                COALESCE(source_ip,'') AS source_ip, \
                session_id, \
                started_at, \
                COALESCE(user_id,'')   AS user_id \
             FROM sessions \
             WHERE tenant_id = $1 \
               AND agent_id = $2 \
               AND status = 'active' \
               AND session_id != $3 \
               AND source_ip IS NOT NULL \
               AND source_ip != 'unknown' \
               AND source_ip != $4 \
               AND started_at > $5 \
             ORDER BY started_at DESC \
             LIMIT 1",
        )
        .bind(&ctx.tenant_id)
        .bind(&ctx.agent_id)
        .bind(&ctx.session_id)
        .bind(&ctx.current_ip)
        .bind(&cutoff)
        .fetch_optional(&pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, agent_id = %ctx.agent_id,
                "hijack heuristic: single-user lookup failed");
            None
        })
    };

    let Some(prev) = prior else {
        // No conflicting prior — completely normal session start.
        return;
    };
    classify_and_emit(&recorder, &ctx, prev).await;
}

/// Classify a known prior-session conflict into Detected vs Suspect, then
/// emit the audit event. Extracted so the rotation-hint short-circuit and
/// the SQL prior-session lookup share one classifier — both paths use the
/// same recency rule and `detail` shape.
async fn classify_and_emit(
    recorder: &agentum_audit::AuditEmitter,
    ctx: &HijackContext,
    prev: HijackPriorRow,
) {
    use agentum_core::models::audit::AuditEventType;

    // If the prior session is younger than HIJACK_RECENT_ROTATION_SECS we
    // treat it as a network rotation race and downgrade to Suspect. This
    // dampens the "user just changed Wi-Fi while the page was open"
    // pattern that previously generated criticals on legitimate moves.
    let prev_age_secs = chrono::DateTime::parse_from_rfc3339(&prev.started_at)
        .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds())
        .unwrap_or(i64::MAX);

    let (event_type, risk_score, reason_code, reason_human) =
        if prev_age_secs < HIJACK_RECENT_ROTATION_SECS {
            (
                AuditEventType::SessionHijackSuspect,
                risk_score_for_trust(ctx.current_user_trust.as_deref()) * 0.6,
                "recent_ip_rotation",
                "new IP differs from a session that started seconds ago — likely network rotation",
            )
        } else {
            (
                AuditEventType::SessionHijackDetected,
                risk_score_for_trust(ctx.current_user_trust.as_deref()),
                "different_ip_same_principal",
                if ctx.shared_user_model {
                    "same user_id observed from a new IP within hijack window"
                } else {
                    "new session IP differs from existing active session IP"
                },
            )
        };

    emit_hijack(
        recorder,
        ctx,
        event_type,
        Some(&prev),
        risk_score,
        reason_code,
        reason_human,
    )
    .await;
}

/// Emit a hijack-class audit event with the shape both
/// `SessionHijackDetected` and `SessionHijackSuspect` consumers expect.
/// Centralised so the audit→alert bridge sees a consistent `detail`
/// schema regardless of which branch above produced the call.
async fn emit_hijack(
    recorder: &agentum_audit::AuditEmitter,
    ctx: &HijackContext,
    event_type: agentum_core::models::audit::AuditEventType,
    prev: Option<&HijackPriorRow>,
    risk_score: f32,
    reason_code: &str,
    reason_human: &str,
) {
    use agentum_core::models::audit::AuditEvent;

    let mut detail = serde_json::json!({
        "current_ip": ctx.current_ip,
        "shared_user_model": ctx.shared_user_model,
        "current_user_id": ctx.current_user_id,
        "current_user_trust": ctx.current_user_trust,
        "suspect_reason": reason_code,
        "reason": reason_human,
    });
    if let Some(p) = prev {
        if let serde_json::Value::Object(ref mut m) = detail {
            m.insert(
                "previous_ip".into(),
                serde_json::Value::String(p.source_ip.clone()),
            );
            m.insert(
                "conflicting_session_id".into(),
                serde_json::Value::String(p.session_id.clone()),
            );
            if !p.user_id.is_empty() {
                m.insert(
                    "previous_user_id".into(),
                    serde_json::Value::String(p.user_id.clone()),
                );
            }
            m.insert(
                "previous_started_at".into(),
                serde_json::Value::String(p.started_at.clone()),
            );
        }
    }

    let mut ev = AuditEvent {
        event_type,
        tenant_id: ctx.tenant_id.clone(),
        agent_id: ctx.agent_id.clone(),
        session_id: ctx.session_id.clone(),
        actor: ctx.actor.clone(),
        tool: "session.start".into(),
        resource: "session".into(),
        resource_id: Some(ctx.session_id.clone()),
        outcome: "allow".into(),
        risk_score,
        detail,
        ..AuditEvent::default()
    };
    ev = ev.with_default_sensitivity();
    recorder.emit(ev).await;
}

/// Load the tenant's identity-resolution policy. Postgres column is JSONB
/// (migration 093); sqlx `AnyPool` reads it as text. Missing or malformed
/// config falls back to the secure default (`user_id` field).
async fn load_identity_config(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<IdentityConfig, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        identity_config: String,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT COALESCE(CAST(identity_config AS TEXT),'') AS identity_config \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    let Some(r) = row else {
        return Ok(IdentityConfig::default());
    };
    if r.identity_config.is_empty() {
        return Ok(IdentityConfig::default());
    }
    Ok(serde_json::from_str(&r.identity_config).unwrap_or_default())
}

/// US-3a (R4b) — resolve the agent's schema `identity_key` dimension name
/// (US-2) from the live agent schema, or `None` when unset/unparseable.
/// Best-effort: any error degrades to `None` so session start never fails on a
/// canonicalization lookup (the legacy `identity_config` precedence stands).
/// Mirrors `audit_ingest::load_canonicalization_inputs`' schema read.
async fn load_identity_key_dim(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> Option<String> {
    use agentum_identity_schema::AgentSchema;
    let tenant_uuid = uuid::Uuid::parse_str(tenant_id).ok()?;
    let agent_uuid = uuid::Uuid::parse_str(agent_id).ok()?;
    let stored = state
        .tenant_schema_store
        .get_live(tenant_uuid, agent_uuid)
        .await
        .ok()??;
    let schema = AgentSchema::parse_value(stored.definition).ok()?;
    schema
        .dimensions
        .iter()
        .find(|d| d.identity_key)
        .map(|d| d.name.clone())
}

/// VG-38a — load the tenant's entire operator-declared `customer_tier_map`
/// (migration 206) in ONE query, keyed by `(agent_id, scope_value)`. The flat
/// sessions list can span many agents, so a per-agent load would be N+1; a
/// single tenant-scoped SELECT keeps the projection flat. `scope_value` is the
/// agent's identity_model.primary_key dimension value (the same key the B2
/// spine writes into `agent_users.customer_id`), so `(agent_id, customer_id)`
/// looks up the operator tier directly. Fail-soft: any DB error or absent rows
/// degrade to an empty map — sessions then fall back to the audit-plane tier,
/// never a 500 (mirrors `scopes::load_customer_tier_map`).
async fn load_tenant_customer_tier_map(
    pool: &sqlx::PgPool,
    tenant_id: &str,
) -> std::collections::HashMap<(String, String), String> {
    let rows: Result<Vec<(String, String, String)>, _> = sqlx::query_as(
        "SELECT agent_id, scope_value, tier FROM customer_tier_map WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rs) => rs
            .into_iter()
            .map(|(agent_id, scope_value, tier)| ((agent_id, scope_value), tier))
            .collect(),
        Err(e) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                error = %e,
                "VG-38a: failed to read customer_tier_map — degrading to empty \
                 map (sessions fall back to audit-plane tier)"
            );
            std::collections::HashMap::new()
        }
    }
}

/// VG-38a — resolve the `(customer, tier)` JSON pair for one flat-sessions row.
///
/// Precedence, matching the R22 resolver and the per-customer users feed:
///   * `spine_customer` (`agent_users.customer_id`) is the authoritative
///     customer when present. Operator-declared tier (`operator_tier`) then wins
///     over any wire/audit-plane tier; the audit-plane tier is a fallback; else
///     the tier is null.
///   * With no spine customer, fall back to the LOG-R3 audit-plane
///     customer/tier (`governed_customer` / `governed_tier`) unchanged.
///   * With neither source, both are null (unattributed — the frontend renders
///     the null state).
///
/// Pure/synchronous so it is unit-testable without a DB.
fn resolve_session_customer_tier(
    spine_customer: Option<&str>,
    operator_tier: Option<&str>,
    governed_customer: Option<&str>,
    governed_tier: Option<&str>,
) -> (serde_json::Value, serde_json::Value) {
    let spine_customer = spine_customer.filter(|c| !c.is_empty());
    if let Some(cust) = spine_customer {
        let tier_val = operator_tier
            .filter(|t| !t.is_empty())
            .map(|t| serde_json::json!(t))
            .or_else(|| {
                governed_tier
                    .filter(|t| !t.is_empty())
                    .map(|t| serde_json::json!(t))
            })
            .unwrap_or(serde_json::Value::Null);
        return (serde_json::json!(cust), tier_val);
    }
    match governed_customer.filter(|c| !c.is_empty()) {
        Some(gc) => (
            serde_json::json!(gc),
            governed_tier
                .filter(|t| !t.is_empty())
                .map(|t| serde_json::json!(t))
                .unwrap_or(serde_json::Value::Null),
        ),
        None => (serde_json::Value::Null, serde_json::Value::Null),
    }
}

/// US-3a (R4b) — normalize a canonical identity value: trim + lowercase when
/// email-shaped (single `@`, both sides non-empty). Kept in sync with
/// `audit_ingest::normalize_identity_key` so the SDK-session plane and the
/// ingest plane produce byte-identical canonical strings for the same human.
fn normalize_identity_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        if !local.is_empty() && !domain.is_empty() && !domain.contains('@') {
            return Some(trimmed.to_lowercase());
        }
    }
    Some(trimmed.to_string())
}

/// Pick the canonical user id, US-3a precedence: schema `identity_key`
/// dimension (normalized) → tenant `identity_config` → `SessionUser.id`.
///
/// The `identity_key` dim is resolved from `SessionUser` in the same order the
/// ingest plane reads its wire dims: the well-known `user_id` / `email` fields,
/// otherwise `attributes[dim]`. This keeps the SDK-session plane consistent
/// with `audit_ingest::canonicalize_event_user_id` (same human → same uuid5).
///
/// Falls back to `SessionUser.id` when the custom key is missing — surfaced
/// as a warn log so operators can detect misconfigured `custom_key` values
/// without breaking session start. The returned string is concatenated
/// into the UUIDv5 derivation `{tenant}:{agent}:{canonical_user_id}`.
fn resolve_canonical_user_id(
    su: &agentum_identity::SessionUser,
    cfg: &IdentityConfig,
    identity_key_dim: Option<&str>,
) -> String {
    // (1) schema identity_key dimension (US-2), normalized. Highest precedence.
    if let Some(dim) = identity_key_dim.filter(|d| !d.is_empty()) {
        let raw = match dim {
            "user_id" => Some(su.id.as_str()),
            "email" | "user_email" => Some(su.email.as_str()),
            other => su.attributes.get(other).map(String::as_str),
        };
        if let Some(canon) = raw.and_then(normalize_identity_key) {
            return canon;
        }
    }
    // (2) tenant identity_config.
    match cfg.field {
        IdentityField::UserId => su.id.clone(),
        IdentityField::Email => {
            if su.email.is_empty() {
                su.id.clone()
            } else {
                su.email.clone()
            }
        }
        IdentityField::Custom => match cfg.custom_key.as_deref() {
            Some(key) if !key.is_empty() => su
                .attributes
                .get(key)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| {
                    tracing::warn!(
                        custom_key = key,
                        "identity_config.custom_key missing from SessionUser.attributes — falling back to user.id"
                    );
                    su.id.clone()
                }),
            _ => su.id.clone(),
        },
    }
}

/// Deterministic UUIDv5 PK for `agent_users` (and the
/// `audit_events.agent_user_id` value). Matches the value the SDK
/// computes if it ever needs to resolve the id without a round-trip.
fn agent_user_uuid(tenant_id: &str, agent_id: &str, canonical_user_id: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("{tenant_id}:{agent_id}:{canonical_user_id}").as_bytes(),
    )
}

/// Validation for the optional `anonymous_client_id`. Limited to ≤64 ASCII
/// alphanumeric/hyphen characters so it round-trips safely as a SQL key
/// without escaping concerns.
fn validate_anonymous_client_id(value: &str) -> Result<(), AgentumError> {
    if value.is_empty() {
        return Err(AgentumError::Config(
            "anonymous_client_id must not be empty".into(),
        ));
    }
    if value.len() > 64 {
        return Err(AgentumError::Config(
            "anonymous_client_id must be ≤64 chars".into(),
        ));
    }
    if !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(AgentumError::Config(
            "anonymous_client_id must be ASCII alphanumeric or hyphen".into(),
        ));
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/sessions",
    tag = "sessions",
    request_body = serde_json::Value,
    responses(
        (status = 201, description = "Session started"),
        (status = 400, description = "Bad request"),
        (status = 429, description = "Rate limited"),
    ),
)]
pub async fn start_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    conn_info: Option<axum::extract::connect_info::ConnectInfo<std::net::SocketAddr>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<StartSessionBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    // Scoped runtime keys (minted by `admin.bootstrap()`) must only open
    // sessions for their bound agent. Without this, a leaked runtime key
    // scoped to agent A could mint a JWT that acts as agent B, defeating
    // the whole point of bootstrap's per-agent key isolation.
    require_agent_scope_match(&op, &body.agent_id)?;
    // A malformed id cannot name an agent: answer like an unknown one (404)
    // instead of the 500 a raw `AgentumError::Uuid` maps to.
    let agent_id_uuid: uuid::Uuid = body
        .agent_id
        .parse()
        .map_err(|_| AgentumError::AgentNotFound(body.agent_id.clone()))?;
    // Tenant-bound lookup: the agent id comes from the request body, so an
    // agent owned by another tenant must be indistinguishable from an unknown
    // one. Without this a caller could mint a session JWT for any agent UUID
    // it learned, in any tenant.
    let agent = state
        .registry
        .lookup_in_tenant(&agent_id_uuid, &op.tenant_id)
        .await?;

    // Only active agents may start new sessions — suspended, quarantined, or decommissioned
    // agents must not issue new JWTs.
    if agent.status != AgentStatus::Active {
        return Err(ApiError(AgentumError::AgentNotActive(agent.status)));
    }

    // Rate-limit per agent
    let agent_id_str = agent.agent_id.to_string();
    if state.rate_limiter.check(&agent_id_str).is_err() {
        return Err(ApiError(agentum_core::AgentumError::RateLimited(
            agent_id_str.clone(),
        )));
    }

    // Auth-mode gate. `authenticated` (the secure default) requires
    // a `user`/`user_token`/`service` binding; `public` permits anonymous
    // starts and falls through to the tiered canonical-id resolution below.
    if matches!(agent.auth_mode, AuthMode::Authenticated)
        && body.user.is_none()
        && body.user_token.is_none()
        && body.service.is_none()
    {
        return Err(ApiError(AgentumError::AuthenticationRequired {
            agent_id: agent.agent_id.to_string(),
            message: "This agent requires authenticated access. \
                      Provide `user`, `user_token`, or `service` identity."
                .into(),
        }));
    }

    // Validate the optional anonymous client id before we lean on
    // it for the canonical-user derivation.
    if let Some(ref anon_id) = body.anonymous_client_id {
        validate_anonymous_client_id(anon_id).map_err(ApiError)?;
    }

    // Resolve the end-user binding per the user resolution algorithm.
    let session_user = resolve_session_user(&state, &agent.tenant_id, &op, &body).await?;

    let passport = state
        .registry
        .get_passport_for_agent(&agent.agent_id)
        .await?;

    // Pre-generate session UUID and JTI so the row write commits BEFORE the
    // JWT is signed. The idempotent path may discard `tentative_session_id`
    // (when an existing active row is reused), at which point we issue the
    // JWT with the actual stored session_id and the same `jwt_jti` we just
    // committed — keeping the JWT and the row in lockstep. The non-user
    // path keeps the original Insert-then-issue order for backwards-compat.
    let tentative_session_uuid = uuid::Uuid::new_v4();
    let jwt_jti = uuid::Uuid::new_v4().to_string();

    // Validate source_ip: must parse as a valid IPv4/IPv6 address.
    // Rejects hostnames like "api" or "localhost" that previously caused
    // false-positive SessionHijackDetected alerts. Falls back to the
    // server-observed connection IP when the SDK value is missing or invalid.
    let source_ip = {
        let from_body = body.source_ip.as_deref().unwrap_or("unknown");
        if from_body != "unknown" && from_body.parse::<std::net::IpAddr>().is_ok() {
            from_body.to_string()
        } else {
            // Server-side fallback: X-Forwarded-For → X-Real-IP → peer addr
            extract_source_ip(&headers, conn_info.as_ref())
        }
    };
    let source_ip = source_ip.as_str();
    // If DB write fails after JWT issuance, immediately revoke the JWT
    // so it cannot be used as an unrevocable ghost token.
    //
    // Idempotency for user-bound sessions: when the SDK provides a real
    // `user.id`, route through `find_or_start` so a single user keeps a
    // single ACTIVE row across JWT refreshes and process restarts. The
    // unique partial index `u_sessions_active_per_user` (migration 085)
    // makes this invariant DB-enforced. When a row is reused, the previous
    // JTI is rotated out and revoked here so old JWTs can't be replayed.
    //
    // For service / anonymous flows (no user.id) we keep the simple
    // `start()` path — those legitimately want one session per call (a
    // GitHub webhook firing 50 times an hour should not collapse into one
    // session row).
    let user_id_for_idempotency = session_user
        .as_ref()
        .filter(|u| !u.id.is_empty())
        .map(|u| u.id.clone());

    // Canonical user resolution (tiered).
    //
    //   * User-bound session: tenant `identity_config` picks the canonical
    //     field (`user_id` / `email` / custom attribute) from `session_user`.
    //   * Public agent + no user binding: try `anonymous_client_id` (Tier 1/2),
    //     then a UUIDv5 derived from `source_ip` (Tier 3 — stable per IP, no
    //     daily bucketing), then a random UUIDv4 last-resort (no aggregation).
    //
    // The agent_user_id is `Uuid::new_v5(NAMESPACE_OID, "{tenant}:{agent}:{canonical}")`
    // so the SDK and API agree on the id without an extra round-trip, and
    // `INSERT ... ON CONFLICT DO UPDATE` is concurrent-safe.
    let identity_config = load_identity_config(&state.pool, &agent.tenant_id).await?;
    // US-3a (R4b) — the schema `identity_key` dim (US-2) takes precedence over
    // `identity_config` so the SDK-session plane collapses to the SAME canonical
    // user as the ingest plane. Best-effort: a missing/malformed schema degrades
    // to `None` and the legacy `identity_config` precedence stands.
    let identity_key_dim = load_identity_key_dim(&state, &agent.tenant_id, &agent_id_str).await;
    let (canonical_user_id, is_anonymous, user_trust_str, display_name): (
        String,
        bool,
        String,
        Option<String>,
    ) = if let Some(su) = session_user.as_ref() {
        (
            resolve_canonical_user_id(su, &identity_config, identity_key_dim.as_deref()),
            false,
            su.trust.as_str().to_string(),
            if su.email.is_empty() {
                None
            } else {
                Some(su.email.clone())
            },
        )
    } else {
        // Reachable only on `auth_mode = public` (the `authenticated` arm
        // returns early before this point).
        let anon_key = if let Some(client_id) = body.anonymous_client_id.as_deref() {
            client_id.to_string()
        } else if source_ip != "unknown" {
            uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, source_ip.as_bytes()).to_string()
        } else {
            uuid::Uuid::new_v4().to_string()
        };
        (
            format!("anon:{anon_key}"),
            true,
            "anonymous".to_string(),
            None,
        )
    };
    let agent_user_id = agent_user_uuid(&agent.tenant_id, &agent_id_str, &canonical_user_id);

    // Upsert the registry row with `total_sessions = 0`. The increment
    // after `start`/`find_or_start::Created` keeps the counter consistent
    // with the actual count of session rows: rotation (Reused) must NOT
    // increment.
    // US-7d-1 (NEW-1, PII leak): NEVER write the raw end-user display value
    // (which is the login email on the SDK-session path) into the LEGACY
    // plaintext `display_name` column — `get_activity_matrix` and other reads
    // surface that column UNGATED, so a Viewer/Operator would see end-user
    // emails in plaintext, defeating the US-3b Admin+ reveal gate. Pass `None`
    // here (plaintext column stays NULL, matching the R22 ingest path) and
    // route the value through the SAME encrypt+fill-once path into
    // `encrypted_display_name` below.
    if let Err(e) = state
        .sessions
        .upsert_agent_user(
            &agent_user_id,
            &agent.tenant_id,
            &agent_id_str,
            &canonical_user_id,
            None,
            &user_trust_str,
            is_anonymous,
            if source_ip == "unknown" {
                None
            } else {
                Some(source_ip)
            },
        )
        .await
    {
        // Surface as a 5xx — losing the registry row means analytics / heatmap
        // lose this session entirely. The session row write below would still
        // succeed, which would leave the audit pipeline emitting events with a
        // stale `agent_user_id`. Fail fast.
        return Err(ApiError(e));
    }

    // US-7d-1 (NEW-1): fill the human-readable name into `encrypted_display_name`
    // (US-3b, Admin+ reveal-gated) instead of the plaintext column the authn
    // upsert above no longer touches. Encrypt under the central-reversible
    // cipher; fill-once (the `materialize_agent_user` COALESCE keeps a name
    // already recorded and never clobbers). Best-effort + skipped for anonymous
    // sessions (no display value). `materialize_agent_user` upserts the same
    // canonical row (idempotent; the row created above wins its ON CONFLICT).
    if let Some(enc) =
        crate::routes::audit_ingest::encrypt_display_name(&state, display_name.as_deref())
    {
        crate::routes::sdk::materialize_agent_user(
            &state,
            &agent_id_str,
            &agent.tenant_id,
            &canonical_user_id,
            None,
            None,
            None,
            Some(enc),
        );
    }

    // Captured by the rotation branch of `find_or_start` so the hijack
    // heuristic below can detect "same user, different IP" — the rotation
    // overwrites the row's source_ip atomically, so without surfacing
    // the prior value the SQL prior-session lookup finds nothing.
    let mut rotated_from_ip: Option<String> = None;
    let mut session_was_created = false;

    // Resolve project scope before the Postgres write (so both INSERT
    // paths see the same tuple) AND before the Scylla `tokio::spawn`
    // closure below (so the move-captured clones see the same values).
    // `AgentResolver` is cached (LRU + 5min TTL); cold-miss hits Postgres
    // once.
    let scope = state
        .agent_resolver
        .resolve(&agent_id_str)
        .await
        .map_err(AgentumError::Database)?;
    let (ws_id, prj_id): (Option<String>, Option<String>) = scope
        .as_ref()
        .map(|s| {
            (
                Some(s.workspace_id.to_string()),
                Some(s.project_id.to_string()),
            )
        })
        .unwrap_or((None, None));

    let session = if let Some(uid) = user_id_for_idempotency {
        let outcome = state
            .sessions
            .find_or_start(
                &agent.agent_id,
                &tentative_session_uuid,
                &jwt_jti,
                Some(source_ip),
                &agent.tenant_id,
                &uid,
                session_user.as_ref().map(|u| u.email.as_str()),
                session_user.as_ref().map(|u| u.trust.as_str()),
                Some(&agent_user_id),
                ws_id.as_deref(),
                prj_id.as_deref(),
            )
            .await;

        let session_out = match outcome {
            Ok(agentum_authn::session::FindOrStartOutcome::Created { session }) => {
                session_was_created = true;
                session
            }
            Ok(agentum_authn::session::FindOrStartOutcome::Reused {
                session,
                old_jti,
                old_source_ip,
            }) => {
                // The session row's JTI was rotated. Revoke the old JTI so
                // any in-flight requests still carrying it get denied.
                // session_id stays stable across the rotation — the
                // dashboard sees one continuous session per user.
                if let Err(e) = state.blocklist.revoke(&old_jti, "session_rotated").await {
                    tracing::warn!(
                        error = %e,
                        old_jti = %old_jti,
                        session_id = %session.session_id,
                        "find_or_start: failed to revoke rotated JTI; old JWT replayable until natural expiry"
                    );
                }
                // Capture old IP so the hijack heuristic can compare
                // pre/post rotation. Empty string from the DB means "no
                // prior IP recorded" — leave as None so the heuristic
                // skips the redundant SQL lookup AND the comparison.
                if !old_source_ip.is_empty() && old_source_ip != source_ip {
                    rotated_from_ip = Some(old_source_ip);
                }
                session
            }
            Err(e) => return Err(ApiError(e)),
        };
        session_out
    } else {
        match state
            .sessions
            .start(
                &agent.agent_id,
                &tentative_session_uuid,
                &jwt_jti,
                Some(source_ip),
                &agent.tenant_id,
                session_user.as_ref().map(|u| u.id.as_str()),
                session_user.as_ref().map(|u| u.email.as_str()),
                session_user.as_ref().map(|u| u.trust.as_str()),
                Some(&agent_user_id),
                ws_id.as_deref(),
                prj_id.as_deref(),
            )
            .await
        {
            Ok(s) => {
                session_was_created = true;
                s
            }
            Err(e) => return Err(ApiError(e)),
        }
    };

    // Bump `agent_users.total_sessions` only on a freshly-inserted
    // session row. Rotation (`Reused`) keeps the count stable because the
    // SDK is reusing one logical session.
    if session_was_created {
        if let Err(e) = state
            .sessions
            .increment_total_sessions(&agent_user_id)
            .await
        {
            tracing::warn!(
                error = %e,
                agent_user_id = %agent_user_id,
                "U01a: increment_total_sessions failed (non-fatal — analytics drift only)"
            );
        }
    }

    // Now issue the JWT against the *actual* session_id committed to the DB,
    // using the JTI we already wrote into the row. The (jti, session_id)
    // pair on the wire token now matches the (jwt_jti, session_id) pair on
    // the row — required for the verifier to round-trip blocklist checks
    // and audit attribution correctly.
    let session_id = session.session_id.to_string();
    let session_uuid = session.session_id;
    let (jwt, issued_claims) = match passport.issue_session_jwt_with_jti(
        &agent,
        &session_id,
        &jwt_jti,
        vec![],
        session_user.clone(),
    ) {
        Ok(pair) => pair,
        Err(e) => {
            // The row is already committed — best-effort revoke the JTI so
            // an attacker who somehow knows it can't replay. Caller sees a
            // 5xx and will retry, which will rotate the row's jti again.
            let _ = state
                .blocklist
                .revoke(&jwt_jti, "session_jwt_issue_failed")
                .await;
            return Err(ApiError(e));
        }
    };

    // ── Hijack heuristic ─────────────────────────────────────────────────
    //
    // The original rule fired `SessionHijackDetected` (critical) whenever
    // ANY other active session for this `agent_id` came from a different
    // IP. That's correct for a single-user agent (a daemon on a
    // workstation, a service bot) and a false-positive disaster for a
    // shared-user agent (LibreChat, internal copilot, anything where one
    // `AGENTUM_AGENT_ID` represents N humans). Every legitimate new login
    // looks identical to a stolen token — we observed 1089 critical
    // hijack alerts for one shared agent across an afternoon of normal use.
    //
    // The new heuristic separates the two cases via `agent.shared_user_model`
    // (migration 086) and adds a `SessionHijackSuspect` (Severity::High,
    // bridge-routed to "warning") variant for the partial-signal cases so
    // critical alerts remain meaningful:
    //
    //   shared agent + no user_id    → 1 Suspect  (anonymous on shared agent
    //                                              is legitimately unusual)
    //   shared agent + same user_id from a NEW IP within 5 min
    //                                → 1 Detected (real per-user hijack)
    //   shared agent + new user_id   → 0 alerts   (the legitimate "new user
    //                                              from new IP" case)
    //   single-user agent + new IP, prior session younger than 30 s
    //                                → 1 Suspect  (likely network rotation)
    //   single-user agent + new IP   → 1 Detected (today's behaviour)
    //
    // `risk_score` reflects the confidence of the signal — high for Detected,
    // moderate for Suspect — and is further weighted by the session user's
    // trust level (verified > trusted > service, since a verified user
    // showing new behaviour is a stronger signal than a service identity).
    if source_ip != "unknown" {
        let pool = state.pool.clone();
        let recorder = state.audit_emitter.clone();
        let h_agent_id = agent.agent_id.to_string();
        let h_tenant_id = agent.tenant_id.clone();
        let h_session_id = session_id.clone();
        let h_current_ip = source_ip.to_string();
        let h_actor = op.actor();
        let h_shared = agent.shared_user_model;
        let h_user_id: Option<String> = session_user
            .as_ref()
            .map(|u| u.id.clone())
            .filter(|s| !s.is_empty());
        let h_user_trust: Option<String> =
            session_user.as_ref().map(|u| u.trust.as_str().to_string());
        let h_rotated_from_ip = rotated_from_ip.clone();

        tokio::spawn(async move {
            evaluate_hijack_heuristic(
                pool,
                recorder,
                HijackContext {
                    agent_id: h_agent_id,
                    tenant_id: h_tenant_id,
                    session_id: h_session_id,
                    current_ip: h_current_ip,
                    rotated_from_ip: h_rotated_from_ip,
                    actor: h_actor,
                    shared_user_model: h_shared,
                    current_user_id: h_user_id,
                    current_user_trust: h_user_trust,
                },
            )
            .await;
        });
    }

    // Dual-write session to ScyllaDB hot-path store (fire-and-forget).
    // PostgreSQL is authoritative; ScyllaDB holds the TTL-bounded hot copy.
    // Clone the resolver-derived scope tuple into the closure so both
    // stores agree on `(workspace_id, project_id)` per `agent_id`.
    // This writer is the SDK / agent-mode session-start path, so
    // `device_id = None` and `kind = SESSION_KIND_AGENT` (`"agent"`). The
    // endpoint-plane companion calls `ScyllaSessionStore::start_endpoint`
    // from its own route.
    {
        let scylla = state.scylla.clone();
        let s_agent_id = agent.agent_id.to_string();
        let s_jti = jwt_jti.clone();
        let s_ip = body.source_ip.clone();
        let s_ws_id = ws_id.clone();
        let s_prj_id = prj_id.clone();
        // OPEN-02: stamp the owning tenant on the Scylla session row.
        let s_tenant_id = agent.tenant_id.clone();
        if let Some(scylla) = scylla {
            tokio::spawn(async move {
                let store = ScyllaSessionStore::new(&scylla);
                if let Err(e) = store
                    .start(
                        &s_agent_id,
                        session_uuid,
                        &s_jti,
                        s_ip.as_deref(),
                        s_ws_id.as_deref(),
                        s_prj_id.as_deref(),
                        None,
                        Some(SESSION_KIND_AGENT),
                        &s_tenant_id,
                    )
                    .await
                {
                    tracing::warn!(error = %e, "ScyllaDB session start dual-write failed (non-fatal)");
                    crate::metrics::inc_counter("agentum_background_task_errors_total");
                }
            });
        }
    }

    // Pre-warm the JWT claim cache with the already-verified claims struct.
    // Passing AgentClaims directly avoids re-parsing unverified token bytes.
    state.verifier.warm_cache(issued_claims).await;

    // Speculative Cedar pre-warm: populate the decision cache for all declared
    // tools before the first proxied request arrives.  Runs in the background
    // so session creation returns immediately.
    let policy = state.policy.clone();
    let tenant_id = op.tenant_id.clone();
    let tools = agent.declared_tools.clone();
    tokio::spawn(async move {
        policy.pre_warm(&tenant_id, &agent_id_str, &tools).await;
    });

    metrics::counter!("agentum_sessions_started_total").increment(1);

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "session_id": session.session_id,
            "agent_id": session.agent_id,
            "jwt": jwt,
            "started_at": session.started_at,
        })),
    ))
}

/// Flat SDK ABI handler for `POST /sessions/:id/end`.
///
/// G20 (R47): the flat SDK ABI passes `session_id` as an opaque string, so
/// this route takes `Path<String>` and parses the UUID itself — yielding a
/// clean `AgentumError::Uuid` (400-style) on a malformed id rather than the
/// raw Axum 422 a `Path<uuid::Uuid>` extractor emits before the handler.
/// Operator-facing routes (`get_session`, `replay_session`, `project_*`)
/// keep `Path<uuid::Uuid>`: a non-UUID there is a genuine caller error.
/// The real work lives in [`end_session_inner`], which `project_end_session`
/// also calls with its already-parsed UUID.
pub async fn end_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(session_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session_id =
        uuid::Uuid::parse_str(&session_id).map_err(agentum_core::AgentumError::Uuid)?;
    end_session_inner(state, op, session_id).await
}

/// Shared end-session logic for both the flat SDK route ([`end_session`])
/// and the project-scoped wrapper ([`project_end_session`]). Takes a
/// pre-parsed `session_id` so each entry point owns its own UUID parsing
/// (string-tolerant for the SDK, strict `Path<uuid::Uuid>` for operators).
pub async fn end_session_inner(
    state: Arc<AppState>,
    op: OperatorIdentity,
    session_id: uuid::Uuid,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    // Fetch the session first so we can revoke its JWT.
    // Tenant-scoped: only platform operators may resolve a session cross-tenant
    // (RBAC-03b read widen). The end itself is still gated by
    // require_role(Operator) above, so Support/Auditor (Viewer) never reach it.
    let tenant_filter = if op.can_read_all_tenants() {
        None
    } else {
        Some(op.tenant_id.as_str())
    };
    let session = state
        .sessions
        .get_for_tenant(&session_id, tenant_filter)
        .await?;
    require_agent_scope_match(&op, &session.agent_id.to_string())?;
    // Idempotent: if session is already ended (e.g., auto-ended by credential rotation),
    // still return 200 — DELETE semantics should be safe to call multiple times.
    if session.status != "ended" {
        state.sessions.end(&session_id).await?;
    }
    // Revoke the JWT so it cannot be used after the session is ended.
    // Safe to call even if already revoked (blocklist.revoke is idempotent via INSERT OR IGNORE).
    let _ = state
        .blocklist
        .revoke(&session.jwt_jti, "session_ended")
        .await;

    // Dual-write session end to ScyllaDB (fire-and-forget).
    {
        let scylla = state.scylla.clone();
        let s_agent_id = session.agent_id.to_string();
        if let Some(scylla) = scylla {
            tokio::spawn(async move {
                let store = ScyllaSessionStore::new(&scylla);
                if let Err(e) = store.end(&s_agent_id, session_id).await {
                    tracing::warn!(error = %e, "ScyllaDB session end dual-write failed (non-fatal)");
                    crate::metrics::inc_counter("agentum_background_task_errors_total");
                }
            });
        }
    }

    Ok(Json(
        serde_json::json!({"session_id": session_id, "ended": true}),
    ))
}

#[utoipa::path(
    get,
    path = "/sessions/{session_id}",
    tag = "sessions",
    params(
        ("session_id" = uuid::Uuid, Path, description = "Session UUID"),
    ),
    responses(
        (status = 200, description = "Session found"),
        (status = 404, description = "Session not found"),
    ),
)]
pub async fn get_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(session_id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // Tenant-scoped: platform operators (incl. Support/Auditor) may view
    // sessions cross-tenant (RBAC-03b read widen).
    let tenant_filter = if op.can_read_all_tenants() {
        None
    } else {
        Some(op.tenant_id.as_str())
    };

    // SUC-UI-5 A2 — rich single-session projection. Mirrors the `list_sessions`
    // SELECT (same `LEFT JOIN agent_users au` for `customer_id`) so the drawer
    // gets the full shape (directive, request_count, gateway_latency_ms,
    // user/customer, heartbeat_at, …) instead of the minimal 6-field store
    // response. AnyPool-safe: COALESCE every nullable, no array binds, filter by
    // `session_id` (+ optional tenant). `s.directive` and `au.customer_id` are
    // the two additive columns beyond the prior store shape.
    #[derive(sqlx::FromRow)]
    struct SessionDetailRow {
        session_id: String,
        agent_id: String,
        jwt_jti: String,
        source_ip: String,
        started_at: String,
        ended_at: String,
        status: String,
        heartbeat_at: String,
        active_request_host: String,
        request_count: i64,
        gateway_latency_ms: i64,
        launcher_pid: i64,
        user_id: String,
        user_email: String,
        user_trust: String,
        workspace_id: String,
        project_id: String,
        customer_id: String,
        directive: String,
        agent_user_id: String,
    }

    let mut conds: Vec<String> = vec!["s.session_id = $1".to_string()];
    if tenant_filter.is_some() {
        conds.push("s.tenant_id = $2".to_string());
    }
    let detail_sql = format!(
        "SELECT COALESCE(s.session_id,'') AS session_id, s.agent_id, s.jwt_jti, \
         COALESCE(s.source_ip,'') AS source_ip, s.started_at, \
         COALESCE(s.ended_at,'') AS ended_at, s.status, \
         COALESCE(s.heartbeat_at,'') AS heartbeat_at, \
         COALESCE(s.active_request_host,'') AS active_request_host, \
         COALESCE(s.request_count,0) AS request_count, \
         COALESCE(s.gateway_latency_ms,0) AS gateway_latency_ms, \
         COALESCE(s.launcher_pid,0) AS launcher_pid, \
         COALESCE(s.user_id,'') AS user_id, \
         COALESCE(s.user_email,'') AS user_email, \
         COALESCE(s.user_trust,'') AS user_trust, \
         COALESCE(s.workspace_id,'') AS workspace_id, \
         COALESCE(s.project_id,'') AS project_id, \
         COALESCE(au.customer_id,'') AS customer_id, \
         COALESCE(s.directive,'') AS directive, \
         COALESCE(s.agent_user_id::text,'') AS agent_user_id \
         FROM sessions s \
         LEFT JOIN agent_users au ON au.agent_user_id = s.agent_user_id \
         WHERE {} LIMIT 1",
        conds.join(" AND "),
    );
    let mut detail_q = sqlx::query_as::<_, SessionDetailRow>(&detail_sql);
    detail_q = detail_q.bind(session_id.to_string());
    if let Some(t) = tenant_filter {
        detail_q = detail_q.bind(t.to_string());
    }
    let row = detail_q
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    let row = match row {
        Some(r) => r,
        None => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "session {session_id} not found"
            ))))
        }
    };

    require_agent_scope_match(&op, &row.agent_id)?;

    let null_if_empty = |s: &str| -> serde_json::Value {
        if s.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::json!(s)
        }
    };

    Ok(Json(serde_json::json!({
        "session_id": row.session_id,
        "agent_id": row.agent_id,
        "jwt_jti": row.jwt_jti,
        "source_ip": null_if_empty(&row.source_ip),
        "started_at": row.started_at,
        "ended_at": null_if_empty(&row.ended_at),
        "status": row.status,
        "heartbeat_at": null_if_empty(&row.heartbeat_at),
        "active_request_host": null_if_empty(&row.active_request_host),
        "request_count": row.request_count,
        "gateway_latency_ms": row.gateway_latency_ms,
        "launcher_pid": row.launcher_pid,
        "user_id": null_if_empty(&row.user_id),
        "user_email": null_if_empty(&row.user_email),
        "user_trust": null_if_empty(&row.user_trust),
        "workspace_id": null_if_empty(&row.workspace_id),
        "project_id": null_if_empty(&row.project_id),
        "customer_id": null_if_empty(&row.customer_id),
        "directive": null_if_empty(&row.directive),
        "agent_user_id": null_if_empty(&row.agent_user_id),
    })))
}

/// Cursor-based pagination for session replay.
#[derive(Debug, serde::Deserialize)]
pub struct ReplayQuery {
    /// Page cursor: return events after this event_id (exclusive).
    /// Omit for the first page.
    pub after: Option<String>,
    /// Maximum events to return per page (default 1000, max 1000).
    pub limit: Option<i64>,
}

/// GET /sessions/:id/replay
/// Returns audit events for a session in chronological order, cursor-paginated.
///
/// Pagination: use `next_cursor` from the response as `?after=` on the next request.
/// A null `next_cursor` means there are no more events.
pub async fn replay_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(session_id): Path<uuid::Uuid>,
    Query(q): Query<ReplayQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // 1. Verify session exists, scoped to caller's tenant. Platform operators
    //    (incl. Support/Auditor) may replay cross-tenant (RBAC-03b read widen).
    let tenant_filter = if op.can_read_all_tenants() {
        None
    } else {
        Some(op.tenant_id.as_str())
    };
    let session = state
        .sessions
        .get_for_tenant(&session_id, tenant_filter)
        .await?;
    require_agent_scope_match(&op, &session.agent_id.to_string())?;

    // Flush buffered events so in-flight audit entries are included in the replay.
    state.recorder.flush().await;

    // 2. Query audit events for this session using cursor-based pagination.
    //    Page size is capped at 1 000 — enough for dashboard display without OOM risk.
    let session_id_str = session_id.to_string();
    const PAGE_SIZE: i64 = 1_000;
    let limit = q.limit.unwrap_or(PAGE_SIZE).clamp(1, PAGE_SIZE);

    // Route the session event list through `state.audit_store` so the replay
    // reads production audit data from ClickHouse rather than the empty
    // Postgres shadow table (PASS2-AUDIT-01). Fetch `limit + 1` to detect a
    // next page (keyset cursor on `event_id`, ordered `ts ASC, event_id ASC`).
    let rows = state
        .audit_store
        .query_session_events(&session_id_str, q.after.as_deref(), limit + 1)
        .await
        .map_err(ApiError)?;

    // 3. Determine if there is a next page by fetching limit+1 rows.
    let has_more = rows.len() as i64 > limit;
    let rows = if has_more {
        &rows[..limit as usize]
    } else {
        &rows[..]
    };
    let next_cursor = if has_more {
        rows.last().map(|r| r.event_id.clone())
    } else {
        None
    };

    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|e| {
            let detail_val: serde_json::Value =
                serde_json::from_str(&e.detail).unwrap_or(serde_json::json!({}));
            let rule_id = if e.rule_id.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(e.rule_id)
            };
            serde_json::json!({
                "event_id": e.event_id,
                "event_type": e.event_type,
                "ts": e.ts,
                "actor": e.actor,
                "tool": e.tool,
                "resource": e.resource,
                "outcome": e.outcome,
                "rule_id": rule_id,
                "risk_score": e.risk_score,
                "detail": detail_val,
            })
        })
        .collect();

    let event_count = items.len();
    Ok(Json(serde_json::json!({
        "session_id": session.session_id,
        "agent_id": session.agent_id,
        "started_at": session.started_at,
        "ended_at": session.ended_at,
        "events": items,
        "count": event_count,
        "total": event_count,
        "next_cursor": next_cursor,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ListSessionsQuery {
    pub agent_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Filter by exact end-user id (matches `sessions.user_id` written at session start).
    pub user_id: Option<String>,
    /// Filter by exact end-user email (case-sensitive).
    pub user_email: Option<String>,
    /// Filter by user trust level: trusted | verified | service.
    pub user_trust: Option<String>,
    /// Filter by exact project id (matches `sessions.project_id`
    /// resolved at session start via `AgentResolver`).
    pub project_id: Option<String>,
}

pub async fn list_sessions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ListSessionsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    // Use Option directly so sqlx binds None as SQL NULL, which IS NULL checks cleanly.
    let agent_filter = q.agent_id.as_deref();

    // Validate status against known values — unknown values would silently return
    // empty results, misleading callers into thinking the query succeeded.
    const VALID_STATUSES: &[&str] = &["active", "ended"];
    if let Some(ref s) = q.status {
        if !VALID_STATUSES.contains(&s.as_str()) {
            return Err(ApiError(agentum_core::AgentumError::Config(format!(
                "status must be one of: {}",
                VALID_STATUSES.join(", ")
            ))));
        }
    }
    let status_filter = q.status.as_deref();

    // Validate user_trust against the same enum the audit/sessions CHECK
    // constraints enforce — surfaces typos as 400 instead of empty results.
    const VALID_USER_TRUSTS: &[&str] = &["trusted", "verified", "service"];
    if let Some(ref t) = q.user_trust {
        if !VALID_USER_TRUSTS.contains(&t.as_str()) {
            return Err(ApiError(agentum_core::AgentumError::Config(format!(
                "user_trust must be one of: {}",
                VALID_USER_TRUSTS.join(", ")
            ))));
        }
    }
    let user_id_filter = q.user_id.as_deref();
    let user_email_filter = q.user_email.as_deref();
    let user_trust_filter = q.user_trust.as_deref();
    let project_id_filter = q.project_id.as_deref();

    // Compute the operator's accessible project set (`None` = Owner /
    // tenant-wide; `Some(set)` = restrict to these project ids). Always
    // applied to the row stream, regardless of whether the caller passed
    // `?project_id=`. Mirrors the `apply_scope_filter` strict-NULL pattern.
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_sessions_for_op(&state, &op)
            .await
            .map_err(ApiError)?;

    // If the caller passed `?project_id=P` but their grants don't
    // include P, reject up front so the response is unambiguous (404
    // would leak existence; 400 keeps the surface symmetric with
    // workspace/project URL parsing errors elsewhere in this crate).
    if let (Some(p), Some(allowed)) = (project_id_filter, allowed_projects.as_ref()) {
        if !allowed.contains(p) {
            return Err(ApiError(agentum_core::AgentumError::Config(format!(
                "project_id '{p}' is not in the operator's allowed set"
            ))));
        }
    }

    // Build dynamic WHERE clause for cross-DB compatibility.
    // tenant_id is always the first bind parameter ($1).
    let tenant_id = op.tenant_id.clone();
    // VG-38a — all conditions are qualified with the `s.` alias so they stay
    // unambiguous under the `LEFT JOIN agent_users au` added to the list query
    // (both tables carry `tenant_id` / `agent_id` / `user_trust`). The count
    // query aliases `sessions s` too so it can share this WHERE clause.
    let mut sess_conds: Vec<String> = vec!["s.tenant_id = $1".to_string()];
    let mut param_idx: usize = 2;
    if agent_filter.is_some() {
        sess_conds.push(format!("s.agent_id = ${param_idx}"));
        param_idx += 1;
    }
    if status_filter.is_some() {
        sess_conds.push(format!("s.status = ${param_idx}"));
        param_idx += 1;
    }
    if user_id_filter.is_some() {
        sess_conds.push(format!("s.user_id = ${param_idx}"));
        param_idx += 1;
    }
    if user_email_filter.is_some() {
        sess_conds.push(format!("s.user_email = ${param_idx}"));
        param_idx += 1;
    }
    if user_trust_filter.is_some() {
        sess_conds.push(format!("s.user_trust = ${param_idx}"));
        param_idx += 1;
    }
    if project_id_filter.is_some() {
        sess_conds.push(format!("s.project_id = ${param_idx}"));
        param_idx += 1;
    }
    let sess_where = format!("WHERE {}", sess_conds.join(" AND "));

    let count_sql = format!("SELECT COUNT(*) FROM sessions s {}", sess_where);
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    count_q = count_q.bind(&tenant_id);
    if let Some(v) = agent_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = status_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = user_id_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = user_email_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = user_trust_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = project_id_filter {
        count_q = count_q.bind(v);
    }
    let total: usize = count_q
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)? as usize;

    #[derive(sqlx::FromRow)]
    struct SessionRow {
        session_id: String,
        agent_id: String,
        jwt_jti: String,
        source_ip: String,
        started_at: String,
        ended_at: String,
        status: String,
        heartbeat_at: String,
        active_request_host: String,
        request_count: i64,
        gateway_latency_ms: i64,
        launcher_pid: i64,
        user_id: String,
        user_email: String,
        user_trust: String,
        /// COALESCEd to empty-string so historical NULL rows decode
        /// without panicking the AnyPool. Empty string is the
        /// "no scope assigned" sentinel for both fields.
        workspace_id: String,
        project_id: String,
        /// VG-38a — the customer the session's end-user belongs to, projected
        /// from the B2 unified end-user spine (`agent_users.customer_id`,
        /// migration 204) via `sessions.agent_user_id` (migration 099).
        /// COALESCEd to empty-string; empty = pre-spine / unattributed row.
        customer_id: String,
        /// SUC-UI-5 A1 — the `sdk-direct` conversation-keyed marker
        /// (`sessions.directive`, migration 032/190). COALESCEd to
        /// empty-string; empty = no directive on this session.
        directive: String,
    }

    // VG-38a — the flat sessions surface is customer-blind: it never joined the
    // B2 end-user spine. Project `agent_users.customer_id` onto each row via the
    // indexed `sessions.agent_user_id` FK (one LEFT JOIN, no N+1 — mirrors the
    // per-customer users feed's `LEFT JOIN agent_users` shape at
    // `routes/users.rs`). The WHERE clause filters on `s.*` columns; the join is
    // additive. `agent_users` is keyed by `agent_user_id` so the join is
    // index-covered on both sides. NULL `agent_user_id` (pre-U01a rows) or NULL
    // `customer_id` (pre-spine backfill) stay empty → rendered as null below.
    let list_sql = format!(
        "SELECT COALESCE(s.session_id,'') AS session_id, s.agent_id, s.jwt_jti, \
         COALESCE(s.source_ip,'') AS source_ip, s.started_at, \
         COALESCE(s.ended_at,'') AS ended_at, s.status, \
         COALESCE(s.heartbeat_at,'') AS heartbeat_at, \
         COALESCE(s.active_request_host,'') AS active_request_host, \
         COALESCE(s.request_count,0) AS request_count, \
         COALESCE(s.gateway_latency_ms,0) AS gateway_latency_ms, \
         COALESCE(s.launcher_pid,0) AS launcher_pid, \
         COALESCE(s.user_id,'') AS user_id, \
         COALESCE(s.user_email,'') AS user_email, \
         COALESCE(s.user_trust,'') AS user_trust, \
         COALESCE(s.workspace_id,'') AS workspace_id, \
         COALESCE(s.project_id,'') AS project_id, \
         COALESCE(au.customer_id,'') AS customer_id, \
         COALESCE(s.directive,'') AS directive \
         FROM sessions s \
         LEFT JOIN agent_users au ON au.agent_user_id = s.agent_user_id \
         {} ORDER BY s.started_at DESC LIMIT ${param_idx} OFFSET ${}",
        sess_where,
        param_idx + 1,
    );
    let mut list_q = sqlx::query_as::<_, SessionRow>(&list_sql);
    list_q = list_q.bind(&tenant_id);
    if let Some(v) = agent_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = status_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = user_id_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = user_email_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = user_trust_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = project_id_filter {
        list_q = list_q.bind(v);
    }
    list_q = list_q.bind(limit).bind(offset);

    let rows = list_q
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // Per-row strict-NULL scope filter. Mirrors `apply_scope_filter`:
    // when `allowed_projects = Some(set)`, drop rows whose `project_id`
    // is missing or not in the set. `None` (Owner) skips the filter
    // entirely.
    let rows: Vec<SessionRow> = if let Some(allowed) = allowed_projects.as_ref() {
        rows.into_iter()
            .filter(|r| !r.project_id.is_empty() && allowed.contains(&r.project_id))
            .collect()
    } else {
        rows
    };

    // LOG-R3 Fix A (mounted handler) — project the governed customer + end-user
    // tier from the ClickHouse audit plane onto each session. The Postgres
    // `sessions` row carries no customer/tier (those live in the audit plane),
    // so run ONE batched aggregation over the page's `session_id`s.
    // NOTE: `projects_sessions.rs` holds a twin of this projection, but that
    // router is UNMOUNTED dead code (see `lib.rs` ~1967 — `sessions::project_
    // router` wins the GET); THIS is the live handler, so the projection must
    // live here. Sessions with no governed proxy turns come back null.
    let session_ids: Vec<String> = rows
        .iter()
        .filter(|r| !r.session_id.is_empty())
        .map(|r| r.session_id.clone())
        .collect();
    // M3/G14 — when the list is scoped to a single agent, project the governed
    // customer off that agent's DECLARED customer dimension (`dim_<primary_key>`)
    // instead of the hardcoded `dim_derived_customer`. No agent filter (or no
    // declared identity model) → `None` → legacy behaviour.
    let customer_col: Option<String> = match agent_filter {
        Some(a) => match (uuid::Uuid::parse_str(a), uuid::Uuid::parse_str(&tenant_id)) {
            (Ok(agent_uuid), Ok(tenant_uuid)) => {
                crate::routes::identity_models::load_identity_model_for_agent(
                    &state,
                    tenant_uuid,
                    agent_uuid,
                )
                .await
                .ok()
                .flatten()
                .and_then(|m| m.primary_key)
                .map(|pk| crate::routes::identity_models::customer_dim_column(&pk))
            }
            _ => None,
        },
        None => None,
    };
    let governed_tiers = state
        .audit_store
        .session_governed_tiers(&tenant_id, &session_ids, customer_col.as_deref())
        .await
        .map_err(ApiError)?;

    // VG-38a — operator-declared per-customer tier map for the whole tenant,
    // loaded once (no N+1 across the page's agents). Keyed by
    // `(agent_id, scope_value)`; `scope_value` matches the B2 spine's
    // `agent_users.customer_id`. Operator tier wins over the wire-asserted /
    // audit-plane tier (same rule as the R22 resolver and the per-customer
    // users feed). Fail-soft to empty on DB error.
    let customer_tier_map =
        load_tenant_customer_tier_map(&state.workspaces_pg_pool, &tenant_id).await;

    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let source_ip = if r.source_ip.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.source_ip)
            };
            let ended_at = if r.ended_at.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.ended_at)
            };
            let heartbeat_at = if r.heartbeat_at.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.heartbeat_at)
            };
            let active_request_host = if r.active_request_host.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.active_request_host)
            };
            let user_id = if r.user_id.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.user_id)
            };
            let user_email = if r.user_email.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.user_email)
            };
            let user_trust = if r.user_trust.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.user_trust)
            };
            // Emit Null when the row had no scope assignment so the
            // frontend can render a "no project" badge instead of an
            // empty-string false-positive.
            let workspace_id = if r.workspace_id.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.workspace_id)
            };
            let project_id = if r.project_id.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.project_id)
            };
            // SUC-UI-5 A1 — the `sdk-direct` directive marker; Null when absent
            // so the frontend renders no chip.
            let directive = if r.directive.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(r.directive)
            };
            // VG-38a — customer + tier projection. Two sources, spine wins for
            // attribution:
            //   1. B2 end-user spine (`agent_users.customer_id`) — the
            //      authoritative, framework-agnostic customer for this session's
            //      end-user. When present it is the `customer`.
            //   2. Operator-declared `customer_tier_map` keyed by
            //      `(agent_id, customer_id)` — the authoritative tier; it WINS
            //      over the wire/audit-plane tier (same rule as R22).
            // The LOG-R3 audit-plane result (`governed_tiers`) remains the
            // fallback for pre-spine rows (no `agent_user_id` / null
            // `customer_id`) — those come back exactly as before, and rows with
            // neither source stay null (unattributed; the frontend renders it).
            let governed = governed_tiers.get(&r.session_id);
            let operator_tier = if r.customer_id.is_empty() {
                None
            } else {
                customer_tier_map.get(&(r.agent_id.clone(), r.customer_id.clone()))
            };
            let (customer, tier) = resolve_session_customer_tier(
                Some(r.customer_id.as_str()),
                operator_tier.map(String::as_str),
                governed.map(|g| g.customer.as_str()),
                governed.map(|g| g.tier.as_str()),
            );
            serde_json::json!({
                "session_id": r.session_id,
                "agent_id": r.agent_id,
                "jwt_jti": r.jwt_jti,
                "source_ip": source_ip,
                "started_at": r.started_at,
                "ended_at": ended_at,
                "status": r.status,
                "heartbeat_at": heartbeat_at,
                "active_request_host": active_request_host,
                "request_count": r.request_count,
                "gateway_latency_ms": r.gateway_latency_ms,
                "launcher_pid": r.launcher_pid,
                "user_id": user_id,
                "user_email": user_email,
                "user_trust": user_trust,
                "workspace_id": workspace_id,
                "project_id": project_id,
                "customer": customer,
                "tier": tier,
                "directive": directive,
            })
        })
        .collect();

    // Advisory when `?project_id=` resolves to an endpoint-mode project.
    // Tenant-wide `/sessions` still returns the SDK-plane rows it would
    // have returned; the frontend renders a "Showing wrong plane" banner
    // from the advisory.
    let advisory = crate::routes::projects_audit::build_project_kind_advisory(
        &state.pool,
        project_id_filter,
        &op.tenant_id,
        agentum_core::models::project::ProjectKind::Agent,
        "use /workspaces/{ws}/projects/{p}/sessions",
    )
    .await;

    let mut body = serde_json::json!({
        "sessions": items,
        "total": total,
        "offset": offset,
        "limit": limit,
    });
    if let Some(adv) = advisory {
        if let Some(map) = body.as_object_mut() {
            map.insert("advisory".to_string(), adv);
        }
    }

    Ok(Json(body))
}

// ─── Project-scoped operator routes ──────────────────────────────────────
//
// Operator-facing session routes now live under
// `/workspaces/{workspace_id}/projects/{project_id}/sessions/...`. The
// `route_layer(require_action(...))` gating is wired inside
// `project_router()` below.
//
// The SDK-callable ABI (`/sessions/:id/{heartbeat,cost,end}`) stays flat
// — see `flat_sdk_router()`. `/end` is confirmed in use by
// `sdk/typescript/src/client.ts:845`; `/heartbeat` + `/cost` are
// shield-callable (`crates/agentum-shield/src/heartbeat.rs:57`,
// `crates/agentum-shield/src/main.rs:875`).

/// Resolve a `session_id` URL capture against the URL `(workspace_id,
/// project_id)`. Returns 404 (typed as `ResourceNotFound`) if the row is
/// missing, unscoped (historical), or owned by a different
/// `(workspace_id, project_id)` pair.
async fn require_session_in_scope(
    state: &Arc<AppState>,
    session_id: uuid::Uuid,
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let scope = state
        .session_resolver
        .resolve(&session_id.to_string())
        .await
        .map_err(AgentumError::Database)?;
    let Some(scope) = scope else {
        return Err(ApiError(AgentumError::ResourceNotFound {
            resource_kind: "session",
            id: session_id.to_string(),
        }));
    };
    if scope.workspace_id != workspace_id || scope.project_id != project_id {
        return Err(ApiError(AgentumError::ResourceNotFound {
            resource_kind: "session",
            id: session_id.to_string(),
        }));
    }
    Ok(())
}

/// `GET /workspaces/:workspace_id/projects/:project_id/sessions` — project
/// scoped wrapper around [`list_sessions`]. The URL `project_id` is folded
/// into the existing `ListSessionsQuery.project_id` filter so the response
/// cannot leak rows from another project. The
/// `require_action(Action::ProjectSessionsRead)` route-layer (wired in
/// [`project_router`]) has already authorised the operator.
pub async fn project_list_sessions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(uuid::Uuid, uuid::Uuid)>,
    Query(mut q): Query<ListSessionsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    q.project_id = Some(project_id.to_string());
    list_sessions(State(state), Extension(op), Query(q)).await
}

/// `POST /workspaces/:workspace_id/projects/:project_id/sessions` —
/// project-scoped session-start wrapper. URL scope is enforced by
/// `require_action(Action::ProjectAgentConfigure)` (which also pins the URL
/// project to the caller's tenant); the body's `agent_id` must then be bound
/// to that same project ([`require_agent_in_project`]) before
/// [`start_session`] mints a JWT for it. A grant on one project therefore
/// never yields a session for an agent outside it.
pub async fn project_start_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(uuid::Uuid, uuid::Uuid)>,
    conn_info: Option<axum::extract::connect_info::ConnectInfo<std::net::SocketAddr>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<StartSessionBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_agent_in_project(&state, &op, &body.agent_id, workspace_id, project_id).await?;
    start_session(State(state), Extension(op), conn_info, headers, Json(body)).await
}

/// Require the caller-supplied `agent_id` to be bound to the URL
/// `(workspace_id, project_id)` in the caller's tenant. Unknown, unbound,
/// other-project and other-tenant agents all answer 404 `AgentNotFound`
/// (the same response as a nonexistent agent), so the route cannot be used
/// to probe which agent ids exist elsewhere.
async fn require_agent_in_project(
    state: &AppState,
    op: &OperatorIdentity,
    agent_id: &str,
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let scope = state
        .agent_resolver
        .resolve(agent_id)
        .await
        .map_err(AgentumError::Database)?;
    if agent_scope_in_project(scope.as_ref(), &op.tenant_id, workspace_id, project_id) {
        Ok(())
    } else {
        Err(ApiError(AgentumError::AgentNotFound(agent_id.to_string())))
    }
}

/// Pure decision behind [`require_agent_in_project`]: `true` only when the
/// agent resolved to a project scope that is exactly the URL
/// `(workspace_id, project_id)` inside `tenant_id`.
fn agent_scope_in_project(
    scope: Option<&agentum_core::models::project::ProjectScope>,
    tenant_id: &str,
    workspace_id: uuid::Uuid,
    project_id: uuid::Uuid,
) -> bool {
    matches!(
        scope,
        Some(s) if s.tenant_id == tenant_id
            && s.workspace_id == workspace_id
            && s.project_id == project_id
    )
}

/// `GET /workspaces/:workspace_id/projects/:project_id/sessions/:id` —
/// project-scoped get-session wrapper. Validates the URL `(workspace_id,
/// project_id)` against the stored session scope; on mismatch returns 404.
pub async fn project_get_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, session_id)): Path<(uuid::Uuid, uuid::Uuid, uuid::Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_session_in_scope(&state, session_id, workspace_id, project_id).await?;
    get_session(State(state), Extension(op), Path(session_id)).await
}

/// `DELETE /workspaces/:workspace_id/projects/:project_id/sessions/:id` —
/// project-scoped end-session wrapper. The flat SDK ABI
/// (`POST /sessions/:id/end`) keeps its own registration in
/// [`flat_sdk_router`] and is unaffected.
pub async fn project_end_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, session_id)): Path<(uuid::Uuid, uuid::Uuid, uuid::Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_session_in_scope(&state, session_id, workspace_id, project_id).await?;
    // Project-scoped route already parsed `session_id` via `Path<uuid::Uuid>`
    // (strict — a non-UUID here is a real caller error). Call the inner
    // directly so we don't re-stringify/re-parse a known-good UUID.
    let resp = end_session_inner(state.clone(), op, session_id).await;
    state.session_resolver.invalidate(&session_id.to_string());
    resp
}

/// `GET /workspaces/:workspace_id/projects/:project_id/sessions/:id/replay`
/// — project-scoped replay wrapper. Validates the URL scope, then
/// delegates to [`replay_session`].
pub async fn project_replay_session(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, session_id)): Path<(uuid::Uuid, uuid::Uuid, uuid::Uuid)>,
    Query(q): Query<ReplayQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_session_in_scope(&state, session_id, workspace_id, project_id).await?;
    replay_session(State(state), Extension(op), Path(session_id), Query(q)).await
}

/// Operator-facing project-scoped router. Routes are declared with their
/// full `/workspaces/:workspace_id/projects/:project_id/...` paths so the
/// router can be merged at the top level of `api_routes()` (mirroring the
/// pattern used by `routes::projects::router`). Each route's
/// `route_layer(require_action(...))` is attached inline per the action
/// mapping:
///
/// | Method | Path                            | Action                    |
/// |--------|---------------------------------|---------------------------|
/// | GET    | `/sessions`                     | `ProjectSessionsRead`     |
/// | POST   | `/sessions`                     | `ProjectAgentConfigure`   |
/// | GET    | `/sessions/:id`                 | `ProjectSessionsRead`     |
/// | DELETE | `/sessions/:id`                 | `ProjectAgentConfigure`   |
/// | GET    | `/sessions/:id/replay`          | `ProjectSessionsRead`     |
pub fn project_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::{delete, get, post};

    axum::Router::new()
        // GET /workspaces/:ws/projects/:p/sessions
        .route(
            "/workspaces/:workspace_id/projects/:project_id/sessions",
            get(project_list_sessions).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectSessionsRead),
            )),
        )
        // POST /workspaces/:ws/projects/:p/sessions
        .route(
            "/workspaces/:workspace_id/projects/:project_id/sessions",
            post(project_start_session).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAgentConfigure),
            )),
        )
        // GET /workspaces/:ws/projects/:p/sessions/:id
        .route(
            "/workspaces/:workspace_id/projects/:project_id/sessions/:id",
            get(project_get_session).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectSessionsRead),
            )),
        )
        // DELETE /workspaces/:ws/projects/:p/sessions/:id
        .route(
            "/workspaces/:workspace_id/projects/:project_id/sessions/:id",
            delete(project_end_session).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAgentConfigure),
            )),
        )
        // GET /workspaces/:ws/projects/:p/sessions/:id/replay
        .route(
            "/workspaces/:workspace_id/projects/:project_id/sessions/:id/replay",
            get(project_replay_session).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectSessionsRead),
            )),
        )
}

/// SDK / shield ABI — **permanent flat**. These three paths stay outside
/// the workspace/project scope tree forever; they are called by the TS
/// SDK (`sdk/typescript/src/client.ts:845` — `POST sessions/:id/end`) and
/// the endpoint shield (`crates/agentum-shield/src/heartbeat.rs:57`,
/// `crates/agentum-shield/src/main.rs:875` for `cost`).
///
/// `heartbeat` and `session_cost` continue to live in
/// `crates/agentum-api/src/routes/launcher.rs`; the route registration
/// moved here (the router registration lives in
/// `sessions.rs::flat_sdk_router()` regardless of which file holds the
/// handler functions).
///
/// **Method note**: `cost` is `GET` in the existing codebase (see
/// `launcher.rs` previously, `agentum-shield/src/main.rs:875` which uses
/// `.get(...)`); the SDK + shield ABI is GET, and we must preserve the
/// actual ABI.
pub fn flat_sdk_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/sessions/:session_id/heartbeat",
            post(crate::routes::launcher::heartbeat),
        )
        .route(
            "/sessions/:session_id/cost",
            get(crate::routes::launcher::session_cost),
        )
        .route("/sessions/:id/end", post(end_session))
}

// ─── Identity-resolution unit tests (pure logic, no DB) ──────────────────
#[cfg(test)]
mod u01a_tests {
    use super::*;
    use agentum_identity::{SessionUser, UserTrust};
    use std::collections::BTreeMap;

    fn make_session_user(id: &str, email: &str, attrs: &[(&str, &str)]) -> SessionUser {
        let mut attributes = BTreeMap::new();
        for (k, v) in attrs {
            attributes.insert((*k).to_string(), (*v).to_string());
        }
        SessionUser {
            id: id.to_string(),
            email: email.to_string(),
            trust: UserTrust::Trusted,
            attributes,
        }
    }

    #[test]
    fn canonical_resolves_user_id_by_default() {
        let su = make_session_user("alice", "alice@corp.com", &[]);
        let cfg = IdentityConfig::default();
        assert_eq!(resolve_canonical_user_id(&su, &cfg, None), "alice");
    }

    #[test]
    fn canonical_resolves_email_when_configured() {
        let su = make_session_user("alice", "alice@corp.com", &[]);
        let cfg = IdentityConfig {
            field: IdentityField::Email,
            custom_key: None,
        };
        assert_eq!(resolve_canonical_user_id(&su, &cfg, None), "alice@corp.com");
    }

    #[test]
    fn canonical_falls_back_to_id_when_email_empty() {
        let su = make_session_user("alice", "", &[]);
        let cfg = IdentityConfig {
            field: IdentityField::Email,
            custom_key: None,
        };
        assert_eq!(resolve_canonical_user_id(&su, &cfg, None), "alice");
    }

    #[test]
    fn canonical_resolves_custom_attribute() {
        let su = make_session_user("alice", "alice@corp.com", &[("employee_id", "E-42")]);
        let cfg = IdentityConfig {
            field: IdentityField::Custom,
            custom_key: Some("employee_id".into()),
        };
        assert_eq!(resolve_canonical_user_id(&su, &cfg, None), "E-42");
    }

    #[test]
    fn canonical_falls_back_to_id_on_missing_custom_attr() {
        let su = make_session_user("alice", "alice@corp.com", &[]);
        let cfg = IdentityConfig {
            field: IdentityField::Custom,
            custom_key: Some("missing_key".into()),
        };
        // No panic, no error — falls back to user.id and surfaces a warn log.
        assert_eq!(resolve_canonical_user_id(&su, &cfg, None), "alice");
    }

    #[test]
    fn canonical_identity_key_dim_wins_over_config() {
        // US-3a: schema identity_key dim takes precedence over identity_config.
        let su = make_session_user("opaque-123", "Alice@Corp.com", &[]);
        let cfg = IdentityConfig::default(); // field = UserId
        assert_eq!(
            resolve_canonical_user_id(&su, &cfg, Some("email")),
            "alice@corp.com",
            "identity_key=email must win + normalize"
        );
    }

    #[test]
    fn canonical_identity_key_dim_from_attributes_normalized() {
        // US-3a: identity_key resolved from attributes, email-normalized.
        let su = make_session_user("opaque", "", &[("corp_email", "  Bob@X.COM  ")]);
        let cfg = IdentityConfig::default();
        assert_eq!(
            resolve_canonical_user_id(&su, &cfg, Some("corp_email")),
            "bob@x.com"
        );
    }

    #[test]
    fn canonical_identity_key_missing_falls_back_to_config() {
        // US-3a: identity_key declared but absent on the user → identity_config.
        let su = make_session_user("alice", "alice@corp.com", &[]);
        let cfg = IdentityConfig {
            field: IdentityField::Email,
            custom_key: None,
        };
        assert_eq!(
            resolve_canonical_user_id(&su, &cfg, Some("unknown_dim")),
            "alice@corp.com"
        );
    }

    #[test]
    fn agent_user_uuid_is_deterministic() {
        let a = agent_user_uuid("tenant", "agent", "alice");
        let b = agent_user_uuid("tenant", "agent", "alice");
        assert_eq!(a, b);
        // Different tenant → different uuid.
        let c = agent_user_uuid("tenant2", "agent", "alice");
        assert_ne!(a, c);
    }

    #[test]
    fn anonymous_client_id_validation() {
        assert!(validate_anonymous_client_id("abc-123").is_ok());
        assert!(validate_anonymous_client_id("AnonABC").is_ok());
        // Empty rejected.
        assert!(validate_anonymous_client_id("").is_err());
        // 65 chars rejected.
        assert!(validate_anonymous_client_id(&"a".repeat(65)).is_err());
        // 64 chars accepted.
        assert!(validate_anonymous_client_id(&"a".repeat(64)).is_ok());
        // Non-ASCII rejected.
        assert!(validate_anonymous_client_id("café").is_err());
        // Underscore rejected (spec is hyphen-only).
        assert!(validate_anonymous_client_id("a_b").is_err());
        // Spaces rejected.
        assert!(validate_anonymous_client_id("a b").is_err());
    }
}

// ─── VG-38a customer/tier projection tests ───────────────────────────────
#[cfg(test)]
mod vg38a_projection_tests {
    use super::resolve_session_customer_tier;
    use serde_json::{json, Value};

    #[test]
    fn spine_customer_with_operator_tier_wins() {
        // A session whose agent_user has `customer_id` set returns the spine
        // customer + the operator-declared tier — even when the audit plane
        // carries a different (wire-asserted) tier. Operator wins.
        let (customer, tier) = resolve_session_customer_tier(
            Some("acme.com"),
            Some("enterprise"),
            Some("acme.com"),
            Some("free"), // wire/audit tier — must lose
        );
        assert_eq!(customer, json!("acme.com"));
        assert_eq!(tier, json!("enterprise"));
    }

    #[test]
    fn spine_customer_no_operator_tier_falls_back_to_audit_tier() {
        // Spine attributes the customer, but no operator declaration for it:
        // the audit-plane tier is the fallback.
        let (customer, tier) = resolve_session_customer_tier(
            Some("globex.com"),
            None,
            Some("globex.com"),
            Some("pro"),
        );
        assert_eq!(customer, json!("globex.com"));
        assert_eq!(tier, json!("pro"));
    }

    #[test]
    fn spine_customer_no_tier_anywhere_is_null_tier() {
        let (customer, tier) = resolve_session_customer_tier(Some("initech"), None, None, None);
        assert_eq!(customer, json!("initech"));
        assert_eq!(tier, Value::Null);
    }

    #[test]
    fn pre_spine_row_falls_back_to_audit_customer_and_tier() {
        // No spine `customer_id` (pre-B2 backfill), but a governed proxy turn
        // resolved a customer/tier on the audit plane — unchanged LOG-R3
        // behaviour.
        let (customer, tier) =
            resolve_session_customer_tier(None, None, Some("audit-cust"), Some("scale"));
        assert_eq!(customer, json!("audit-cust"));
        assert_eq!(tier, json!("scale"));
    }

    #[test]
    fn pre_spine_row_with_no_attribution_stays_null() {
        // Neither the spine nor the audit plane attributes this row: nulls
        // stay null (unattributed — the frontend renders it), never invented.
        let (customer, tier) = resolve_session_customer_tier(None, None, None, None);
        assert_eq!(customer, Value::Null);
        assert_eq!(tier, Value::Null);
    }

    #[test]
    fn empty_strings_are_treated_as_absent() {
        // COALESCE-to-empty-string sentinels must not leak through as a
        // spurious customer/tier value.
        let (customer, tier) =
            resolve_session_customer_tier(Some(""), Some(""), Some(""), Some(""));
        assert_eq!(customer, Value::Null);
        assert_eq!(tier, Value::Null);
    }
}

// ─── Hijack heuristic tests ──────────────────────────────────────────────
#[cfg(test)]
mod hijack_tests {
    use super::*;
    use agentum_audit::{AuditEmitter, DbAuditStore, FlightRecorder};
    use agentum_core::models::audit::AuditEventType;
    use chrono::{Duration, Utc};
    use std::sync::Arc;
    use tokio::time::timeout as tokio_timeout;

    /// Build an isolated Postgres schema, install the columns the heuristic
    /// reads from, and return a (pool, recorder) pair plus a broadcast
    /// subscriber the test uses to assert on emitted audit events. Each
    /// test gets its own schema so concurrent runs cannot collide.
    async fn fixture() -> (
        sqlx::AnyPool,
        Arc<AuditEmitter>,
        tokio::sync::broadcast::Receiver<agentum_core::models::audit::AuditEvent>,
    ) {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to test db");
        let schema = format!("hijack_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");

        // Minimal schema — only the columns the heuristic reads. We do
        // NOT need the full migration set; agents/policies/etc. are
        // irrelevant to this unit.
        sqlx::query(
            "CREATE TABLE sessions (\
                session_id  TEXT PRIMARY KEY,\
                tenant_id   TEXT NOT NULL,\
                agent_id    TEXT NOT NULL,\
                jwt_jti     TEXT NOT NULL,\
                source_ip   TEXT,\
                started_at  TEXT NOT NULL,\
                status      TEXT NOT NULL DEFAULT 'active',\
                user_id     TEXT,\
                user_email  TEXT,\
                user_trust  TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create sessions table");
        // The audit_events table is required by `DbAuditStore::write_batch`;
        // a minimal shape satisfies the bind list. The store is never read
        // in these tests — we observe events via the broadcast subscriber.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS audit_events (\
                event_id    TEXT PRIMARY KEY,\
                event_type  TEXT,\
                ts          TEXT,\
                tenant_id   TEXT,\
                agent_id    TEXT,\
                session_id  TEXT,\
                actor       TEXT,\
                tool        TEXT,\
                resource    TEXT,\
                outcome     TEXT,\
                rule_id     TEXT,\
                risk_score  REAL,\
                detail      TEXT,\
                user_id     TEXT,\
                user_email  TEXT,\
                user_trust  TEXT,\
                resource_id TEXT,\
                trace_id    TEXT,\
                sequence_no BIGINT,\
                log_timestamp TEXT,\
                severity    TEXT,\
                classification TEXT,\
                source_ip   TEXT,\
                request_id  TEXT,\
                http_context TEXT,\
                before_value   TEXT,\
                after_value    TEXT,\
                changed_fields TEXT,\
                operator_email TEXT,\
                operator_role  TEXT,\
                tags           TEXT,\
                policy_hash     TEXT NOT NULL DEFAULT '',\
                advice          TEXT NOT NULL DEFAULT '',\
                decision_source TEXT NOT NULL DEFAULT '',\
                anchor_seq  BIGINT,\
                aad         TEXT,\
                signature   TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create audit_events table");

        let store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(store));
        // Subscribe on the recorder before wrapping it in the facade so the
        // test still observes emitted events via the broadcast channel.
        let rx = recorder.subscribe();
        let emitter = Arc::new(AuditEmitter::new(recorder));
        (pool, emitter, rx)
    }

    /// Insert a row in the test sessions table at the supplied timestamp.
    async fn insert_session(
        pool: &sqlx::AnyPool,
        agent_id: &str,
        session_id: &str,
        source_ip: &str,
        user_id: Option<&str>,
        started_at: chrono::DateTime<Utc>,
    ) {
        sqlx::query(
            "INSERT INTO sessions \
             (session_id, tenant_id, agent_id, jwt_jti, source_ip, started_at, \
              status, user_id) \
             VALUES ($1, 'tenant-x', $2, $3, $4, $5, 'active', NULLIF($6, ''))",
        )
        .bind(session_id)
        .bind(agent_id)
        .bind(format!("jti-{session_id}"))
        .bind(source_ip)
        .bind(started_at.to_rfc3339())
        .bind(user_id.unwrap_or(""))
        .execute(pool)
        .await
        .expect("insert session");
    }

    /// Drain the broadcast channel for up to `secs` seconds. Returns every
    /// event that arrived. The heuristic emits at most one event per call,
    /// but we drain so a stray broadcast doesn't poison the next test.
    async fn drain_events(
        rx: &mut tokio::sync::broadcast::Receiver<agentum_core::models::audit::AuditEvent>,
        secs: u64,
    ) -> Vec<agentum_core::models::audit::AuditEvent> {
        let mut out = Vec::new();
        while let Ok(Ok(ev)) =
            tokio_timeout(std::time::Duration::from_millis(secs * 1000 / 4), rx.recv()).await
        {
            out.push(ev);
        }
        out
    }

    #[tokio::test]
    async fn shared_agent_distinct_users_no_alert() {
        // Three legitimate end-users on a LibreChat-style shared agent,
        // each from their own IP. Pre-fix: 3 critical hijacks. Post-fix: 0.
        let (pool, recorder, mut rx) = fixture().await;
        let agent_id = "agent-shared";
        // Two prior sessions — different users, different IPs.
        insert_session(
            &pool,
            agent_id,
            "sess-prev-1",
            "10.0.0.1",
            Some("user-a"),
            Utc::now() - Duration::seconds(60),
        )
        .await;
        insert_session(
            &pool,
            agent_id,
            "sess-prev-2",
            "10.0.0.2",
            Some("user-b"),
            Utc::now() - Duration::seconds(40),
        )
        .await;

        evaluate_hijack_heuristic(
            pool.clone(),
            recorder.clone(),
            HijackContext {
                agent_id: agent_id.into(),
                tenant_id: "tenant-x".into(),
                session_id: "sess-new".into(),
                current_ip: "10.0.0.3".into(),
                actor: "u:user-c".into(),
                shared_user_model: true,
                current_user_id: Some("user-c".into()),
                current_user_trust: Some("trusted".into()),
                rotated_from_ip: None,
            },
        )
        .await;
        let events = drain_events(&mut rx, 1).await;
        assert!(
            events.is_empty(),
            "shared agent + new user from new IP must not alert; got {events:?}"
        );
    }

    #[tokio::test]
    async fn shared_agent_same_user_new_ip_critical() {
        // Same human reusing the agent from a brand-new IP within the
        // hijack window — exactly the credential-theft signal we want
        // to keep firing as Critical.
        let (pool, recorder, mut rx) = fixture().await;
        let agent_id = "agent-shared";
        insert_session(
            &pool,
            agent_id,
            "sess-prev",
            "10.0.0.1",
            Some("user-a"),
            Utc::now() - Duration::seconds(120),
        )
        .await;

        evaluate_hijack_heuristic(
            pool.clone(),
            recorder.clone(),
            HijackContext {
                agent_id: agent_id.into(),
                tenant_id: "tenant-x".into(),
                session_id: "sess-new".into(),
                current_ip: "10.0.0.99".into(),
                actor: "u:user-a".into(),
                shared_user_model: true,
                current_user_id: Some("user-a".into()),
                current_user_trust: Some("verified".into()),
                rotated_from_ip: None,
            },
        )
        .await;
        let events = drain_events(&mut rx, 1).await;
        assert_eq!(
            events.len(),
            1,
            "expected exactly one event, got {events:?}"
        );
        assert_eq!(events[0].event_type, AuditEventType::SessionHijackDetected);
        // verified user → top of risk score band
        assert!(events[0].risk_score >= 0.9);
    }

    #[tokio::test]
    async fn shared_agent_anonymous_emits_suspect() {
        // No user binding on a shared-user-model agent is unusual —
        // legitimate shared agents always have an end-user attached.
        // We surface a Warning so operators can investigate.
        let (pool, recorder, mut rx) = fixture().await;
        evaluate_hijack_heuristic(
            pool.clone(),
            recorder.clone(),
            HijackContext {
                agent_id: "agent-shared".into(),
                tenant_id: "tenant-x".into(),
                session_id: "sess-new".into(),
                current_ip: "10.0.0.5".into(),
                actor: "service:cron".into(),
                shared_user_model: true,
                current_user_id: None,
                current_user_trust: Some("service".into()),
                rotated_from_ip: None,
            },
        )
        .await;
        let events = drain_events(&mut rx, 1).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, AuditEventType::SessionHijackSuspect);
    }

    #[tokio::test]
    async fn single_user_agent_new_ip_critical() {
        // Default rule unchanged for non-shared agents.
        let (pool, recorder, mut rx) = fixture().await;
        let agent_id = "agent-single";
        insert_session(
            &pool,
            agent_id,
            "sess-prev",
            "10.0.0.1",
            None,
            Utc::now() - Duration::seconds(120),
        )
        .await;
        evaluate_hijack_heuristic(
            pool.clone(),
            recorder.clone(),
            HijackContext {
                agent_id: agent_id.into(),
                tenant_id: "tenant-x".into(),
                session_id: "sess-new".into(),
                current_ip: "10.0.0.99".into(),
                actor: "agent:single".into(),
                shared_user_model: false,
                current_user_id: None,
                current_user_trust: None,
                rotated_from_ip: None,
            },
        )
        .await;
        let events = drain_events(&mut rx, 1).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, AuditEventType::SessionHijackDetected);
    }

    #[tokio::test]
    async fn single_user_agent_recent_rotation_emits_suspect() {
        // Prior session younger than HIJACK_RECENT_ROTATION_SECS — the
        // race between SDK pool eviction and re-mint, or a normal
        // network rotation. Downgrade to Suspect.
        let (pool, recorder, mut rx) = fixture().await;
        let agent_id = "agent-single";
        insert_session(
            &pool,
            agent_id,
            "sess-prev",
            "10.0.0.1",
            None,
            Utc::now() - Duration::seconds(5),
        )
        .await;
        evaluate_hijack_heuristic(
            pool.clone(),
            recorder.clone(),
            HijackContext {
                agent_id: agent_id.into(),
                tenant_id: "tenant-x".into(),
                session_id: "sess-new".into(),
                current_ip: "10.0.0.99".into(),
                actor: "agent:single".into(),
                shared_user_model: false,
                current_user_id: None,
                current_user_trust: None,
                rotated_from_ip: None,
            },
        )
        .await;
        let events = drain_events(&mut rx, 1).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, AuditEventType::SessionHijackSuspect);
    }

    #[tokio::test]
    async fn rotation_hint_short_circuits_to_detected() {
        // Simulates the production flow: `find_or_start` rotated the
        // existing alice row from 10.0.0.1 → 10.0.0.99 atomically. The
        // SQL prior-session lookup would NOT find anything (the row was
        // updated in place). Only the rotation-hint path can surface
        // the IP change. Expect Critical because the hint includes a
        // synthetic prior whose age is older than the recent-rotation
        // window — i.e. a real cross-IP reuse, not a fresh rotation.
        let (pool, recorder, mut rx) = fixture().await;
        evaluate_hijack_heuristic(
            pool.clone(),
            recorder.clone(),
            HijackContext {
                agent_id: "agent-shared".into(),
                tenant_id: "tenant-x".into(),
                session_id: "sess-existing".into(),
                current_ip: "10.0.0.99".into(),
                actor: "u:alice".into(),
                shared_user_model: true,
                current_user_id: Some("alice".into()),
                current_user_trust: Some("verified".into()),
                rotated_from_ip: Some("10.0.0.1".into()),
            },
        )
        .await;
        let events = drain_events(&mut rx, 1).await;
        assert_eq!(events.len(), 1, "rotation hint must emit exactly one event");
        assert_eq!(events[0].event_type, AuditEventType::SessionHijackDetected);
        // Detail must record both IPs for the alerts page.
        let prev_ip = events[0].detail.get("previous_ip").and_then(|v| v.as_str());
        assert_eq!(prev_ip, Some("10.0.0.1"));
    }

    #[tokio::test]
    async fn rotation_hint_same_ip_no_alert() {
        // The route handler only sets `rotated_from_ip` when the old IP
        // differed from current_ip, but defensive guard at the helper
        // boundary: same-IP hint MUST NOT emit anything.
        let (pool, recorder, mut rx) = fixture().await;
        evaluate_hijack_heuristic(
            pool.clone(),
            recorder.clone(),
            HijackContext {
                agent_id: "agent-shared".into(),
                tenant_id: "tenant-x".into(),
                session_id: "sess-existing".into(),
                current_ip: "10.0.0.1".into(),
                actor: "u:alice".into(),
                shared_user_model: true,
                current_user_id: Some("alice".into()),
                current_user_trust: Some("verified".into()),
                rotated_from_ip: Some("10.0.0.1".into()),
            },
        )
        .await;
        let events = drain_events(&mut rx, 1).await;
        assert!(events.is_empty(), "same-IP rotation hint must not alert");
    }
}

// ─── SUC-UI-5 A1/A2 — directive + rich get_session projection tests ──────────
//
// DB-backed: exercises the exact SQL projections the `list_sessions` (A1) and
// `get_session` (A2) handlers run, against a live Postgres (`TEST_DATABASE_URL`,
// default local docker creds). Each test gets an isolated schema. The handlers
// themselves need a full `AppState`; the load-bearing change is the SELECT
// shape (new `directive` column + the `LEFT JOIN agent_users` fatten), so we
// assert the projection decodes through `sqlx::AnyPool` with the new fields.
#[cfg(test)]
mod suc_ui_5_projection_tests {
    #[derive(sqlx::FromRow)]
    struct ListRow {
        session_id: String,
        directive: String,
        customer_id: String,
    }

    #[derive(sqlx::FromRow)]
    struct DetailRow {
        session_id: String,
        agent_id: String,
        jwt_jti: String,
        request_count: i64,
        gateway_latency_ms: i64,
        customer_id: String,
        directive: String,
        agent_user_id: String,
    }

    async fn schema() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to test db");
        let sch = format!("suc_ui5_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{sch}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{sch}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        // Minimal shapes for the join: `agent_users` supplies `customer_id`,
        // `sessions` carries `directive` + `agent_user_id`.
        sqlx::query(
            "CREATE TABLE agent_users (\
                agent_user_id TEXT PRIMARY KEY,\
                customer_id   TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create agent_users");
        sqlx::query(
            "CREATE TABLE sessions (\
                session_id         TEXT PRIMARY KEY,\
                tenant_id          TEXT NOT NULL,\
                agent_id           TEXT NOT NULL,\
                jwt_jti            TEXT NOT NULL,\
                source_ip          TEXT,\
                started_at         TEXT NOT NULL,\
                ended_at           TEXT,\
                status             TEXT NOT NULL DEFAULT 'active',\
                heartbeat_at       TEXT,\
                active_request_host TEXT,\
                request_count      INTEGER,\
                gateway_latency_ms INTEGER,\
                launcher_pid       INTEGER,\
                user_id            TEXT,\
                user_email         TEXT,\
                user_trust         TEXT,\
                workspace_id       TEXT,\
                project_id         TEXT,\
                agent_user_id      TEXT,\
                directive          TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create sessions");
        pool
    }

    /// A1 — the `list_sessions` SELECT surfaces `directive` (COALESCEd) and the
    /// joined `customer_id`. A row with a directive returns it; a NULL directive
    /// COALESCEs to empty-string (rendered as null by the handler).
    #[tokio::test]
    async fn list_sessions_projection_carries_directive() {
        let pool = schema().await;
        sqlx::query(
            "INSERT INTO agent_users (agent_user_id, customer_id) VALUES ('au-1','cust-42')",
        )
        .execute(&pool)
        .await
        .expect("insert agent_user");
        sqlx::query(
            "INSERT INTO sessions \
             (session_id, tenant_id, agent_id, jwt_jti, started_at, agent_user_id, directive) \
             VALUES ('s-with','t','a','j','2026-01-01T00:00:00Z','au-1','sdk-direct')",
        )
        .execute(&pool)
        .await
        .expect("insert directive session");
        sqlx::query(
            "INSERT INTO sessions \
             (session_id, tenant_id, agent_id, jwt_jti, started_at) \
             VALUES ('s-null','t','a','j','2026-01-01T00:00:01Z')",
        )
        .execute(&pool)
        .await
        .expect("insert null-directive session");

        // Mirror of the A1 SELECT (directive + joined customer_id).
        let rows: Vec<ListRow> = sqlx::query_as(
            "SELECT COALESCE(s.session_id,'') AS session_id, \
                    COALESCE(s.directive,'') AS directive, \
                    COALESCE(au.customer_id,'') AS customer_id \
             FROM sessions s \
             LEFT JOIN agent_users au ON au.agent_user_id = s.agent_user_id \
             WHERE s.tenant_id = $1 ORDER BY s.started_at ASC",
        )
        .bind("t")
        .fetch_all(&pool)
        .await
        .expect("list projection");

        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].session_id, "s-with");
        assert_eq!(rows[0].directive, "sdk-direct");
        assert_eq!(rows[0].customer_id, "cust-42");
        // NULL directive + unjoined agent_user → empty-string sentinels.
        assert_eq!(rows[1].session_id, "s-null");
        assert_eq!(rows[1].directive, "");
        assert_eq!(rows[1].customer_id, "");
    }

    /// A2 — the fattened `get_session` SELECT returns the rich single-session
    /// shape (request_count, gateway_latency_ms, joined customer_id, directive,
    /// agent_user_id) filtered by session_id + tenant. AnyPool-safe (COALESCE,
    /// no array binds).
    #[tokio::test]
    async fn get_session_projection_returns_rich_shape() {
        let pool = schema().await;
        sqlx::query(
            "INSERT INTO agent_users (agent_user_id, customer_id) VALUES ('au-9','cust-9')",
        )
        .execute(&pool)
        .await
        .expect("insert agent_user");
        sqlx::query(
            "INSERT INTO sessions \
             (session_id, tenant_id, agent_id, jwt_jti, started_at, request_count, \
              gateway_latency_ms, agent_user_id, directive) \
             VALUES ('s-detail','t','agent-x','jti-x','2026-01-01T00:00:00Z',7,123,'au-9','sdk-direct')",
        )
        .execute(&pool)
        .await
        .expect("insert detail session");

        // Mirror of the A2 SELECT filtered by session_id + tenant.
        let row: Option<DetailRow> = sqlx::query_as(
            "SELECT COALESCE(s.session_id,'') AS session_id, s.agent_id, s.jwt_jti, \
                    COALESCE(s.request_count,0) AS request_count, \
                    COALESCE(s.gateway_latency_ms,0) AS gateway_latency_ms, \
                    COALESCE(au.customer_id,'') AS customer_id, \
                    COALESCE(s.directive,'') AS directive, \
                    COALESCE(s.agent_user_id::text,'') AS agent_user_id \
             FROM sessions s \
             LEFT JOIN agent_users au ON au.agent_user_id = s.agent_user_id \
             WHERE s.session_id = $1 AND s.tenant_id = $2 LIMIT 1",
        )
        .bind("s-detail")
        .bind("t")
        .fetch_optional(&pool)
        .await
        .expect("detail projection");

        let row = row.expect("session found");
        assert_eq!(row.session_id, "s-detail");
        assert_eq!(row.agent_id, "agent-x");
        assert_eq!(row.jwt_jti, "jti-x");
        assert_eq!(row.request_count, 7);
        assert_eq!(row.gateway_latency_ms, 123);
        assert_eq!(row.customer_id, "cust-9");
        assert_eq!(row.directive, "sdk-direct");
        assert_eq!(row.agent_user_id, "au-9");

        // 404 case: a session id that does not exist returns None.
        let missing: Option<DetailRow> = sqlx::query_as(
            "SELECT COALESCE(s.session_id,'') AS session_id, s.agent_id, s.jwt_jti, \
                    COALESCE(s.request_count,0) AS request_count, \
                    COALESCE(s.gateway_latency_ms,0) AS gateway_latency_ms, \
                    COALESCE(au.customer_id,'') AS customer_id, \
                    COALESCE(s.directive,'') AS directive, \
                    COALESCE(s.agent_user_id::text,'') AS agent_user_id \
             FROM sessions s \
             LEFT JOIN agent_users au ON au.agent_user_id = s.agent_user_id \
             WHERE s.session_id = $1 AND s.tenant_id = $2 LIMIT 1",
        )
        .bind("nope")
        .bind("t")
        .fetch_optional(&pool)
        .await
        .expect("missing projection");
        assert!(missing.is_none());
    }
}

// ─── Release blocker: session start must stay inside the URL project ─────────
//
// `POST /workspaces/:ws/projects/:p/sessions` used to look the body's
// `agent_id` up with no tenant or project filter, so `ProjectAgentConfigure`
// on ANY project minted a session JWT for any agent UUID, in any tenant. The
// handler now requires the agent's resolved scope to equal the URL project in
// the caller's tenant (`agent_scope_in_project`) and looks the agent up with
// `AgentRegistry::lookup_in_tenant`. The HTTP-level regression tests live in
// the crate's router test module (`lib.rs`), which owns the full `AppState`
// harness.
#[cfg(test)]
mod session_start_scope_tests {
    use super::agent_scope_in_project;
    use agentum_core::models::project::ProjectScope;

    const TENANT: &str = "00000000-0000-0000-0000-0000000000a1";
    const OTHER_TENANT: &str = "00000000-0000-0000-0000-0000000000b2";

    fn scope(tenant: &str, ws: uuid::Uuid, p: uuid::Uuid) -> ProjectScope {
        ProjectScope {
            tenant_id: tenant.to_string(),
            workspace_id: ws,
            project_id: p,
        }
    }

    #[test]
    fn agent_bound_to_the_url_project_is_accepted() {
        let (ws, p) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        assert!(agent_scope_in_project(
            Some(&scope(TENANT, ws, p)),
            TENANT,
            ws,
            p
        ));
    }

    #[test]
    fn agent_in_another_tenant_is_refused() {
        // Same (ws, p) UUIDs cannot collide in practice; this pins the tenant
        // comparison on its own.
        let (ws, p) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        assert!(!agent_scope_in_project(
            Some(&scope(OTHER_TENANT, ws, p)),
            TENANT,
            ws,
            p
        ));
    }

    #[test]
    fn agent_in_another_project_or_workspace_is_refused() {
        let (ws, p) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let other_p = uuid::Uuid::new_v4();
        let other_ws = uuid::Uuid::new_v4();
        assert!(!agent_scope_in_project(
            Some(&scope(TENANT, ws, other_p)),
            TENANT,
            ws,
            p
        ));
        assert!(!agent_scope_in_project(
            Some(&scope(TENANT, other_ws, p)),
            TENANT,
            ws,
            p
        ));
    }

    #[test]
    fn unknown_or_unbound_agent_is_refused() {
        // `AgentResolver::resolve` returns `None` for an unknown agent AND for
        // one with no project binding; neither may start a project session.
        let (ws, p) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        assert!(!agent_scope_in_project(None, TENANT, ws, p));
    }
}

/// Agent-scoped API keys are stored with their creator's email and role; the
/// session list must not hand them the creator's sessions. The creator's own
/// unscoped key lists exactly what it did before, and the scoped key keeps
/// reading its OWN agent's session (the SDK's `getSession`). DB-backed;
/// skips when Postgres is unreachable.
#[cfg(test)]
mod agent_scoped_key_session_read_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};

    fn list_query() -> ListSessionsQuery {
        serde_json::from_value(serde_json::json!({})).expect("empty sessions query")
    }

    fn lists(body: &serde_json::Value, session_id: &str) -> bool {
        body["sessions"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["session_id"] == session_id))
    }

    #[tokio::test]
    async fn session_list_refuses_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("sessions_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;
        let session_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO sessions (session_id, tenant_id, agent_id, jwt_jti, started_at, status, \
                                   workspace_id, project_id) \
             VALUES ($1, $2, $3, $4, '2026-01-01T00:00:00Z', 'active', $5, $6)",
        )
        .bind(session_id.to_string())
        .bind(&fx.tenant_id)
        .bind(&fx.sdk_agent_id)
        .bind(format!("jti-{session_id}"))
        .bind(fx.workspace_id.to_string())
        .bind(fx.agent_project_id.to_string())
        .execute(&state.pool)
        .await
        .expect("seed session");
        let sid = session_id.to_string();

        // Scoped key (role Owner): 403 on the flat and the project list.
        for r in [
            list_sessions(
                State(state.clone()),
                Extension(fx.scoped_op()),
                Query(list_query()),
            )
            .await,
            project_list_sessions(
                State(state.clone()),
                Extension(fx.scoped_op()),
                Path((fx.workspace_id, fx.agent_project_id)),
                Query(list_query()),
            )
            .await,
        ] {
            assert!(
                matches!(r, Err(ApiError(AgentumError::PermissionDenied(_)))),
                "scoped key listed sessions: {r:?}"
            );
        }

        // Its own agent's session stays readable (per-agent route, pinned
        // by `require_agent_scope_match`).
        let Json(own) = get_session(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Path(session_id),
        )
        .await
        .expect("scoped key reads its own agent's session");
        assert_eq!(own["session_id"], sid);

        // Creator's unscoped key: unchanged — lists the session.
        let Json(body) = list_sessions(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Query(list_query()),
        )
        .await
        .expect("unscoped owner key lists sessions");
        assert!(lists(&body, &sid), "unscoped list lost the session: {body}");
        let Json(body) = project_list_sessions(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Path((fx.workspace_id, fx.agent_project_id)),
            Query(list_query()),
        )
        .await
        .expect("unscoped owner key lists project sessions");
        assert!(lists(&body, &sid), "unscoped project list lost the session");
    }
}
