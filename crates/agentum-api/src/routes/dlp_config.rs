//! Operator-declared DLP config — `/api/v1/agents/:agent_id/dlp`.
//!
//! VG-09b-P2-S1a: the operator write path for the `dlp_config` table (migration
//! `211_dlp_config.sql`). The bundle assembly at `routes/policies.rs` READS the
//! `scope_value = '*'` (agent-level default) row into
//! `EnforcementBundle.dlp: Option<DlpBundleConfig>`; the R22 credential-class DLP
//! scan (S3a, `agentum-pdp/src/proxy.rs`) enforces it in-process (L01-safe — no
//! webhook, no network hop). This module adds the GET (read the agent-level
//! config) + PUT (upsert / delete the agent-level config) operator API. The
//! exact parallel to `routes/customer_tier.rs` (B4) and
//! `routes/customer_posture.rs` (B5), but the value is a JSONB `config`.
//!
//! THIS slice authors ONLY the agent-level `'*'` row. The per-customer
//! `dlp_by_scope` map (keyed by a real `scope_value`) is the follow-on S1b.
//!
//! Routes:
//!   * `GET /api/v1/agents/:agent_id/dlp` — return the agent-level DLP config
//!     (`null` if no `'*'` row).
//!   * `PUT /api/v1/agents/:agent_id/dlp` — body is the `DlpBundleConfig` JSON
//!     (`{ per_kind, min_severity, custom_regex }`), or `null` to DELETE the
//!     `'*'` row (bundle then projects `dlp: None` → the R22 env fallback).
//!
//! Auth mirrors `routes/customer_tier.rs`: `require_role(Admin)` +
//! `require_project_action_for_agent(.., ProjectAgentConfigure)` for writes;
//! `ProjectAgentRead` for the read. The project-RBAC gate doubles as the
//! cross-tenant IDOR guard.
//!
//! Custom-regex patterns are VALIDATED at write time (compile + a
//! catastrophic-backtracking/length guard). They run on the R22 hot path, so an
//! operator-supplied pattern is a per-agent DoS vector otherwise — a bad pattern
//! is rejected with 400 rather than poisoning the bundle.
//!
//! After a successful write/delete the change is propagated so the PDP picks up
//! the new `dlp`: `nudge_pdp_bundle_refetch` (SchemaChanged SSE) +
//! `emit_agent_status_reload` (pg_notify agentum_policy_reload), plus a
//! StateTransition AuditEvent (tool `dlp_config.update`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    routing::get,
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::auth::{require_role, OperatorIdentity, OperatorRole};
use crate::state::AppState;
use agentum_core::AgentumError;

/// The agent-level sentinel `scope_value` — this slice authors only this row.
const AGENT_SCOPE_SENTINEL: &str = "*";

/// Max characters a single custom-regex pattern may contain. A generous cap
/// that still bounds the compiled-program size an operator can request on the
/// R22 hot path.
const MAX_REGEX_PATTERN_LEN: usize = 512;

/// Compiled-program size budget (bytes) for a single custom regex. The `regex`
/// crate is linear-time (finite automata, no backtracking), so the real DoS
/// vector is a pattern that compiles to a huge program; `size_limit` bounds it.
const MAX_REGEX_SIZE_BYTES: usize = 1 << 20; // 1 MiB

/// Max number of custom-regex patterns in one config (bounds per-turn scan
/// cost).
const MAX_CUSTOM_REGEX: usize = 64;

/// One operator-defined DLP pattern. Serde-compatible mirror of
/// `agentum_pdp::state::DlpCustomRegex` (do NOT import agentum-pdp; the bundle
/// wire is the contract).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct DlpCustomRegex {
    /// Human-readable name for the pattern (audit label).
    pub name: String,
    /// The regex pattern text (compiled/validated here; the R22 scan compiles it
    /// again at enforcement time).
    pub pattern: String,
    /// DLP kind tag this pattern classifies matches as.
    pub kind: String,
}

/// The DLP config body — the serde-compatible mirror of
/// `agentum_pdp::state::DlpBundleConfig` (do NOT import agentum-pdp; the bundle
/// JSON is the shared contract). Deterministic by construction: `per_kind` is a
/// `BTreeMap` (sorted keys) and `custom_regex` is an ordered `Vec`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct DlpBundleConfig {
    /// DLP kind tag → action (`"block" | "warn" | "observe"`).
    pub per_kind: BTreeMap<String, String>,
    /// Minimum severity that triggers an action (e.g. `"medium"`). `None` = no
    /// severity floor configured.
    pub min_severity: Option<String>,
    /// Operator-defined custom patterns, applied in listed order.
    pub custom_regex: Vec<DlpCustomRegex>,
}

/// Result of a GET/PUT — echoes the effective agent-level config (`null` after a
/// delete / when no `'*'` row exists).
#[derive(Debug, Serialize)]
pub struct DlpConfigView {
    pub config: Option<DlpBundleConfig>,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/agents/:agent_id/dlp",
            get(get_agent_dlp).put(put_agent_dlp),
        )
        // VG-09b-P2-S1b: per-customer DLP config, keyed by a real `scope_value`
        // (e.g. a `customer_id`). The agent-level `'*'` sentinel is reserved for
        // the route above; this route rejects `*` / empty.
        .route(
            "/agents/:agent_id/dlp/scope/:scope_value",
            get(get_scope_dlp).put(put_scope_dlp),
        )
}

/// Validate the whole config at write time. Rejects (400) any config the R22 hot
/// path could not safely enforce — an oversized / uncompilable custom regex, an
/// empty pattern name/kind, or too many patterns. Returns the config unchanged
/// on success.
fn validate_config(config: &DlpBundleConfig) -> Result<(), ApiError> {
    if config.custom_regex.len() > MAX_CUSTOM_REGEX {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "too many custom_regex patterns ({}); max {MAX_CUSTOM_REGEX}",
            config.custom_regex.len()
        ))));
    }
    for cr in &config.custom_regex {
        if cr.name.trim().is_empty() {
            return Err(ApiError(AgentumError::BadRequest(
                "custom_regex[].name must not be empty".into(),
            )));
        }
        if cr.kind.trim().is_empty() {
            return Err(ApiError(AgentumError::BadRequest(
                "custom_regex[].kind must not be empty".into(),
            )));
        }
        validate_regex(&cr.name, &cr.pattern)?;
    }
    Ok(())
}

/// Compile-and-bound a single custom-regex pattern. The `regex` crate is
/// linear-time (finite automata, no catastrophic backtracking), so the DoS
/// vector on the R22 hot path is (a) a pathologically long pattern and (b) a
/// pattern that compiles to a huge program. We bound both: a hard length cap
/// and a compiled `size_limit`. An empty or uncompilable pattern is rejected
/// with 400.
fn validate_regex(name: &str, pattern: &str) -> Result<(), ApiError> {
    if pattern.is_empty() {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "custom_regex '{name}': pattern must not be empty"
        ))));
    }
    if pattern.len() > MAX_REGEX_PATTERN_LEN {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "custom_regex '{name}': pattern too long ({} chars); max {MAX_REGEX_PATTERN_LEN}",
            pattern.len()
        ))));
    }
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE_BYTES)
        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
        .build()
        .map_err(|e| {
            ApiError(AgentumError::BadRequest(format!(
                "custom_regex '{name}': invalid or oversized pattern: {e}"
            )))
        })?;
    Ok(())
}

/// Reject a per-customer `scope_value` that collides with the agent-level
/// sentinel or is empty. The agent-level `'*'` row is authored only via the
/// `/agents/:agent_id/dlp` route; per-customer rows use a real `scope_value`.
fn validate_scope_value(scope_value: &str) -> Result<(), ApiError> {
    if scope_value.trim().is_empty() {
        return Err(ApiError(AgentumError::BadRequest(
            "scope_value must not be empty".into(),
        )));
    }
    if scope_value == AGENT_SCOPE_SENTINEL {
        return Err(ApiError(AgentumError::BadRequest(
            "scope_value '*' is reserved for the agent-level route \
             (use PUT /agents/:agent_id/dlp)"
                .into(),
        )));
    }
    Ok(())
}

/// Read the DLP config for one `(agent, scope_value)`. ProjectAgentRead gate +
/// cross-tenant guard. Shared by the agent-level (`'*'`) and per-customer routes.
async fn read_dlp_scope(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    agent_id: Uuid,
    scope_value: &str,
) -> Result<Json<DlpConfigView>, ApiError> {
    // Read gate mirrors `list_customer_tier` — resolve the agent's project and
    // require ProjectAgentRead; the gate is also the cross-tenant guard.
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        state,
        op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;

    // `dlp_config` keys tenant_id/agent_id as TEXT; `config` is JSONB read back
    // as text (`::text`) so it deserialises the same on any pool backend.
    let row: Option<(String,)> = sqlx::query_as(
        r#"SELECT config::text
             FROM dlp_config
            WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
    )
    .bind(&scope.tenant_id)
    .bind(agent_id.to_string())
    .bind(scope_value)
    .fetch_optional(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let config = match row {
        Some((json,)) => Some(
            serde_json::from_str::<DlpBundleConfig>(&json)
                .map_err(|e| ApiError(AgentumError::Serialization(e)))?,
        ),
        None => None,
    };

    Ok(Json(DlpConfigView { config }))
}

async fn get_agent_dlp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<DlpConfigView>, ApiError> {
    read_dlp_scope(&state, &op, agent_id, AGENT_SCOPE_SENTINEL).await
}

/// VG-09b-P2-S1b: read a per-customer DLP config (`scope_value` = a real
/// `customer_id`). Rejects the reserved `'*'` sentinel + empty scope.
async fn get_scope_dlp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id, scope_value)): Path<(Uuid, String)>,
) -> Result<Json<DlpConfigView>, ApiError> {
    validate_scope_value(&scope_value)?;
    read_dlp_scope(&state, &op, agent_id, &scope_value).await
}

/// Upsert (`Some`) or delete (`None`) the DLP config for one `(agent,
/// scope_value)`. Admin + ProjectAgentConfigure gate (cross-tenant IDOR guard);
/// validates custom_regex (ReDoS/length); propagates a PDP bundle refetch + peer
/// reload + a `dlp_config.update` audit event. Shared by both routes.
async fn write_dlp_scope(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    agent_id: Uuid,
    scope_value: &str,
    body: Option<DlpBundleConfig>,
) -> Result<Json<DlpConfigView>, ApiError> {
    require_role(op, OperatorRole::Admin)?;
    // Write gate mirrors `put_customer_tier`: ProjectAgentConfigure. Doubles as
    // the cross-tenant IDOR guard (cross-tenant → NotFound; unattached / no-grant
    // → 403).
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        state,
        op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tenant_id = scope.tenant_id.clone();

    let pool = &state.workspaces_pg_pool;

    // A present body → validate (ReDoS/length guard) + upsert the row;
    // `null` → delete it (the bundle then projects the scope away → R22 env /
    // agent-baseline fallback).
    let effective: Option<DlpBundleConfig> = match body {
        Some(config) => {
            validate_config(&config)?;
            // Serialise the DTO to canonical JSON and bind as text → `$4::jsonb`
            // so the write is portable across pool backends (AnyPool-safe).
            let config_json = serde_json::to_string(&config)
                .map_err(|e| ApiError(AgentumError::Serialization(e)))?;
            sqlx::query(
                r#"INSERT INTO dlp_config
                        (tenant_id, agent_id, scope_value, config,
                         updated_by_email, updated_at)
                    VALUES ($1, $2, $3, $4::jsonb, $5, now())
               ON CONFLICT (tenant_id, agent_id, scope_value) DO UPDATE
                      SET config           = EXCLUDED.config,
                          updated_by_email = EXCLUDED.updated_by_email,
                          updated_at       = now()"#,
            )
            .bind(&tenant_id)
            .bind(agent_id.to_string())
            .bind(scope_value)
            .bind(&config_json)
            .bind(&op.email)
            .execute(pool)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
            Some(config)
        }
        None => {
            sqlx::query(
                r#"DELETE FROM dlp_config
                    WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
            )
            .bind(&tenant_id)
            .bind(agent_id.to_string())
            .bind(scope_value)
            .execute(pool)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
            None
        }
    };

    // Propagate so the PDP refetches the bundle (now carrying the updated `dlp`)
    // and peer API replicas converge.
    crate::orchestrator_glue::nudge_pdp_bundle_refetch(state, tenant_id.clone(), agent_id);
    crate::routes::policies::emit_agent_status_reload(
        &state.pool,
        &tenant_id,
        &agent_id.to_string(),
    )
    .await;

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.clone(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "dlp_config.update".to_string(),
            resource: format!("agent://{agent_id}/dlp"),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "scope_value": scope_value,
                "cleared": effective.is_none(),
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(DlpConfigView { config: effective }))
}

async fn put_agent_dlp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<Option<DlpBundleConfig>>,
) -> Result<Json<DlpConfigView>, ApiError> {
    write_dlp_scope(&state, &op, agent_id, AGENT_SCOPE_SENTINEL, body).await
}

/// VG-09b-P2-S1b: upsert/delete a per-customer DLP config (`scope_value` = a real
/// `customer_id`). Rejects the reserved `'*'` sentinel + empty scope. R22
/// composes the resulting `bundle.dlp_by_scope` entry TIGHTEN-ONLY with the
/// agent baseline + credential floor (S3b).
async fn put_scope_dlp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id, scope_value)): Path<(Uuid, String)>,
    Json(body): Json<Option<DlpBundleConfig>>,
) -> Result<Json<DlpConfigView>, ApiError> {
    validate_scope_value(&scope_value)?;
    write_dlp_scope(&state, &op, agent_id, &scope_value, body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_regex(pattern: &str) -> DlpBundleConfig {
        DlpBundleConfig {
            per_kind: BTreeMap::new(),
            min_severity: Some("medium".to_string()),
            custom_regex: vec![DlpCustomRegex {
                name: "test".to_string(),
                pattern: pattern.to_string(),
                kind: "custom".to_string(),
            }],
        }
    }

    #[test]
    fn validate_accepts_a_sane_config() {
        let cfg = cfg_with_regex(r"AKIA[0-9A-Z]{16}");
        validate_config(&cfg).expect("sane config accepted");
    }

    #[test]
    fn validate_accepts_empty_config() {
        validate_config(&DlpBundleConfig::default()).expect("empty config accepted");
    }

    #[test]
    fn validate_rejects_uncompilable_regex() {
        // An unbalanced group never compiles → 400.
        let err = validate_config(&cfg_with_regex(r"([a-z")).expect_err("bad regex rejected");
        assert!(
            matches!(err.0, AgentumError::BadRequest(_)),
            "invalid regex must map to 400, got {:?}",
            err.0
        );
    }

    #[test]
    fn validate_rejects_overlong_regex() {
        let long = "a".repeat(MAX_REGEX_PATTERN_LEN + 1);
        let err = validate_config(&cfg_with_regex(&long)).expect_err("overlong regex rejected");
        assert!(matches!(err.0, AgentumError::BadRequest(_)));
    }

    #[test]
    fn validate_rejects_oversized_program() {
        // A bounded-repetition blowup compiles to a huge program → size_limit
        // rejects it (linear-time engine, so this is the real DoS lever).
        let err = validate_config(&cfg_with_regex(r"(?:a{1000}){1000}"))
            .expect_err("oversized program rejected");
        assert!(matches!(err.0, AgentumError::BadRequest(_)));
    }

    #[test]
    fn validate_rejects_empty_pattern_name_kind() {
        let mut cfg = cfg_with_regex(r"foo");
        cfg.custom_regex[0].name = "  ".to_string();
        assert!(matches!(
            validate_config(&cfg).expect_err("empty name").0,
            AgentumError::BadRequest(_)
        ));
        let mut cfg = cfg_with_regex(r"foo");
        cfg.custom_regex[0].kind = String::new();
        assert!(matches!(
            validate_config(&cfg).expect_err("empty kind").0,
            AgentumError::BadRequest(_)
        ));
    }

    #[test]
    fn validate_rejects_too_many_patterns() {
        let mut cfg = DlpBundleConfig::default();
        for i in 0..(MAX_CUSTOM_REGEX + 1) {
            cfg.custom_regex.push(DlpCustomRegex {
                name: format!("p{i}"),
                pattern: "x".to_string(),
                kind: "custom".to_string(),
            });
        }
        assert!(matches!(
            validate_config(&cfg).expect_err("too many").0,
            AgentumError::BadRequest(_)
        ));
    }

    #[test]
    fn config_round_trips_through_json() {
        let cfg = cfg_with_regex(r"AKIA[0-9A-Z]{16}");
        let json = serde_json::to_string(&cfg).expect("serialise");
        let back: DlpBundleConfig = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(cfg, back);
    }

    // ── DB-backed round-trip (gated on DATABASE_URL, like customer_tier) ──────
    //
    // Exercises the exact UPSERT / DELETE / SELECT SQL against the real
    // `dlp_config` table so PUT config → GET reflects, PUT config → GET updates,
    // PUT null → GET empty (agent-level `'*'` row) behaviour is proven without
    // standing up the full project-RBAC seed chain (that gate is a straight
    // mirror of the proven `put_customer_tier` path).

    async fn upsert_config(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
        config: &DlpBundleConfig,
        email: &str,
    ) {
        let json = serde_json::to_string(config).expect("serialise config");
        sqlx::query(
            r#"INSERT INTO dlp_config
                    (tenant_id, agent_id, scope_value, config,
                     updated_by_email, updated_at)
                VALUES ($1, $2, $3, $4::jsonb, $5, now())
           ON CONFLICT (tenant_id, agent_id, scope_value) DO UPDATE
                  SET config           = EXCLUDED.config,
                      updated_by_email = EXCLUDED.updated_by_email,
                      updated_at       = now()"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(AGENT_SCOPE_SENTINEL)
        .bind(&json)
        .bind(email)
        .execute(pool)
        .await
        .expect("upsert config");
    }

    async fn read_config(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
    ) -> Option<DlpBundleConfig> {
        let row: Option<(String,)> = sqlx::query_as(
            r#"SELECT config::text
                 FROM dlp_config
                WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(AGENT_SCOPE_SENTINEL)
        .fetch_optional(pool)
        .await
        .expect("read config");
        row.map(|(json,)| serde_json::from_str(&json).expect("deserialise stored config"))
    }

    async fn delete_config(pool: &sqlx::PgPool, tenant_id: &str, agent_id: &str) {
        sqlx::query(
            r#"DELETE FROM dlp_config
                WHERE tenant_id = $1 AND agent_id = $2 AND scope_value = $3"#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(AGENT_SCOPE_SENTINEL)
        .execute(pool)
        .await
        .expect("delete config");
    }

    #[tokio::test]
    async fn dlp_config_upsert_delete_round_trip() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping dlp_config round-trip test");
            return;
        };
        agentum_core::install_db_drivers();
        let pool = sqlx::PgPool::connect(&url)
            .await
            .expect("connect to DATABASE_URL");

        let tenant_id = Uuid::new_v4().to_string();
        let agent_id = Uuid::new_v4().to_string();

        // PUT a config → GET reflects (round-trips the JSONB → DlpBundleConfig).
        let mut cfg = cfg_with_regex(r"AKIA[0-9A-Z]{16}");
        cfg.per_kind
            .insert("aws_access_key".to_string(), "block".to_string());
        upsert_config(&pool, &tenant_id, &agent_id, &cfg, "ops@x").await;
        let got = read_config(&pool, &tenant_id, &agent_id)
            .await
            .expect("agent-level row present");
        assert_eq!(
            got, cfg,
            "JSONB must round-trip to the same DlpBundleConfig"
        );

        // PUT a different config → GET updates in place (PK conflict → UPDATE).
        let cfg2 = DlpBundleConfig {
            min_severity: Some("high".to_string()),
            ..Default::default()
        };
        upsert_config(&pool, &tenant_id, &agent_id, &cfg2, "ops@x").await;
        let got = read_config(&pool, &tenant_id, &agent_id)
            .await
            .expect("agent-level row present");
        assert_eq!(got, cfg2, "upsert must replace the config in place");

        // PUT null → GET empty (bundle projects dlp: None → R22 env fallback).
        delete_config(&pool, &tenant_id, &agent_id).await;
        assert!(
            read_config(&pool, &tenant_id, &agent_id).await.is_none(),
            "delete must remove the agent-level row"
        );
    }

    // ── VG-09b-P2-S1b — per-customer scope ────────────────────────────────────

    #[test]
    fn validate_scope_value_rejects_sentinel_and_empty() {
        assert!(
            validate_scope_value("*").is_err(),
            "'*' is reserved for the agent-level route"
        );
        assert!(validate_scope_value("").is_err(), "empty scope rejected");
        assert!(validate_scope_value("   ").is_err(), "blank scope rejected");
        validate_scope_value("acme").expect("a real customer scope is accepted");
        validate_scope_value("acme.com").expect("a dotted customer scope is accepted");
    }

    /// The agent-level `'*'` row and a per-customer row coexist as distinct PK
    /// rows, and the projection query (`SELECT scope_value, config`) splits them
    /// exactly as `routes::policies` does: `'*'` → `dlp`, others → `dlp_by_scope`.
    #[tokio::test]
    async fn dlp_config_agent_and_customer_rows_split_on_projection() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping per-customer projection test");
            return;
        };
        agentum_core::install_db_drivers();
        let pool = sqlx::PgPool::connect(&url)
            .await
            .expect("connect to DATABASE_URL");

        let tenant_id = Uuid::new_v4().to_string();
        let agent_id = Uuid::new_v4().to_string();

        let mut agent_cfg = DlpBundleConfig::default();
        agent_cfg
            .per_kind
            .insert("EMAIL".to_string(), "block".to_string());
        let mut acme_cfg = DlpBundleConfig::default();
        acme_cfg
            .per_kind
            .insert("PHONE".to_string(), "block".to_string());

        let upsert_scope = |sv: &'static str, cfg: DlpBundleConfig| {
            let pool = pool.clone();
            let tenant_id = tenant_id.clone();
            let agent_id = agent_id.clone();
            async move {
                let json = serde_json::to_string(&cfg).expect("serialise");
                sqlx::query(
                    r#"INSERT INTO dlp_config
                            (tenant_id, agent_id, scope_value, config, updated_by_email, updated_at)
                        VALUES ($1, $2, $3, $4::jsonb, $5, now())
                   ON CONFLICT (tenant_id, agent_id, scope_value) DO UPDATE
                          SET config = EXCLUDED.config"#,
                )
                .bind(&tenant_id)
                .bind(&agent_id)
                .bind(sv)
                .bind(&json)
                .bind("ops@x")
                .execute(&pool)
                .await
                .expect("upsert scope row");
            }
        };
        upsert_scope("*", agent_cfg.clone()).await;
        upsert_scope("acme", acme_cfg.clone()).await;

        // The exact projection query from routes::policies.
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT scope_value, config::text FROM dlp_config \
             WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(&tenant_id)
        .bind(&agent_id)
        .fetch_all(&pool)
        .await
        .expect("read rows");

        let mut agent_level: Option<DlpBundleConfig> = None;
        let mut by_scope: BTreeMap<String, DlpBundleConfig> = BTreeMap::new();
        for (sv, json) in rows {
            let cfg: DlpBundleConfig = serde_json::from_str(&json).expect("deserialise");
            if sv == "*" {
                agent_level = Some(cfg);
            } else {
                by_scope.insert(sv, cfg);
            }
        }
        assert_eq!(agent_level.as_ref(), Some(&agent_cfg), "'*' → dlp");
        assert_eq!(
            by_scope.get("acme"),
            Some(&acme_cfg),
            "real scope → dlp_by_scope"
        );
        assert!(
            !by_scope.contains_key("*"),
            "the sentinel must never leak into dlp_by_scope"
        );

        sqlx::query("DELETE FROM dlp_config WHERE tenant_id = $1 AND agent_id = $2")
            .bind(&tenant_id)
            .bind(&agent_id)
            .execute(&pool)
            .await
            .expect("cleanup");
    }
}
