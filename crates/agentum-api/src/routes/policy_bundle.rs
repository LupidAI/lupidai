//! GitOps policy-bundle sync.
//!
//! Two public surfaces:
//!
//! * `POST /admin/policy-bundle/sync/:tenant_id` — manual sync trigger.
//!   Admin (own tenant) or SuperAdmin (any tenant). Fetches, verifies, and
//!   applies the tenant's configured bundle, returning the apply outcome
//!   (commit sha, agents updated, MCP servers updated, duration).
//!
//! * `spawn_bundle_scheduler()` — background task invoked from
//!   `spawn_background_tasks`.  Every 30 s, walks every tenant with
//!   `policy_source='bundle'`, dedups by last commit, and runs the
//!   same apply pipeline under the `system:bundle_puller` actor.
//!
//! The applier is tolerant of missing bundle config (returns a no-op
//! outcome) and always records the last-apply error on failure so
//! operators can see *why* sync has stalled via the tenant-settings
//! GET endpoint.

use std::sync::Arc;
use std::time::Instant;

use axum::{
    extract::{Extension, Path, State},
    Json,
};
use serde::{Deserialize, Serialize};

use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};
use agentum_policy_bundle::{BundleContents, BundlePuller, BundleSource};

use crate::{
    error::ApiError,
    middleware::{require_role, OperatorIdentity, OperatorRole},
    routes::tenant_settings::{
        fetch_bundle_config, record_bundle_apply, BundleApplyOutcome, BundleConfig,
    },
    state::AppState,
};

/// Poll interval used by the background scheduler.  30 s matches the
/// plan's acceptance target of "< 30 sec end-to-end" for bundle pull.
pub const BUNDLE_SYNC_INTERVAL_SECS: u64 = 30;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BundleSyncResponse {
    pub tenant_id: String,
    pub commit_sha: String,
    pub bundle_sha256: String,
    pub url: String,
    pub agents_updated: usize,
    pub agents_unchanged: usize,
    pub agents_removed: usize,
    pub mcp_servers_updated: usize,
    pub duration_ms: u128,
    pub trigger: String,
    /// `true` if the remote commit matched the persisted `last_commit`
    /// and no disk/DB mutation was performed.  The caller still gets a
    /// populated response so it can render "already up to date".
    pub no_change: bool,
}

#[derive(Debug, Deserialize)]
pub struct SyncQuery {
    /// When `true`, force the sync even if the remote commit matches
    /// `last_commit`.  Useful after a manual on-disk fix.
    #[serde(default)]
    pub force: bool,
}

pub async fn sync_bundle(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<SyncQuery>,
) -> Result<Json<BundleSyncResponse>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    if !op.role.is_super_admin() && op.tenant_id != tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "tenant admin can only sync bundles for own tenant ({}), not {}",
            op.tenant_id, tenant_id
        ))));
    }
    let config = fetch_bundle_config(&state.pool, &tenant_id)
        .await
        .map_err(ApiError)?
        .ok_or_else(|| {
            ApiError(AgentumError::Config(
                "tenant is not in bundle mode or has no policy_bundle_url configured".into(),
            ))
        })?;

    let trigger = "manual";
    let actor = format!("op:{}", op.email);
    let outcome = perform_bundle_sync(
        &state, &tenant_id, config, q.force, trigger, &actor, &op.email,
    )
    .await?;
    Ok(Json(outcome))
}

/// Run a single bundle apply for `tenant_id`.  Returns the outcome ready
/// for the HTTP surface.  On failure, records the error on the tenant
/// row *and* surfaces it as a 422 / 502-style API error.
pub async fn perform_bundle_sync(
    state: &Arc<AppState>,
    tenant_id: &str,
    config: BundleConfig,
    force: bool,
    trigger: &str,
    actor: &str,
    user_email: &str,
) -> Result<BundleSyncResponse, ApiError> {
    let start = Instant::now();
    let puller: Arc<dyn BundlePuller> = state.bundle_puller();
    let contents = match puller
        .pull(&BundleSource {
            url: config.url.clone(),
            auth_token: config.auth_token.clone(),
            sha256_hex: None,
        })
        .await
    {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            let _ = record_bundle_apply(
                &state.pool,
                tenant_id,
                BundleApplyOutcome::Failure { error: &msg },
            )
            .await;
            return Err(ApiError(AgentumError::Gateway(format!(
                "bundle pull failed: {msg}"
            ))));
        }
    };

    let commit_sha = contents.manifest.commit_sha.clone();
    let bundle_sha256 = contents.tarball_sha256_hex.clone();
    let no_change = !force && Some(commit_sha.clone()) == config.last_commit;

    if no_change {
        let duration_ms = start.elapsed().as_millis();
        return Ok(BundleSyncResponse {
            tenant_id: tenant_id.to_string(),
            commit_sha,
            bundle_sha256,
            url: config.url,
            agents_updated: 0,
            agents_unchanged: contents.policy_count(),
            agents_removed: 0,
            mcp_servers_updated: 0,
            duration_ms,
            trigger: trigger.to_string(),
            no_change: true,
        });
    }

    let apply = apply_bundle_contents(state, tenant_id, &contents).await;
    match apply {
        Ok(stats) => {
            let _ = record_bundle_apply(
                &state.pool,
                tenant_id,
                BundleApplyOutcome::Success {
                    commit_sha: &commit_sha,
                },
            )
            .await;
            let duration_ms = start.elapsed().as_millis();
            emit_bundle_applied_audit(
                state,
                tenant_id,
                &commit_sha,
                &bundle_sha256,
                &config.url,
                &stats,
                duration_ms,
                trigger,
                actor,
                user_email,
            )
            .await;
            Ok(BundleSyncResponse {
                tenant_id: tenant_id.to_string(),
                commit_sha,
                bundle_sha256,
                url: config.url,
                agents_updated: stats.agents_updated,
                agents_unchanged: stats.agents_unchanged,
                agents_removed: stats.agents_removed,
                mcp_servers_updated: stats.mcp_servers_updated,
                duration_ms,
                trigger: trigger.to_string(),
                no_change: false,
            })
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = record_bundle_apply(
                &state.pool,
                tenant_id,
                BundleApplyOutcome::Failure { error: &msg },
            )
            .await;
            Err(ApiError(AgentumError::Gateway(format!(
                "bundle apply failed: {msg}"
            ))))
        }
    }
}

struct ApplyStats {
    agents_updated: usize,
    agents_unchanged: usize,
    agents_removed: usize,
    mcp_servers_updated: usize,
}

/// Write `policies/<agent_id>.cedar` files + upsert MCP server metadata.
/// On-disk files that correspond to agents NOT in the bundle are removed
/// — the bundle is authoritative.  The sidecar metadata file is stamped
/// `"bundle"` so the GET handler can report the provenance.
async fn apply_bundle_contents(
    state: &Arc<AppState>,
    tenant_id: &str,
    contents: &BundleContents,
) -> Result<ApplyStats, AgentumError> {
    let mut agents_updated = 0usize;
    let mut agents_unchanged = 0usize;
    // Syntax and policy-schema checks (R23 §6.3: every save path) for the
    // whole bundle BEFORE anything is written, so a malformed bundle — or,
    // in an `enforce` tenant, a schema-invalid one — short-circuits without
    // touching the canonical store. The refusal is recorded as the
    // bundle's last-apply error by the caller.
    for (agent_id, source) in &contents.policies {
        state
            .policy
            .validate_policy_syntax(source)
            .map_err(|e| AgentumError::PolicyParse(format!("agent {agent_id}: {e}")))?;
        crate::policy_validation::validate_policy_for_agent(state, tenant_id, agent_id, source)
            .await
            .map_err(|e| match e {
                AgentumError::SchemaIncompatibleWithPolicy(diagnostics) => {
                    AgentumError::PolicyParse(format!(
                        "agent {agent_id}: the policy does not match the policy schema: {diagnostics}"
                    ))
                }
                other => other,
            })?;
    }
    for (agent_id, source) in &contents.policies {
        // Skip no-op writes (avoids spurious updated_at churn and the
        // DB trigger refiring pg_notify) by comparing against the
        // currently-stored row.
        let prior = state
            .policy
            .store()
            .get_policy(tenant_id, agent_id)
            .await
            .ok()
            .flatten()
            .map(|p| p.cedar_source);
        if prior.as_deref() == Some(source.as_str()) {
            agents_unchanged += 1;
            continue;
        }

        crate::cedar_policy_write::write_cedar_policy(
            state.policy.store(),
            tenant_id,
            agent_id,
            source,
            "bundle",
            Some(contents.manifest.commit_sha.clone()),
            Some("system:bundle_puller"),
        )
        .await
        .map_err(|e| AgentumError::Gateway(format!("bundle write agent {agent_id}: {e}")))?;
        agents_updated += 1;
    }

    // Remove policies for agents NOT in the bundle. We walk the
    // tenant's agent registry; for each agent that's missing from the
    // bundle AND has a current cedar_policies row, delete the row.
    let mut agents_removed = 0usize;
    let in_bundle: std::collections::HashSet<&str> =
        contents.policies.keys().map(String::as_str).collect();
    // `include_archived=true` so cascaded agents in the
    // 30-day grace window are still reconciled against the bundle.
    // The policy plane is admin-facing and must see the full tenant
    // universe per the same rationale as `list_inactive` / `warm_all_active`.
    if let Ok(agents) = state.registry.list(tenant_id, None, true).await {
        for agent in agents {
            let id = agent.agent_id.to_string();
            if in_bundle.contains(id.as_str()) {
                continue;
            }
            let row_exists = matches!(
                state.policy.store().get_policy(tenant_id, &id).await,
                Ok(Some(_))
            );
            if !row_exists {
                continue;
            }
            if let Err(e) =
                crate::cedar_policy_write::delete_cedar_policy(state.policy.store(), tenant_id, &id)
                    .await
            {
                tracing::warn!(
                    tenant_id, agent_id = %id, error = %e,
                    "cedar policy DB delete (bundle prune) failed"
                );
                continue;
            }
            agents_removed += 1;
        }
    }

    // Reload policies so the new bundle takes effect immediately.
    // Peer replicas converge via the DB trigger that fires
    // `pg_notify('agentum_policy_reload', tenant_id)` on every
    // `cedar_policies` INSERT/UPDATE/DELETE (migration 094).
    if tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
        state
            .policy
            .reload_tenant(tenant_id)
            .await
            .map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
    } else {
        state
            .policy
            .reload()
            .await
            .map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
    }

    // MCP servers: upsert every entry in the bundle, leave out-of-bundle
    // servers alone (operators may have additional servers the bundle
    // doesn't manage).  This is a deliberate scope choice — the plan
    // says "bundle contains mcp/<server_id>.yaml" but silent deletion of
    // servers not in the bundle is risky enough that we leave it for a
    // follow-up once the sync cycle has bedded in.
    let mut mcp_servers_updated = 0usize;
    for m in contents.mcp_servers.values() {
        let existing = state
            .mcp_server_store
            .get_by_name(tenant_id, &m.name)
            .await?;
        let auth_type = m.auth_type.as_deref().unwrap_or("none");
        let auth_header_name = m.auth_header_name.as_deref().unwrap_or("Authorization");
        let status = m.status.as_deref().unwrap_or("active");
        let description = m.description.as_deref().unwrap_or("");
        match existing {
            Some(server) => {
                state
                    .mcp_server_store
                    .update_from_existing(
                        server,
                        Some(&m.name),
                        Some(description),
                        Some(&m.url),
                        Some(auth_type),
                        Some(auth_header_name),
                        None,
                        Some(status),
                        agentum_mcp::McpCredentialUpdate::default(),
                    )
                    .await?;
            }
            None => {
                state
                    .mcp_server_store
                    .register(
                        &m.name,
                        description,
                        &m.url,
                        auth_type,
                        auth_header_name,
                        "",
                        status,
                        tenant_id,
                    )
                    .await?;
            }
        }
        mcp_servers_updated += 1;
    }

    Ok(ApplyStats {
        agents_updated,
        agents_unchanged,
        agents_removed,
        mcp_servers_updated,
    })
}

#[allow(clippy::too_many_arguments)]
async fn emit_bundle_applied_audit(
    state: &Arc<AppState>,
    tenant_id: &str,
    commit_sha: &str,
    bundle_sha256: &str,
    url: &str,
    stats: &ApplyStats,
    duration_ms: u128,
    trigger: &str,
    actor: &str,
    user_email: &str,
) {
    let detail = serde_json::json!({
        "commit_sha": commit_sha,
        "bundle_sha256": bundle_sha256,
        "url": url,
        "agents_updated": stats.agents_updated,
        "agents_unchanged": stats.agents_unchanged,
        "agents_removed": stats.agents_removed,
        "mcp_servers_updated": stats.mcp_servers_updated,
        "duration_ms": duration_ms,
        "trigger": trigger,
    });
    let mut event = AuditEvent {
        event_type: AuditEventType::BundleAppliedFromCommit,
        tenant_id: tenant_id.to_string(),
        actor: actor.to_string(),
        tool: "bundle_applied_from_commit".into(),
        resource: format!("bundle://{url}"),
        resource_id: Some(tenant_id.to_string()),
        user_email: if user_email.is_empty() {
            None
        } else {
            Some(user_email.to_string())
        },
        user_trust: None,
        risk_score: 0.3,
        outcome: "success".into(),
        detail,
        ..Default::default()
    };
    event = event.with_default_sensitivity();
    state.audit_emitter.emit(event).await;
}

/// Iterate every tenant currently configured for bundle mode and run
/// one sync per.  Used by the background scheduler and the test-harness
/// force-sync path.
pub async fn sync_all_bundle_tenants(state: &Arc<AppState>) {
    let tenants = match fetch_bundle_mode_tenants(&state.pool).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "bundle scheduler: tenant list query failed");
            return;
        }
    };
    for tenant_id in tenants {
        let cfg = match fetch_bundle_config(&state.pool, &tenant_id).await {
            Ok(Some(cfg)) => cfg,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(%tenant_id, error = %e, "bundle scheduler: config fetch failed");
                continue;
            }
        };
        match perform_bundle_sync(
            state,
            &tenant_id,
            cfg,
            false,
            "scheduled",
            "system:bundle_puller",
            "",
        )
        .await
        {
            Ok(resp) => {
                if !resp.no_change {
                    tracing::info!(
                        %tenant_id,
                        commit_sha = %resp.commit_sha,
                        agents_updated = resp.agents_updated,
                        mcp_servers_updated = resp.mcp_servers_updated,
                        duration_ms = resp.duration_ms,
                        "bundle scheduler: applied"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(%tenant_id, error = ?e.0, "bundle scheduler: apply failed");
            }
        }
    }
}

async fn fetch_bundle_mode_tenants(pool: &sqlx::AnyPool) -> Result<Vec<String>, AgentumError> {
    let rows = sqlx::query(
        "SELECT tenant_id FROM tenant_settings WHERE policy_source = 'bundle' \
         AND policy_bundle_url IS NOT NULL AND policy_bundle_url <> ''",
    )
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;
    use sqlx::Row as _;
    Ok(rows
        .into_iter()
        .filter_map(|r| r.try_get::<String, _>("tenant_id").ok())
        .collect())
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/admin/policy-bundle/sync/:tenant_id", post(sync_bundle))
}
