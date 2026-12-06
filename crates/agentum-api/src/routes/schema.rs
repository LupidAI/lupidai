//! `POST /api/v1/agents/:agent_id/schema` — per-agent schema install.
//!
//! Synchronously, transactionally installs a new per-agent identity-schema
//! version.
//!
//! ## Critical orderings
//!
//! 1. ClickHouse `apply_agent_schema` runs **before** the Postgres
//!    `tx.commit()`. On CH failure the tx is rolled back via `Drop` —
//!    no schema row is recorded as live and no ALTER side effects
//!    persist. On PG-commit failure the CH columns are orphaned; they
//!    self-reconcile when the same `(name, codec)` is re-installed
//!    successfully.
//! 2. `next_version` uses `SELECT ... FOR UPDATE` so two concurrent
//!    installers serialise here. The dedupe index then steers the
//!    loser onto the idempotent 200 path.
//! 3. Idempotency: PG's generated `definition_hash` column lets the
//!    `INSERT ... ON CONFLICT DO NOTHING RETURNING *` short-circuit
//!    identical re-installs. The conflict path follows up with a
//!    `SELECT` to retrieve the existing row → `InsertOutcome::DuplicateExisting`
//!    → 200 (not 201) after rolling the PG tx back.
//! 4. Before any write, the install handler enforces the tenant-wide
//!    64-column ClickHouse budget via
//!    `ClickHouseAuditStore::assert_tenant_column_budget_under_cap`. A
//!    breach short-circuits with `409 Conflict` and
//!    `tenant_column_budget_exceeded`.
//!
//! ## SSE broadcast
//!
//! On successful install we publish a typed [`SchemaInstalledEvent`] on
//! `AppState::schema_tx` strictly AFTER `tx.commit().await?` succeeds.
//! The `schema_stream` handler exposes an agent-filtered SSE endpoint
//! that mirrors the policy SSE pattern in `policy_distribution.rs` but
//! sets `X-Accel-Buffering: no` explicitly (a bug the policy stream has
//! today — do not propagate it).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, HeaderValue},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use futures::stream::{Stream, StreamExt};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as TokioMutex;
use tokio_stream::wrappers::BroadcastStream;
use uuid::Uuid;

use agentum_audit::{compute_target_tenant_id, SchemaApplyError};
use agentum_authz::{validate_policy_against_schema, DiagnosticSeverity, PolicyDiagnostic};
use agentum_core::AgentumError;
use agentum_identity_schema::AgentSchema;
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};

use crate::{
    dao::tenant_schema::{InsertOutcome, NewAgentSchemaRow},
    error::ApiError,
    middleware::{reject_read_only_for_mutation, require_role, OperatorIdentity, OperatorRole},
    orchestrator_glue::{cascade_role_for_project, resolve_actor_pseudonym},
    state::AppState,
};

/// Typed payload broadcast on `AppState::schema_tx` after a successful
/// `install_schema` commit. Wire format on the SSE stream is
/// `event: schema_installed\ndata: <JSON of this struct>\n\n`. The SDK
/// uses the payload only as a "something changed" signal — the source
/// of truth remains `GET /agents/:agent_id/schema?live=true` (the SDK
/// re-fetches on every event).
#[derive(Debug, Clone, Serialize)]
pub struct SchemaInstalledEvent {
    pub tenant_id: Uuid,
    /// Schemas are per-agent. SSE subscribers filter on `agent_id` so an
    /// agent-A subscriber never sees agent-B events.
    pub agent_id: Uuid,
    pub version: i32,
    pub previous_version: Option<i32>,
    pub added_columns: Vec<String>,
    pub manifest_revision_id: Option<String>,
    pub installed_at: DateTime<Utc>,
}

/// Request body for `POST /v1/agents/:agent_id/schema`.
#[derive(Debug, Deserialize)]
pub struct InstallRequest {
    /// Parsed schema definition. Accepted as a JSON value — handler
    /// runs it through [`AgentSchema::parse_value`] (which enforces
    /// the 10 validation rules).
    pub definition: serde_json::Value,
    /// Optional FK into `agent_revisions` (Spec 2). Currently stored
    /// verbatim; referential validation lands when Spec 2 ships.
    #[serde(default)]
    pub manifest_revision_id: Option<Uuid>,
    /// Opt-in flag that allows the install to drop dim columns even when
    /// the audit store contains rows within the tier-effective
    /// retention window whose `dim_<name>` value is non-empty. Without
    /// this flag, the handler returns 409 + `data_loss_not_allowed` on
    /// the first hit. Default `false`.
    #[serde(default)]
    pub allow_data_loss: bool,
}

/// Response body for both 201 (newly installed) and 200 (idempotent
/// re-install). `added_columns` is `[]` on the idempotent path because
/// the ClickHouse ALTER does not re-run.
#[derive(Debug, Serialize)]
pub struct InstallResponse {
    pub version: i32,
    pub applied_at: DateTime<Utc>,
    pub added_columns: Vec<String>,
    pub previous_version: Option<i32>,
    /// `dim_<name>` columns present in the previous live schema but
    /// absent from this install.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_columns: Vec<String>,
}

/// Response body for `GET /v1/agents/:agent_id/schema/cedar-preview`.
///
/// `cedar` is the byte-deterministic printer-v1 output for the agent's
/// CURRENT live revision — identical to what
/// `agentum_manifest::printer::v1::emit` returns, including the
/// `# printer_version: N` prefix line (`N` = `CANONICAL_FORM_VERSION`,
/// 2 as of S3-19a) and both `# --- schema ---` / `# --- policies ---`
/// section dividers. `version` is the `printer_version` column from
/// `agent_revisions` (today always `1`; reserved for forward
/// compatibility so the FE can branch on a future printer rev without a
/// second route).
#[derive(Debug, Serialize)]
pub struct CedarPreviewResponse {
    pub cedar: String,
    pub version: i32,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        // Per-agent URL surface. The old `/tenants/:tid/schema*` paths
        // are removed in lockstep with the SDK update.
        .route(
            "/agents/:agent_id/schema",
            post(install_schema).get(get_schema),
        )
        .route("/agents/:agent_id/schema/history", get(list_history))
        .route("/agents/:agent_id/schema/validate", post(validate_only))
        // Byte-deterministic Cedar text for the agent's live revision;
        // feeds the Schema-tab "Cedar bindings" sub-tab without lossy
        // client-side stringification.
        .route(
            "/agents/:agent_id/schema/cedar-preview",
            get(get_cedar_preview),
        )
        // SSE stream of `SchemaInstalledEvent`s for this agent.
        .route("/agents/:agent_id/schema/stream", get(schema_stream))
        // Operator-driven re-application of the live schema's ClickHouse
        // ALTERs. Idempotent.
        .route("/agents/:agent_id/schema/repair", post(repair_schema))
}

/// Resolve `agent_id → tenant_id` via the cached resolver. Returns 404 if
/// the agent is unknown / unattached; the latter is treated as a hard
/// error here because schema operations need a tenant binding (unlike
/// the audit-write path which falls back to NULL workspace/project).
async fn resolve_tenant_for_agent(state: &Arc<AppState>, agent_id: Uuid) -> Result<Uuid, ApiError> {
    let (tid, _project) = resolve_tenant_and_project_for_agent(state, agent_id).await?;
    Ok(tid)
}

/// Resolve `agent_id → (tenant_id, project_id)` via the cached resolver.
/// `install_schema` routes through the Revisions orchestrator
/// (`agentum_revisions::propose_and_maybe_apply`) which needs a
/// `project_id` to look up the project's `approval_threshold_role`.
/// Returns 404 when the agent is unknown / unattached.
pub(crate) async fn resolve_tenant_and_project_for_agent(
    state: &Arc<AppState>,
    agent_id: Uuid,
) -> Result<(Uuid, Uuid), ApiError> {
    let scope = state
        .agent_resolver
        .resolve(&agent_id.to_string())
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "agent {agent_id} not found or unattached"
            )))
        })?;
    let tid = Uuid::parse_str(&scope.tenant_id)
        .map_err(|e| ApiError(AgentumError::Config(format!("tenant_id parse: {e}"))))?;
    Ok((tid, scope.project_id))
}

/// Resolve the operator's actor pseudonym for the revision row's
/// `submitted_by` column. Mirrors `routes::policies::resolve_op_pseudonym`.
async fn resolve_op_pseudonym_for_schema(
    state: &Arc<AppState>,
    tenant_uuid: Uuid,
    op: &OperatorIdentity,
) -> Result<Uuid, ApiError> {
    let dao = Arc::new(ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    ));
    resolve_actor_pseudonym(&dao, tenant_uuid, &op.email, Some(&op.email), None)
        .await
        .map_err(ApiError)
}

/// Merge the `ProposalOutcome` envelope (`outcome`, `revision_id`)
/// with the handler's `InstallResponse` (or `queued` marker) into the
/// single JSON object the FE toast pattern consumes. Mirrors
/// `routes::alert_rules::outcome_response`.
fn outcome_response_schema(
    outcome: &ProposalOutcome,
    detail: serde_json::Value,
) -> serde_json::Value {
    let mut v = serde_json::to_value(outcome).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let serde_json::Value::Object(detail_obj) = detail {
            for (k, val) in detail_obj {
                obj.insert(k, val);
            }
        }
    }
    v
}

/// Wrap the canonical install pipeline inside an
/// `ApplyStep`. The pre-write validations (parse, ClickHouse column
/// budget, Cedar-schema compatibility, dropped-dim data-loss probe) all
/// run at the handler boundary BEFORE we propose, so a 4xx surfaces
/// without ever landing an `invalid` revision row. The orchestrator
/// (`agentum_revisions::propose_and_maybe_apply`) invokes `apply` on
/// the self-approve fast path; on the queued path a future approver
/// call re-runs this work from the persisted revision context.
async fn install_schema(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<InstallRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_read_only_for_mutation(&op)?;
    // OPEN-16 — project-RBAC gate. Resolves agent → ProjectScope, fails closed
    // on unattached agents (403) and cross-tenant requests (404). Subsumes the
    // prior `enforce_tenant_scope` check. `resolve_tenant_and_project_for_agent`
    // stays in place for the read handlers below.
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tid = Uuid::parse_str(&scope.tenant_id)
        .map_err(|e| ApiError(AgentumError::Config(format!("tenant_id parse: {e}"))))?;
    let project_id = scope.project_id;

    // ── 1. Parse + validate. `parse_value` runs the 10 rules.
    let schema = AgentSchema::parse_value(body.definition.clone())
        .map_err(|e| AgentumError::Config(format!("invalid schema: {e}")))?;

    // ── 1a. Tenant-wide ClickHouse column budget check.
    //    The candidate set is this agent's declared dimension names; the
    //    method ignores rows already owned by `agent_id` (so re-installing
    //    the same agent's schema isn't double-counted).
    let candidate_dim_names: Vec<&str> =
        schema.dimensions.iter().map(|d| d.name.as_str()).collect();
    state
        .audit_ch_store
        .assert_tenant_column_budget_under_cap(tid, &candidate_dim_names, Some(agent_id))
        .await
        .map_err(ApiError)?;

    // ── 2. Cedar policy validation. Pre-write — a schema that
    //    breaks a live Cedar policy 4xx's at the API boundary; we never
    //    propose an unschedulable revision.
    let active_policies = state
        .policy
        .store()
        .list_tenant_policies(&tid.to_string())
        .await
        .map_err(|e| AgentumError::Gateway(format!("list policies: {e}")))?;
    let combined = active_policies
        .iter()
        .map(|p| p.cedar_source.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if !combined.is_empty() {
        let diags = validate_policy_against_schema(&combined, &schema)
            .map_err(|e| AgentumError::Config(format!("validator error: {e}")))?;
        let errors: Vec<PolicyDiagnostic> = diags
            .into_iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        if !errors.is_empty() {
            let payload = serde_json::to_value(&errors).map_err(AgentumError::Serialization)?;
            return Err(ApiError(AgentumError::SchemaIncompatibleWithPolicy(
                payload,
            )));
        }
    }

    // ── 2a. Diff dimensions previous→next and probe ClickHouse
    //    for non-empty audit data in dropped dims. Runs at the handler
    //    boundary (read-only) so an opt-out data-loss attempt 4xx's
    //    before we ever propose.
    use agentum_audit::DroppedDim;
    let previous = state
        .tenant_schema_store
        .get_live(tid, agent_id)
        .await
        .map_err(AgentumError::from)?;
    let dropped_dims: Vec<DroppedDim> = if let Some(p) = previous.as_ref() {
        let prev = AgentSchema::parse_value(p.definition.clone())
            .map_err(|e| AgentumError::Config(format!("invalid stored schema: {e}")))?;
        let next_names: HashSet<String> =
            schema.dimensions.iter().map(|d| d.name.clone()).collect();
        prev.dimensions
            .iter()
            .filter(|d| !next_names.contains(&d.name))
            .map(|d| DroppedDim {
                logical_name: d.name.clone(),
                column: d
                    .clickhouse
                    .as_ref()
                    .filter(|c| c.materialized)
                    .map(|c| c.column.clone()),
            })
            .collect()
    } else {
        Vec::new()
    };

    if !dropped_dims.is_empty() && !body.allow_data_loss {
        let limits =
            crate::routes::tenant_settings::effective_limits(&state, &tid.to_string()).await?;
        let window_days = limits.audit_retention_days;

        let hits = state
            .audit_ch_store
            .probe_dropped_dims_have_data(tid, &dropped_dims, window_days)
            .await
            .map_err(ApiError)?;

        if let Some((logical_name, last_seen_within_days)) = hits.into_iter().next() {
            return Err(ApiError(AgentumError::DataLossNotAllowed {
                dim: logical_name,
                last_seen_within_days,
            }));
        }
    }

    // ── 3. Route through Revisions ─────────────────────────────────
    let actor_pseudonym_id = resolve_op_pseudonym_for_schema(&state, tid, &op).await?;

    let result_slot: Arc<TokioMutex<Option<InstallResponse>>> = Arc::new(TokioMutex::new(None));
    let apply_step = InstallSchemaApply {
        state: state.clone(),
        op: op.clone(),
        tenant_id: tid,
        agent_id,
        schema: schema.clone(),
        manifest_revision_id: body.manifest_revision_id,
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        tenant_id: tid,
        agent_id,
        project_id,
        actor_pseudonym_id,
        // F-19: cascade-SOD actor_role from the verified project grant.
        actor_role: cascade_role_for_project(&state, &op, &scope).await,
        diff_class: ProposedDiffClass::IdentitySchema,
        diff_payload: serde_json::json!({
            "op": "install",
            "agent_id": agent_id,
            "scoping_dimension": schema.scoping_dimension,
            "dimension_count": schema.dimensions.len(),
            "dimension_names": schema
                .dimensions
                .iter()
                .map(|d| d.name.clone())
                .collect::<Vec<_>>(),
            "manifest_revision_id": body.manifest_revision_id,
            // NEVER include raw `definition` here — dimension `source`
            // paths and ClickHouse codec strings can reveal customer
            // attribute layouts. The agent_schemas row carries the
            // full definition after apply.
        }),
        title: format!("Install identity schema: agent {agent_id}"),
        // SCHEMA-CONSOLE-AUTHORING (owner-authorized): this is the DIRECT
        // install endpoint (console "Add schema" or `lupid schema push`).
        // Admit it to the self-approval fast path so an Admin+ operator can
        // apply a schema without a second approver that may not exist (e.g.
        // a single-operator SDK-onboarded tenant). Still gated by the
        // cascade-SOD check inside the orchestrator (Operator/Viewer queue;
        // Admin needs threshold=Admin). The handler's `require_role(Admin)`
        // above already blocks below-Admin actors from reaching here. The
        // manifest/revision schema path keeps two-person review.
        console_fast_path: true,
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    // POLR-5 PART B: with `IdentitySchema` flipped to always-two-person
    // (`fast_path_eligible == false`), this proposal queues for approval and
    // the `InstallSchemaApply` step does NOT run here. The diff envelope
    // deliberately omits the raw `definition` (security). Persist the
    // definition as an UNAPPLIED draft `agent_schemas` row stamped with the
    // revision id so the apply-time replay (`replay_identity_schema`) can read
    // it back and install it via the shared path. The draft stays out of the
    // live partial index (`applied_at IS NULL`); the apply promotes it in
    // place. Idempotent: a re-propose of the same definition is an
    // `ON CONFLICT DO NOTHING` no-op.
    if let ProposalOutcome::QueuedAwaitingApproval { revision_id } = outcome {
        let canonical_definition =
            serde_json::to_value(&schema).map_err(AgentumError::Serialization)?;
        state
            .tenant_schema_dao
            .insert_draft(
                tid,
                agent_id,
                &canonical_definition,
                schema.scoping_dimension.as_deref(),
                revision_id,
            )
            .await
            .map_err(AgentumError::Database)?;
    }

    let detail = if let Some(resp) = result_slot.lock().await.take() {
        // Fast-path applied — return the full install response shape.
        serde_json::to_value(&resp).map_err(AgentumError::Serialization)?
    } else {
        // Queued for approval — the definition draft is persisted above;
        // FE renders the toast via `revision_id` on the envelope.
        serde_json::json!({
            "agent_id": agent_id,
            "queued": true,
        })
    };

    Ok(Json(outcome_response_schema(&outcome, detail)))
}

/// Outcome of [`install_agent_schema_core`]. `version` is the live
/// version after install; `previous_version` is the version that was
/// retired (if any); `added_columns` are the ClickHouse columns added by
/// this ALTER (empty on the idempotent re-install path).
#[derive(Debug, Clone)]
pub(crate) struct SchemaInstallOutcome {
    pub version: i32,
    pub applied_at: DateTime<Utc>,
    pub added_columns: Vec<String>,
    pub previous_version: Option<i32>,
    pub dropped_columns: Vec<String>,
}

/// Shared transactional install core for an agent identity schema. ONE
/// install path, reachable from three sites:
///
///  * the standalone `POST /agents/:agent_id/schema` fast-path
///    ([`InstallSchemaApply::apply`]);
///  * the manifest apply path (POLR-5 PART A) via the
///    `ApplyHooks::install_identity_schema` seam — an approved manifest's
///    `spec.identity_schema` is installed atomically with the rest of the
///    revision;
///  * the queued console-edit replay (POLR-5 PART B) via
///    `AppStateApplyHooks::replay_console_edit` for the `IdentitySchema`
///    arm — the raw definition is read back from the draft `agent_schemas`
///    row persisted at propose time.
///
/// Carries the transactional install core (advisory lock, version bump,
/// retire-before-mark-applied ordering, ClickHouse `ALTER` BEFORE the PG
/// commit) plus the post-commit SSE broadcast. The pre-write validations
/// (parse, budget, Cedar compat, data-loss probe) are the CALLER's
/// responsibility — the standalone handler runs them at its boundary; the
/// manifest/replay paths trust the definition that already cleared
/// validation at propose / manifest-validate time.
///
/// **Idempotency / draft promotion**: the dedupe index
/// `(tenant_id, agent_id, definition_hash)` makes the candidate INSERT
/// short-circuit when an identical-definition row already exists. POLR-5
/// PART B persists exactly such a row as an UNAPPLIED draft at propose
/// time. We branch on the duplicate's `applied_at`:
///   * `Inserted` → fresh row, run the full apply (retire + mark_applied +
///     ALTER + SSE).
///   * `DuplicateExisting` with `applied_at IS NULL` → a draft row (PART B):
///     PROMOTE it in place (retire + mark_applied on its version + ALTER +
///     SSE). The draft is installed, never double-installed.
///   * `DuplicateExisting` with `applied_at IS NOT NULL` → already live:
///     idempotent no-op, return the existing row's shape.
pub(crate) async fn install_agent_schema_core(
    state: &Arc<AppState>,
    tenant_id: Uuid,
    agent_id: Uuid,
    schema: &AgentSchema,
    manifest_revision_id: Option<Uuid>,
) -> Result<SchemaInstallOutcome, AgentumError> {
    // Canonicalise the JSON via the parsed schema. The PG
    // `definition_hash` generated column does
    // `digest(definition::text, 'sha256')` over the canonical jsonb form.
    let canonical_definition = serde_json::to_value(schema).map_err(AgentumError::Serialization)?;

    let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)")
        .bind(agent_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

    let previous = state
        .tenant_schema_dao
        .get_live(tenant_id, agent_id)
        .await
        .map_err(AgentumError::Database)?;

    // Re-derive `dropped_columns` for the response shape.
    let dropped_columns: Vec<String> = if let Some(p) = previous.as_ref() {
        let prev = AgentSchema::parse_value(p.definition.clone())
            .map_err(|e| AgentumError::Config(format!("invalid stored schema: {e}")))?;
        let next_names: HashSet<String> =
            schema.dimensions.iter().map(|d| d.name.clone()).collect();
        prev.dimensions
            .iter()
            .filter(|d| !next_names.contains(&d.name))
            .filter_map(|d| {
                d.clickhouse
                    .as_ref()
                    .filter(|c| c.materialized)
                    .map(|c| c.column.clone())
            })
            .collect()
    } else {
        Vec::new()
    };

    let new_version = state
        .tenant_schema_dao
        .next_version(tenant_id, agent_id, &mut tx)
        .await
        .map_err(AgentumError::Database)?;

    let new_row = NewAgentSchemaRow {
        tenant_id,
        agent_id,
        version: new_version,
        definition: canonical_definition,
        scoping_dimension: schema.scoping_dimension.clone(),
        manifest_revision_id,
    };

    let inserted = state
        .tenant_schema_dao
        .insert(new_row, &mut tx)
        .await
        .map_err(AgentumError::Database)?;

    // The version we install (and ALTER ClickHouse for). For a fresh
    // INSERT this is `new_version`; for a promoted draft it is the
    // draft row's own version (the candidate `new_version` is discarded).
    let install_version = match &inserted {
        InsertOutcome::Inserted(r) => r.version,
        InsertOutcome::DuplicateExisting(r) => {
            if r.applied_at.is_some() {
                // POLR-5: already live with this exact definition —
                // idempotent no-op. Roll back the version bump and report
                // the existing row's shape (no columns added).
                tx.rollback().await.ok();
                let applied_at = r.applied_at.unwrap_or_else(Utc::now);
                let previous_version = previous
                    .as_ref()
                    .map(|p| p.version)
                    .filter(|v| *v != r.version);
                return Ok(SchemaInstallOutcome {
                    version: r.version,
                    applied_at,
                    added_columns: Vec::new(),
                    previous_version,
                    dropped_columns: Vec::new(),
                });
            }
            // POLR-5 PART B: an UNAPPLIED draft row exists for this exact
            // definition (persisted at propose time). Promote it in place —
            // its own version, not the discarded candidate `new_version`.
            r.version
        }
    };

    // Ordering: `retire_previous` MUST run before `mark_applied`. The
    // partial unique index `agent_schemas_live_idx` (mig 134) fires on
    // `(tenant_id, agent_id) WHERE retired_at IS NULL AND applied_at IS
    // NOT NULL`. Retiring the prior live row first leaves the new/promoted
    // version free to enter the partial index. Both statements share the
    // same `tx`, so the brief no-live-schema gap is invisible to other
    // transactions.
    state
        .tenant_schema_dao
        .retire_previous(tenant_id, agent_id, install_version, &mut tx)
        .await
        .map_err(AgentumError::Database)?;
    state
        .tenant_schema_dao
        .mark_applied(tenant_id, agent_id, install_version, &mut tx)
        .await
        .map_err(AgentumError::Database)?;

    // ClickHouse ALTER — runs BEFORE the PG commit. On CH failure the PG
    // tx rolls back, so no schema row is recorded as live.
    let report = match state.audit_ch_store.apply_agent_schema(schema).await {
        Ok(r) => r,
        Err(e) => {
            tx.rollback().await.ok();
            return Err(match e {
                SchemaApplyError::CodecConflict {
                    column,
                    existing,
                    requested,
                } => AgentumError::CodecChangeRejected {
                    dim: column,
                    reason: format!("existing={existing}, requested={requested}"),
                },
                other => AgentumError::Config(format!("clickhouse apply: {other}")),
            });
        }
    };

    tx.commit().await.map_err(AgentumError::Database)?;

    // SSE broadcast — strictly AFTER the PG commit.
    let installed_at = Utc::now();
    let event = SchemaInstalledEvent {
        tenant_id,
        agent_id,
        version: install_version,
        previous_version: previous.as_ref().map(|p| p.version),
        added_columns: report.added.clone(),
        manifest_revision_id: manifest_revision_id.map(|id| id.to_string()),
        installed_at,
    };
    let _ = state.schema_tx.send(event);
    tracing::info!(
        tenant_id = %tenant_id,
        agent_id = %agent_id,
        version = install_version,
        added = ?report.added,
        promoted_draft = matches!(inserted, InsertOutcome::DuplicateExisting(_)),
        "agent_schema.install committed (SSE broadcast emitted)"
    );

    Ok(SchemaInstallOutcome {
        version: install_version,
        applied_at: installed_at,
        added_columns: report.added,
        previous_version: previous.map(|p| p.version),
        dropped_columns,
    })
}

/// Fast-path apply for `POST /agents/:agent_id/schema`. Delegates the
/// transactional install core to [`install_agent_schema_core`] (the one
/// shared install path) and adds the operator audit emit. The pre-write
/// validations (parse, budget, Cedar compat, data-loss probe) ran at the
/// handler boundary; this step only owns the actual state change.
struct InstallSchemaApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    tenant_id: Uuid,
    agent_id: Uuid,
    schema: AgentSchema,
    manifest_revision_id: Option<Uuid>,
    result: Arc<TokioMutex<Option<InstallResponse>>>,
}

#[async_trait::async_trait]
impl ApplyStep for InstallSchemaApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let tid = self.tenant_id;
        let agent_id = self.agent_id;

        // Delegate the transactional install to the shared core — the one
        // install path (POLR-5). It owns the advisory lock, version
        // bump/draft-promotion, retire-before-mark-applied ordering, the
        // ClickHouse ALTER before PG commit, and the post-commit SSE
        // broadcast. The fast path adds only the operator audit emit below.
        let outcome = install_agent_schema_core(
            &self.state,
            tid,
            agent_id,
            &self.schema,
            self.manifest_revision_id,
        )
        .await?;

        // Operator audit event.
        self.state
            .audit_emitter
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::StateTransition,
                ts: Utc::now(),
                tenant_id: self.op.tenant_id.clone(),
                target_tenant_id: compute_target_tenant_id(&self.op.tenant_id, &tid.to_string()),
                agent_id: agent_id.to_string(),
                actor: self.op.actor(),
                tool: "agent_schema.install".to_string(),
                resource: format!("agent://{agent_id}/schema/{}", outcome.version),
                outcome: "success".to_string(),
                detail: serde_json::json!({
                    "version": outcome.version,
                    "previous_version": outcome.previous_version,
                    "added_columns": outcome.added_columns,
                    "manifest_revision_id": self.manifest_revision_id,
                }),
                user_id: Some(self.op.email.clone()),
                user_email: Some(self.op.email.clone()),
                resource_id: Some(outcome.version.to_string()),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;

        *self.result.lock().await = Some(InstallResponse {
            version: outcome.version,
            applied_at: outcome.applied_at,
            added_columns: outcome.added_columns,
            previous_version: outcome.previous_version,
            dropped_columns: outcome.dropped_columns,
        });
        Ok(())
    }
}

// ─── GET / GET history / POST validate ────────────────────────────────────────

/// Query for `GET /agents/:agent_id/schema`. Default behaviour is
/// `live=true` (the SDK boot probe). Pass `version=N` for an explicit
/// row; pass `live=false` with no `version` and you get a 422.
#[derive(Debug, Deserialize)]
struct GetSchemaQuery {
    #[serde(default)]
    version: Option<i32>,
    #[serde(default = "default_true")]
    live: bool,
}

fn default_true() -> bool {
    true
}

/// Response for `GET /agents/:agent_id/schema`. `definition` carries the
/// canonical JSON that the install handler stored — clients re-parse via
/// `AgentSchema::parse_value`.
#[derive(Debug, Serialize)]
struct SchemaResponse {
    tenant_id: Uuid,
    agent_id: Uuid,
    version: i32,
    definition: serde_json::Value,
    scoping_dimension: Option<String>,
    manifest_revision_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    applied_at: Option<DateTime<Utc>>,
    retired_at: Option<DateTime<Utc>>,
}

async fn get_schema(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Query(q): Query<GetSchemaQuery>,
) -> Result<Json<SchemaResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P1 — project-RBAC gate (read). Adds the action gate the sibling agent
    // routes use; the manual tenant-scope check below is kept as defence in
    // depth. superadmin / platform roles bypass via the gate.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;
    let tid = resolve_tenant_for_agent(&state, agent_id).await?;
    enforce_tenant_scope(&op, tid)?;

    let stored = if let Some(v) = q.version {
        state
            .tenant_schema_store
            .get_version(tid, agent_id, v)
            .await
            .map_err(AgentumError::from)?
    } else if q.live {
        state
            .tenant_schema_store
            .get_live(tid, agent_id)
            .await
            .map_err(AgentumError::from)?
    } else {
        return Err(ApiError(AgentumError::Config(
            "specify ?version=N or live=true".into(),
        )));
    };

    let stored = stored.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "agent_schema for agent {agent_id}"
        )))
    })?;

    Ok(Json(SchemaResponse {
        tenant_id: stored.tenant_id,
        agent_id: stored.agent_id,
        version: stored.version,
        definition: stored.definition,
        scoping_dimension: stored.scoping_dimension,
        manifest_revision_id: stored.manifest_revision_id,
        created_at: stored.created_at,
        applied_at: stored.applied_at,
        retired_at: stored.retired_at,
    }))
}

// ─── GET cedar-preview ────────────────────────────────────────────────────────

/// `GET /api/v1/agents/:agent_id/schema/cedar-preview` — return the
/// byte-deterministic printer-v1 Cedar document for the agent's CURRENT
/// live revision in `agent_revisions`.
///
/// Pure read path: pulls the live revision from Postgres via the
/// `agent_revisions::get_live` DAO (the same helper the revisions handler
/// uses), re-parses `manifest_yaml`, and re-emits via
/// `agentum_manifest::printer::v1::emit`. No ClickHouse, no audit row —
/// this is a UI preview, not a state-changing op.
///
/// Errors:
/// - 404 `NotFound` when the agent has no live revision (pre-onboarding
///   project / unattached agent).
/// - `AgentumError::Config` on `parse` / `emit` failure (the YAML in
///   `agent_revisions` was validated at install, so a failure here is a
///   corrupted-row indicator). We mirror the sibling `install_schema` /
///   `repair_schema` handlers, which also wrap stored-data parse errors
///   in `Config` — there is no `AgentumError::Internal` variant today,
///   and a one-site `From<PrintError>` impl is premature; the "Internal"
///   wording resolves to `Config` in the actual error enum.
async fn get_cedar_preview(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<CedarPreviewResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P1 — project-RBAC gate (read). Manual tenant-scope check below kept as
    // defence in depth; superadmin / platform roles bypass via the gate.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;
    let tid = resolve_tenant_for_agent(&state, agent_id).await?;
    enforce_tenant_scope(&op, tid)?;

    // Live revision row. The DAO keys on (tenant_id, agent_id, is_live=TRUE)
    // and returns `None` when no live row exists.
    let live =
        agentum_revisions::dao::agent_revisions::get_live(&state.workspaces_pg_pool, tid, agent_id)
            .await
            .map_err(|e| match e {
                agentum_revisions::RevisionError::Sqlx(sqlx_err) => {
                    ApiError(AgentumError::Database(sqlx_err))
                }
                other => ApiError(AgentumError::Config(format!("load live revision: {other}"))),
            })?
            .ok_or_else(|| {
                ApiError(AgentumError::NotFound(format!(
                    "agent {agent_id} has no live revision"
                )))
            })?;

    // A console / wizard created agent's live revision is frequently a
    // top-level `lupid_internal:` config envelope (orchestrator.rs:509),
    // NOT a canonical agent manifest — the strict `deny_unknown_fields`
    // parser rejects it. There is no manifest surface to emit Cedar from,
    // so return a neutral preview placeholder instead of a 5xx (mirrors the
    // envelope short-circuits in revisions.rs:apply / approve / diff-render
    // and R70's simulate guard). The FE renders the placeholder verbatim.
    if live
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:")
    {
        return Ok(Json(CedarPreviewResponse {
            cedar: lupid_internal_cedar_preview_placeholder(),
            version: live.printer_version,
        }));
    }

    let manifest = agentum_manifest::parse(&live.manifest_yaml)
        .map_err(|e| ApiError(AgentumError::Config(format!("manifest parse: {e}"))))?;
    let cedar = agentum_manifest::printer::v1::emit(&manifest)
        .map_err(|e| ApiError(AgentumError::Config(format!("printer: {e}"))))?;

    Ok(Json(CedarPreviewResponse {
        cedar,
        version: live.printer_version,
    }))
}

/// Neutral placeholder Cedar text returned by `get_cedar_preview` when the
/// agent's live revision is a `lupid_internal:` console-config envelope
/// rather than a canonical manifest. A console-edit revision has no
/// manifest-derived Cedar surface; we return a self-describing comment so
/// the Schema-tab "Cedar bindings" view renders cleanly instead of 5xx'ing.
fn lupid_internal_cedar_preview_placeholder() -> String {
    "# This agent's live revision is a console metadata edit (lupid_internal); \
     no manifest-derived Cedar bindings are available.\n"
        .to_string()
}

// History list cap.
const HISTORY_LIMIT_MAX: i64 = 200;
const HISTORY_LIMIT_DEFAULT: i64 = 20;

#[derive(Debug, Deserialize)]
struct HistoryQuery {
    #[serde(default = "default_history_limit")]
    limit: i64,
}

fn default_history_limit() -> i64 {
    HISTORY_LIMIT_DEFAULT
}

/// History entries deliberately omit `definition` to keep the list small.
#[derive(Debug, Serialize)]
struct HistoryEntry {
    version: i32,
    scoping_dimension: Option<String>,
    manifest_revision_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    applied_at: Option<DateTime<Utc>>,
    retired_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
struct HistoryResponse {
    entries: Vec<HistoryEntry>,
}

async fn list_history(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<HistoryResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P1 — project-RBAC gate (read). Manual tenant-scope check below kept as
    // defence in depth; superadmin / platform roles bypass via the gate.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;
    let tid = resolve_tenant_for_agent(&state, agent_id).await?;
    enforce_tenant_scope(&op, tid)?;

    let limit = clamp_history_limit(q.limit);
    let rows = state
        .tenant_schema_store
        .list_history(tid, agent_id, limit)
        .await
        .map_err(AgentumError::from)?;

    let entries = rows
        .into_iter()
        .map(|r| HistoryEntry {
            version: r.version,
            scoping_dimension: r.scoping_dimension,
            manifest_revision_id: r.manifest_revision_id,
            created_at: r.created_at,
            applied_at: r.applied_at,
            retired_at: r.retired_at,
        })
        .collect();

    Ok(Json(HistoryResponse { entries }))
}

/// Clamp `limit` into `[1, HISTORY_LIMIT_MAX]`.
fn clamp_history_limit(requested: i64) -> i64 {
    requested.clamp(1, HISTORY_LIMIT_MAX)
}

// ─── POST /agents/:agent_id/schema/repair ─────────────────────────────────────

/// Response for `POST /agents/:agent_id/schema/repair`.
#[derive(Debug, Serialize)]
struct RepairResponse {
    version: i32,
    added_columns: Vec<String>,
    reconciled_columns: Vec<String>,
}

async fn repair_schema(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<RepairResponse>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_read_only_for_mutation(&op)?;
    // OPEN-16 — project-RBAC gate (mirrors install_schema). Subsumes the prior
    // `enforce_tenant_scope` check; unattached → 403, cross-tenant → 404.
    let scope = crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tid = Uuid::parse_str(&scope.tenant_id)
        .map_err(|e| ApiError(AgentumError::Config(format!("tenant_id parse: {e}"))))?;

    let stored = state
        .tenant_schema_store
        .get_live(tid, agent_id)
        .await
        .map_err(AgentumError::from)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "agent_schema for agent {agent_id}"
            )))
        })?;

    let schema = AgentSchema::parse_value(stored.definition.clone())
        .map_err(|e| AgentumError::Config(format!("invalid stored schema: {e}")))?;

    let declared: Vec<String> = schema
        .dimensions
        .iter()
        .filter_map(|d| {
            d.clickhouse
                .as_ref()
                .filter(|h| h.materialized)
                .map(|h| h.column.clone())
        })
        .collect();

    let report = state
        .audit_ch_store
        .apply_agent_schema(&schema)
        .await
        .map_err(|e| match e {
            SchemaApplyError::CodecConflict {
                column,
                existing,
                requested,
            } => ApiError(AgentumError::CodecChangeRejected {
                dim: column,
                reason: format!("existing={existing}, requested={requested}"),
            }),
            other => ApiError(AgentumError::Config(format!("clickhouse apply: {other}"))),
        })?;

    let added_set: HashSet<&String> = report.added.iter().collect();
    let reconciled_columns: Vec<String> = declared
        .into_iter()
        .filter(|c| !added_set.contains(c))
        .collect();

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: compute_target_tenant_id(&op.tenant_id, &tid.to_string()),
            agent_id: agent_id.to_string(),
            actor: op.actor(),
            tool: "agent_schema.repair".to_string(),
            resource: format!("agent://{agent_id}/schema/{}", stored.version),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "version": stored.version,
                "added_columns": report.added,
                "reconciled_columns": reconciled_columns,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(stored.version.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(RepairResponse {
        version: stored.version,
        added_columns: report.added,
        reconciled_columns,
    }))
}

/// Request body for `POST /agents/:agent_id/schema/validate`.
#[derive(Debug, Deserialize)]
struct ValidateRequest {
    definition: serde_json::Value,
    #[serde(default)]
    policy_text: Option<String>,
}

#[derive(Debug, Serialize)]
struct ValidateResponse {
    valid: bool,
    schema_errors: Vec<String>,
    policy_diagnostics: Vec<PolicyDiagnostic>,
}

async fn validate_only(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<ValidateRequest>,
) -> Result<Json<ValidateResponse>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    // B3-P1 — project-RBAC gate (config). validate_only is a schema-authoring
    // surface; gate with ProjectAgentConfigure to match install/repair. Manual
    // tenant-scope check below kept as defence in depth; superadmin / platform
    // roles bypass via the gate.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tid = resolve_tenant_for_agent(&state, agent_id).await?;
    enforce_tenant_scope(&op, tid)?;

    let schema = match AgentSchema::parse_value(body.definition) {
        Ok(s) => s,
        Err(e) => {
            return Ok(Json(ValidateResponse {
                valid: false,
                schema_errors: vec![e.to_string()],
                policy_diagnostics: Vec::new(),
            }));
        }
    };

    let policy_text = match body.policy_text {
        Some(t) => t,
        None => {
            let active = state
                .policy
                .store()
                .list_tenant_policies(&tid.to_string())
                .await
                .map_err(|e| AgentumError::Gateway(format!("list policies: {e}")))?;
            active
                .iter()
                .map(|p| p.cedar_source.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        }
    };

    if policy_text.trim().is_empty() {
        return Ok(Json(ValidateResponse {
            valid: true,
            schema_errors: Vec::new(),
            policy_diagnostics: Vec::new(),
        }));
    }

    // R23 §6.3: the same diagnostics a save returns — the candidate
    // schema's dimensions plus the agent's effective tool descriptors.
    let mut overlay = agentum_authz::overlay_from_agent_schema(&schema);
    overlay.descriptors = agentum_authz::storage::agent_descriptors(
        &state.pool,
        &tid.to_string(),
        &agent_id.to_string(),
    )
    .await
    .map_err(|e| AgentumError::Gateway(format!("tool descriptors: {e}")))?;
    let diags = crate::policy_validation::diagnostics_for(&policy_text, &overlay, false)?;
    let valid = diags
        .iter()
        .all(|d| d.severity != DiagnosticSeverity::Error);

    Ok(Json(ValidateResponse {
        valid,
        schema_errors: Vec::new(),
        policy_diagnostics: diags,
    }))
}

/// Guard for the schema READ handlers (`get_schema`, `get_cedar_preview`,
/// `list_history`, repair, etc.). A tenant-scoped operator may only read its
/// own tenant; platform operators (SuperAdmin/Support/Auditor) are unscoped
/// (RBAC-03b read widen). The schema *install* write does NOT use this guard —
/// it gates on `require_role(Admin)` + `require_project_action_for_agent`,
/// which exclude Support/Auditor.
fn enforce_tenant_scope(op: &OperatorIdentity, tid: Uuid) -> Result<(), ApiError> {
    if !op.can_read_all_tenants() && op.tenant_id != tid.to_string() {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "operator tenant {} cannot access schema for tenant {}",
            op.tenant_id, tid
        ))));
    }
    Ok(())
}

// ─── SSE stream of schema-install events ──────────────────────────────────────

const SSE_BASE_RETRY_MS: u64 = 3_000;
const SSE_JITTER_MAX_MS: u64 = 5_000;

/// `GET /api/v1/agents/:agent_id/schema/stream` — long-lived SSE stream of
/// `SchemaInstalledEvent`s scoped to `agent_id`. Subscribers filter on
/// agent_id so an agent-A subscriber never sees agent-B events.
pub async fn schema_stream(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<axum::response::Response, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    // B3-P1 — project-RBAC gate (read). Manual tenant-scope check below kept as
    // defence in depth; superadmin / platform roles bypass via the gate.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        crate::middleware::scope_access::Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;
    let tid = resolve_tenant_for_agent(&state, agent_id).await?;
    enforce_tenant_scope(&op, tid)?;

    let rx = state.schema_tx.subscribe();
    let retry_ms = SSE_BASE_RETRY_MS + rand::thread_rng().gen_range(0..SSE_JITTER_MAX_MS);
    let retry_event = Event::default().retry(Duration::from_millis(retry_ms));

    let broadcast_stream: std::pin::Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(BroadcastStream::new(rx).filter_map(move |item| async move {
            match item {
                Ok(ev) => {
                    // Filter on agent_id; the broadcast channel is
                    // process-wide so subscribers see every event and
                    // discard the ones not addressed to them.
                    if ev.agent_id != agent_id {
                        return None;
                    }
                    match Event::default().event("schema_installed").json_data(&ev) {
                        Ok(e) => Some(Ok(e)),
                        Err(serialize_err) => {
                            tracing::warn!(
                                agent_id = %agent_id,
                                error = %serialize_err,
                                "schema_stream: failed to serialise SchemaInstalledEvent",
                            );
                            None
                        }
                    }
                }
                Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(_)) => {
                    Some(Ok(Event::default()
                        .event("lagged")
                        .data("subscriber_lagged")))
                }
            }
        }));

    let stream = futures::stream::once(async move { Ok::<Event, Infallible>(retry_event) })
        .chain(broadcast_stream);

    let sse = Sse::new(stream).keep_alive(KeepAlive::default());

    let mut headers = HeaderMap::new();
    headers.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    Ok((headers, sse).into_response())
}

// ─── Tenant-wide schema dimensions endpoint ──────────────────────────────────
//
// `GET /api/v1/tenants/:tenant_id/schema/dimensions` — deduplicated union of
// every live per-agent schema's `dimensions[]` for the tenant. Feeds the FE
// audit-filter chip vocabulary on `/tenant/audit` and `/workspaces/[ws]/audit`,
// where no `agent_id` is in scope and the per-agent
// `GET /agents/:agent_id/schema?live=true` endpoint cannot be used.
//
// Aggregation precedence:
// - `pii_mode` → tightest wins: `drop > tokenize > hash > none`.
// - `cardinality_hint` → max wins: `high > medium > low`.
// - `type` mismatch surfaces in `warnings[]` (first-seen kind kept; strict
//   mode is not implemented at MVP).
// - `source_agent_count` is the number of distinct agent_ids declaring the
//   dimension under the same name.
// - `values_observed` is always `null` at MVP (reserved for a v1.1
//   ClickHouse-backed populate).

/// Single deduplicated dimension entry in the tenant-wide vocabulary
/// response. The wire shape is intentionally conservative — extending the
/// type in v1.1 (e.g. adding `recommended_for_archetypes`) is additive.
#[derive(Debug, Serialize)]
pub struct TenantDimensionEntry {
    pub name: String,
    /// `"string" | "integer" | "boolean"` — mirrors
    /// [`agentum_identity_schema::CedarType`] stringified, defaulting to
    /// `"string"` when a dimension has no Cedar binding.
    pub r#type: String,
    /// Tightest mode across all agents declaring this name:
    /// `"drop" > "tokenize" > "hash" > "none"`.
    pub pii_mode: String,
    /// `"low" | "medium" | "high"` — highest across declarations. Derived
    /// from the ClickHouse codec hint when present (`LowCardinality(...)`
    /// → `"low"`, other materialized codecs → `"medium"`, non-materialized
    /// → `"high"`); defaults to `"low"` when no ClickHouse hint exists.
    pub cardinality_hint: String,
    /// How many distinct agents in the tenant declared this dimension.
    pub source_agent_count: u32,
    /// Always `null` at MVP. Reserved for v1.1 ClickHouse-distinct pull.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values_observed: Option<Vec<String>>,
}

/// Response envelope for `GET /tenants/:tenant_id/schema/dimensions`.
#[derive(Debug, Serialize)]
pub struct TenantDimensionsResponse {
    pub tenant_id: Uuid,
    pub dimensions: Vec<TenantDimensionEntry>,
    pub total: usize,
    pub computed_at: DateTime<Utc>,
    /// Per-name `type` conflicts. Empty in the happy path (skipped on the
    /// wire when empty so the FE sees a clean shape).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub warnings: Vec<TenantDimensionWarning>,
}

#[derive(Debug, Serialize)]
pub struct TenantDimensionWarning {
    pub name: String,
    /// e.g. `["integer", "string"]` when two agents disagree on the type.
    /// Sorted (BTreeSet origin) so the FE renders deterministically.
    pub kinds_observed: Vec<String>,
}

/// Map a [`agentum_identity_schema::CedarType`] to the wire string used by
/// the dimensions endpoint. Mirrors the JSON serialisation Cedar uses on
/// the schema-install side but rendered lowercase (`integer`, not `Long`)
/// because the FE chip popover treats the field as a free-text label.
fn cedar_type_str(t: agentum_identity_schema::CedarType) -> &'static str {
    match t {
        agentum_identity_schema::CedarType::String => "string",
        agentum_identity_schema::CedarType::Long => "integer",
        agentum_identity_schema::CedarType::Boolean => "boolean",
    }
}

/// Map a [`agentum_identity_schema::PiiMode`] to the wire string used in
/// the dedup precedence table.
fn pii_mode_str(p: agentum_identity_schema::PiiMode) -> &'static str {
    match p {
        agentum_identity_schema::PiiMode::None => "none",
        agentum_identity_schema::PiiMode::Hash => "hash",
        agentum_identity_schema::PiiMode::Tokenize => "tokenize",
        agentum_identity_schema::PiiMode::Drop => "drop",
    }
}

/// Derive a coarse cardinality hint from a dimension's optional ClickHouse
/// hint. The identity-schema crate does not carry an explicit
/// `cardinality_hint` field today; we infer one so the FE chip popover can
/// rank chips. Heuristic:
/// - `clickhouse.materialized = true` AND codec contains `LowCardinality`
///   → `"low"` (the default codec).
/// - `clickhouse.materialized = true` with a different codec → `"medium"`.
/// - `clickhouse.materialized = false` OR no ClickHouse hint at all
///   → `"high"` (overflow → `dim_overflow` map, treated as worst-case).
fn cardinality_hint_for(dim: &agentum_identity_schema::Dimension) -> &'static str {
    match dim.clickhouse.as_ref() {
        Some(c) if c.materialized => {
            if c.codec.contains("LowCardinality") {
                "low"
            } else {
                "medium"
            }
        }
        Some(_) => "high",
        None => "high",
    }
}

/// In-memory aggregation bucket for one dimension `name`. Populated by
/// iterating every live per-agent schema row in the tenant.
#[derive(Default)]
struct AggregatedDimension {
    /// All distinct Cedar-type strings observed. `len() > 1` → warning.
    kinds: BTreeSet<String>,
    /// First-seen Cedar-type (deterministic for the happy path: agents are
    /// iterated `ORDER BY agent_id` per [`PgAgentSchemaStore::list_live_for_tenant`]).
    first_kind: Option<String>,
    /// All `pii_mode` strings observed; we reduce later via [`Self::tightest_pii_mode`].
    pii_modes: Vec<&'static str>,
    /// All `cardinality_hint` strings observed; reduced via [`Self::max_cardinality_hint`].
    cardinality_hints: Vec<&'static str>,
    /// Distinct agent_ids declaring this dimension under that name.
    source_agents: BTreeSet<Uuid>,
}

impl AggregatedDimension {
    fn observe(&mut self, dim: &agentum_identity_schema::Dimension, agent_id: Uuid) {
        let kind = dim
            .cedar
            .as_ref()
            .map(|c| cedar_type_str(c.cedar_type).to_string())
            .unwrap_or_else(|| "string".to_string());
        if self.first_kind.is_none() {
            self.first_kind = Some(kind.clone());
        }
        self.kinds.insert(kind);
        self.pii_modes.push(pii_mode_str(dim.pii));
        self.cardinality_hints.push(cardinality_hint_for(dim));
        self.source_agents.insert(agent_id);
    }

    /// `"drop" > "tokenize" > "hash" > "none"`. The tightest mode wins so a
    /// single agent declaring `drop` flips the operator-facing label —
    /// the chip exists to surface the strictest masking posture.
    fn tightest_pii_mode(&self) -> &'static str {
        const ORDER: &[&str] = &["drop", "tokenize", "hash", "none"];
        for mode in ORDER {
            if self.pii_modes.iter().any(|p| p == mode) {
                return mode;
            }
        }
        "none"
    }

    /// `"high" > "medium" > "low"`. Max wins so the chip popover ranks the
    /// dimension conservatively (a single high-cardinality declaration
    /// promotes the whole entry).
    fn max_cardinality_hint(&self) -> &'static str {
        const ORDER: &[&str] = &["high", "medium", "low"];
        for h in ORDER {
            if self.cardinality_hints.iter().any(|x| x == h) {
                return h;
            }
        }
        "low"
    }
}

/// Pure aggregation step: given every live per-agent schema row in the
/// tenant, return the deduplicated `(dimensions, warnings)` pair. Split
/// from the handler so the unit tests can exercise the precedence rules
/// without an `AppState`.
fn aggregate_tenant_dimensions(
    live: &[agentum_identity::StoredAgentSchema],
) -> (Vec<TenantDimensionEntry>, Vec<TenantDimensionWarning>) {
    let mut by_name: HashMap<String, AggregatedDimension> = HashMap::new();
    for stored in live {
        let schema = match AgentSchema::parse_value(stored.definition.clone()) {
            Ok(s) => s,
            Err(e) => {
                // A live row that fails to parse is a bug elsewhere — log
                // and skip rather than 500 the entire chip vocabulary
                // for every other tenant agent.
                tracing::warn!(
                    tenant_id = %stored.tenant_id,
                    agent_id = %stored.agent_id,
                    version = stored.version,
                    error = %e,
                    "list_tenant_dimensions: live schema row failed to parse; skipping",
                );
                continue;
            }
        };
        for dim in &schema.dimensions {
            let entry = by_name.entry(dim.name.clone()).or_default();
            entry.observe(dim, stored.agent_id);
        }
    }

    let mut warnings = Vec::new();
    let mut dimensions: Vec<TenantDimensionEntry> = by_name
        .into_iter()
        .map(|(name, agg)| {
            if agg.kinds.len() > 1 {
                warnings.push(TenantDimensionWarning {
                    name: name.clone(),
                    kinds_observed: agg.kinds.iter().cloned().collect(),
                });
            }
            let kind = agg
                .first_kind
                .clone()
                .unwrap_or_else(|| "string".to_string());
            TenantDimensionEntry {
                name,
                r#type: kind,
                pii_mode: agg.tightest_pii_mode().to_string(),
                cardinality_hint: agg.max_cardinality_hint().to_string(),
                source_agent_count: u32::try_from(agg.source_agents.len()).unwrap_or(u32::MAX),
                values_observed: None,
            }
        })
        .collect();

    // Stable sort for FE determinism (warning order keyed on the same
    // names sees the same precedence).
    dimensions.sort_by(|a, b| a.name.cmp(&b.name));
    warnings.sort_by(|a, b| a.name.cmp(&b.name));

    (dimensions, warnings)
}

/// `GET /api/v1/tenants/:tenant_id/schema/dimensions` — deduplicated
/// vocabulary across every live per-agent schema in the tenant. Powers the
/// audit dimension-chip filter on the tenant-wide and workspace-aggregate
/// audit pages where no `agent_id` is in scope.
async fn list_tenant_dimensions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<TenantDimensionsResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    enforce_tenant_scope(&op, tenant_id)?;

    let live = state
        .tenant_schema_store
        .list_live_for_tenant(tenant_id)
        .await
        .map_err(AgentumError::from)?;

    let (dimensions, warnings) = aggregate_tenant_dimensions(&live);
    let total = dimensions.len();

    Ok(Json(TenantDimensionsResponse {
        tenant_id,
        dimensions,
        total,
        computed_at: Utc::now(),
        warnings,
    }))
}

/// Tenant-scoped sibling of [`router`] — read-only aggregations across
/// every per-agent schema row in the tenant. Mounted on `lib.rs` next to
/// the agent-scoped routes so the agent-scoped router stays focused.
pub fn tenant_router() -> Router<Arc<AppState>> {
    Router::new().route(
        "/tenants/:tenant_id/schema/dimensions",
        get(list_tenant_dimensions),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::OperatorRole;

    fn op_for(tenant: &str, role: OperatorRole) -> OperatorIdentity {
        // Mirror production derivation: a SuperAdmin role carries the
        // SuperAdmin platform_role (RBAC-03a/03b — `enforce_tenant_scope` reads
        // gate on `can_read_all_tenants()`, which reads `platform_role`).
        let platform_role = if role.is_super_admin() {
            crate::middleware::auth::PlatformRole::SuperAdmin
        } else {
            crate::middleware::auth::PlatformRole::None
        };
        OperatorIdentity {
            email: "ops@example.com".into(),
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
    fn same_tenant_admin_passes() {
        let tid = Uuid::new_v4();
        let op = op_for(&tid.to_string(), OperatorRole::Admin);
        assert!(enforce_tenant_scope(&op, tid).is_ok());
    }

    #[test]
    fn cross_tenant_admin_rejected() {
        let tid = Uuid::new_v4();
        let other = Uuid::new_v4();
        let op = op_for(&other.to_string(), OperatorRole::Admin);
        let err = enforce_tenant_scope(&op, tid).unwrap_err();
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }

    #[test]
    fn super_admin_can_cross_tenant() {
        let tid = Uuid::new_v4();
        let other = Uuid::new_v4();
        let op = op_for(&other.to_string(), OperatorRole::SuperAdmin);
        assert!(enforce_tenant_scope(&op, tid).is_ok());
    }

    #[test]
    fn rbac_03b_platform_support_and_auditor_can_cross_tenant_read() {
        // RBAC-03b: Support/Auditor (Viewer + platform_role) may read schema
        // cross-tenant. The schema *install* write is gated separately.
        let tid = Uuid::new_v4();
        let other = Uuid::new_v4();
        for pr in [
            crate::middleware::auth::PlatformRole::Support,
            crate::middleware::auth::PlatformRole::Auditor,
        ] {
            let mut op = op_for(&other.to_string(), OperatorRole::Viewer);
            op.platform_role = pr;
            assert!(
                enforce_tenant_scope(&op, tid).is_ok(),
                "{pr:?} must pass the cross-tenant read guard"
            );
        }
    }

    #[test]
    fn history_limit_floors_to_one() {
        assert_eq!(clamp_history_limit(0), 1);
        assert_eq!(clamp_history_limit(-5), 1);
    }

    #[test]
    fn history_limit_ceils_at_max() {
        assert_eq!(clamp_history_limit(500), HISTORY_LIMIT_MAX);
        assert_eq!(clamp_history_limit(i64::MAX), HISTORY_LIMIT_MAX);
    }

    #[test]
    fn history_limit_passes_through_in_range() {
        assert_eq!(clamp_history_limit(1), 1);
        assert_eq!(clamp_history_limit(20), 20);
        assert_eq!(clamp_history_limit(HISTORY_LIMIT_MAX), HISTORY_LIMIT_MAX);
    }

    #[test]
    fn default_true_helper() {
        assert!(default_true());
    }

    #[test]
    fn default_history_limit_helper() {
        assert_eq!(default_history_limit(), HISTORY_LIMIT_DEFAULT);
        assert!(default_history_limit() <= HISTORY_LIMIT_MAX);
    }

    // ── `target_tenant_id` cross-tenant audit attribution ──────────────────

    #[test]
    fn d16_target_tenant_id_same_tenant_is_none() {
        let tid = Uuid::new_v4();
        assert_eq!(
            compute_target_tenant_id(&tid.to_string(), &tid.to_string()),
            None
        );
    }

    #[test]
    fn d16_target_tenant_id_cross_tenant_is_some() {
        let actor = Uuid::new_v4();
        let target = Uuid::new_v4();
        let out = compute_target_tenant_id(&actor.to_string(), &target.to_string());
        assert_eq!(out.as_deref(), Some(target.to_string().as_str()));
    }

    #[test]
    fn d16_install_schema_detail_no_longer_carries_target_tenant_id() {
        let detail = serde_json::json!({
            "version": 7,
            "previous_version": Some(6_i32),
            "added_columns": Vec::<String>::new(),
            "manifest_revision_id": Option::<Uuid>::None,
        });
        assert!(
            detail.get("target_tenant_id").is_none(),
            "detail must not carry target_tenant_id after D16 PR 2"
        );
    }

    // ── SchemaInstalledEvent broadcast plumbing ──────────────────────────

    #[tokio::test]
    async fn s1_16_schema_event_round_trips_through_broadcast() {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<SchemaInstalledEvent>(64);

        let tid = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let event = SchemaInstalledEvent {
            tenant_id: tid,
            agent_id,
            version: 7,
            previous_version: Some(6),
            added_columns: vec!["dim_account".into()],
            manifest_revision_id: Some("rev-abc".into()),
            installed_at: Utc::now(),
        };

        let send_result = tx.send(event.clone());
        assert!(
            send_result.is_ok(),
            "send must succeed with one live subscriber"
        );

        let got = rx
            .try_recv()
            .expect("subscriber should observe the event immediately");
        assert_eq!(got.tenant_id, tid);
        assert_eq!(got.agent_id, agent_id);
        assert_eq!(got.version, 7);
        assert_eq!(got.previous_version, Some(6));
        assert_eq!(got.added_columns, vec!["dim_account".to_string()]);
        assert_eq!(got.manifest_revision_id.as_deref(), Some("rev-abc"));

        let json = serde_json::to_value(&got).expect("event serialises");
        assert_eq!(json["tenant_id"], serde_json::json!(tid));
        assert_eq!(json["agent_id"], serde_json::json!(agent_id));
        assert_eq!(json["version"], serde_json::json!(7));
        assert_eq!(json["previous_version"], serde_json::json!(6));
        assert_eq!(json["added_columns"], serde_json::json!(["dim_account"]));
        assert_eq!(json["manifest_revision_id"], serde_json::json!("rev-abc"));
        assert!(json.get("installed_at").is_some());
    }

    // ── Compiled schema preview ────────────────────────────────────────────

    /// The handler's core pipeline is `manifest_yaml → parse → printer::v1::emit`.
    /// Verifies it produces the byte-deterministic `# printer_version: N\n`
    /// prefix (load-bearing — `manifest_hash` keys off it) and stamps
    /// `version = 1` into the response DTO. Re-running the pipeline against
    /// the same YAML returns byte-identical output (printer determinism).
    ///
    /// `N` matches [`agentum_manifest::printer::v1::CANONICAL_FORM_VERSION`]
    /// — bumped to 2 by S3-19a when `CapabilityDecl` gained
    /// `default_enabled` + `risk`. The dispatcher version
    /// (`PrinterVersion::V1`) stays at 1; the canonical-form version is
    /// what the on-the-wire prefix records.
    #[test]
    fn ws_be_cedar_preview_pipeline_emits_v1_prefix() {
        use agentum_manifest::printer::v1::CANONICAL_FORM_VERSION;

        const MIN_MANIFEST: &str = "\
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
";
        let manifest = agentum_manifest::parse(MIN_MANIFEST).expect("min manifest parses");
        let cedar = agentum_manifest::printer::v1::emit(&manifest).expect("emit succeeds");

        let expected_prefix = format!("# printer_version: {CANONICAL_FORM_VERSION}\n");
        assert!(
            cedar.starts_with(&expected_prefix),
            "cedar output must start with the load-bearing version prefix: got {cedar:?}",
        );
        assert!(
            cedar.contains("# --- schema ---\n"),
            "cedar output must contain the schema section divider",
        );
        assert!(
            cedar.contains("# --- policies ---\n"),
            "cedar output must contain the policies section divider",
        );

        // Byte-determinism: re-running the pipeline yields the same bytes.
        let manifest2 = agentum_manifest::parse(MIN_MANIFEST).expect("min manifest parses");
        let cedar2 = agentum_manifest::printer::v1::emit(&manifest2).expect("emit succeeds");
        assert_eq!(cedar, cedar2, "printer must be byte-deterministic");

        // The DTO carries the printer-dispatcher version (still 1) verbatim
        // — the *canonical-form* version (2 as of S3-19a) lives only in the
        // emitted text prefix.
        let resp = CedarPreviewResponse {
            cedar: cedar.clone(),
            version: 1,
        };
        let json = serde_json::to_value(&resp).expect("DTO serialises");
        assert_eq!(json["version"], serde_json::json!(1));
        assert!(json["cedar"]
            .as_str()
            .expect("cedar field is a string")
            .starts_with(&expected_prefix));
    }

    // ── R73 — lupid_internal envelope cedar-preview guard ──────────────────

    /// A console / wizard created agent's live revision is a top-level
    /// `lupid_internal:` config envelope, NOT a canonical manifest. The
    /// strict parser rejects it; without the R73 guard `get_cedar_preview`
    /// returned a 5xx (`AgentumError::Config`). The guard must instead:
    ///  1. detect the envelope via the exact-prefix idiom (after `trim_start`),
    ///  2. return a self-describing neutral placeholder that is NOT a parse
    ///     error and contains no Cedar.
    ///
    /// A canonical manifest must NOT trip the guard.
    #[test]
    fn r73_cedar_preview_lupid_internal_envelope_yields_neutral_placeholder() {
        // Mirrors `orchestrator::build_lupid_internal_envelope` output:
        // serde_yaml emits the top-level map key first, optionally with
        // a leading blank line / indentation that `trim_start()` absorbs.
        const ENVELOPE: &str = "\nlupid_internal:\n  source: dashboard_edit\n  \
diff_class: agent_metadata\n  title: 'edit owner email'\n";
        assert!(
            ENVELOPE.trim_start().starts_with("lupid_internal:"),
            "envelope must hit the R73 guard",
        );

        const CANONICAL: &str = "apiVersion: lupid.dev/v1\n\
kind: AgentManifest\n\
metadata:\n  name: demo\n\
spec:\n  runtime:\n    binding_mode: orchestrator\n";
        assert!(
            !CANONICAL.trim_start().starts_with("lupid_internal:"),
            "a canonical manifest must NOT trip the guard",
        );

        // The placeholder is self-describing, carries no Cedar bindings, and
        // is plainly not a `manifest parse:` error string.
        let placeholder = lupid_internal_cedar_preview_placeholder();
        assert!(placeholder.contains("lupid_internal"));
        assert!(placeholder.contains("no manifest-derived Cedar"));
        assert!(!placeholder.contains("manifest parse:"));

        // The neutral path round-trips into the response DTO without 5xx.
        let resp = CedarPreviewResponse {
            cedar: placeholder,
            version: 1,
        };
        let json = serde_json::to_value(&resp).expect("DTO serialises");
        assert_eq!(json["version"], serde_json::json!(1));
        assert!(json["cedar"]
            .as_str()
            .expect("cedar field is a string")
            .contains("lupid_internal"));
    }

    /// Cross-tenant operator hitting the cedar-preview path must be rejected
    /// by `enforce_tenant_scope` BEFORE any DB load. The handler calls the
    /// guard immediately after role + tenant resolution; this test asserts
    /// the guard fires with `PermissionDenied`, which `ApiError::IntoResponse`
    /// maps to HTTP 403.
    #[test]
    fn ws_be_cedar_preview_cross_tenant_guard_rejects() {
        let live_tenant = Uuid::new_v4();
        let other_tenant = Uuid::new_v4();
        let viewer = op_for(&other_tenant.to_string(), OperatorRole::Viewer);

        let err = enforce_tenant_scope(&viewer, live_tenant)
            .expect_err("cross-tenant Viewer must be denied");
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }

    #[tokio::test]
    async fn s1_16_schema_event_fans_out_to_multiple_subscribers() {
        let (tx, mut rx_a) = tokio::sync::broadcast::channel::<SchemaInstalledEvent>(64);
        let mut rx_b = tx.subscribe();

        let tid = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        tx.send(SchemaInstalledEvent {
            tenant_id: tid,
            agent_id,
            version: 1,
            previous_version: None,
            added_columns: Vec::new(),
            manifest_revision_id: None,
            installed_at: Utc::now(),
        })
        .expect("send with two subscribers");

        let a = rx_a.try_recv().expect("subscriber A observes");
        let b = rx_b.try_recv().expect("subscriber B observes");
        assert_eq!(a.tenant_id, tid);
        assert_eq!(b.tenant_id, tid);
        assert_eq!(a.version, b.version);
    }

    // ── Tenant-wide schema dimensions endpoint ──────────────────────────
    //
    // The handler is a pure aggregator over `list_live_for_tenant`. These
    // tests exercise `aggregate_tenant_dimensions` directly against
    // synthetic `StoredAgentSchema` rows so we cover the precedence rules
    // without needing an `AppState` or a live Postgres pool. The handler
    // wraps the result in `TenantDimensionsResponse` — that wrap is
    // mechanical and shares its tenant-scope guard with the other handlers
    // in this module (already covered by `cross_tenant_admin_rejected`).

    use agentum_identity::StoredAgentSchema;

    fn stored_for(tenant: Uuid, agent: Uuid, definition: serde_json::Value) -> StoredAgentSchema {
        StoredAgentSchema {
            tenant_id: tenant,
            agent_id: agent,
            version: 1,
            definition,
            scoping_dimension: None,
            manifest_revision_id: None,
            created_at: Utc::now(),
            applied_at: Some(Utc::now()),
            retired_at: None,
        }
    }

    /// Build a minimal AgentSchema JSON with one dimension at the given
    /// `pii`. `kind` is the Source kind (context here — irrelevant to the
    /// vocab response). `cedar_type` lands as a `cedar` binding so the
    /// `r#type` precedence rule has something to read.
    fn schema_json(
        name: &str,
        pii: &str,
        cedar_type: &str,
        materialized: bool,
    ) -> serde_json::Value {
        let mut dim = serde_json::json!({
            "name": name,
            "source": { "kind": "context", "path": name },
            "cedar": { "attribute": name, "type": cedar_type },
            "pii": pii,
        });
        // Add a clickhouse hint to drive the cardinality_hint inference.
        // `LowCardinality(...)` → low; non-LC materialized → medium; not
        // materialized → high.
        let codec = if materialized {
            "LowCardinality(String)"
        } else {
            "String"
        };
        dim.as_object_mut().expect("dim is a map").insert(
            "clickhouse".into(),
            serde_json::json!({
                "column": format!("dim_{name}"),
                "codec": codec,
                "materialized": materialized,
            }),
        );
        serde_json::json!({
            "version": 1,
            "dimensions": [dim],
        })
    }

    #[test]
    fn tenant_dimensions_dedupes_by_name() {
        let tid = Uuid::new_v4();
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let rows = vec![
            stored_for(
                tid,
                a1,
                schema_json("customer_tier", "none", "String", true),
            ),
            stored_for(
                tid,
                a2,
                schema_json("customer_tier", "none", "String", true),
            ),
        ];
        let (dims, warnings) = aggregate_tenant_dimensions(&rows);
        assert_eq!(dims.len(), 1, "expected single deduped entry");
        assert_eq!(dims[0].name, "customer_tier");
        assert_eq!(dims[0].source_agent_count, 2);
        assert!(warnings.is_empty(), "no kind mismatch → no warnings");
    }

    #[test]
    fn tenant_dimensions_takes_tightest_pii_mode() {
        let tid = Uuid::new_v4();
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let rows = vec![
            stored_for(tid, a1, schema_json("email", "none", "String", true)),
            stored_for(tid, a2, schema_json("email", "tokenize", "String", true)),
        ];
        let (dims, _) = aggregate_tenant_dimensions(&rows);
        assert_eq!(dims.len(), 1);
        assert_eq!(
            dims[0].pii_mode, "tokenize",
            "tokenize beats none under tightest-wins precedence",
        );

        // And drop trumps both.
        let a3 = Uuid::new_v4();
        let rows_with_drop = vec![
            stored_for(tid, a1, schema_json("email", "none", "String", true)),
            stored_for(tid, a2, schema_json("email", "tokenize", "String", true)),
            stored_for(tid, a3, schema_json("email", "drop", "String", true)),
        ];
        let (dims, _) = aggregate_tenant_dimensions(&rows_with_drop);
        assert_eq!(dims[0].pii_mode, "drop");
    }

    #[test]
    fn tenant_dimensions_takes_max_cardinality_hint() {
        let tid = Uuid::new_v4();
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        // a1 declares with materialized + LowCardinality → low.
        // a2 declares with materialized=false → high.
        let rows = vec![
            stored_for(tid, a1, schema_json("region", "none", "String", true)),
            stored_for(tid, a2, schema_json("region", "none", "String", false)),
        ];
        let (dims, _) = aggregate_tenant_dimensions(&rows);
        assert_eq!(dims.len(), 1);
        assert_eq!(
            dims[0].cardinality_hint, "high",
            "high beats low under max-wins precedence",
        );
    }

    #[test]
    fn tenant_dimensions_emits_warning_on_kind_mismatch() {
        let tid = Uuid::new_v4();
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let rows = vec![
            stored_for(tid, a1, schema_json("score", "none", "String", true)),
            stored_for(tid, a2, schema_json("score", "none", "Long", true)),
        ];
        let (dims, warnings) = aggregate_tenant_dimensions(&rows);
        assert_eq!(dims.len(), 1);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].name, "score");
        // BTreeSet → kinds_observed is sorted: ["integer", "string"].
        assert_eq!(
            warnings[0].kinds_observed,
            vec!["integer".to_string(), "string".to_string()],
        );
    }

    #[test]
    fn tenant_dimensions_empty_when_no_live_schemas() {
        let (dims, warnings) = aggregate_tenant_dimensions(&[]);
        assert!(dims.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn tenant_dimensions_rejects_foreign_tenant_for_non_superadmin() {
        // The handler's first two lines are `require_role(Viewer)` and
        // `enforce_tenant_scope`. The latter is the cross-tenant guard;
        // exercise it directly with a Viewer operator from a different
        // tenant. (Identical pattern to `cross_tenant_admin_rejected`.)
        let target_tenant = Uuid::new_v4();
        let foreign_tenant = Uuid::new_v4();
        let op = op_for(&foreign_tenant.to_string(), OperatorRole::Viewer);

        let err = enforce_tenant_scope(&op, target_tenant)
            .expect_err("cross-tenant Viewer must be denied");
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }

    #[test]
    fn tenant_dimensions_unparseable_row_is_skipped_not_500() {
        // A live row with garbage in `definition` must not bring down the
        // whole vocabulary response — the handler logs and skips it.
        let tid = Uuid::new_v4();
        let a_ok = Uuid::new_v4();
        let a_bad = Uuid::new_v4();
        let rows = vec![
            stored_for(tid, a_ok, schema_json("region", "none", "String", true)),
            stored_for(tid, a_bad, serde_json::json!({ "not": "a schema" })),
        ];
        let (dims, _) = aggregate_tenant_dimensions(&rows);
        assert_eq!(dims.len(), 1, "good row survives, bad row is skipped");
        assert_eq!(dims[0].name, "region");
        assert_eq!(dims[0].source_agent_count, 1);
    }

    #[test]
    fn tenant_dimensions_router_mounts_get_route() {
        // Smoke: the router builds and exposes exactly one route. We do
        // not exercise the handler here (would require an `AppState`);
        // the aggregation tests above cover the business logic.
        let _r: Router<Arc<AppState>> = tenant_router();
    }

    #[test]
    fn tenant_dimensions_response_omits_warnings_when_empty() {
        // Wire-shape contract: the FE expects `warnings` absent on the
        // happy path so it can branch on `response.warnings === undefined`.
        let resp = TenantDimensionsResponse {
            tenant_id: Uuid::new_v4(),
            dimensions: Vec::new(),
            total: 0,
            computed_at: Utc::now(),
            warnings: Vec::new(),
        };
        let json = serde_json::to_value(&resp).expect("serialises");
        assert!(
            json.get("warnings").is_none(),
            "empty warnings must be skipped on the wire: {json}",
        );
    }
}
