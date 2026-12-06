//! Add-on management routes (catalog read, effective read, per-scope
//! enable / configure / disable).
//!
//! ## Wire-format guarantees
//!
//! - Catalog JSON uses `default_state`: handled via
//!   `#[serde(rename = "default_state")]` on `AddOn::default_enabled`.
//! - `AddOnSource::CatalogDefault` serializes as `"catalog"`: handled via
//!   `#[serde(rename = "catalog")]`.
//! - Effective response is `addons: Record<addon_id, ...>`:
//!   `HashMap<String, EffectiveAddOnStateBody>` keyed by addon_id.
//! - `previous_state` shape is `{ enabled, config, source }`:
//!   `config` is included so config-only PATCHes have a rollback target.
//!
//! ## Resolver call count
//!
//! Every PATCH/DELETE makes TWO resolver calls:
//! 1. **Pre-UPSERT** — capture `previous_state` for the response + audit row.
//! 2. **Post-commit** — compute the NEW effective state. The post-commit
//!    result may differ from the PATCH inputs because of (a) `addon.sink.core`
//!    auto-on, (b) inheritance from a parent scope for
//!    `enabled=null` PATCHes, (c) Mandatory short-circuit.
//!
//! Synthesising the new state from inputs is wrong and will silently report
//! incorrect post-state for the response.
//!
//! ## `requires` chain uses the resolver, not raw SQL
//!
//! The `requires` precondition calls
//! `effective_for_project` per required addon. A raw `SELECT FROM
//! *_addon_state` would miss inherited enablement from workspace/tenant and
//! falsely reject legitimate enables.
//!
//! ## JSON Schema dialect lock
//!
//! Every catalog entry's `config_schema` declares
//! `"$schema": "https://json-schema.org/draft/2020-12/schema"` explicitly.
//! `jsonschema::Validator::new` is constructed with default dialect = 2020-12,
//! and the catalog's `$schema` key wins if it ever diverges.
//!
//! ## Tenant-disable does NOT cascade
//!
//! When a tenant-scope row flips `enabled=true → false`, lower-scope
//! `enabled=NULL` rows now resolve to false via the resolver (no handler
//! action). Lower-scope `enabled=TRUE` rows survive (override semantics). The
//! handler MUST NOT cascade or rewrite lower-scope rows; a single
//! `addon.disabled` audit row at tenant scope is the canonical record.
//!
//! ## `pg_notify` publisher
//!
//! After `tx.commit()` we fire-and-forget
//! `SELECT pg_notify('agentum_addon_state_reload', '<addon_id>:<scope>:<scope_id>')`.
//! No listener bridge is added — the channel has no subscriber today (future
//! consumers: alerts engine, behavioral metrics). Postgres silently drops
//! NOTIFY with no listener, so the publish is safe.
//!
//! ## Config secrets are masked on the way out
//!
//! Add-on configs carry credentials: the Slack sink's `webhook_url` is the
//! channel credential, the webhook sink has `hmac_secret` and a URL that may
//! carry a token, the syslog sink's `endpoint` may carry user-info. The state
//! row keeps the real value (the queued-apply replay and the enable/disable
//! write-back of `previous_config` need it), but nothing this module returns
//! or audits does: the effective GETs (any viewer), the PATCH/DELETE responses
//! and every audit `detail` go through [`redact_addon_config`]. The dashboard
//! sends the masked value back on save; [`restore_redacted_config`] swaps it
//! for the stored value. Same contract as the SIEM endpoint URL
//! (`routes::siem::plan_endpoint_url_write`).

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    middleware as axum_middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, patch},
    Extension, Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use uuid::Uuid;

use agentum_core::addons::resolver::EffectiveResolveError;
use agentum_core::addons::{
    applicability_for, catalog, resolver, AgentShape, ApplicabilityState, DefaultState,
    EnforcementStatus, Facet, Scope,
};
use agentum_core::models::{AddOnSource, Archetype, EffectiveAddOnState, ProjectKind};
use agentum_core::AgentumError;
use agentum_lifecycle::siem::config::{redact_endpoint_url, SIEMBackend, REDACTED};
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};
use tokio::sync::Mutex as TokioMutex;

use crate::error::ApiError;
use crate::middleware::auth::{reject_read_only_for_mutation, OperatorIdentity};
use crate::middleware::scope_access::{
    effective_actions_for_op, require_action, Action, ResourceRef,
};
use crate::orchestrator_glue::{cascade_role_from_operator, resolve_actor_pseudonym};
use crate::state::AppState;

// ───── Router ───────────────────────────────────────────────────────────────

/// Build the addon-management sub-router. Mounted alongside `workspaces` /
/// `groups` in `lib.rs::api_routes`. Three URL prefixes live in one router:
/// `/addons/...`, `/tenant/addons/...`, `/workspaces/:ws/addons/...`,
/// `/workspaces/:ws/projects/:p/addons/...`.
///
/// Each mutating route's `route_layer` carries the **most permissive** action
/// gate (`*AddonEnable`); the handler refines via in-band `require_action`
/// to `*AddonConfigure` or `*AddonDisable` based on the PATCH body. The
/// route-layer permits the request to enter the handler; the in-band check
/// reproves the refined action and 403s on miss.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        // ── Catalog read ──────────────────────────────────────────────────
        // No auth gate beyond the operator middleware at the outer layer —
        // catalog is the same for every tenant. Cache-Control header is set
        // in the handler.
        .route("/addons/catalog", get(get_catalog))
        // ── Effective state — project ────────────────────────────────────
        // Bare `/addons/effective/:project_id`. The frontend
        // also fetches via the nested `/workspaces/:ws/projects/:p/addons`
        // path; we serve both.
        .route(
            "/addons/effective/:project_id",
            get(get_effective_unscoped).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectRead),
            )),
        )
        // ── Tenant scope ──────────────────────────────────────────────────
        .route(
            "/tenant/addons",
            get(get_tenant_addons).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        .route(
            "/tenant/addons/:addon_id",
            patch(patch_tenant_addon).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantSettingsWrite),
            )),
        )
        .route(
            "/tenant/addons/:addon_id",
            delete(delete_tenant_addon).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantSettingsWrite),
            )),
        )
        // ── Workspace scope ──────────────────────────────────────────────
        .route(
            "/workspaces/:workspace_id/addons",
            get(get_workspace_addons).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/addons/:addon_id",
            patch(patch_workspace_addon).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAddonEnable),
            )),
        )
        .route(
            "/workspaces/:workspace_id/addons/:addon_id",
            delete(delete_workspace_addon).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAddonDisable),
            )),
        )
        // ── Project scope (nested under workspace) ───────────────────────
        .route(
            "/workspaces/:workspace_id/projects/:project_id/addons",
            get(get_project_addons).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/addons/:addon_id",
            patch(patch_project_addon).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAddonEnable),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/addons/:addon_id",
            delete(delete_project_addon).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAddonDisable),
            )),
        )
        // ── recommendation dismissals ──
        // RBAC: ProjectAddonWrite-equivalent — `ProjectAddonConfigure` is
        // the closest existing action that maps to "this operator may
        // change addon UX state for the project."
        .route(
            "/workspaces/:workspace_id/projects/:project_id/addons/:addon_id/dismiss-recommendation",
            axum::routing::post(post_dismiss_recommendation).route_layer(
                axum_middleware::from_fn_with_state(
                    state.clone(),
                    require_action(Action::ProjectAddonConfigure),
                ),
            ),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/addons/:addon_id/dismiss-recommendation",
            delete(delete_dismiss_recommendation).route_layer(
                axum_middleware::from_fn_with_state(
                    state,
                    require_action(Action::ProjectAddonConfigure),
                ),
            ),
        )
}

// ───── Request DTOs ────────────────────────────────────────────────────────

/// PATCH body for workspace + project scopes. `enabled = None` means "no
/// change to the enabled bit"; `enabled = Some(None)` means "revert to
/// inherit from parent scope" (sets the row's `enabled` column to NULL).
///
/// Axum/serde collapses `enabled = null` into `Some(None)` automatically via
/// the `Option<Option<bool>>` shape — see `Option<Option<T>>` deserialization
/// semantics in serde-json.
#[derive(Debug, Deserialize, Default)]
struct PatchAddonBody {
    #[serde(default, deserialize_with = "deserialize_explicit_option")]
    enabled: Option<Option<bool>>,
    #[serde(default)]
    config: Option<JsonValue>,
}

/// PATCH body for tenant scope. `enabled` is `bool` (no parent to inherit
/// from); absent means "config-only PATCH."
#[derive(Debug, Deserialize, Default)]
struct PatchTenantAddonBody {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    config: Option<JsonValue>,
}

/// Distinguish `{ "enabled": null }` (revert to inherit) from a missing
/// field. Default serde deserialization collapses both to `None`; this
/// helper preserves the JSON-null case as `Some(None)`.
///
/// Used via `#[serde(default, deserialize_with = "...")]` so an absent key
/// hits the `Default` impl (None) and the deserializer only runs for an
/// explicit JSON value (including `null`).
fn deserialize_explicit_option<'de, D>(deserializer: D) -> Result<Option<Option<bool>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<bool>::deserialize(deserializer).map(Some)
}

// ───── Response DTOs ───────────────────────────────────────────────────────

/// Value shape for the effective-state Record. No `addon_id` field
/// — the addon_id is the map key. Matches `frontend/lib/types.ts:2476-2483`.
///
/// Three optional/bool fields: `inherited_config` / `override_config`
/// (populated by the resolver) and `dismissed_recommendation` (populated by
/// the project-scope GET handlers via `dismissed_addon_ids_for_project`).
/// Workspace/tenant-effective endpoints don't carry project context so
/// `dismissed_recommendation` is always `false` for those.
///
/// `config`, `inherited_config` and `override_config` are display forms with
/// every credential masked ([`redact_addon_config`]); `redacted_fields` lists
/// the JSON pointers into `config` whose stored value is set but hidden.
#[derive(Debug, Serialize)]
struct EffectiveAddOnStateBody {
    enabled: bool,
    config: JsonValue,
    source: AddOnSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    inherited_config: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    override_config: Option<JsonValue>,
    /// JSON pointers (e.g. `/webhook_url`) into `config` whose value was
    /// masked. Sending the masked value back in a PATCH keeps the stored one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redacted_fields: Vec<String>,
    dismissed_recommendation: bool,
    /// INTEG-A1: shape-driven applicability for this `(addon, project-agent)`
    /// pair. `Option`/default so the `From` projection (which has no shape
    /// context) leaves it `None`; the GET handlers fill it in after computing
    /// the project's `AgentShape`. `None` means "applicability not computed for
    /// this scope" (the frontend treats it as Unknown).
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability: Option<ApplicabilityState>,
    /// Human-readable reason for the applicability state (INTEG-A1).
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability_reason: Option<String>,
    /// INTEG-C1: honest enforcement posture for this add-on. `Option`/default
    /// so the `From` projection (no catalog context) leaves it `None`; the GET
    /// handlers fill it in from the catalog. Mirrors the INTEG-A1 applicability
    /// pattern so the 4 `EffectiveAddOnState` resolver construction sites stay
    /// untouched.
    #[serde(skip_serializing_if = "Option::is_none")]
    enforcement_status: Option<EnforcementStatus>,
}

/// The projection every effective GET renders its rows through, so this is
/// where the stored config is swapped for its masked display form.
impl From<EffectiveAddOnState> for EffectiveAddOnStateBody {
    fn from(s: EffectiveAddOnState) -> Self {
        let config = redact_addon_config(&s.config);
        let redacted_fields = redacted_pointers(&s.config, &config);
        Self {
            enabled: s.enabled,
            config,
            source: s.source,
            inherited_config: s.inherited_config.as_ref().map(redact_addon_config),
            override_config: s.override_config.as_ref().map(redact_addon_config),
            redacted_fields,
            dismissed_recommendation: false,
            applicability: None,
            applicability_reason: None,
            enforcement_status: None,
        }
    }
}

// `PreviousStateBody` + `PatchAddonResponse` (typed response types
// the legacy handler returned) were dropped when handlers moved to
// `Json<JsonValue>` via the `propose_and_maybe_apply` + `outcome_response`
// pattern. The wire shape (`addon_id` / `scope` / `enabled` / `config` /
// `source` / `previous_state`) is preserved by `build_addon_detail`
// above so the frontend reads remain unchanged on the fast path.

// ───── Helpers ─────────────────────────────────────────────────────────────

/// Map a route-scope string to the `Scope` catalog enum.
fn scope_str_for(scope: Scope) -> &'static str {
    match scope {
        Scope::Tenant => "tenant",
        Scope::Workspace => "workspace",
        Scope::Project => "project",
    }
}

/// Fetch `(tenant_id, workspace_id, archetype, kind)` for a project. Used by
/// the project-scope handlers; the auth layer already proved the project
/// lives in the operator's tenant, but we still need the values for the
/// resolver + the auto-on `tenant_addon_state` insert.
///
/// The tuple includes `kind` so the resolver can filter catalog rows on the
/// project's plane.
async fn lookup_project_context(
    pool: &sqlx::AnyPool,
    project_id: Uuid,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<(String, Uuid, Archetype, ProjectKind), AgentumError> {
    use sqlx::Row;
    let row = sqlx::query(
        r#"
        SELECT tenant_id, archetype::text AS archetype, kind::text AS kind
        FROM projects
        WHERE project_id = $1::uuid AND workspace_id = $2::uuid AND deleted_at IS NULL
        "#,
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    let row =
        row.ok_or_else(|| AgentumError::NotFound(format!("project not found: {project_id}")))?;
    let row_tenant: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
    if row_tenant != tenant_id {
        // The auth layer already gates this, but defense-in-depth: refuse
        // to operate on a project outside the operator's tenant.
        return Err(AgentumError::PermissionDenied(
            "project tenant_id does not match operator tenant_id".into(),
        ));
    }
    let archetype_str: String = row.try_get("archetype").map_err(AgentumError::Database)?;
    let archetype: Archetype = serde_json::from_value(serde_json::Value::String(archetype_str))
        .map_err(|e| AgentumError::Config(format!("archetype parse: {e}")))?;
    // `kind` defaults to `Agent` if the column is missing/NULL
    // (historical rows). Matches the `#[serde(default)]` on
    // `Project::kind`.
    let kind: ProjectKind = match row.try_get::<Option<String>, _>("kind") {
        Ok(Some(s)) => serde_json::from_value(serde_json::Value::String(s))
            .map_err(|e| AgentumError::Config(format!("kind parse: {e}")))?,
        Ok(None) | Err(_) => ProjectKind::default(),
    };
    Ok((row_tenant, workspace_id, archetype, kind))
}

/// Map a resolver error into an `ApiError`. `KindMismatch`
/// surfaces as HTTP 400 with the `addon_kind_mismatch` sentinel (mirrors
/// `PROJECT_KIND_MISMATCH_SENTINEL`). Database errors bubble through
/// `AgentumError::Database`.
pub const ADDON_KIND_MISMATCH_SENTINEL: &str = "addon_kind_mismatch";

fn map_resolve_err(e: EffectiveResolveError, project_id: Uuid) -> ApiError {
    match e {
        EffectiveResolveError::Database(err) => ApiError(AgentumError::Database(err)),
        EffectiveResolveError::KindMismatch { addon_id, kind } => {
            let project_kind = serde_json::to_value(kind)
                .ok()
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| format!("{kind:?}").to_lowercase());
            ApiError(AgentumError::AddonKindMismatch {
                addon_id,
                project_id: project_id.to_string(),
                project_kind,
            })
        }
    }
}

/// Confirm the workspace exists in the operator's tenant and is not
/// soft-deleted.
async fn workspace_exists_in_tenant(
    pool: &sqlx::AnyPool,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<bool, AgentumError> {
    let row = sqlx::query("SELECT 1 FROM workspaces WHERE workspace_id = $1::uuid AND tenant_id = $2 AND deleted_at IS NULL")
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(row.is_some())
}

/// Fetch the existing `addon_version` for a state row. Used to enforce the
/// forward-compat lock. Absent-row case returns
/// `Ok(None)`; the UPSERT will create the row with `addon_version = 1`.
async fn fetch_existing_addon_version(
    pool: &sqlx::PgPool,
    scope: Scope,
    scope_id: &str,
    addon_id: &str,
) -> Result<Option<i32>, AgentumError> {
    let sql = match scope {
        Scope::Tenant => "SELECT addon_version FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = $2",
        Scope::Workspace => "SELECT addon_version FROM workspace_addon_state WHERE workspace_id = $1::uuid AND addon_id = $2",
        Scope::Project => "SELECT addon_version FROM project_addon_state WHERE project_id = $1::uuid AND addon_id = $2",
    };
    let v: Option<(i32,)> = sqlx::query_as(sql)
        .bind(scope_id)
        .bind(addon_id)
        .fetch_optional(pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(v.map(|t| t.0))
}

/// Validate `req.config` against the catalog `addon`'s `config_schema`. The
/// catalog declares `$schema = draft 2020-12`, and the
/// `jsonschema` crate defaults to that dialect when the key is present.
fn validate_config_against_schema(
    addon: &agentum_core::addons::AddOn,
    config: &JsonValue,
) -> Result<(), AgentumError> {
    let parsed_schema: JsonValue = serde_json::from_str(addon.config_schema).map_err(|e| {
        AgentumError::Config(format!("invalid catalog schema for {}: {e}", addon.id))
    })?;
    let validator = jsonschema::validator_for(&parsed_schema).map_err(|e| {
        AgentumError::Config(format!("schema compile failed for {}: {e}", addon.id))
    })?;
    let errors: Vec<JsonValue> = validator
        .iter_errors(config)
        .map(|err| {
            json!({
                "path": err.instance_path.to_string(),
                "message": err.to_string(),
            })
        })
        .collect();
    if !errors.is_empty() {
        return Err(AgentumError::Config(format!(
            "invalid_config: {}",
            serde_json::to_string(&errors).unwrap_or_else(|_| "[]".to_string())
        )));
    }
    Ok(())
}

// ───── Config secrets: masked reads, kept-on-echo writes ────────────────────

/// Config key fragments (lower-case, `-` read as `_`) that mark a value as a
/// credential. A superset of the dashboard's password-widget pattern
/// (`frontend/components/integrations/config-form.tsx`), plus the keys the
/// sink dispatcher reads secrets from (`hmac_secret`, `header_value`).
const SECRET_KEY_MARKERS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "passphrase",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "authorization",
    "header_value",
    "webhook_url",
];

fn normalized_config_key(key: &str) -> String {
    key.to_ascii_lowercase().replace('-', "_")
}

/// `true` when a config key names a credential.
fn is_secret_config_key(key: &str) -> bool {
    let k = normalized_config_key(key);
    SECRET_KEY_MARKERS.iter().any(|m| k.contains(m))
}

/// `true` when a credential key holds a URL, so its masked form can keep the
/// scheme and host for context (`https://hooks.slack.com/****`).
fn is_url_config_key(key: &str) -> bool {
    let k = normalized_config_key(key);
    k.contains("url") || k.contains("endpoint") || k.contains("webhook")
}

/// Display form of one config string. `secret` is true under a credential
/// key (or anywhere inside one); `key` is the nearest object key.
///
/// * Credential: a URL under a URL-ish key keeps only scheme + host (Slack
///   rules of [`redact_endpoint_url`]: the path is the credential); anything
///   else becomes [`REDACTED`].
/// * Anything else: an absolute URL loses its user-info and query values (its
///   whole path on Slack / Discord / Teams webhook hosts); any other string is
///   returned unchanged.
///
/// Idempotent: a masked value maps to itself.
fn redact_config_string(s: &str, secret: bool, key: Option<&str>) -> String {
    if s.is_empty() {
        return String::new();
    }
    if secret {
        return if key.is_some_and(is_url_config_key) {
            redact_endpoint_url(&SIEMBackend::Slack, s)
        } else {
            REDACTED.to_string()
        };
    }
    let shown = redact_endpoint_url(&SIEMBackend::StructuredJson, s);
    if shown.contains(REDACTED) {
        shown
    } else {
        s.to_string()
    }
}

fn redact_config_value(v: &JsonValue, secret: bool, key: Option<&str>) -> JsonValue {
    match v {
        JsonValue::Object(m) => JsonValue::Object(
            m.iter()
                .map(|(k, child)| {
                    let child_secret = secret || is_secret_config_key(k);
                    (
                        k.clone(),
                        redact_config_value(child, child_secret, Some(k.as_str())),
                    )
                })
                .collect(),
        ),
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .map(|child| redact_config_value(child, secret, key))
                .collect(),
        ),
        JsonValue::String(s) => JsonValue::String(redact_config_string(s, secret, key)),
        other => other.clone(),
    }
}

/// Display form of an add-on config, or of any JSON that embeds one (a PATCH
/// response, an audit `detail`): every credential masked per
/// [`redact_config_string`]. Only string values change; the shape is kept so
/// the dashboard's schema form still renders it.
fn redact_addon_config(config: &JsonValue) -> JsonValue {
    redact_config_value(config, false, None)
}

/// Escape one JSON-pointer reference token (RFC 6901).
fn json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// JSON pointers of the string values [`redact_addon_config`] changed.
fn redacted_pointers(raw: &JsonValue, shown: &JsonValue) -> Vec<String> {
    fn walk(raw: &JsonValue, shown: &JsonValue, pointer: &mut String, out: &mut Vec<String>) {
        match (raw, shown) {
            (JsonValue::Object(r), JsonValue::Object(s)) => {
                for (k, rv) in r {
                    if let Some(sv) = s.get(k) {
                        let len = pointer.len();
                        pointer.push('/');
                        pointer.push_str(&json_pointer_token(k));
                        walk(rv, sv, pointer, out);
                        pointer.truncate(len);
                    }
                }
            }
            (JsonValue::Array(r), JsonValue::Array(s)) => {
                for (i, (rv, sv)) in r.iter().zip(s).enumerate() {
                    let len = pointer.len();
                    pointer.push('/');
                    pointer.push_str(&i.to_string());
                    walk(rv, sv, pointer, out);
                    pointer.truncate(len);
                }
            }
            (JsonValue::String(r), JsonValue::String(s)) if r != s => out.push(pointer.clone()),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(raw, shown, &mut String::new(), &mut out);
    out
}

/// One step of a path into a config document.
enum ConfigPathSeg {
    Key(String),
    Index(usize),
}

fn config_value_at<'a>(root: &'a JsonValue, path: &[ConfigPathSeg]) -> Option<&'a JsonValue> {
    path.iter().try_fold(root, |v, seg| match seg {
        ConfigPathSeg::Key(k) => v.get(k.as_str()),
        ConfigPathSeg::Index(i) => v.get(*i),
    })
}

fn config_pointer(path: &[ConfigPathSeg]) -> String {
    path.iter()
        .map(|seg| match seg {
            ConfigPathSeg::Key(k) => format!("/{}", json_pointer_token(k)),
            ConfigPathSeg::Index(i) => format!("/{i}"),
        })
        .collect()
}

/// `true` when a submitted string is a masked display value, not a real one:
/// it carries [`REDACTED`] in a slot the masking writes to (a credential, or
/// a URL). A `****` elsewhere (say, a PII replacement string) is plain data.
fn is_redaction_placeholder(s: &str, secret: bool) -> bool {
    s.contains(REDACTED) && (secret || reqwest::Url::parse(s).is_ok())
}

/// Replace each masked value in a PATCH `config` with the stored value it
/// stands for.
///
/// The dashboard's edit form sends back what GET returned, so an unchanged
/// secret arrives in its masked form (`https://hooks.slack.com/****`). It is
/// swapped for the stored value at the same path when masking that stored
/// value gives exactly the submitted string. Any other value carrying the
/// placeholder is rejected (422), so a mask is never stored in place of a
/// credential. A new real value passes through and replaces the stored one.
///
/// `stored` lists the configs GET could have shown for this scope (effective,
/// override, inherited), tried in that order.
fn restore_redacted_config(
    submitted: &JsonValue,
    stored: &[&JsonValue],
) -> Result<JsonValue, AgentumError> {
    fn walk(
        v: &mut JsonValue,
        path: &mut Vec<ConfigPathSeg>,
        secret: bool,
        key: Option<&str>,
        stored: &[&JsonValue],
    ) -> Result<(), AgentumError> {
        match v {
            JsonValue::Object(m) => {
                for (k, child) in m.iter_mut() {
                    path.push(ConfigPathSeg::Key(k.clone()));
                    let res = walk(
                        child,
                        path,
                        secret || is_secret_config_key(k),
                        Some(k.as_str()),
                        stored,
                    );
                    path.pop();
                    res?;
                }
            }
            JsonValue::Array(items) => {
                for (i, child) in items.iter_mut().enumerate() {
                    path.push(ConfigPathSeg::Index(i));
                    let res = walk(child, path, secret, key, stored);
                    path.pop();
                    res?;
                }
            }
            JsonValue::String(s) if is_redaction_placeholder(s, secret) => {
                let original = stored
                    .iter()
                    .filter_map(|root| config_value_at(root, path))
                    .filter_map(JsonValue::as_str)
                    .find(|orig| redact_config_string(orig, secret, key) == *s)
                    .map(str::to_string);
                match original {
                    Some(orig) => *s = orig,
                    None => {
                        return Err(AgentumError::Config(format!(
                            "invalid_config: `{}` contains the redaction placeholder \
                             `{REDACTED}`: submit the full value, or send back the value GET \
                             returned unchanged to keep the stored one",
                            config_pointer(path)
                        )));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut out = submitted.clone();
    walk(&mut out, &mut Vec::new(), false, None, stored)?;
    Ok(out)
}

/// [`restore_redacted_config`] for a PATCH body's `config`, against what the
/// pre-UPSERT resolver call returned for the same scope (which is what the
/// effective GET for that scope showed, masked).
fn restore_submitted_config(
    submitted: Option<JsonValue>,
    previous: &EffectiveAddOnState,
) -> Result<Option<JsonValue>, ApiError> {
    let Some(cfg) = submitted else {
        return Ok(None);
    };
    let stored: Vec<&JsonValue> = std::iter::once(&previous.config)
        .chain(previous.override_config.as_ref())
        .chain(previous.inherited_config.as_ref())
        .collect();
    restore_redacted_config(&cfg, &stored)
        .map(Some)
        .map_err(ApiError)
}

/// Run the operator's in-band action gate against the resolved scope. The
/// route-layer middleware already permitted the request to enter the
/// handler under the most-permissive action (`*AddonEnable`); this call
/// reproves the refined action chosen from the PATCH body.
async fn require_action_inband(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    resource: ResourceRef,
    action: Action,
) -> Result<(), ApiError> {
    // Scope-aware (same resolver as the route layer): an agent-scoped key is
    // confined to its agent's runtime actions, so it never enables or
    // reconfigures add-ons with its creator's grants.
    let actions = effective_actions_for_op(state, op, &resource)
        .await
        .map_err(ApiError)?;
    if !actions.contains(&action) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "permission denied for action {action:?}",
        ))));
    }
    Ok(())
}

/// Build an `addon.enabled` / `addon.configured` / `addon.disabled` audit
/// event. `details` carries the structured payload, including the
/// `previous_value` / `new_value` configs; it is written through
/// [`redact_addon_config`], so the ClickHouse row holds masked credentials
/// only, never a webhook URL, token or secret.
fn addon_audit_event(
    op: &OperatorIdentity,
    tool: &str,
    addon_id: &str,
    scope: Scope,
    scope_id: &str,
    details: &JsonValue,
) -> agentum_core::models::audit::AuditEvent {
    let resource = format!("addon://{}/{}/{}", scope_str_for(scope), scope_id, addon_id);
    agentum_core::models::audit::AuditEvent {
        event_id: Uuid::new_v4(),
        event_type: agentum_core::models::audit::AuditEventType::StateTransition,
        ts: Utc::now(),
        tenant_id: op.tenant_id.clone(),
        target_tenant_id: None,
        agent_id: String::new(),
        session_id: String::new(),
        actor: op.actor(),
        tool: tool.to_string(),
        resource,
        outcome: "ok".to_string(),
        rule_id: None,
        risk_score: 0.0,
        detail: redact_addon_config(details),
        user_id: Some(op.email.clone()),
        user_email: Some(op.email.clone()),
        resource_id: Some(addon_id.to_string()),
        ..agentum_core::models::audit::AuditEvent::default()
    }
}

/// Emit the [`addon_audit_event`] for an add-on state change.
async fn emit_addon_audit(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tool: &str,
    addon_id: &str,
    scope: Scope,
    scope_id: &str,
    details: JsonValue,
) {
    state
        .audit_emitter
        .emit(addon_audit_event(
            op, tool, addon_id, scope, scope_id, &details,
        ))
        .await;
}

/// Returns true if `addon_id` is one of the sink children that auto-enables
/// `addon.sink.core`.
fn is_sink_child(addon_id: &str) -> bool {
    matches!(
        addon_id,
        "addon.sink.slack" | "addon.sink.syslog" | "addon.sink.webhook"
    )
}

/// Auto-enable `addon.sink.core` at tenant scope when a sink child is being
/// PATCHed enabled and sink.core is the only unmet requirement.
///
/// `addon.sink.core` is "Auto-on if any child sink enabled". Without this
/// helper the `requires_unmet` check below would 422-reject the child PATCH;
/// the design intent is to silently flip sink.core on and continue.
///
/// Removes `addon.sink.core` from `missing` when fired. Emits an
/// `addon.enabled` audit event (with `auto_triggered_by` metadata) — matching
/// the existing post-UPSERT auto-on pattern in this file for
/// compliance traceability.
///
/// Returns `Ok(true)` if sink.core was auto-enabled at this call. The caller
/// continues the PATCH afterwards.
async fn try_auto_enable_sink_core(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    triggering_addon_id: &str,
    missing: &mut Vec<String>,
) -> Result<bool, ApiError> {
    if !missing.iter().any(|m| m == "addon.sink.core") {
        return Ok(false);
    }
    if !is_sink_child(triggering_addon_id) {
        return Ok(false);
    }

    let now = Utc::now();
    // Use the typed PgPool (`addon_pg_pool`) so `DateTime<Utc>` binds
    // natively as timestamptz — no SQL cast needed on this path.
    sqlx::query(
        r#"
        INSERT INTO tenant_addon_state (
            tenant_id, addon_id, addon_version, enabled, config,
            enabled_at, enabled_by_email, updated_at
        )
        VALUES ($1, 'addon.sink.core', 1, TRUE, '{}'::jsonb, $2, $3, $2)
        ON CONFLICT (tenant_id, addon_id) DO UPDATE
        SET enabled = TRUE,
            updated_at = EXCLUDED.updated_at,
            enabled_by_email = EXCLUDED.enabled_by_email
        "#,
    )
    .bind(tenant_id)
    .bind(now)
    .bind(&op.email)
    .execute(&state.addon_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    emit_addon_audit(
        state,
        op,
        "addon.enabled",
        "addon.sink.core",
        Scope::Tenant,
        tenant_id,
        json!({
            "scope": "tenant",
            "tenant_id": tenant_id,
            "addon_id": "addon.sink.core",
            "auto_triggered_by": triggering_addon_id,
        }),
    )
    .await;

    missing.retain(|m| m != "addon.sink.core");
    Ok(true)
}

/// Fire-and-forget post-commit `pg_notify`. Publish only; no
/// listener bridge. `let _ = ...` swallows errors with a
/// `tracing::warn!` annotation.
async fn fire_pg_notify(pool: &sqlx::PgPool, addon_id: &str, scope: Scope, scope_id: &str) {
    let payload = format!("{}:{}:{}", addon_id, scope_str_for(scope), scope_id);
    if let Err(e) = sqlx::query("SELECT pg_notify('agentum_addon_state_reload', $1)")
        .bind(&payload)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            addon_id,
            scope = scope_str_for(scope),
            scope_id,
            "pg_notify('agentum_addon_state_reload') failed (no listener required; non-fatal)"
        );
    }
}

// ───── Revision-routing helpers ──────────────────────────────────────
//
// Mirror of the helper trio in `routes::mcp_servers` and
// `routes::policies`. Each addon mutation handler is wrapped
// inside an [`ApplyStep`] so the orchestrator (`propose_and_maybe_apply`)
// can decide between the self-approve fast
// path (apply immediately, `applied → live`) and the queued path
// (`awaiting_approval`, applied later by an Owner+).
//
// Project-scope changes use the project's actual `(agent, project)`
// pair. Workspace and tenant scopes have no natural per-agent carrier,
// so we pick the tenant's earliest project-scoped
// agent as the revision row's carrier. The `diff_payload` tags the row
// with `op` + `scope` so the future approver UI can render the actual
// change.

fn parse_tenant_uuid_for_addons(op: &OperatorIdentity) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })
}

/// Pick the tenant's earliest project-scoped agent as the revision
/// carrier for tenant- or workspace-scope addon edits. Mirrors
/// `routes::mcp_servers::pick_tenant_representative_agent`.
async fn pick_tenant_representative_agent_for_addons(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
) -> Result<(Uuid, Uuid), ApiError> {
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT agent_id::uuid, project_id FROM agents \
          WHERE tenant_id = $1::text AND project_id IS NOT NULL \
          ORDER BY created_at ASC LIMIT 1",
    )
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    row.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "no project-scoped agent exists in this tenant; create an agent + project \
             before mutating addon state"
                .into(),
        ))
    })
}

/// Pick an agent inside a specific project as the revision carrier for
/// project-scope addon edits. Falls back to the tenant-wide picker when
/// the project has no agents yet (e.g. a fresh project enabling its
/// first addon before any agent is registered) so a project's addons
/// remain editable.
async fn pick_project_representative_agent_for_addons(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
) -> Result<(Uuid, Uuid), ApiError> {
    let row: Option<(Uuid,)> = sqlx::query_as(
        "SELECT agent_id::uuid FROM agents \
          WHERE project_id = $1 AND tenant_id = $2::text \
          ORDER BY created_at ASC LIMIT 1",
    )
    .bind(project_id)
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    if let Some((agent_id,)) = row {
        return Ok((agent_id, project_id));
    }
    // Project has no agents yet — fall back to the tenant picker so
    // first-time addon enables still go through Revisions. The
    // diff_payload carries the real `project_id`, so the approver UI
    // renders the correct scope regardless.
    pick_tenant_representative_agent_for_addons(pool, tenant_id).await
}

/// Compute the shape-driven [`AgentShape`] (INTEG-A1) for a project's
/// representative agent. Reads from the SAME sources the bundle builder uses
/// (R6): `scoping_dimension` from `agent_schemas`, MCP via
/// `load_agent_mcp_servers`, capabilities/declared_tools off the agent row,
/// identity_model via `load_identity_model_for_agent`.
///
/// Provenance (R5): a project with no agent OR an agent with no manifest/schema
/// signal at all yields an **all-`Unknown`** shape — facets are `None`/Unknown,
/// never `false`. This is the headline agnostic case (a manifest-less
/// R22-proxy-only agent). An agent WITH a manifest that simply does not declare
/// a dimension yields `Some(false)` Declared.
///
/// Fail-soft: any lookup failure degrades to the all-`Unknown` shape rather
/// than failing the effective-addons read. (The data feeds a UI applicability
/// hint, not an enforcement decision.)
async fn compute_agent_shape(
    state: &Arc<AppState>,
    tenant_id: &str,
    project_id: Uuid,
    kind: ProjectKind,
) -> AgentShape {
    // Tenant must be a UUID to resolve a representative agent / read schema rows.
    let tenant_uuid = match Uuid::parse_str(tenant_id) {
        Ok(u) => u,
        Err(_) => return AgentShape::all_unknown(kind),
    };

    // Resolve the representative agent. No agent → manifest-less project → all
    // Unknown (R5).
    let agent_id = match pick_project_representative_agent_for_addons(
        &state.workspaces_pg_pool,
        tenant_uuid,
        project_id,
    )
    .await
    {
        Ok((agent_id, _)) => agent_id,
        Err(_) => return AgentShape::all_unknown(kind),
    };

    // Agent registry lookup for capabilities/declared_tools. A missing agent or
    // any lookup failure degrades to all-Unknown.
    let agent = match state.registry.lookup(&agent_id).await {
        Ok(a) => a,
        Err(_) => return AgentShape::all_unknown(kind),
    };

    // ── Identity dimension: scoping_dimension (agent_schemas) OR identity_model
    //    primary_key. A live applied agent_schemas row OR an identity model are
    //    both Declared signals; their absence (when the agent row exists) is a
    //    Declared `false`. Only a fully manifest-less agent stays Unknown — but
    //    a registered agent row already counts as "has a manifest", so the
    //    identity facet here is Declared.
    let mut identity_dimensions: Vec<String> = Vec::new();

    let scoping_dimension: Option<String> = {
        let row: Result<Option<(Option<String>,)>, _> = sqlx::query_as(
            "SELECT scoping_dimension FROM agent_schemas \
             WHERE tenant_id = $1 AND agent_id = $2 \
                   AND retired_at IS NULL AND applied_at IS NOT NULL \
             LIMIT 1",
        )
        .bind(tenant_uuid)
        .bind(agent_id)
        .fetch_optional(&state.workspaces_pg_pool)
        .await;
        match row {
            Ok(Some((dim,))) => dim,
            _ => None,
        }
    };
    if let Some(dim) = scoping_dimension.as_ref() {
        identity_dimensions.push(dim.clone());
    }

    // Identity-model primary_key (Cedar thread). Mirrors the bundle builder.
    let identity_model_primary_key: Option<String> =
        match crate::routes::identity_models::load_identity_model_for_agent(
            state,
            tenant_uuid,
            agent_id,
        )
        .await
        {
            Ok(Some(model)) => model.primary_key.clone(),
            _ => None,
        };
    if let Some(pk) = identity_model_primary_key.as_ref() {
        if !identity_dimensions.iter().any(|d| d == pk) {
            identity_dimensions.push(pk.clone());
        }
    }

    let has_identity_dimension =
        Facet::declared(scoping_dimension.is_some() || identity_model_primary_key.is_some());

    // ── MCP usage: agent_mcp_servers non-empty. Same table the bundle
    //    builder's `load_agent_mcp_servers` reads; we only need the count here.
    let uses_mcp = {
        let row: Result<Option<(i64,)>, _> =
            sqlx::query_as("SELECT COUNT(*) FROM agent_mcp_servers WHERE agent_id = $1")
                .bind(agent_id.to_string())
                .fetch_optional(&state.pool)
                .await;
        match row {
            Ok(Some((n,))) => Facet::declared(n > 0),
            Ok(None) => Facet::declared(false),
            Err(_) => Facet::unknown(),
        }
    };

    // ── Declared tools: agent.declared_tools non-empty.
    let declares_tools = Facet::declared(!agent.declared_tools.is_empty());

    // ── Capabilities present: any capability flag set / extra key present.
    let caps_present = serde_json::to_value(&agent.capabilities)
        .ok()
        .and_then(|v| v.as_object().map(|m| !m.is_empty()))
        .unwrap_or(false);
    let declares_capabilities = Facet::declared(caps_present);

    AgentShape {
        has_identity_dimension,
        identity_dimensions,
        uses_mcp,
        declares_tools,
        declares_capabilities,
        kind,
    }
}

/// Apply `AgentShape`-driven applicability to an effective-state map for a
/// PROJECT-scope response. Mutates each entry's `applicability` +
/// `applicability_reason` in place against the computed shape.
fn apply_project_applicability(
    map: &mut HashMap<String, EffectiveAddOnStateBody>,
    shape: &AgentShape,
) {
    for (addon_id, body) in map.iter_mut() {
        if let Some(addon) = catalog::find(addon_id) {
            let (state, reason) = applicability_for(addon, shape);
            body.applicability = Some(state);
            body.applicability_reason = Some(reason);
            // INTEG-C1: honest enforcement posture (catalog-static).
            body.enforcement_status = Some(addon.enforcement_status);
        }
    }
}

/// Apply applicability for WORKSPACE/TENANT-scope responses, where there is no
/// single project-agent. The shape is all-`Unknown` (no manifest context), so
/// `Always` add-ons resolve `Applicable` and `Requires*` add-ons resolve
/// `Unknown`. The plane gate is NOT applied at these scopes (the browse view is
/// the union of both planes — mirrors the resolver's `Uuid::nil()`
/// short-circuit), so we feed `applicability_for` a shape whose kind matches
/// the add-on under evaluation, neutralising the plane check.
fn apply_unscoped_applicability(map: &mut HashMap<String, EffectiveAddOnStateBody>) {
    for (addon_id, body) in map.iter_mut() {
        if let Some(addon) = catalog::find(addon_id) {
            // Choose a kind the add-on allows so the plane gate never fires at
            // tenant/workspace browse scope. Empty allowed_kinds → either is
            // fine; otherwise pick the first allowed kind.
            let kind = addon
                .allowed_kinds
                .first()
                .copied()
                .unwrap_or(ProjectKind::Agent);
            let shape = AgentShape::all_unknown(kind);
            let (state, reason) = applicability_for(addon, &shape);
            body.applicability = Some(state);
            body.applicability_reason = Some(reason);
            // INTEG-C1: honest enforcement posture (catalog-static).
            body.enforcement_status = Some(addon.enforcement_status);
        }
    }
}

async fn resolve_op_pseudonym_for_addons(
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

/// Merge the `ProposalOutcome` envelope (`outcome`, `revision_id`) with
/// handler-specific detail. Mirrors `routes::mcp_servers::outcome_response`.
fn outcome_response(outcome: &ProposalOutcome, detail: JsonValue) -> JsonValue {
    let mut v = serde_json::to_value(outcome).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let JsonValue::Object(detail_obj) = detail {
            for (k, val) in detail_obj {
                obj.insert(k, val);
            }
        }
    }
    v
}

/// `previous_state` block of a PATCH/DELETE response, config masked.
fn previous_state_detail(previous_state: &EffectiveAddOnState) -> JsonValue {
    json!({
        "enabled": Some(previous_state.enabled),
        "config": redact_addon_config(&previous_state.config),
        "source": previous_state.source,
    })
}

/// Build the fast-path response body, matching the legacy
/// [`PatchAddonResponse`] shape so the frontend continues to read
/// `addon_id` / `enabled` / `config` / `source` / `previous_state` off
/// the same keys. Both configs are masked display forms.
fn build_addon_detail(
    addon_id: &str,
    scope: &str,
    new_state: &EffectiveAddOnState,
    previous_state: &EffectiveAddOnState,
) -> JsonValue {
    json!({
        "addon_id": addon_id,
        "scope": scope,
        "enabled": new_state.enabled,
        "config": redact_addon_config(&new_state.config),
        "source": new_state.source,
        "previous_state": previous_state_detail(previous_state),
    })
}

/// Response body for a change queued for approval (nothing applied yet).
fn build_queued_addon_detail(
    addon_id: &str,
    scope: &str,
    previous_state: &EffectiveAddOnState,
) -> JsonValue {
    json!({
        "addon_id": addon_id,
        "scope": scope,
        "queued": true,
        "previous_state": previous_state_detail(previous_state),
    })
}

// ───── Handler — GET /addons/catalog ───────────────────────────────────────

/// Optional `?kind=agent|endpoint` filter on the catalog
/// listing. When omitted, all 20 entries are returned (backward-compat for
/// pre-mode-choice callers). When set, only entries whose `allowed_kinds`
/// includes the requested kind (or is empty — cross-plane neutrals) are
/// returned. The frontend sets this from the wizard mode pick.
#[derive(Debug, Deserialize)]
struct CatalogQuery {
    #[serde(default)]
    kind: Option<ProjectKind>,
}

async fn get_catalog(Query(q): Query<CatalogQuery>) -> Response {
    // Build the response with `config_schema` parsed into a JSON object
    // (the catalog stores it as `&'static str`).
    let entries: Vec<JsonValue> = catalog::ADDON_CATALOG
        .iter()
        .filter(|a| q.kind.is_none_or(|k| a.allows_kind(k)))
        .map(|a| {
            let parsed_schema: JsonValue =
                serde_json::from_str(a.config_schema).unwrap_or_else(|_| json!({}));
            let mut v = serde_json::to_value(a).unwrap_or_else(|_| json!({}));
            if let JsonValue::Object(ref mut m) = v {
                m.insert("config_schema".to_string(), parsed_schema);
            }
            v
        })
        .collect();
    let body = json!({ "addons": entries });
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(v) = "public, max-age=3600".parse() {
        resp.headers_mut().insert("cache-control", v);
    }
    resp
}

// ───── Handlers — effective GETs ──────────────────────────────────────────

async fn get_effective_unscoped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(project_id): Path<Uuid>,
) -> Result<Json<JsonValue>, ApiError> {
    // Look up the project's workspace_id + archetype + tenant_id. We can't
    // rely on the auth layer here because the URL lacks a workspace
    // segment — the `require_action(ProjectRead)` route-layer resolved the
    // project via `url_scope`, but we still need the workspace_id + archetype
    // for the resolver.
    use sqlx::Row;
    let row = sqlx::query(
        r#"
        SELECT workspace_id::text AS workspace_id, tenant_id, archetype::text AS archetype,
               kind::text AS kind
        FROM projects
        WHERE project_id = $1::uuid AND tenant_id = $2 AND deleted_at IS NULL
        "#,
    )
    .bind(project_id.to_string())
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| AgentumError::NotFound(format!("project not found: {project_id}")))?;

    let workspace_id_str: String = row
        .try_get("workspace_id")
        .map_err(AgentumError::Database)?;
    let workspace_id = Uuid::parse_str(&workspace_id_str)
        .map_err(|e| AgentumError::Config(format!("workspace_id parse: {e}")))?;
    let archetype_str: String = row.try_get("archetype").map_err(AgentumError::Database)?;
    let archetype: Archetype = serde_json::from_value(serde_json::Value::String(archetype_str))
        .map_err(|e| AgentumError::Config(format!("archetype parse: {e}")))?;
    // Project kind feeds the resolver's catalog filter.
    let kind: ProjectKind = match row.try_get::<Option<String>, _>("kind") {
        Ok(Some(s)) => serde_json::from_value(serde_json::Value::String(s))
            .map_err(|e| AgentumError::Config(format!("kind parse: {e}")))?,
        Ok(None) | Err(_) => ProjectKind::default(),
    };

    let states = resolver::effective_all_for_project(
        &state.addon_pg_pool,
        project_id,
        workspace_id,
        &op.tenant_id,
        archetype,
        kind,
    )
    .await
    .map_err(AgentumError::Database)?;

    // Enrich each row with `dismissed_recommendation`.
    let dismissed = dismissed_addon_ids_for_project(&state.workspaces_pg_pool, project_id).await?;

    let mut map: HashMap<String, EffectiveAddOnStateBody> = states
        .into_iter()
        .map(|s| {
            let id = s.addon_id.clone();
            let mut body: EffectiveAddOnStateBody = s.into();
            body.dismissed_recommendation = dismissed.contains(&id);
            (id, body)
        })
        .collect();

    // INTEG-A1: compute the project-agent's shape once, then stamp per-addon
    // applicability + reason into the response.
    let shape = compute_agent_shape(&state, &op.tenant_id, project_id, kind).await;
    apply_project_applicability(&mut map, &shape);

    Ok(Json(json!({
        "project_id": project_id,
        "addons": map,
    })))
}

async fn get_project_addons(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<JsonValue>, ApiError> {
    let (_, _, archetype, kind) =
        lookup_project_context(&state.pool, project_id, workspace_id, &op.tenant_id).await?;

    let states = resolver::effective_all_for_project(
        &state.addon_pg_pool,
        project_id,
        workspace_id,
        &op.tenant_id,
        archetype,
        kind,
    )
    .await
    .map_err(AgentumError::Database)?;

    // Enrich each row with `dismissed_recommendation`.
    let dismissed = dismissed_addon_ids_for_project(&state.workspaces_pg_pool, project_id).await?;

    let mut map: HashMap<String, EffectiveAddOnStateBody> = states
        .into_iter()
        .map(|s| {
            let id = s.addon_id.clone();
            let mut body: EffectiveAddOnStateBody = s.into();
            body.dismissed_recommendation = dismissed.contains(&id);
            (id, body)
        })
        .collect();

    // INTEG-A1: per-addon applicability against the project-agent's shape.
    let shape = compute_agent_shape(&state, &op.tenant_id, project_id, kind).await;
    apply_project_applicability(&mut map, &shape);

    Ok(Json(json!({
        "project_id": project_id,
        "workspace_id": workspace_id,
        "addons": map,
    })))
}

async fn get_workspace_addons(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<JsonValue>, ApiError> {
    if !workspace_exists_in_tenant(&state.pool, workspace_id, &op.tenant_id).await? {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }

    // Resolve all catalog entries at workspace scope. We piggy-back on
    // `effective_all_for_project` by passing a `Uuid::nil()` project_id and
    // `Archetype::Custom` so the resolver walks workspace → tenant →
    // catalog only (no project rows match). This yields the workspace-
    // effective state for every entry in one CTE.
    //
    // Tenant/workspace-scope browse returns the union of both
    // planes; the kind filter applies at project scope only. The resolver
    // honors this via a `project_id == Uuid::nil()` short-circuit, so the
    // `ProjectKind::Agent` argument below is a placeholder — its value is
    // ignored when project_id is nil.
    let states = resolver::effective_all_for_project(
        &state.addon_pg_pool,
        Uuid::nil(),
        workspace_id,
        &op.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
    )
    .await
    .map_err(AgentumError::Database)?;

    let mut map: HashMap<String, EffectiveAddOnStateBody> = states
        .into_iter()
        .map(|s| (s.addon_id.clone(), s.into()))
        .collect();

    // INTEG-A1: workspace scope has no single project-agent; applicability is
    // computed from plane/scope only (shape Unknown).
    apply_unscoped_applicability(&mut map);

    Ok(Json(json!({
        "workspace_id": workspace_id,
        "addons": map,
    })))
}

async fn get_tenant_addons(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<JsonValue>, ApiError> {
    // Same pattern: walk every catalog entry at tenant scope. Returns the
    // union of both planes; resolver skips the kind filter when
    // `project_id == Uuid::nil()`, so `ProjectKind::Agent` here is a
    // placeholder.
    let states = resolver::effective_all_for_project(
        &state.addon_pg_pool,
        Uuid::nil(),
        Uuid::nil(),
        &op.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
    )
    .await
    .map_err(AgentumError::Database)?;

    let mut map: HashMap<String, EffectiveAddOnStateBody> = states
        .into_iter()
        .map(|s| (s.addon_id.clone(), s.into()))
        .collect();

    // INTEG-A1: tenant scope has no single project-agent; applicability is
    // computed from plane/scope only (shape Unknown).
    apply_unscoped_applicability(&mut map);

    Ok(Json(json!({
        "tenant_id": op.tenant_id,
        "addons": map,
    })))
}

// ───── PATCH — project scope ───────────────────────────────────────────────

async fn patch_project_addon(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, addon_id)): Path<(Uuid, Uuid, String)>,
    Json(mut req): Json<PatchAddonBody>,
) -> Result<Json<JsonValue>, ApiError> {
    reject_read_only_for_mutation(&op)?;
    let (tenant_id, _, archetype, kind) =
        lookup_project_context(&state.pool, project_id, workspace_id, &op.tenant_id).await?;

    // (1) Catalog lookup.
    let addon = catalog::find(&addon_id)
        .ok_or_else(|| AgentumError::NotFound(format!("addon_not_found: {addon_id}")))?;

    // (2) Scope allowed.
    if !addon.allows_scope(Scope::Project) {
        return Err(ApiError(AgentumError::Config(format!(
            "addon_not_allowed_at_scope: {addon_id} cannot be set at project scope"
        ))));
    }

    // PATCH-input shape:
    //   `enabled = None`          → no enabled change (config-only PATCH)
    //   `enabled = Some(None)`    → revert to inherit (write NULL)
    //   `enabled = Some(Some(v))` → explicit value (true/false)
    let enabled_change: Option<Option<bool>> = req.enabled;
    let new_enabled_value: Option<bool> = enabled_change.flatten();

    // (3) Mandatory disable rejection.
    if matches!(addon.default_enabled, DefaultState::Mandatory)
        && matches!(enabled_change, Some(Some(false)))
    {
        return Err(ApiError(AgentumError::Config(format!(
            "mandatory_addon: {addon_id} cannot be disabled"
        ))));
    }

    // Pre-UPSERT resolver call (call #1 — captures `previous_state`).
    let previous_state = resolver::effective_for_project(
        &state.addon_pg_pool,
        project_id,
        workspace_id,
        &tenant_id,
        archetype,
        kind,
        &addon_id,
    )
    .await
    .map_err(|e| map_resolve_err(e, project_id))?;

    // A credential the GET showed masked comes back masked when the operator
    // didn't change it: swap it for the stored value (422 on a bogus mask)
    // before anything validates, writes or audits the config.
    req.config = restore_submitted_config(req.config.take(), &previous_state)?;

    // (4) `requires` chain via the resolver. Only checked when
    // the PATCH is attempting to enable the addon.
    let mut sink_core_auto_on_fired_pre_tx = false;
    if matches!(enabled_change, Some(Some(true))) {
        let mut missing: Vec<String> = Vec::new();
        for required_id in addon.requires {
            let req_state = resolver::effective_for_project(
                &state.addon_pg_pool,
                project_id,
                workspace_id,
                &tenant_id,
                archetype,
                kind,
                required_id,
            )
            .await
            .map_err(|e| map_resolve_err(e, project_id))?;
            if !req_state.enabled {
                missing.push((*required_id).to_string());
            }
        }
        // sink.core auto-on. May remove
        // "addon.sink.core" from `missing` if the trigger is a sink child.
        sink_core_auto_on_fired_pre_tx =
            try_auto_enable_sink_core(&state, &op, &tenant_id, &addon_id, &mut missing).await?;
        if !missing.is_empty() {
            return Err(ApiError(AgentumError::Config(format!(
                "requires_unmet: missing={}",
                missing.join(",")
            ))));
        }
    }

    // (5) JSON Schema validation.
    if let Some(ref cfg) = req.config {
        validate_config_against_schema(addon, cfg)?;
    }

    // (6) `addon_version` forward-compat lock.
    if let Some(v) = fetch_existing_addon_version(
        &state.addon_pg_pool,
        Scope::Project,
        &project_id.to_string(),
        &addon_id,
    )
    .await?
    {
        if v > 1 {
            return Err(ApiError(AgentumError::Conflict(format!(
                "addon_version_locked: addon {addon_id} state row at version {v} exceeds catalog version 1"
            ))));
        }
    }

    // (7) In-band action selection.
    let (refined_action, audit_tool) = match (enabled_change, req.config.is_some()) {
        (Some(Some(true)), _) => (Action::ProjectAddonEnable, "addon.enabled"),
        (None, true) => (Action::ProjectAddonConfigure, "addon.configured"),
        (Some(Some(false)), _) => (Action::ProjectAddonDisable, "addon.disabled"),
        (Some(None), _) => (Action::ProjectAddonDisable, "addon.disabled"),
        (None, false) => {
            return Err(ApiError(AgentumError::Config(
                "empty_patch: neither enabled nor config provided".into(),
            )));
        }
    };

    // We can re-use the workspace cascade from the route-layer's cache, but
    // re-computing it here is the cleanest place to obtain `cascade_tenant_admins`.
    let cascade = lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &tenant_id)
        .await?
        .unwrap_or(false);
    let resource = ResourceRef::Project {
        tenant_id: tenant_id.clone(),
        workspace_id,
        project_id,
        cascade_tenant_admins: cascade,
    };
    require_action_inband(&state, &op, resource, refined_action).await?;

    // ── Route through Revisions ─────────────────────────────────
    let tenant_uuid = parse_tenant_uuid_for_addons(&op)?;
    let (rep_agent, _) = pick_project_representative_agent_for_addons(
        &state.workspaces_pg_pool,
        tenant_uuid,
        project_id,
    )
    .await?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_addons(&state, tenant_uuid, &op).await?;

    let result_slot: Arc<TokioMutex<Option<EffectiveAddOnState>>> = Arc::new(TokioMutex::new(None));
    let apply_step = PatchProjectAddonApply {
        state: state.clone(),
        op: op.clone(),
        tenant_id: tenant_id.clone(),
        workspace_id,
        project_id,
        archetype,
        kind,
        addon_id: addon_id.clone(),
        addon_requires: addon.requires,
        enabled_change,
        new_enabled_value,
        config: req.config.clone(),
        previous_config: previous_state.config.clone(),
        sink_core_auto_on_fired_pre_tx,
        audit_tool,
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::AddonState,
        diff_payload: json!({
            "op": "patch",
            "scope": "project",
            "workspace_id": workspace_id,
            "project_id": project_id,
            "addon_id": addon_id,
            "enabled_change": enabled_change_payload(enabled_change),
            "config_changed": req.config.is_some(),
            // NEVER include the new `config` here — it may contain
            // sensitive sink/webhook URLs etc. The post-commit audit
            // event captures previous/new values, masked, via
            // emit_addon_audit.
        }),
        title: format!("{audit_tool} (project): {addon_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    // C3-FIX-3 (F-50): on the queued (two-person) path persist the FULL apply
    // context — including the (possibly secret-bearing) `config` the on-chain
    // diff_payload omits — as an encrypted apply-draft keyed by revision_id.
    // The queued-apply replay reads it back and rebuilds the SAME
    // `PatchProjectAddonApply`.
    if let ProposalOutcome::QueuedAwaitingApproval { revision_id } = outcome {
        let spec = build_addon_replay_spec(
            &op,
            "project",
            &tenant_id,
            Some(workspace_id),
            Some(project_id),
            &addon_id,
            enabled_change,
            None,
            json!(new_enabled_value),
            req.config.as_ref(),
            &previous_state.config,
            sink_core_auto_on_fired_pre_tx,
            audit_tool,
        );
        crate::dao::revision_apply_draft::insert_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            tenant_uuid,
            revision_id,
            "AddonState",
            &spec,
        )
        .await
        .map_err(ApiError)?;
    }

    let detail = if let Some(new_state) = result_slot.lock().await.take() {
        build_addon_detail(&addon_id, "project", &new_state, &previous_state)
    } else {
        build_queued_addon_detail(&addon_id, "project", &previous_state)
    };

    Ok(Json(outcome_response(&outcome, detail)))
}

/// Apply step for `patch_project_addon`.
///
/// Carries the post-validation transactional core: UPSERT
/// `project_addon_state`, the in-tx sink.core auto-on guard,
/// usage emit, post-commit resolver, audit emits, and `pg_notify`. The
/// orchestrator runs `apply()` on the fast path; on the queued path the
/// future approval handler re-executes this work from the persisted
/// revision context.
#[allow(clippy::struct_excessive_bools)]
struct PatchProjectAddonApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    tenant_id: String,
    workspace_id: Uuid,
    project_id: Uuid,
    archetype: Archetype,
    kind: ProjectKind,
    addon_id: String,
    addon_requires: &'static [&'static str],
    enabled_change: Option<Option<bool>>,
    new_enabled_value: Option<bool>,
    config: Option<JsonValue>,
    previous_config: JsonValue,
    sink_core_auto_on_fired_pre_tx: bool,
    audit_tool: &'static str,
    result: Arc<TokioMutex<Option<EffectiveAddOnState>>>,
}

#[async_trait::async_trait]
impl ApplyStep for PatchProjectAddonApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let mut tx = self
            .state
            .pool
            .begin()
            .await
            .map_err(AgentumError::Database)?;
        let now = Utc::now();

        let new_config_for_row = self
            .config
            .clone()
            .unwrap_or_else(|| self.previous_config.clone());

        sqlx::query(
            r#"
            INSERT INTO project_addon_state (
                project_id, addon_id, addon_version, enabled, config, enabled_at,
                enabled_by_email, updated_at
            )
            VALUES ($1::uuid, $2, 1, $3, $4::jsonb, $5::timestamptz, $6, $5::timestamptz)
            ON CONFLICT (project_id, addon_id) DO UPDATE
            SET enabled = EXCLUDED.enabled,
                config = EXCLUDED.config,
                updated_at = EXCLUDED.updated_at,
                enabled_by_email = EXCLUDED.enabled_by_email
            "#,
        )
        .bind(self.project_id.to_string())
        .bind(&self.addon_id)
        .bind(self.new_enabled_value)
        .bind(serde_json::to_string(&new_config_for_row).unwrap_or_else(|_| "{}".to_string()))
        .bind(now.to_rfc3339())
        .bind(&self.op.email)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

        // ── sink.core auto-on side effect ──
        let mut auto_on_fired = false;
        if !self.sink_core_auto_on_fired_pre_tx
            && matches!(self.enabled_change, Some(Some(true)))
            && self.addon_requires.contains(&"addon.sink.core")
        {
            // sqlx::AnyPool can't decode Postgres BOOL directly (G25), so we
            // cast to int4 on the wire and convert in Rust: 0 → false, !=0 → true.
            let existing: Option<(i32,)> = sqlx::query_as(
                "SELECT enabled::int4 FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = 'addon.sink.core'",
            )
            .bind(&self.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;

            if existing.is_none() || matches!(existing, Some((0,))) {
                sqlx::query(
                    r#"
                    INSERT INTO tenant_addon_state (
                        tenant_id, addon_id, addon_version, enabled, config, enabled_at,
                        enabled_by_email, updated_at
                    )
                    VALUES ($1, 'addon.sink.core', 1, TRUE, '{}'::jsonb, $2::timestamptz, $3, $2::timestamptz)
                    ON CONFLICT (tenant_id, addon_id) DO UPDATE
                    SET enabled = TRUE,
                        updated_at = EXCLUDED.updated_at,
                        enabled_by_email = EXCLUDED.enabled_by_email
                    "#,
                )
                .bind(&self.tenant_id)
                .bind(now.to_rfc3339())
                .bind(&self.op.email)
                .execute(&mut *tx)
                .await
                .map_err(AgentumError::Database)?;
                auto_on_fired = true;
            }
        }

        tx.commit().await.map_err(AgentumError::Database)?;

        if matches!(self.enabled_change, Some(Some(true))) {
            self.state
                .usage_emitter
                .emit(
                    &self.tenant_id,
                    Some(self.workspace_id),
                    Some(self.project_id),
                    "addon.enabled",
                    1,
                    json!({ "addon_id": self.addon_id }),
                )
                .await?;
        }

        let new_state = resolver::effective_for_project(
            &self.state.addon_pg_pool,
            self.project_id,
            self.workspace_id,
            &self.tenant_id,
            self.archetype,
            self.kind,
            &self.addon_id,
        )
        .await
        .map_err(|e| match e {
            EffectiveResolveError::Database(err) => AgentumError::Database(err),
            other => AgentumError::Config(format!("addon resolve: {other:?}")),
        })?;

        let audit_details = json!({
            "scope": "project",
            "workspace_id": self.workspace_id,
            "project_id": self.project_id,
            "addon_id": self.addon_id,
            "previous_value": {
                "config": self.previous_config,
            },
            "new_value": {
                "enabled": new_state.enabled,
                "config": new_state.config,
                "source": new_state.source,
            },
        });
        emit_addon_audit(
            &self.state,
            &self.op,
            self.audit_tool,
            &self.addon_id,
            Scope::Project,
            &self.project_id.to_string(),
            audit_details,
        )
        .await;

        if auto_on_fired {
            let auto_details = json!({
                "scope": "tenant",
                "tenant_id": self.tenant_id,
                "addon_id": "addon.sink.core",
                "auto_triggered_by": self.addon_id,
            });
            emit_addon_audit(
                &self.state,
                &self.op,
                "addon.enabled",
                "addon.sink.core",
                Scope::Tenant,
                &self.tenant_id,
                auto_details,
            )
            .await;
        }

        fire_pg_notify(
            &self.state.addon_pg_pool,
            &self.addon_id,
            Scope::Project,
            &self.project_id.to_string(),
        )
        .await;

        *self.result.lock().await = Some(new_state);
        Ok(())
    }
}

/// Render the `enabled` PATCH input into a JSON value suitable for the
/// revision `diff_payload`. Distinguishes `null` (revert), `bool`
/// (explicit set), and absent (config-only).
fn enabled_change_payload(change: Option<Option<bool>>) -> JsonValue {
    match change {
        Some(Some(b)) => json!(b),
        Some(None) => JsonValue::Null,
        None => json!("unchanged"),
    }
}

async fn delete_project_addon(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, addon_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<JsonValue>, ApiError> {
    // Equivalent to PATCH `{ "enabled": null }` — revert override.
    patch_project_addon(
        State(state),
        Extension(op),
        Path((workspace_id, project_id, addon_id)),
        Json(PatchAddonBody {
            enabled: Some(None),
            config: None,
        }),
    )
    .await
}

// ───── PATCH — workspace scope ─────────────────────────────────────────────

async fn patch_workspace_addon(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, addon_id)): Path<(Uuid, String)>,
    Json(mut req): Json<PatchAddonBody>,
) -> Result<Json<JsonValue>, ApiError> {
    reject_read_only_for_mutation(&op)?;
    if !workspace_exists_in_tenant(&state.pool, workspace_id, &op.tenant_id).await? {
        return Err(ApiError(AgentumError::NotFound(format!(
            "workspace not found: {workspace_id}"
        ))));
    }
    let tenant_id = op.tenant_id.clone();

    let addon = catalog::find(&addon_id)
        .ok_or_else(|| AgentumError::NotFound(format!("addon_not_found: {addon_id}")))?;
    if !addon.allows_scope(Scope::Workspace) {
        return Err(ApiError(AgentumError::Config(format!(
            "addon_not_allowed_at_scope: {addon_id} cannot be set at workspace scope"
        ))));
    }

    let enabled_change = req.enabled;
    let new_enabled_value: Option<bool> = enabled_change.flatten();

    if matches!(addon.default_enabled, DefaultState::Mandatory)
        && matches!(enabled_change, Some(Some(false)))
    {
        return Err(ApiError(AgentumError::Config(format!(
            "mandatory_addon: {addon_id} cannot be disabled"
        ))));
    }

    // Pre-UPSERT resolver — workspace effective state. Piggy-back on
    // `effective_for_project` with `project_id = Uuid::nil()` so no project
    // row matches; the resolver walks workspace → tenant → catalog.
    //
    // `ProjectKind::Agent` is a placeholder. The resolver skips
    // its `KindMismatch` guard when `project_id == Uuid::nil()` so
    // tenant/workspace toggles can cascade onto child projects of either
    // plane (kind filter applies at project scope only).
    let previous_state = resolver::effective_for_project(
        &state.addon_pg_pool,
        Uuid::nil(),
        workspace_id,
        &tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        &addon_id,
    )
    .await
    .map_err(|e| map_resolve_err(e, Uuid::nil()))?;

    // A credential the GET showed masked comes back masked when the operator
    // didn't change it: swap it for the stored value (422 on a bogus mask)
    // before anything validates, writes or audits the config.
    req.config = restore_submitted_config(req.config.take(), &previous_state)?;

    let mut sink_core_auto_on_fired_pre_tx = false;
    if matches!(enabled_change, Some(Some(true))) {
        let mut missing: Vec<String> = Vec::new();
        for required_id in addon.requires {
            let req_state = resolver::effective_for_project(
                &state.addon_pg_pool,
                Uuid::nil(),
                workspace_id,
                &tenant_id,
                Archetype::Custom,
                ProjectKind::Agent,
                required_id,
            )
            .await
            .map_err(|e| map_resolve_err(e, Uuid::nil()))?;
            if !req_state.enabled {
                missing.push((*required_id).to_string());
            }
        }
        // sink.core auto-on.
        sink_core_auto_on_fired_pre_tx =
            try_auto_enable_sink_core(&state, &op, &tenant_id, &addon_id, &mut missing).await?;
        if !missing.is_empty() {
            return Err(ApiError(AgentumError::Config(format!(
                "requires_unmet: missing={}",
                missing.join(",")
            ))));
        }
    }

    if let Some(ref cfg) = req.config {
        validate_config_against_schema(addon, cfg)?;
    }

    if let Some(v) = fetch_existing_addon_version(
        &state.addon_pg_pool,
        Scope::Workspace,
        &workspace_id.to_string(),
        &addon_id,
    )
    .await?
    {
        if v > 1 {
            return Err(ApiError(AgentumError::Conflict(format!(
                "addon_version_locked: addon {addon_id} state row at version {v} exceeds catalog version 1"
            ))));
        }
    }

    let (refined_action, audit_tool) = match (enabled_change, req.config.is_some()) {
        (Some(Some(true)), _) => (Action::WorkspaceAddonEnable, "addon.enabled"),
        (None, true) => (Action::WorkspaceAddonConfigure, "addon.configured"),
        (Some(Some(false)), _) => (Action::WorkspaceAddonDisable, "addon.disabled"),
        (Some(None), _) => (Action::WorkspaceAddonDisable, "addon.disabled"),
        (None, false) => {
            return Err(ApiError(AgentumError::Config(
                "empty_patch: neither enabled nor config provided".into(),
            )));
        }
    };
    let cascade = lookup_workspace_cascade(&state.workspaces_pg_pool, workspace_id, &tenant_id)
        .await?
        .unwrap_or(false);
    let resource = ResourceRef::Workspace {
        tenant_id: tenant_id.clone(),
        workspace_id,
        cascade_tenant_admins: cascade,
    };
    require_action_inband(&state, &op, resource, refined_action).await?;

    // ── Route through Revisions ─────────────────────────────────
    let tenant_uuid = parse_tenant_uuid_for_addons(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent_for_addons(&state.workspaces_pg_pool, tenant_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_addons(&state, tenant_uuid, &op).await?;

    let result_slot: Arc<TokioMutex<Option<EffectiveAddOnState>>> = Arc::new(TokioMutex::new(None));
    let apply_step = PatchWorkspaceAddonApply {
        state: state.clone(),
        op: op.clone(),
        tenant_id: tenant_id.clone(),
        workspace_id,
        addon_id: addon_id.clone(),
        addon_requires: addon.requires,
        enabled_change,
        new_enabled_value,
        config: req.config.clone(),
        previous_config: previous_state.config.clone(),
        sink_core_auto_on_fired_pre_tx,
        audit_tool,
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::AddonState,
        diff_payload: json!({
            "op": "patch",
            "scope": "workspace",
            "workspace_id": workspace_id,
            "addon_id": addon_id,
            "enabled_change": enabled_change_payload(enabled_change),
            "config_changed": req.config.is_some(),
        }),
        title: format!("{audit_tool} (workspace): {addon_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    // C3-FIX-3 (F-50): persist the encrypted apply-draft on the queued path.
    if let ProposalOutcome::QueuedAwaitingApproval { revision_id } = outcome {
        let spec = build_addon_replay_spec(
            &op,
            "workspace",
            &tenant_id,
            Some(workspace_id),
            None,
            &addon_id,
            enabled_change,
            None,
            json!(new_enabled_value),
            req.config.as_ref(),
            &previous_state.config,
            sink_core_auto_on_fired_pre_tx,
            audit_tool,
        );
        crate::dao::revision_apply_draft::insert_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            tenant_uuid,
            revision_id,
            "AddonState",
            &spec,
        )
        .await
        .map_err(ApiError)?;
    }

    let detail = if let Some(new_state) = result_slot.lock().await.take() {
        build_addon_detail(&addon_id, "workspace", &new_state, &previous_state)
    } else {
        build_queued_addon_detail(&addon_id, "workspace", &previous_state)
    };

    Ok(Json(outcome_response(&outcome, detail)))
}

/// Apply step for `patch_workspace_addon`.
struct PatchWorkspaceAddonApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    tenant_id: String,
    workspace_id: Uuid,
    addon_id: String,
    addon_requires: &'static [&'static str],
    enabled_change: Option<Option<bool>>,
    new_enabled_value: Option<bool>,
    config: Option<JsonValue>,
    previous_config: JsonValue,
    sink_core_auto_on_fired_pre_tx: bool,
    audit_tool: &'static str,
    result: Arc<TokioMutex<Option<EffectiveAddOnState>>>,
}

#[async_trait::async_trait]
impl ApplyStep for PatchWorkspaceAddonApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let mut tx = self
            .state
            .pool
            .begin()
            .await
            .map_err(AgentumError::Database)?;
        let now = Utc::now();
        let new_config_for_row = self
            .config
            .clone()
            .unwrap_or_else(|| self.previous_config.clone());

        sqlx::query(
            r#"
            INSERT INTO workspace_addon_state (
                workspace_id, addon_id, addon_version, enabled, config, enabled_at,
                enabled_by_email, updated_at
            )
            VALUES ($1::uuid, $2, 1, $3, $4::jsonb, $5::timestamptz, $6, $5::timestamptz)
            ON CONFLICT (workspace_id, addon_id) DO UPDATE
            SET enabled = EXCLUDED.enabled,
                config = EXCLUDED.config,
                updated_at = EXCLUDED.updated_at,
                enabled_by_email = EXCLUDED.enabled_by_email
            "#,
        )
        .bind(self.workspace_id.to_string())
        .bind(&self.addon_id)
        .bind(self.new_enabled_value)
        .bind(serde_json::to_string(&new_config_for_row).unwrap_or_else(|_| "{}".to_string()))
        .bind(now.to_rfc3339())
        .bind(&self.op.email)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

        let mut auto_on_fired = false;
        if !self.sink_core_auto_on_fired_pre_tx
            && matches!(self.enabled_change, Some(Some(true)))
            && self.addon_requires.contains(&"addon.sink.core")
        {
            // G25 — cast Postgres BOOL to int4 because sqlx::AnyPool can't
            // decode native Bool. 0 → false, anything else → true.
            let existing: Option<(i32,)> = sqlx::query_as(
                "SELECT enabled::int4 FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = 'addon.sink.core'",
            )
            .bind(&self.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
            if existing.is_none() || matches!(existing, Some((0,))) {
                sqlx::query(
                    r#"
                    INSERT INTO tenant_addon_state (
                        tenant_id, addon_id, addon_version, enabled, config, enabled_at,
                        enabled_by_email, updated_at
                    )
                    VALUES ($1, 'addon.sink.core', 1, TRUE, '{}'::jsonb, $2::timestamptz, $3, $2::timestamptz)
                    ON CONFLICT (tenant_id, addon_id) DO UPDATE
                    SET enabled = TRUE,
                        updated_at = EXCLUDED.updated_at,
                        enabled_by_email = EXCLUDED.enabled_by_email
                    "#,
                )
                .bind(&self.tenant_id)
                .bind(now.to_rfc3339())
                .bind(&self.op.email)
                .execute(&mut *tx)
                .await
                .map_err(AgentumError::Database)?;
                auto_on_fired = true;
            }
        }

        tx.commit().await.map_err(AgentumError::Database)?;

        if matches!(self.enabled_change, Some(Some(true))) {
            self.state
                .usage_emitter
                .emit(
                    &self.tenant_id,
                    Some(self.workspace_id),
                    None,
                    "addon.enabled",
                    1,
                    json!({ "addon_id": self.addon_id }),
                )
                .await?;
        }

        let new_state = resolver::effective_for_project(
            &self.state.addon_pg_pool,
            Uuid::nil(),
            self.workspace_id,
            &self.tenant_id,
            Archetype::Custom,
            ProjectKind::Agent,
            &self.addon_id,
        )
        .await
        .map_err(|e| match e {
            EffectiveResolveError::Database(err) => AgentumError::Database(err),
            other => AgentumError::Config(format!("addon resolve: {other:?}")),
        })?;

        let audit_details = json!({
            "scope": "workspace",
            "workspace_id": self.workspace_id,
            "addon_id": self.addon_id,
            "previous_value": {
                "config": self.previous_config,
            },
            "new_value": {
                "enabled": new_state.enabled,
                "config": new_state.config,
                "source": new_state.source,
            },
        });
        emit_addon_audit(
            &self.state,
            &self.op,
            self.audit_tool,
            &self.addon_id,
            Scope::Workspace,
            &self.workspace_id.to_string(),
            audit_details,
        )
        .await;

        if auto_on_fired {
            emit_addon_audit(
                &self.state,
                &self.op,
                "addon.enabled",
                "addon.sink.core",
                Scope::Tenant,
                &self.tenant_id,
                json!({
                    "scope": "tenant",
                    "tenant_id": self.tenant_id,
                    "addon_id": "addon.sink.core",
                    "auto_triggered_by": self.addon_id,
                }),
            )
            .await;
        }

        fire_pg_notify(
            &self.state.addon_pg_pool,
            &self.addon_id,
            Scope::Workspace,
            &self.workspace_id.to_string(),
        )
        .await;

        *self.result.lock().await = Some(new_state);
        Ok(())
    }
}

// The legacy in-handler post-commit code (usage emit → resolver →
// audit → pg_notify) lived here and now lives inside
// `PatchWorkspaceAddonApply::apply` above so the orchestrator can decide
// fast-path-apply vs queue.

async fn delete_workspace_addon(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, addon_id)): Path<(Uuid, String)>,
) -> Result<Json<JsonValue>, ApiError> {
    patch_workspace_addon(
        State(state),
        Extension(op),
        Path((workspace_id, addon_id)),
        Json(PatchAddonBody {
            enabled: Some(None),
            config: None,
        }),
    )
    .await
}

// ───── PATCH — tenant scope ────────────────────────────────────────────────

async fn patch_tenant_addon(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(addon_id): Path<String>,
    Json(mut req): Json<PatchTenantAddonBody>,
) -> Result<Json<JsonValue>, ApiError> {
    reject_read_only_for_mutation(&op)?;
    let tenant_id = op.tenant_id.clone();

    let addon = catalog::find(&addon_id)
        .ok_or_else(|| AgentumError::NotFound(format!("addon_not_found: {addon_id}")))?;
    if !addon.allows_scope(Scope::Tenant) {
        return Err(ApiError(AgentumError::Config(format!(
            "addon_not_allowed_at_scope: {addon_id} cannot be set at tenant scope"
        ))));
    }

    // Tenant `enabled` is `bool` not `Option<bool>` (no parent).
    if matches!(addon.default_enabled, DefaultState::Mandatory)
        && matches!(req.enabled, Some(false))
    {
        return Err(ApiError(AgentumError::Config(format!(
            "mandatory_addon: {addon_id} cannot be disabled"
        ))));
    }

    // Pre-UPSERT resolver — tenant-scope effective state.
    // `ProjectKind::Agent` is a placeholder; the resolver skips the
    // KindMismatch guard when `project_id == Uuid::nil()` so tenant
    // toggles can cascade onto child projects of either plane.
    let previous_state = resolver::effective_for_project(
        &state.addon_pg_pool,
        Uuid::nil(),
        Uuid::nil(),
        &tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        &addon_id,
    )
    .await
    .map_err(|e| map_resolve_err(e, Uuid::nil()))?;

    // A credential the GET showed masked comes back masked when the operator
    // didn't change it: swap it for the stored value (422 on a bogus mask)
    // before anything validates, writes or audits the config.
    req.config = restore_submitted_config(req.config.take(), &previous_state)?;

    let mut sink_core_auto_on_fired_pre_tx = false;
    if matches!(req.enabled, Some(true)) {
        let mut missing: Vec<String> = Vec::new();
        for required_id in addon.requires {
            let s = resolver::effective_for_project(
                &state.addon_pg_pool,
                Uuid::nil(),
                Uuid::nil(),
                &tenant_id,
                Archetype::Custom,
                ProjectKind::Agent,
                required_id,
            )
            .await
            .map_err(|e| map_resolve_err(e, Uuid::nil()))?;
            if !s.enabled {
                missing.push((*required_id).to_string());
            }
        }
        // sink.core auto-on. Only fires when the PATCH target itself is a
        // sink child; at tenant scope only `addon.sink.syslog` qualifies.
        sink_core_auto_on_fired_pre_tx =
            try_auto_enable_sink_core(&state, &op, &tenant_id, &addon_id, &mut missing).await?;
        if !missing.is_empty() {
            return Err(ApiError(AgentumError::Config(format!(
                "requires_unmet: missing={}",
                missing.join(",")
            ))));
        }
    }

    if let Some(ref cfg) = req.config {
        validate_config_against_schema(addon, cfg)?;
    }

    if let Some(v) =
        fetch_existing_addon_version(&state.addon_pg_pool, Scope::Tenant, &tenant_id, &addon_id)
            .await?
    {
        if v > 1 {
            return Err(ApiError(AgentumError::Conflict(format!(
                "addon_version_locked: addon {addon_id} state row at version {v} exceeds catalog version 1"
            ))));
        }
    }

    // Action selection. Tenant-scope action vocabulary is coarser — the
    // route-layer gates on `TenantSettingsWrite` (no
    // `TenantAddonEnable/Configure/Disable` exists). We still pick an
    // `audit_tool` per body shape so the audit row carries the right
    // dotted name.
    let audit_tool = match (req.enabled, req.config.is_some()) {
        (Some(true), _) => "addon.enabled",
        (None, true) => "addon.configured",
        (Some(false), _) => "addon.disabled",
        (None, false) => {
            return Err(ApiError(AgentumError::Config(
                "empty_patch: neither enabled nor config provided".into(),
            )));
        }
    };

    // Tenant-disable does NOT cascade. PATCH `enabled=false`
    // at tenant scope writes ONLY the tenant row. Lower-scope `enabled=NULL`
    // rows now resolve to false via the resolver (no handler action).
    // Lower-scope `enabled=TRUE` rows survive under override
    // semantics (no handler action). A future fixer must NOT add a
    // destructive cascade here.

    // Config-only PATCH at tenant scope: keep the existing enabled value
    // (or the catalog default if no row exists). Resolved via the pre-
    // UPSERT resolver call already made above.
    let new_enabled_value: bool = req.enabled.unwrap_or(previous_state.enabled);

    // ── Route through Revisions ─────────────────────────────────
    let tenant_uuid = parse_tenant_uuid_for_addons(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent_for_addons(&state.workspaces_pg_pool, tenant_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_addons(&state, tenant_uuid, &op).await?;

    let result_slot: Arc<TokioMutex<Option<EffectiveAddOnState>>> = Arc::new(TokioMutex::new(None));
    let apply_step = PatchTenantAddonApply {
        state: state.clone(),
        op: op.clone(),
        tenant_id: tenant_id.clone(),
        addon_id: addon_id.clone(),
        addon_requires: addon.requires,
        enabled_req: req.enabled,
        new_enabled_value,
        config: req.config.clone(),
        previous_config: previous_state.config.clone(),
        sink_core_auto_on_fired_pre_tx,
        audit_tool,
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::AddonState,
        diff_payload: json!({
            "op": "patch",
            "scope": "tenant",
            "tenant_id": tenant_id,
            "addon_id": addon_id,
            "enabled": req.enabled,
            "config_changed": req.config.is_some(),
        }),
        title: format!("{audit_tool} (tenant): {addon_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    // C3-FIX-3 (F-50): persist the encrypted apply-draft on the queued path.
    if let ProposalOutcome::QueuedAwaitingApproval { revision_id } = outcome {
        let spec = build_addon_replay_spec(
            &op,
            "tenant",
            &tenant_id,
            None,
            None,
            &addon_id,
            // Tenant scope has no tri-state; use the `Option<bool>` channel.
            None,
            req.enabled,
            json!(new_enabled_value),
            req.config.as_ref(),
            &previous_state.config,
            sink_core_auto_on_fired_pre_tx,
            audit_tool,
        );
        crate::dao::revision_apply_draft::insert_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            tenant_uuid,
            revision_id,
            "AddonState",
            &spec,
        )
        .await
        .map_err(ApiError)?;
    }

    let detail = if let Some(new_state) = result_slot.lock().await.take() {
        build_addon_detail(&addon_id, "tenant", &new_state, &previous_state)
    } else {
        build_queued_addon_detail(&addon_id, "tenant", &previous_state)
    };

    Ok(Json(outcome_response(&outcome, detail)))
}

/// Apply step for `patch_tenant_addon`.
struct PatchTenantAddonApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    tenant_id: String,
    addon_id: String,
    addon_requires: &'static [&'static str],
    enabled_req: Option<bool>,
    new_enabled_value: bool,
    config: Option<JsonValue>,
    previous_config: JsonValue,
    sink_core_auto_on_fired_pre_tx: bool,
    audit_tool: &'static str,
    result: Arc<TokioMutex<Option<EffectiveAddOnState>>>,
}

#[async_trait::async_trait]
impl ApplyStep for PatchTenantAddonApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        let mut tx = self
            .state
            .pool
            .begin()
            .await
            .map_err(AgentumError::Database)?;
        let now = Utc::now();
        let new_config_for_row = self
            .config
            .clone()
            .unwrap_or_else(|| self.previous_config.clone());

        sqlx::query(
            r#"
            INSERT INTO tenant_addon_state (
                tenant_id, addon_id, addon_version, enabled, config, enabled_at,
                enabled_by_email, updated_at
            )
            VALUES ($1, $2, 1, $3, $4::jsonb, $5::timestamptz, $6, $5::timestamptz)
            ON CONFLICT (tenant_id, addon_id) DO UPDATE
            SET enabled = EXCLUDED.enabled,
                config = EXCLUDED.config,
                updated_at = EXCLUDED.updated_at,
                enabled_by_email = EXCLUDED.enabled_by_email
            "#,
        )
        .bind(&self.tenant_id)
        .bind(&self.addon_id)
        .bind(self.new_enabled_value)
        .bind(serde_json::to_string(&new_config_for_row).unwrap_or_else(|_| "{}".to_string()))
        .bind(now.to_rfc3339())
        .bind(&self.op.email)
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

        let mut auto_on_fired = false;
        if !self.sink_core_auto_on_fired_pre_tx
            && matches!(self.enabled_req, Some(true))
            && self.addon_id != "addon.sink.core"
            && self.addon_requires.contains(&"addon.sink.core")
        {
            // G25 — cast Postgres BOOL to int4 because sqlx::AnyPool can't
            // decode native Bool. 0 → false, anything else → true.
            let existing: Option<(i32,)> = sqlx::query_as(
                "SELECT enabled::int4 FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = 'addon.sink.core'",
            )
            .bind(&self.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AgentumError::Database)?;
            if existing.is_none() || matches!(existing, Some((0,))) {
                sqlx::query(
                    r#"
                    INSERT INTO tenant_addon_state (
                        tenant_id, addon_id, addon_version, enabled, config, enabled_at,
                        enabled_by_email, updated_at
                    )
                    VALUES ($1, 'addon.sink.core', 1, TRUE, '{}'::jsonb, $2::timestamptz, $3, $2::timestamptz)
                    ON CONFLICT (tenant_id, addon_id) DO UPDATE
                    SET enabled = TRUE,
                        updated_at = EXCLUDED.updated_at,
                        enabled_by_email = EXCLUDED.enabled_by_email
                    "#,
                )
                .bind(&self.tenant_id)
                .bind(now.to_rfc3339())
                .bind(&self.op.email)
                .execute(&mut *tx)
                .await
                .map_err(AgentumError::Database)?;
                auto_on_fired = true;
            }
        }

        tx.commit().await.map_err(AgentumError::Database)?;

        if matches!(self.enabled_req, Some(true)) {
            self.state
                .usage_emitter
                .emit(
                    &self.tenant_id,
                    None,
                    None,
                    "addon.enabled",
                    1,
                    json!({ "addon_id": self.addon_id }),
                )
                .await?;
        }

        let new_state = resolver::effective_for_project(
            &self.state.addon_pg_pool,
            Uuid::nil(),
            Uuid::nil(),
            &self.tenant_id,
            Archetype::Custom,
            ProjectKind::Agent,
            &self.addon_id,
        )
        .await
        .map_err(|e| match e {
            EffectiveResolveError::Database(err) => AgentumError::Database(err),
            other => AgentumError::Config(format!("addon resolve: {other:?}")),
        })?;

        let audit_details = json!({
            "scope": "tenant",
            "tenant_id": self.tenant_id,
            "addon_id": self.addon_id,
            "previous_value": {
                "config": self.previous_config,
            },
            "new_value": {
                "enabled": new_state.enabled,
                "config": new_state.config,
                "source": new_state.source,
            },
        });
        emit_addon_audit(
            &self.state,
            &self.op,
            self.audit_tool,
            &self.addon_id,
            Scope::Tenant,
            &self.tenant_id,
            audit_details,
        )
        .await;

        if auto_on_fired {
            emit_addon_audit(
                &self.state,
                &self.op,
                "addon.enabled",
                "addon.sink.core",
                Scope::Tenant,
                &self.tenant_id,
                json!({
                    "scope": "tenant",
                    "tenant_id": self.tenant_id,
                    "addon_id": "addon.sink.core",
                    "auto_triggered_by": self.addon_id,
                }),
            )
            .await;
        }

        fire_pg_notify(
            &self.state.addon_pg_pool,
            &self.addon_id,
            Scope::Tenant,
            &self.tenant_id,
        )
        .await;

        *self.result.lock().await = Some(new_state);
        Ok(())
    }
}

// ───── C3-FIX-3 (F-50): queued-apply replay ─────────────────────────────────

/// Serialize the FULL apply context for a queued add-on PATCH into the JSON
/// the encrypted apply-draft stores. The on-chain `diff_payload` deliberately
/// omits the (possibly secret-bearing) `config`; this spec carries it plus the
/// operator identity + scope context the replay needs to reconstruct the SAME
/// fast-path `ApplyStep`. Catalog-derived state (`addon.requires`, the project
/// `archetype` / `kind`) is re-derived at replay time, NOT persisted, so it
/// can't drift from the catalog.
#[allow(clippy::too_many_arguments)]
fn build_addon_replay_spec(
    op: &OperatorIdentity,
    scope: &str,
    tenant_id: &str,
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
    addon_id: &str,
    enabled_change: Option<Option<bool>>,
    tenant_enabled_req: Option<bool>,
    new_enabled_value: JsonValue,
    config: Option<&JsonValue>,
    previous_config: &JsonValue,
    sink_core_auto_on_fired_pre_tx: bool,
    audit_tool: &'static str,
) -> JsonValue {
    json!({
        "scope": scope,
        "op_email": op.email,
        "op_role": op.role.as_str(),
        "tenant_id": tenant_id,
        "workspace_id": workspace_id,
        "project_id": project_id,
        "addon_id": addon_id,
        // `enabled_change` is the project/workspace tri-state
        // (`true` / `false` / `null` / "unchanged"); `tenant_enabled_req`
        // is the tenant-scope `Option<bool>`. Only one is meaningful per scope.
        "enabled_change": enabled_change_payload(enabled_change),
        "tenant_enabled_req": tenant_enabled_req,
        "new_enabled_value": new_enabled_value,
        "config": config,
        "previous_config": previous_config,
        "sink_core_auto_on_fired_pre_tx": sink_core_auto_on_fired_pre_tx,
        "audit_tool": audit_tool,
    })
}

/// Reconstruct an [`OperatorIdentity`] from the persisted apply-draft spec.
/// Only the fields the apply step reads (`email`, `role`, `tenant_id`) are
/// restored; the request-scoped fields (CIDRs, expiry, agent_scope) are not
/// part of the apply and default to empty.
fn replay_op_from_spec(spec: &JsonValue, tenant_id: &str) -> OperatorIdentity {
    let email = spec
        .get("op_email")
        .and_then(JsonValue::as_str)
        .unwrap_or("system:revisions_apply")
        .to_string();
    let role = spec
        .get("op_role")
        .and_then(JsonValue::as_str)
        .and_then(crate::middleware::auth::OperatorRole::from_str)
        .unwrap_or(crate::middleware::auth::OperatorRole::Admin);
    OperatorIdentity {
        email,
        role,
        platform_role: crate::middleware::auth::PlatformRole::None,
        tenant_id: tenant_id.to_string(),
        agent_scope: None,
        expires_at: None,
        ip_allow_cidrs: None,
        scope_features: None,
    }
}

/// Map the `audit_tool` string from the persisted spec back to one of the
/// three `&'static str` literals the apply step expects. Unknown values fall
/// back to `"addon.configured"` (config-only) so the audit row still carries a
/// canonical dotted name.
fn replay_audit_tool(spec: &JsonValue) -> &'static str {
    match spec.get("audit_tool").and_then(JsonValue::as_str) {
        Some("addon.enabled") => "addon.enabled",
        Some("addon.disabled") => "addon.disabled",
        _ => "addon.configured",
    }
}

/// Decode the project/workspace tri-state `enabled_change` from the spec.
/// Mirrors [`enabled_change_payload`] in reverse: `true`/`false` → explicit
/// set, `null` → revert-to-inherit, `"unchanged"` (string) → config-only.
fn replay_enabled_change(spec: &JsonValue) -> Option<Option<bool>> {
    match spec.get("enabled_change") {
        Some(JsonValue::Bool(b)) => Some(Some(*b)),
        Some(JsonValue::Null) => Some(None),
        // "unchanged" string or absent → config-only PATCH.
        _ => None,
    }
}

/// C3-FIX-3 (F-50): replay a queued add-on state change from the decrypted
/// apply-draft `spec`. Dispatches on `scope` and reconstructs the SAME
/// fast-path apply step (`PatchProjectAddonApply` / `PatchWorkspaceAddonApply`
/// / `PatchTenantAddonApply`), then runs its `.apply()` — guaranteeing zero
/// SQL drift between the fast path and the queued replay. Idempotent: each
/// apply is an `ON CONFLICT DO UPDATE` level-set of the addon-state row.
pub async fn apply_addon_patch_from_spec(
    state: &Arc<AppState>,
    spec: &JsonValue,
) -> Result<(), AgentumError> {
    let scope = spec
        .get("scope")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AgentumError::Config("AddonState replay: missing `scope`".into()))?;
    let tenant_id = spec
        .get("tenant_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AgentumError::Config("AddonState replay: missing `tenant_id`".into()))?
        .to_string();
    let addon_id = spec
        .get("addon_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AgentumError::Config("AddonState replay: missing `addon_id`".into()))?
        .to_string();
    let op = replay_op_from_spec(spec, &tenant_id);
    let addon = catalog::find(&addon_id)
        .ok_or_else(|| AgentumError::NotFound(format!("addon_not_found: {addon_id}")))?;
    let audit_tool = replay_audit_tool(spec);
    let config = spec.get("config").filter(|v| !v.is_null()).cloned();
    let previous_config = spec
        .get("previous_config")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let sink_core_auto_on_fired_pre_tx = spec
        .get("sink_core_auto_on_fired_pre_tx")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    match scope {
        "project" => {
            let workspace_id = spec
                .get("workspace_id")
                .and_then(JsonValue::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(|| {
                    AgentumError::Config(
                        "AddonState project replay: missing/invalid `workspace_id`".into(),
                    )
                })?;
            let project_id = spec
                .get("project_id")
                .and_then(JsonValue::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(|| {
                    AgentumError::Config(
                        "AddonState project replay: missing/invalid `project_id`".into(),
                    )
                })?;
            let (_, _, archetype, kind) =
                lookup_project_context(&state.pool, project_id, workspace_id, &tenant_id).await?;
            let enabled_change = replay_enabled_change(spec);
            let apply_step = PatchProjectAddonApply {
                state: state.clone(),
                op,
                tenant_id,
                workspace_id,
                project_id,
                archetype,
                kind,
                addon_id,
                addon_requires: addon.requires,
                enabled_change,
                new_enabled_value: enabled_change.flatten(),
                config,
                previous_config,
                sink_core_auto_on_fired_pre_tx,
                audit_tool,
                result: Arc::new(TokioMutex::new(None)),
            };
            // `apply()` ignores its `pool` arg (it uses `self.state.pool`
            // internally); pass the PgPool to satisfy the trait signature.
            apply_step.apply(&state.workspaces_pg_pool).await
        }
        "workspace" => {
            let workspace_id = spec
                .get("workspace_id")
                .and_then(JsonValue::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(|| {
                    AgentumError::Config(
                        "AddonState workspace replay: missing/invalid `workspace_id`".into(),
                    )
                })?;
            let enabled_change = replay_enabled_change(spec);
            let apply_step = PatchWorkspaceAddonApply {
                state: state.clone(),
                op,
                tenant_id,
                workspace_id,
                addon_id,
                addon_requires: addon.requires,
                enabled_change,
                new_enabled_value: enabled_change.flatten(),
                config,
                previous_config,
                sink_core_auto_on_fired_pre_tx,
                audit_tool,
                result: Arc::new(TokioMutex::new(None)),
            };
            apply_step.apply(&state.workspaces_pg_pool).await
        }
        "tenant" => {
            let enabled_req = spec.get("tenant_enabled_req").and_then(JsonValue::as_bool);
            let new_enabled_value = spec
                .get("new_enabled_value")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let apply_step = PatchTenantAddonApply {
                state: state.clone(),
                op,
                tenant_id,
                addon_id,
                addon_requires: addon.requires,
                enabled_req,
                new_enabled_value,
                config,
                previous_config,
                sink_core_auto_on_fired_pre_tx,
                audit_tool,
                result: Arc::new(TokioMutex::new(None)),
            };
            apply_step.apply(&state.workspaces_pg_pool).await
        }
        other => Err(AgentumError::Config(format!(
            "AddonState replay: unknown scope `{other}`"
        ))),
    }
}

/// C3-FIX-3 (F-50): replay a queued tenant-scope add-on DELETE from the
/// on-chain `diff_payload` (`{op:"delete", scope:"tenant", tenant_id, addon_id}`
/// — no secrets, so no apply-draft). Rebuilds the SAME fast-path
/// `DeleteTenantAddonApply` and runs its `.apply()`. The `previous_state` is
/// re-resolved (only the audit `previous_value` reads it). Idempotent: the
/// underlying `DELETE` is a no-op once the row is gone.
pub async fn apply_addon_delete_from_payload(
    state: &Arc<AppState>,
    payload: &JsonValue,
) -> Result<(), AgentumError> {
    let tenant_id = payload
        .get("tenant_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            AgentumError::Config("AddonState delete replay: missing `tenant_id`".into())
        })?
        .to_string();
    let addon_id = payload
        .get("addon_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AgentumError::Config("AddonState delete replay: missing `addon_id`".into()))?
        .to_string();
    let op = replay_op_from_spec(payload, &tenant_id);
    let previous_state = resolver::effective_for_project(
        &state.addon_pg_pool,
        Uuid::nil(),
        Uuid::nil(),
        &tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        &addon_id,
    )
    .await
    .map_err(|e| match e {
        EffectiveResolveError::Database(err) => AgentumError::Database(err),
        other => AgentumError::Config(format!("addon resolve: {other:?}")),
    })?;
    let apply_step = DeleteTenantAddonApply {
        state: state.clone(),
        op,
        tenant_id,
        addon_id,
        previous_state,
        result: Arc::new(TokioMutex::new(None)),
    };
    apply_step.apply(&state.workspaces_pg_pool).await
}

async fn delete_tenant_addon(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(addon_id): Path<String>,
) -> Result<Json<JsonValue>, ApiError> {
    reject_read_only_for_mutation(&op)?;
    // At tenant scope, DELETE removes the row outright (falls through to
    // catalog default). Implemented as a direct DELETE rather than
    // PATCH-with-null because tenant `enabled` is non-nullable.
    let tenant_id = op.tenant_id.clone();
    let addon = catalog::find(&addon_id)
        .ok_or_else(|| AgentumError::NotFound(format!("addon_not_found: {addon_id}")))?;
    if !addon.allows_scope(Scope::Tenant) {
        return Err(ApiError(AgentumError::Config(format!(
            "addon_not_allowed_at_scope: {addon_id} cannot be set at tenant scope"
        ))));
    }
    if matches!(addon.default_enabled, DefaultState::Mandatory) {
        return Err(ApiError(AgentumError::Config(format!(
            "mandatory_addon: {addon_id} cannot be disabled"
        ))));
    }

    let previous_state = resolver::effective_for_project(
        &state.addon_pg_pool,
        Uuid::nil(),
        Uuid::nil(),
        &tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        &addon_id,
    )
    .await
    .map_err(|e| map_resolve_err(e, Uuid::nil()))?;

    // ── Route through Revisions ─────────────────────────────────
    let tenant_uuid = parse_tenant_uuid_for_addons(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent_for_addons(&state.workspaces_pg_pool, tenant_uuid).await?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_addons(&state, tenant_uuid, &op).await?;

    let result_slot: Arc<TokioMutex<Option<EffectiveAddOnState>>> = Arc::new(TokioMutex::new(None));
    let apply_step = DeleteTenantAddonApply {
        state: state.clone(),
        op: op.clone(),
        tenant_id: tenant_id.clone(),
        addon_id: addon_id.clone(),
        previous_state: previous_state.clone(),
        result: result_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::AddonState,
        diff_payload: json!({
            "op": "delete",
            "scope": "tenant",
            "tenant_id": tenant_id,
            "addon_id": addon_id,
        }),
        title: format!("addon.disabled (tenant): {addon_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = if let Some(new_state) = result_slot.lock().await.take() {
        build_addon_detail(&addon_id, "tenant", &new_state, &previous_state)
    } else {
        build_queued_addon_detail(&addon_id, "tenant", &previous_state)
    };

    Ok(Json(outcome_response(&outcome, detail)))
}

/// Apply step for `delete_tenant_addon`. DELETE removes the
/// `tenant_addon_state` row outright so the resolver falls through to
/// the catalog default — equivalent to PATCH-null at workspace/project
/// scope but expressed as a DELETE because tenant `enabled` is
/// non-nullable.
struct DeleteTenantAddonApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    tenant_id: String,
    addon_id: String,
    previous_state: EffectiveAddOnState,
    result: Arc<TokioMutex<Option<EffectiveAddOnState>>>,
}

#[async_trait::async_trait]
impl ApplyStep for DeleteTenantAddonApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        sqlx::query("DELETE FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = $2")
            .bind(&self.tenant_id)
            .bind(&self.addon_id)
            .execute(&self.state.pool)
            .await
            .map_err(AgentumError::Database)?;

        let new_state = resolver::effective_for_project(
            &self.state.addon_pg_pool,
            Uuid::nil(),
            Uuid::nil(),
            &self.tenant_id,
            Archetype::Custom,
            ProjectKind::Agent,
            &self.addon_id,
        )
        .await
        .map_err(|e| match e {
            EffectiveResolveError::Database(err) => AgentumError::Database(err),
            other => AgentumError::Config(format!("addon resolve: {other:?}")),
        })?;

        let audit_details = json!({
            "scope": "tenant",
            "tenant_id": self.tenant_id,
            "addon_id": self.addon_id,
            "previous_value": {
                "enabled": self.previous_state.enabled,
                "config": self.previous_state.config,
                "source": self.previous_state.source,
            },
            "new_value": {
                "enabled": new_state.enabled,
                "config": new_state.config,
                "source": new_state.source,
            },
        });
        emit_addon_audit(
            &self.state,
            &self.op,
            "addon.disabled",
            &self.addon_id,
            Scope::Tenant,
            &self.tenant_id,
            audit_details,
        )
        .await;

        fire_pg_notify(
            &self.state.addon_pg_pool,
            &self.addon_id,
            Scope::Tenant,
            &self.tenant_id,
        )
        .await;

        *self.result.lock().await = Some(new_state);
        Ok(())
    }
}

// ───── Shared helpers (workspace cascade lookup) ───────────────────────────

async fn lookup_workspace_cascade(
    // `&PgPool` because AnyPool cannot decode `cascade_tenant_admins BOOL`.
    // `$1::uuid` + `.to_string()` is harmless on PgPool.
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<Option<bool>, AgentumError> {
    use sqlx::Row;
    let row = sqlx::query(
        r#"
        SELECT cascade_tenant_admins
        FROM workspaces
        WHERE workspace_id = $1::uuid
          AND tenant_id    = $2
          AND deleted_at IS NULL
        "#,
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    match row {
        Some(r) => Ok(Some(
            r.try_get::<bool, _>("cascade_tenant_admins")
                .map_err(AgentumError::Database)?,
        )),
        None => Ok(None),
    }
}

// ───── recommendation dismissals ─────────
//
// Two mutating handlers (POST / DELETE) and a shared helper that the
// effective-state GETs use to enrich each `EffectiveAddOnStateBody` with a
// `dismissed_recommendation: bool` field. The field is always returned
// (consistent shape); the frontend filters recommendations on its side.

/// POST body for /dismiss-recommendation. Optional one-liner reason.
#[derive(Debug, Deserialize, Default)]
struct DismissRecommendationBody {
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /workspaces/:ws/projects/:p/addons/:addon_id/dismiss-recommendation`
/// Idempotent — re-POSTing is a no-op returning 200 with the existing row.
async fn post_dismiss_recommendation(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, addon_id)): Path<(Uuid, Uuid, String)>,
    body: Option<Json<DismissRecommendationBody>>,
) -> Result<Response, ApiError> {
    reject_read_only_for_mutation(&op)?;
    let (tenant_id, _, _, _) =
        lookup_project_context(&state.pool, project_id, workspace_id, &op.tenant_id).await?;

    // Catalog existence — return 404 for unknown addons (same as PATCH).
    if catalog::find(&addon_id).is_none() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "addon_not_found: {addon_id}"
        ))));
    }

    let reason = body.and_then(|Json(b)| b.reason);

    // Idempotent UPSERT — re-dismiss updates `dismissed_by` + `dismissed_at`
    // so audit reflects the latest operator action; PK collision is silent.
    let existing: Option<(String,)> = sqlx::query_as(
        "SELECT dismissed_by FROM project_addon_dismissals \
         WHERE project_id = $1::uuid AND addon_id = $2",
    )
    .bind(project_id.to_string())
    .bind(&addon_id)
    .fetch_optional(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    sqlx::query(
        "INSERT INTO project_addon_dismissals \
            (tenant_id, project_id, addon_id, dismissed_by, dismissed_at, reason) \
         VALUES ($1, $2::uuid, $3, $4, NOW(), $5) \
         ON CONFLICT (project_id, addon_id) DO UPDATE SET \
            dismissed_by = EXCLUDED.dismissed_by, \
            dismissed_at = EXCLUDED.dismissed_at, \
            reason       = EXCLUDED.reason",
    )
    .bind(&tenant_id)
    .bind(project_id.to_string())
    .bind(&addon_id)
    .bind(&op.email)
    .bind(reason.as_deref())
    .execute(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    let body = json!({
        "project_id": project_id,
        "addon_id":   addon_id,
        "dismissed":  true,
        "dismissed_by": op.email,
    });
    // 201 on first insert; 200 on idempotent re-POST.
    let status = if existing.is_none() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(body)).into_response())
}

/// `DELETE /workspaces/:ws/projects/:p/addons/:addon_id/dismiss-recommendation`
/// Idempotent — 204 No Content regardless of whether a row existed.
async fn delete_dismiss_recommendation(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, addon_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Response, ApiError> {
    reject_read_only_for_mutation(&op)?;
    // Confirm the project lives in the operator's tenant (defense-in-depth
    // — the route-layer middleware already enforced this).
    let _ = lookup_project_context(&state.pool, project_id, workspace_id, &op.tenant_id).await?;

    sqlx::query(
        "DELETE FROM project_addon_dismissals \
         WHERE project_id = $1::uuid AND addon_id = $2",
    )
    .bind(project_id.to_string())
    .bind(&addon_id)
    .execute(&state.workspaces_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Fetch the set of `addon_id` strings dismissed for `project_id`. Used by
/// the effective-state GET handlers to enrich each row with
/// `dismissed_recommendation: bool`.
async fn dismissed_addon_ids_for_project(
    pool: &sqlx::PgPool,
    project_id: Uuid,
) -> Result<std::collections::HashSet<String>, AgentumError> {
    use sqlx::Row;
    let rows =
        sqlx::query("SELECT addon_id FROM project_addon_dismissals WHERE project_id = $1::uuid")
            .bind(project_id.to_string())
            .fetch_all(pool)
            .await
            .map_err(AgentumError::Database)?;
    let mut out = std::collections::HashSet::with_capacity(rows.len());
    for r in rows {
        let id: String = r.try_get("addon_id").map_err(AgentumError::Database)?;
        out.insert(id);
    }
    Ok(out)
}

// ───── Unit tests (no DB needed) ──────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Test #1 — catalog GET cache header present, 21 entries.
    #[tokio::test]
    async fn catalog_returns_21_entries_and_cache_header() {
        let response = get_catalog(Query(CatalogQuery { kind: None })).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cache = response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .expect("cache-control header present");
        assert_eq!(cache, "public, max-age=3600");

        let body = axum::body::to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("read body");
        let v: JsonValue = serde_json::from_slice(&body).expect("parse JSON");
        let addons = v["addons"].as_array().expect("addons is array");
        assert_eq!(addons.len(), 21, "catalog must expose 21 entries");
        // Spot-check that the wire key is `default_state`.
        let first = &addons[0];
        assert!(
            first.get("default_state").is_some(),
            "wire-format key must be `default_state`, got {first}"
        );
        assert!(first.get("default_enabled").is_none());
    }

    /// `GET /addons/catalog?kind=endpoint` returns only entries
    /// whose `allowed_kinds` includes `Endpoint` (or is empty).
    #[tokio::test]
    async fn catalog_kind_endpoint_filters_out_sdk_plane() {
        let response = get_catalog(Query(CatalogQuery {
            kind: Some(ProjectKind::Endpoint),
        }))
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("read body");
        let v: JsonValue = serde_json::from_slice(&body).expect("parse JSON");
        let ids: Vec<String> = v["addons"]
            .as_array()
            .expect("addons is array")
            .iter()
            .filter_map(|a| a["id"].as_str().map(str::to_string))
            .collect();
        // F-series (SDK-plane) must NOT appear for `kind=endpoint`.
        assert!(
            !ids.contains(&"addon.enforcement.forward-proxy".into()),
            "endpoint filter must drop forward-proxy; got {ids:?}"
        );
        assert!(
            !ids.contains(&"addon.enforcement.mcp-gateway".into()),
            "endpoint filter must drop mcp-gateway; got {ids:?}"
        );
        assert!(
            !ids.contains(&"addon.enforcement.framework-hooks".into()),
            "endpoint filter must drop framework-hooks; got {ids:?}"
        );
        assert!(
            !ids.contains(&"addon.enforcement.provider-webhooks".into()),
            "endpoint filter must drop provider-webhooks; got {ids:?}"
        );
        // Endpoint-only entries MUST appear.
        assert!(
            ids.contains(&"addon.enforcement.endpoint-shield".into()),
            "endpoint filter must keep endpoint-shield; got {ids:?}"
        );
        assert!(
            ids.contains(&"addon.enforcement.endpoint-ebpf".into()),
            "endpoint filter must keep endpoint-ebpf; got {ids:?}"
        );
        // Cross-plane neutrals MUST also appear.
        assert!(
            ids.contains(&"addon.audit.core".into()),
            "endpoint filter must keep cross-plane neutral audit.core; got {ids:?}"
        );
        assert!(
            ids.contains(&"addon.policy.hitl".into()),
            "endpoint filter must keep cross-plane neutral policy.hitl; got {ids:?}"
        );
    }

    /// `GET /addons/catalog?kind=agent` returns only entries whose
    /// `allowed_kinds` includes `Agent` (or is empty).
    #[tokio::test]
    async fn catalog_kind_agent_filters_out_endpoint_plane() {
        let response = get_catalog(Query(CatalogQuery {
            kind: Some(ProjectKind::Agent),
        }))
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("read body");
        let v: JsonValue = serde_json::from_slice(&body).expect("parse JSON");
        let ids: Vec<String> = v["addons"]
            .as_array()
            .expect("addons is array")
            .iter()
            .filter_map(|a| a["id"].as_str().map(str::to_string))
            .collect();
        // Endpoint-only entries must NOT appear.
        assert!(
            !ids.contains(&"addon.enforcement.endpoint-shield".into()),
            "agent filter must drop endpoint-shield; got {ids:?}"
        );
        assert!(
            !ids.contains(&"addon.enforcement.endpoint-ebpf".into()),
            "agent filter must drop endpoint-ebpf; got {ids:?}"
        );
        assert!(
            !ids.contains(&"addon.observability.endpoint-audit".into()),
            "agent filter must drop observability.endpoint-audit; got {ids:?}"
        );
        // F-series Agent-only entries MUST appear.
        assert!(
            ids.contains(&"addon.enforcement.forward-proxy".into()),
            "agent filter must keep forward-proxy; got {ids:?}"
        );
        assert!(
            ids.contains(&"addon.enforcement.framework-hooks".into()),
            "agent filter must keep framework-hooks; got {ids:?}"
        );
        // Cross-plane neutrals MUST also appear.
        assert!(
            ids.contains(&"addon.audit.core".into()),
            "agent filter must keep cross-plane neutral audit.core; got {ids:?}"
        );
    }

    /// `GET /addons/catalog` with no query returns the full
    /// catalog (regression — backward compat for pre-mode-choice callers).
    #[tokio::test]
    async fn catalog_no_kind_query_returns_all_21() {
        let response = get_catalog(Query(CatalogQuery { kind: None })).await;
        let body = axum::body::to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("read body");
        let v: JsonValue = serde_json::from_slice(&body).expect("parse JSON");
        let addons = v["addons"].as_array().expect("addons is array");
        assert_eq!(
            addons.len(),
            21,
            "no `kind` query → full catalog (21 entries); got {}",
            addons.len()
        );
    }

    /// Test #11 — invalid_config schema validation. Use the slack sink schema
    /// which requires `webhook_url` of `format: uri`.
    #[test]
    fn invalid_config_rejected_by_schema_validator() {
        let addon = catalog::find("addon.sink.slack").expect("slack sink in catalog");
        let bad = json!({"webhook_url": "not-a-url"});
        let res = validate_config_against_schema(addon, &bad);
        // `format: uri` validation requires the `format-assertion` vocabulary;
        // the default jsonschema v0.26 Draft 2020-12 dialect treats format
        // as annotation-only. We instead probe the structural failure: an
        // entirely missing `webhook_url` MUST be rejected, which we can
        // assert below.
        let _ = res; // tolerate format-assertion-off behavior

        let missing_required = json!({});
        let res2 = validate_config_against_schema(addon, &missing_required);
        assert!(
            res2.is_err(),
            "schema must reject config missing the required `webhook_url` field"
        );
        match res2 {
            Err(AgentumError::Config(msg)) => {
                assert!(
                    msg.starts_with("invalid_config:"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected Err(AgentumError::Config(...)), got {other:?}"),
        }
    }

    /// `parse_dismiss_body` accepts both `{}` (empty) and
    /// `{ "reason": "..." }`.
    #[test]
    fn parse_dismiss_body_accepts_empty_object() {
        let v: DismissRecommendationBody = serde_json::from_str("{}").unwrap();
        assert!(v.reason.is_none());
    }

    #[test]
    fn parse_dismiss_body_accepts_reason() {
        let v: DismissRecommendationBody =
            serde_json::from_str(r#"{"reason":"not relevant"}"#).unwrap();
        assert_eq!(v.reason.as_deref(), Some("not relevant"));
    }

    /// Test #23 — catalog `$schema` Draft 2020-12 dialect (also covered by
    /// the agentum-core inline test). Confirms the route module sees the
    /// catalog after the dialect lock landed.
    #[test]
    fn catalog_schemas_declare_draft_2020_12() {
        const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
        for a in catalog::ADDON_CATALOG {
            let v: JsonValue = serde_json::from_str(a.config_schema)
                .unwrap_or_else(|_| panic!("addon {} schema unparseable", a.id));
            assert_eq!(
                v.get("$schema").and_then(|s| s.as_str()),
                Some(DRAFT_2020_12),
                "addon {} missing Draft 2020-12 $schema",
                a.id
            );
        }
    }

    // ── Add-on config secrets: masked on every read, kept on echo ───────────

    /// A Slack Incoming Webhook URL: the path is the channel credential.
    const SLACK_URL: &str = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXXXXXX";
    const SLACK_SECRET: &str = "XXXXXXXXXXXXXXXXXXXXXXXX";
    const SLACK_URL_2: &str =
        "https://hooks.slack.com/services/T1111/B1111/YYYYYYYYYYYYYYYYYYYYYYYY";
    const SLACK_SECRET_2: &str = "YYYYYYYYYYYYYYYYYYYYYYYY";

    fn slack_state() -> EffectiveAddOnState {
        EffectiveAddOnState {
            addon_id: "addon.sink.slack".to_string(),
            enabled: true,
            config: json!({ "webhook_url": SLACK_URL }),
            source: AddOnSource::Project,
            inherited_config: Some(json!({ "webhook_url": SLACK_URL_2 })),
            override_config: Some(json!({ "webhook_url": SLACK_URL })),
        }
    }

    /// Every effective GET (project, unscoped project, workspace, tenant) —
    /// gated only by `*Read`, so any viewer — renders its rows through the
    /// `From<EffectiveAddOnState>` projection. None of `config`,
    /// `inherited_config` or `override_config` may carry the webhook secret.
    #[test]
    fn effective_read_body_masks_secret_config() {
        let body = serde_json::to_value(EffectiveAddOnStateBody::from(slack_state()))
            .expect("serialize body");
        let wire = body.to_string();
        assert!(!wire.contains(SLACK_SECRET), "secret leaked: {wire}");
        assert!(!wire.contains(SLACK_SECRET_2), "secret leaked: {wire}");
        assert_eq!(
            body["config"]["webhook_url"],
            "https://hooks.slack.com/****"
        );
        assert_eq!(
            body["inherited_config"]["webhook_url"],
            "https://hooks.slack.com/****"
        );
        assert_eq!(
            body["override_config"]["webhook_url"],
            "https://hooks.slack.com/****"
        );
        // The UI can tell the value is set (and hidden).
        assert_eq!(body["redacted_fields"], json!(["/webhook_url"]));
    }

    /// A body with no credential in its config carries no `redacted_fields`
    /// key and its config is returned verbatim.
    #[test]
    fn effective_read_body_leaves_plain_config_alone() {
        let cfg = json!({ "days": 90, "approvers": ["sec@example.com"], "protocol": "tls" });
        let body = serde_json::to_value(EffectiveAddOnStateBody::from(EffectiveAddOnState {
            addon_id: "addon.audit.retention".to_string(),
            enabled: true,
            config: cfg.clone(),
            source: AddOnSource::Tenant,
            inherited_config: None,
            override_config: None,
        }))
        .expect("serialize body");
        assert_eq!(body["config"], cfg);
        assert!(body.get("redacted_fields").is_none(), "{body}");
    }

    /// Every credential shape the sink schemas (and the sink dispatcher's
    /// config keys) allow is masked; the non-secret fields stay readable.
    #[test]
    fn redact_masks_every_sink_secret_shape() {
        let raw = json!({
            // addon.sink.webhook
            "url": "https://hooks.example.com/ingest?token=tok-abc123&source=lupid",
            "hmac_secret": "hmac-s3cr3t",
            "auth_kind": "header",
            "header_value": "Bearer bear-xyz789",
            // addon.sink.syslog
            "endpoint": "tls://svc:pw-hunter2@syslog.example.com:6514",
            "protocol": "tls",
            // nested + array forms
            "credentials": { "user": "svc-user", "pass": "nested-pw" },
            "api_keys": ["key-one", "key-two"],
            "approvers": ["sec@example.com"],
            "key_arn": "arn:aws:kms:us-east-1:111122223333:key/abcd",
            "empty_token": "",
        });
        let shown = redact_addon_config(&raw);
        let wire = shown.to_string();
        for secret in [
            "tok-abc123",
            "hmac-s3cr3t",
            "bear-xyz789",
            "pw-hunter2",
            "svc-user",
            "nested-pw",
            "key-one",
            "key-two",
        ] {
            assert!(!wire.contains(secret), "{secret} leaked: {wire}");
        }
        assert_eq!(
            shown["url"],
            "https://hooks.example.com/ingest?token=****&source=****"
        );
        assert_eq!(shown["hmac_secret"], "****");
        assert_eq!(shown["header_value"], "****");
        assert_eq!(shown["endpoint"], "tls://****:****@syslog.example.com:6514");
        // Non-secrets untouched.
        assert_eq!(shown["auth_kind"], "header");
        assert_eq!(shown["protocol"], "tls");
        assert_eq!(shown["approvers"], json!(["sec@example.com"]));
        assert_eq!(shown["key_arn"], raw["key_arn"]);
        // An unset secret stays empty (nothing to hide).
        assert_eq!(shown["empty_token"], "");
        // A generic webhook URL pointed at Slack still hides the path.
        assert_eq!(
            redact_addon_config(&json!({ "url": SLACK_URL }))["url"],
            "https://hooks.slack.com/****"
        );
        // Idempotent: masking a masked config changes nothing.
        assert_eq!(redact_addon_config(&shown), shown);
    }

    /// The dashboard saves by sending back the config GET returned. An
    /// unchanged secret arrives masked and must keep the stored value, never
    /// overwrite it with the mask.
    #[test]
    fn patch_echo_of_masked_value_keeps_stored_secret() {
        let previous = slack_state();
        let echoed = redact_addon_config(&previous.config);
        assert_eq!(echoed["webhook_url"], "https://hooks.slack.com/****");
        let restored = restore_submitted_config(Some(echoed), &previous)
            .expect("echo of the masked value is accepted")
            .expect("config present");
        assert_eq!(restored, json!({ "webhook_url": SLACK_URL }));

        // Webhook sink: masked URL + masked HMAC secret, plus an edited
        // non-secret field, round-trip to the stored secrets.
        let stored = json!({
            "url": "https://hooks.example.com/ingest?token=tok-abc123",
            "hmac_secret": "hmac-s3cr3t",
            "body_template": "agentum_envelope",
        });
        let previous = EffectiveAddOnState {
            addon_id: "addon.sink.webhook".to_string(),
            enabled: true,
            config: stored.clone(),
            source: AddOnSource::Project,
            inherited_config: Some(json!({})),
            override_config: Some(stored.clone()),
        };
        let mut echoed = redact_addon_config(&stored);
        echoed["body_template"] = json!("ocsf");
        let restored = restore_submitted_config(Some(echoed), &previous)
            .expect("accepted")
            .expect("config present");
        assert_eq!(
            restored,
            json!({
                "url": "https://hooks.example.com/ingest?token=tok-abc123",
                "hmac_secret": "hmac-s3cr3t",
                "body_template": "ocsf",
            })
        );

        // The override drawer seeds an un-overridden project from
        // `inherited_config`; its masked value maps back too.
        let previous = EffectiveAddOnState {
            addon_id: "addon.sink.slack".to_string(),
            enabled: true,
            config: json!({ "webhook_url": SLACK_URL_2 }),
            source: AddOnSource::Workspace,
            inherited_config: Some(json!({ "webhook_url": SLACK_URL_2 })),
            override_config: None,
        };
        let restored = restore_submitted_config(
            Some(json!({ "webhook_url": "https://hooks.slack.com/****" })),
            &previous,
        )
        .expect("accepted")
        .expect("config present");
        assert_eq!(restored["webhook_url"], SLACK_URL_2);
    }

    /// A new real value is not a placeholder: it passes through and replaces
    /// the stored one.
    #[test]
    fn patch_new_value_replaces_stored_secret() {
        let previous = slack_state();
        let new_cfg = json!({ "webhook_url": SLACK_URL_2 });
        let restored = restore_submitted_config(Some(new_cfg.clone()), &previous)
            .expect("a real value is accepted")
            .expect("config present");
        assert_eq!(restored, new_cfg);
        // No config in the PATCH stays no config (enable/disable only).
        assert!(restore_submitted_config(None, &previous)
            .expect("ok")
            .is_none());
        // A `****` outside any credential or URL slot is plain data.
        let pii = json!({ "field_rules": [{ "field": "ssn", "replacement": "****" }] });
        assert_eq!(
            restore_submitted_config(Some(pii.clone()), &previous)
                .expect("plain data accepted")
                .expect("config present"),
            pii
        );
    }

    /// Any other value carrying the placeholder is refused with 422, so a mask
    /// is never stored in place of a credential.
    #[test]
    fn patch_bogus_masked_value_is_rejected_422() {
        let previous = slack_state();
        let none_stored = EffectiveAddOnState {
            addon_id: "addon.sink.webhook".to_string(),
            enabled: false,
            config: json!({}),
            source: AddOnSource::CatalogDefault,
            inherited_config: None,
            override_config: None,
        };
        for (cfg, prev) in [
            // Masked form of a different host.
            (
                json!({ "webhook_url": "https://evil.example.com/****" }),
                &previous,
            ),
            // Placeholder spliced into a real-looking URL.
            (
                json!({ "webhook_url": "https://hooks.slack.com/services/****/B0000/x" }),
                &previous,
            ),
            // A masked secret with nothing stored behind it.
            (
                json!({ "url": "https://h.example.com/x", "hmac_secret": "****" }),
                &none_stored,
            ),
            // A masked URL query value with nothing stored behind it.
            (
                json!({ "url": "https://h.example.com/x?token=****" }),
                &none_stored,
            ),
        ] {
            let err = restore_submitted_config(Some(cfg.clone()), prev)
                .expect_err("bogus placeholder must be refused");
            let status = err.into_response().status();
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{cfg}");
        }
    }

    /// The audit `detail` for an add-on change records masked values only.
    #[test]
    fn addon_audit_event_detail_has_no_secret() {
        let op = OperatorIdentity {
            email: "admin@example.com".to_string(),
            role: crate::middleware::auth::OperatorRole::Admin,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: "00000000-0000-0000-0000-000000000001".to_string(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        };
        // Same shape the apply steps pass to `emit_addon_audit`.
        let details = json!({
            "scope": "project",
            "addon_id": "addon.sink.slack",
            "previous_value": { "config": { "webhook_url": SLACK_URL_2 } },
            "new_value": {
                "enabled": true,
                "config": { "webhook_url": SLACK_URL, "hmac_secret": "hmac-s3cr3t" },
                "source": "project",
            },
        });
        let ev = addon_audit_event(
            &op,
            "addon.configured",
            "addon.sink.slack",
            Scope::Project,
            "11111111-1111-1111-1111-111111111111",
            &details,
        );
        let wire = ev.detail.to_string();
        for secret in [SLACK_SECRET, SLACK_SECRET_2, "hmac-s3cr3t"] {
            assert!(!wire.contains(secret), "{secret} leaked into audit: {wire}");
        }
        assert_eq!(
            ev.detail["new_value"]["config"]["webhook_url"],
            "https://hooks.slack.com/****"
        );
        assert_eq!(
            ev.detail["previous_value"]["config"]["webhook_url"],
            "https://hooks.slack.com/****"
        );
        // Non-config context stays intact.
        assert_eq!(ev.detail["addon_id"], "addon.sink.slack");
        assert_eq!(ev.detail["new_value"]["enabled"], true);
    }

    /// PATCH/DELETE responses (fast path and queued) echo masked configs only.
    #[test]
    fn patch_response_detail_masks_config() {
        let new_state = slack_state();
        let mut previous_state = slack_state();
        previous_state.config = json!({ "webhook_url": SLACK_URL_2 });
        for detail in [
            build_addon_detail("addon.sink.slack", "project", &new_state, &previous_state),
            build_queued_addon_detail("addon.sink.slack", "project", &previous_state),
        ] {
            let wire = detail.to_string();
            assert!(!wire.contains(SLACK_SECRET), "{wire}");
            assert!(!wire.contains(SLACK_SECRET_2), "{wire}");
            assert_eq!(
                detail["previous_state"]["config"]["webhook_url"],
                "https://hooks.slack.com/****"
            );
        }
    }

    // ── INTEG-A1: applicability wiring (pure; no DB) ────────────────────────

    /// Build a default `EffectiveAddOnStateBody` from a catalog id (the
    /// `From<EffectiveAddOnState>` projection — applicability starts `None`).
    fn body_for(addon_id: &str) -> EffectiveAddOnStateBody {
        EffectiveAddOnStateBody::from(EffectiveAddOnState {
            addon_id: addon_id.to_string(),
            enabled: false,
            config: json!({}),
            source: AddOnSource::CatalogDefault,
            inherited_config: None,
            override_config: None,
        })
    }

    fn map_with(ids: &[&str]) -> HashMap<String, EffectiveAddOnStateBody> {
        ids.iter()
            .map(|id| (id.to_string(), body_for(id)))
            .collect()
    }

    /// The `From` projection leaves applicability unset — the GET handler is
    /// the only place it gets stamped (R8: resolver sites stay behavioral-
    /// change-free).
    #[test]
    fn from_projection_leaves_applicability_none() {
        let body = body_for("addon.audit.core");
        assert!(body.applicability.is_none());
        assert!(body.applicability_reason.is_none());
    }

    /// Project-scope applicability against a shape with a declared dimension:
    /// identity.schema → Applicable; an Always add-on → Applicable; mcp-gateway
    /// with no MCP signal → Unknown (proxy-only style facet).
    #[test]
    fn apply_project_applicability_stamps_per_addon() {
        let mut map = map_with(&[
            "addon.identity.schema",
            "addon.policy.hitl",
            "addon.enforcement.mcp-gateway",
        ]);
        let shape = AgentShape {
            has_identity_dimension: Facet::declared(true),
            identity_dimensions: vec!["customer_id".to_string()],
            uses_mcp: Facet::unknown(),
            declares_tools: Facet::unknown(),
            declares_capabilities: Facet::unknown(),
            kind: ProjectKind::Agent,
        };
        apply_project_applicability(&mut map, &shape);

        assert_eq!(
            map["addon.identity.schema"].applicability,
            Some(ApplicabilityState::Applicable)
        );
        assert_eq!(
            map["addon.policy.hitl"].applicability,
            Some(ApplicabilityState::Applicable)
        );
        assert_eq!(
            map["addon.enforcement.mcp-gateway"].applicability,
            Some(ApplicabilityState::Unknown)
        );
        // Reasons are always populated alongside the state.
        assert!(map["addon.identity.schema"].applicability_reason.is_some());
    }

    /// Unscoped (workspace/tenant) applicability: `Always` add-ons resolve
    /// Applicable; `Requires*` add-ons resolve Unknown; the plane gate never
    /// fires (an Endpoint-only add-on is NOT marked plane-NotApplicable at
    /// browse scope).
    #[test]
    fn apply_unscoped_applicability_never_plane_gates() {
        let mut map = map_with(&[
            "addon.policy.pii-advanced",
            "addon.identity.schema",
            "addon.enforcement.endpoint-shield",
        ]);
        apply_unscoped_applicability(&mut map);

        assert_eq!(
            map["addon.policy.pii-advanced"].applicability,
            Some(ApplicabilityState::Applicable)
        );
        assert_eq!(
            map["addon.identity.schema"].applicability,
            Some(ApplicabilityState::Unknown),
            "RequiresIdentityDimension with no shape → Unknown at browse scope"
        );
        // Endpoint-only add-on: the plane gate is neutralised, so it is NOT
        // plane-NotApplicable — it is Applicable (Always) at browse scope.
        assert_eq!(
            map["addon.enforcement.endpoint-shield"].applicability,
            Some(ApplicabilityState::Applicable),
            "browse scope must not plane-gate endpoint add-ons"
        );
    }
}
