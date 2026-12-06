//! R23 §6.3 — schema validation of a policy on save, for every agent.
//!
//! Every install path (`PUT /policies/:agent_id`, the scoped PUT, the
//! declarative apply, the OpenAPI import, the inline load, rendered
//! templates, the allow-commands block, revisions) calls
//! [`validate_policy_for_agent`] after `validate_policy_syntax` and before
//! anything is written. It validates the text against the generated
//! policy schema plus the agent's overlay (its live identity schema and
//! its effective tool descriptors) and applies the tenant's mode:
//!
//! | Mode | Errors | Warnings |
//! |---|---|---|
//! | `off` | not computed | — |
//! | `warn` | returned as diagnostics, the save proceeds | returned |
//! | `enforce` | 422 `schema_incompatible_with_policy`, nothing written | returned |
//!
//! The mode is the tenant setting `tenant_settings.policy_validation_mode`
//! (NULL = `warn`), overridden for every tenant of the process by
//! `AGENTUM_POLICY_VALIDATION_MODE`.
//!
//! The effective descriptor set of an agent is also what central's shell
//! analysis (observed commands, the shell simulator, `/sdk/evaluate`)
//! describes tool calls with ([`effective_descriptor_set`]); it is cached
//! for a few seconds per agent and dropped on every descriptor write.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use agentum_authz::schema::{
    has_errors, validate_with, PolicyDiagnostic, SchemaOverlay, ValidateOptions, ValidationMode,
};
use agentum_authz::storage::{agent_descriptors, agent_dimensions, validation_mode_from_env};
use agentum_core::AgentumError;
use agentum_policy_model::descriptor::{DescriptorSet, ToolDescriptor};

use crate::state::AppState;

/// The validation mode of a tenant: the process override
/// (`AGENTUM_POLICY_VALIDATION_MODE`) if set, else the tenant setting,
/// else `warn`.
///
/// A failed read of the setting is not "no setting": it falls back to the
/// mode last read for the tenant (so an `enforce` tenant is not saved or
/// bundled as `warn` during a transient database error) and, when none
/// was read yet, is an error (the save or bundle fails closed).
pub async fn tenant_mode(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<ValidationMode, AgentumError> {
    if let Some(mode) = validation_mode_from_env() {
        return Ok(mode);
    }
    let read = read_tenant_mode(pool, tenant_id).await;
    resolve_mode(tenant_id, read)
}

fn last_modes() -> &'static RwLock<HashMap<String, ValidationMode>> {
    static LAST: OnceLock<RwLock<HashMap<String, ValidationMode>>> = OnceLock::new();
    LAST.get_or_init(|| RwLock::new(HashMap::new()))
}

/// The mode of a read (`Ok(None)`: no setting), remembering it; a failed
/// read gives the last mode remembered for the tenant, else the error.
fn resolve_mode(
    tenant_id: &str,
    read: Result<Option<ValidationMode>, sqlx::Error>,
) -> Result<ValidationMode, AgentumError> {
    match read {
        Ok(mode) => {
            let mode = mode.unwrap_or_default();
            if let Ok(mut last) = last_modes().write() {
                if last.len() > 65_536 {
                    last.clear();
                }
                last.insert(tenant_id.to_string(), mode);
            }
            Ok(mode)
        }
        Err(e) => {
            let last = last_modes()
                .read()
                .ok()
                .and_then(|m| m.get(tenant_id).copied());
            match last {
                Some(mode) => {
                    tracing::warn!(
                        tenant_id, error = %e, last_known = mode.as_str(),
                        "policy validation: the tenant's mode could not be read — using the mode last read"
                    );
                    Ok(mode)
                }
                None => Err(AgentumError::Database(e)),
            }
        }
    }
}

/// `tenant_settings.policy_validation_mode`, telling a setting that is not
/// there (`Ok(None)`: no row, NULL, an unknown value, or the table or
/// column does not exist yet) from a read that failed (`Err`).
async fn read_tenant_mode(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Option<ValidationMode>, sqlx::Error> {
    use sqlx::Row as _;
    let row =
        sqlx::query("SELECT policy_validation_mode FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(pool)
            .await;
    match row {
        Ok(Some(row)) => Ok(row
            .try_get::<Option<String>, _>("policy_validation_mode")
            .ok()
            .flatten()
            .as_deref()
            .and_then(ValidationMode::parse)),
        Ok(None) => Ok(None),
        Err(e) if is_missing_relation(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The table or column is not there yet (an install before the migration).
fn is_missing_relation(error: &sqlx::Error) -> bool {
    let Some(db) = error.as_database_error() else {
        return false;
    };
    if matches!(db.code().as_deref(), Some("42P01" | "42703")) {
        return true;
    }
    let message = db.message();
    message.contains("no such table") || message.contains("no such column")
}

/// The overlay of one agent: the identity dimensions of its live schema
/// and its descriptors that are not built in (agent > project > tenant).
pub async fn agent_overlay(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<SchemaOverlay, AgentumError> {
    let dimensions = agent_dimensions(pool, tenant_id, agent_id)
        .await
        .map_err(|e| AgentumError::Gateway(format!("policy schema overlay: {e}")))?;
    let descriptors = agent_descriptors(pool, tenant_id, agent_id)
        .await
        .map_err(|e| AgentumError::Gateway(format!("policy schema overlay: {e}")))?;
    Ok(SchemaOverlay {
        dimensions,
        descriptors,
    })
}

/// Validate `policy_text` for `agent_id` with the tenant's mode (see the
/// module docs). `Ok` holds every diagnostic to return with the response
/// (errors too, in `warn`); `Err(SchemaIncompatibleWithPolicy)` in
/// `enforce` when there is an error.
pub async fn validate_policy_for_agent(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    policy_text: &str,
) -> Result<Vec<PolicyDiagnostic>, AgentumError> {
    let mode = tenant_mode(&state.pool, tenant_id).await?;
    validate_policy_in_mode(&state.pool, tenant_id, agent_id, policy_text, mode).await
}

/// [`validate_policy_for_agent`] with an explicit mode.
pub async fn validate_policy_in_mode(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
    policy_text: &str,
    mode: ValidationMode,
) -> Result<Vec<PolicyDiagnostic>, AgentumError> {
    if mode == ValidationMode::Off {
        return Ok(Vec::new());
    }
    let (overlay, lenient) = match agent_overlay(pool, tenant_id, agent_id).await {
        Ok(overlay) => (overlay, false),
        // Enforce fails closed: a save is never let through unchecked.
        Err(e) if mode == ValidationMode::Enforce => return Err(e),
        Err(e) => {
            tracing::warn!(
                tenant_id, agent_id, error = %e,
                "policy validation: the agent's overlay could not be read — validating against the base schema"
            );
            (SchemaOverlay::default(), true)
        }
    };
    let options = agent_options(pool, agent_id, mode, lenient).await;
    let diagnostics = validate_with(policy_text, &overlay, &options)
        .map_err(|e| AgentumError::Config(format!("policy validator: {e}")))?;
    apply_mode(mode, diagnostics)
}

/// The validator options of one agent's policy: `needs_engine` is checked
/// against its oldest bound engine and is an error in `enforce`.
pub async fn agent_options(
    pool: &sqlx::AnyPool,
    agent_id: &str,
    mode: ValidationMode,
    lenient: bool,
) -> ValidateOptions {
    ValidateOptions {
        lenient_unknown_attributes: lenient,
        oldest_engine_model: oldest_engine_model(pool, agent_id).await,
        needs_engine_is_error: mode == ValidationMode::Enforce,
    }
}

/// The first engine version built with policy model 3 (R23). Release
/// engines are stamped with it by the engine release build; every older
/// engine reports `2.0.0`.
pub const R23_ENGINE_VERSION: &str = "2.1.0";

/// The policy model of the oldest endpoint engine bound to `agent_id` (the
/// agent's device, and every device that lists it in `installed_agents`),
/// from the version each engine last reported: 2 below
/// [`R23_ENGINE_VERSION`], 3 otherwise. `None` when no bound engine has
/// reported a version (SDK agents; never-seen devices) or the read fails —
/// the `needs_engine` lint then stays silent rather than blocking a save.
pub async fn oldest_engine_model(pool: &sqlx::AnyPool, agent_id: &str) -> Option<u32> {
    let min = agentum_core::engine_version::EngineVersion::parse(R23_ENGINE_VERSION)?;
    let versions: Vec<String> = match sqlx::query_scalar(
        "SELECT COALESCE(d.engine_version, '') FROM devices d \
         WHERE d.device_id = (SELECT a.device_id FROM agents a WHERE a.agent_id = $1) \
            OR d.installed_agents LIKE $2",
    )
    .bind(agent_id)
    .bind(format!("%{agent_id}%"))
    .fetch_all(pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(agent_id, error = %e, "needs_engine: bound engine versions unreadable");
            return None;
        }
    };
    let parsed: Vec<_> = versions
        .iter()
        .filter_map(|v| agentum_core::engine_version::EngineVersion::parse(v))
        .collect();
    if parsed.is_empty() {
        None
    } else if parsed.iter().any(|v| *v < min) {
        Some(2)
    } else {
        // Policy model 3 = R23 (`agentum_authz_core::schema::R23_MODEL_VERSION`).
        Some(3)
    }
}

/// The diagnostics of `policy_text` against the base schema plus `overlay`.
pub fn diagnostics_for(
    policy_text: &str,
    overlay: &SchemaOverlay,
    lenient: bool,
) -> Result<Vec<PolicyDiagnostic>, AgentumError> {
    let options = ValidateOptions {
        lenient_unknown_attributes: lenient,
        ..ValidateOptions::default()
    };
    validate_with(policy_text, overlay, &options)
        .map_err(|e| AgentumError::Config(format!("policy validator: {e}")))
}

/// Apply a mode to computed diagnostics: `enforce` + an error is the 422.
pub fn apply_mode(
    mode: ValidationMode,
    diagnostics: Vec<PolicyDiagnostic>,
) -> Result<Vec<PolicyDiagnostic>, AgentumError> {
    match mode {
        ValidationMode::Off => Ok(Vec::new()),
        ValidationMode::Warn => Ok(diagnostics),
        ValidationMode::Enforce if has_errors(&diagnostics) => {
            let payload =
                serde_json::to_value(&diagnostics).map_err(AgentumError::Serialization)?;
            Err(AgentumError::SchemaIncompatibleWithPolicy(payload))
        }
        ValidationMode::Enforce => Ok(diagnostics),
    }
}

/// Add `diagnostics` to a JSON response object (key `diagnostics`), when
/// there are any. The clean path keeps its byte shape.
pub fn attach_diagnostics(
    mut response: serde_json::Value,
    diagnostics: &[PolicyDiagnostic],
) -> serde_json::Value {
    if diagnostics.is_empty() {
        return response;
    }
    if let Some(obj) = response.as_object_mut() {
        if let Ok(v) = serde_json::to_value(diagnostics) {
            obj.insert("diagnostics".to_string(), v);
        }
    }
    response
}

// ─── Effective descriptor sets ──────────────────────────────────────────

/// How long a resolved descriptor set is reused. Writes through the API
/// drop the cache at once; this bounds staleness for writes made by
/// another replica.
const DESCRIPTOR_CACHE_TTL: Duration = Duration::from_secs(10);

type DescriptorCache = RwLock<HashMap<(String, String), (Instant, Arc<DescriptorSet>)>>;

fn descriptor_cache() -> &'static DescriptorCache {
    static CACHE: OnceLock<DescriptorCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Drop every cached descriptor set (after a descriptor write).
pub fn invalidate_descriptor_cache() {
    if let Ok(mut cache) = descriptor_cache().write() {
        cache.clear();
    }
}

/// The descriptors an agent's calls are described with, for analysis
/// views (observed commands): [`try_effective_descriptor_set`], with a
/// read failure falling back to the built-ins (logged). A decision path
/// uses [`try_effective_descriptor_set`] instead.
pub async fn effective_descriptor_set(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) -> Arc<DescriptorSet> {
    match try_effective_descriptor_set(pool, tenant_id, agent_id).await {
        Ok(set) => set,
        Err(e) => {
            tracing::warn!(
                tenant_id, agent_id, error = %e,
                "tool descriptors could not be read — describing with the built-ins"
            );
            Arc::new(DescriptorSet::builtin().clone())
        }
    }
}

/// The descriptors an agent's calls are described with: the built-ins,
/// overridden by its stored descriptors (agent > project > tenant).
///
/// A read failure serves the last set read for the agent (however old)
/// and is an error when there is none: describing with the built-ins
/// instead would drop an operator-defined shell tool's program requests
/// and its `secret` masking, which the bundle path (`?`) never does.
pub async fn try_effective_descriptor_set(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Arc<DescriptorSet>, AgentumError> {
    let key = (tenant_id.to_string(), agent_id.to_string());
    if let Ok(cache) = descriptor_cache().read() {
        if let Some((at, set)) = cache.get(&key) {
            if at.elapsed() < DESCRIPTOR_CACHE_TTL {
                return Ok(Arc::clone(set));
            }
        }
    }
    let read = agent_descriptors(pool, tenant_id, agent_id)
        .await
        .map_err(|e| AgentumError::Gateway(format!("tool descriptors: {e}")));
    descriptor_set_of_read(key, read)
}

/// Cache a successful read; on a failed one serve the last good set of the
/// agent, else the error.
fn descriptor_set_of_read(
    key: (String, String),
    read: Result<Vec<ToolDescriptor>, AgentumError>,
) -> Result<Arc<DescriptorSet>, AgentumError> {
    let stored = match read {
        Ok(d) => d,
        Err(e) => {
            let last = descriptor_cache()
                .read()
                .ok()
                .and_then(|c| c.get(&key).map(|(_, set)| Arc::clone(set)));
            return match last {
                Some(set) => {
                    tracing::warn!(
                        tenant_id = %key.0, agent_id = %key.1, error = %e,
                        "tool descriptors could not be read — using the last set read"
                    );
                    Ok(set)
                }
                None => Err(e),
            };
        }
    };
    let set = Arc::new(DescriptorSet::with_overrides(&stored));
    if let Ok(mut cache) = descriptor_cache().write() {
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(key, (Instant::now(), Arc::clone(&set)));
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_authz::schema::DiagnosticSeverity;

    fn diag(severity: DiagnosticSeverity) -> PolicyDiagnostic {
        PolicyDiagnostic {
            severity,
            code: "x".into(),
            message: "m".into(),
            policy_id: None,
            line: Some(1),
            column: Some(2),
            end_line: None,
            end_column: None,
            hint: None,
        }
    }

    #[test]
    fn mode_table() {
        let both = vec![
            diag(DiagnosticSeverity::Error),
            diag(DiagnosticSeverity::Warning),
        ];
        assert!(apply_mode(ValidationMode::Off, both.clone())
            .expect("off")
            .is_empty());
        assert_eq!(
            apply_mode(ValidationMode::Warn, both.clone())
                .expect("warn")
                .len(),
            2
        );
        match apply_mode(ValidationMode::Enforce, both) {
            Err(AgentumError::SchemaIncompatibleWithPolicy(payload)) => {
                assert_eq!(payload.as_array().map(Vec::len), Some(2));
            }
            other => panic!("expected 422, got {other:?}"),
        }
        let warnings = vec![diag(DiagnosticSeverity::Warning)];
        assert_eq!(
            apply_mode(ValidationMode::Enforce, warnings)
                .expect("warnings never refuse")
                .len(),
            1
        );
    }

    #[test]
    fn typo_is_an_error_with_a_position() {
        let text =
            "forbid (principal, action, resource)\nwhen { context.remote.targts.contains(\"x\") };";
        let diags = diagnostics_for(text, &SchemaOverlay::default(), false).expect("validator");
        let error = diags.iter().find(|d| d.is_error()).expect("an error");
        assert_eq!(error.line, Some(2), "{diags:?}");
        assert!(error.column.is_some());
    }

    #[test]
    fn mode_read_error_keeps_the_last_mode_else_fails() {
        let tenant = "r23-mode-read-error";
        // Nothing read yet: a failed read is an error, not `warn`.
        assert!(resolve_mode(tenant, Err(sqlx::Error::PoolTimedOut)).is_err());
        assert_eq!(
            resolve_mode(tenant, Ok(Some(ValidationMode::Enforce))).expect("read"),
            ValidationMode::Enforce
        );
        assert_eq!(
            resolve_mode(tenant, Err(sqlx::Error::PoolTimedOut)).expect("last mode"),
            ValidationMode::Enforce,
            "an enforce tenant stays enforce through a failed read"
        );
        assert_eq!(
            resolve_mode(tenant, Ok(None)).expect("read"),
            ValidationMode::Warn,
            "no setting is warn"
        );
    }

    #[test]
    fn descriptor_read_error_serves_last_set_else_fails() {
        let key = ("r23-desc-t".to_string(), "r23-desc-a".to_string());
        let read_error = || Err(AgentumError::Gateway("db down".into()));
        assert!(
            descriptor_set_of_read(key.clone(), read_error()).is_err(),
            "no built-in fallback on a decision path"
        );
        let run_cmd: ToolDescriptor = serde_json::from_value(serde_json::json!({
            "id": "run-cmd", "kind": "shell", "match": { "names": ["run_cmd"] },
            "args": { "script": { "type": "string" } },
            "roles": [{ "arg": "/script", "role": "shell_command" }], "roles_confirmed": true
        }))
        .expect("descriptor");
        let set = descriptor_set_of_read(key.clone(), Ok(vec![run_cmd])).expect("read");
        assert!(set.is_shell("run_cmd"));
        let again = descriptor_set_of_read(key, read_error()).expect("the last set");
        assert!(
            again.is_shell("run_cmd"),
            "the operator's shell tool survives a failed read"
        );
    }

    #[test]
    fn attach_keeps_clean_shape() {
        let v = serde_json::json!({"a": 1});
        assert_eq!(attach_diagnostics(v.clone(), &[]), v);
        let with = attach_diagnostics(v, &[diag(DiagnosticSeverity::Warning)]);
        assert_eq!(with["diagnostics"][0]["severity"], "warning");
    }
}
