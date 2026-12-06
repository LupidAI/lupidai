//! Effective add-on state resolver.
//!
//! Resolves the effective `(enabled, config, source)` triple for a given
//! `(project, addon)` pair by walking the four scopes:
//!
//! ```text
//!     project_addon_state  →  workspace_addon_state  →  tenant_addon_state  →  catalog default
//! ```
//!
//! Child-override: an explicit non-NULL value at a lower scope wins over a
//! higher-scope value, **whether the lower value is TRUE or FALSE**.
//! Workspace/project `enabled` columns are nullable; `NULL` means "inherit from
//! the next scope up." Tenant `enabled` is non-nullable.
//!
//! ## Forward-compat notes
//!
//! - **`addon_version` is reserved.** Each state row carries an
//!   `addon_version INTEGER NOT NULL DEFAULT 1` column (`migrations/111_*.sql`).
//!   The resolver does not read or threshold on it today; the column exists
//!   for future migration scenarios. When the next breaking `config_schema`
//!   change lands, the catalog entry gains a `version: u32` field, the PATCH
//!   handler refuses to overwrite state rows with a higher `addon_version`
//!   than the catalog knows, and the resolver surfaces a "config migration
//!   needed" log event for stale rows. Zero code change today.
//! - **Mandatory short-circuit.** The PATCH gate refuses to persist
//!   `enabled=false` for `Mandatory` addons, but a direct-SQL writer
//!   could bypass it. At the top of `effective_for_project`, we look up the
//!   catalog entry and short-circuit to `enabled=true, source=CatalogDefault`
//!   whenever `default_enabled == Mandatory`. Defense in depth; the config
//!   layers are still merged so per-tenant config overrides remain observable.
//!   `effective_all_for_project`'s `resolve_row` mirrors the same short-circuit
//!   byte-for-byte.

use super::catalog;
use crate::models::{
    AddOnSource, Archetype, EffectiveAddOnState, ProjectAddOnState, ProjectKind, TenantAddOnState,
    WorkspaceAddOnState,
};
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use uuid::Uuid;

/// Typed resolver error.
///
/// The legacy resolver returned `Result<_, sqlx::Error>`, which conflated a
/// missing project row with a kind-vs-addon mismatch. The new variant lets
/// the route layer map the latter to HTTP 400 with a stable `addon_kind_mismatch`
/// sentinel (mirrors the project-kind-mismatch sentinel).
#[derive(Debug, thiserror::Error)]
pub enum EffectiveResolveError {
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("addon {addon_id} not allowed for project kind {kind:?}")]
    KindMismatch { addon_id: String, kind: ProjectKind },
}

/// Resolve effective state for one `(project, addon)` pair.
///
/// Walks project → workspace → tenant → catalog default, with child-override
/// (a non-NULL row at any scope wins over higher scopes, including explicit
/// FALSE).
pub async fn effective_for_project(
    pool: &PgPool,
    project_id: Uuid,
    workspace_id: Uuid,
    tenant_id: &str,
    archetype: Archetype,
    kind: ProjectKind,
    addon_id: &str,
) -> Result<EffectiveAddOnState, EffectiveResolveError> {
    // Reject addons whose catalog `allowed_kinds` does not include the
    // project's kind. This is the read-side mirror of the route-layer
    // gate so direct-SQL writers cannot smuggle a cross-plane addon into a
    // project (e.g., `endpoint-shield` on a `kind=agent` project).
    //
    // The `project_id != Uuid::nil()` guard matches the bulk path: tenant /
    // workspace scope callers pass `Uuid::nil()` and must see the union of
    // both planes (so they can toggle a workspace-level cascade onto child
    // Endpoint projects without first having to enroll one). The gate fires
    // only at real project scope.
    if project_id != Uuid::nil() {
        if let Some(c) = catalog::find(addon_id) {
            if !c.allows_kind(kind) {
                return Err(EffectiveResolveError::KindMismatch {
                    addon_id: addon_id.to_string(),
                    kind,
                });
            }
        }
    }

    // Mandatory addons cannot be disabled. The write-gate refuses to persist
    // `enabled=false`, but a direct-SQL writer could bypass it. Short-circuit
    // at read time so the resolver never returns a disabled
    // Mandatory addon. We still fetch the config layers so per-scope config
    // overrides remain observable.
    if let Some(c) = catalog::find(addon_id) {
        if matches!(c.default_enabled, super::DefaultState::Mandatory) {
            let t_cfg: Option<TenantAddOnState> = sqlx::query_as(
                "SELECT * FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = $2",
            )
            .bind(tenant_id)
            .bind(addon_id)
            .fetch_optional(pool)
            .await?;
            let w_cfg: Option<WorkspaceAddOnState> = sqlx::query_as(
                "SELECT * FROM workspace_addon_state WHERE workspace_id = $1 AND addon_id = $2",
            )
            .bind(workspace_id)
            .bind(addon_id)
            .fetch_optional(pool)
            .await?;
            let p_cfg: Option<ProjectAddOnState> = sqlx::query_as(
                "SELECT * FROM project_addon_state WHERE project_id = $1 AND addon_id = $2",
            )
            .bind(project_id)
            .bind(addon_id)
            .fetch_optional(pool)
            .await?;
            let config = deep_merge_configs(
                t_cfg.as_ref().map(|x| &x.config),
                w_cfg.as_ref().map(|x| &x.config),
                p_cfg.as_ref().map(|x| &x.config),
            );
            // Inheritance split: `inherited_config` is the merge MINUS the
            // project layer; `override_config` is the project row's `config`
            // verbatim (None if no row).
            let inherited_config = Some(deep_merge_configs(
                t_cfg.as_ref().map(|x| &x.config),
                w_cfg.as_ref().map(|x| &x.config),
                None,
            ));
            let override_config = p_cfg.as_ref().map(|x| x.config.clone());
            return Ok(EffectiveAddOnState {
                addon_id: addon_id.into(),
                enabled: true,
                config,
                source: AddOnSource::CatalogDefault,
                inherited_config,
                override_config,
            });
        }
    }

    let p: Option<ProjectAddOnState> =
        sqlx::query_as("SELECT * FROM project_addon_state WHERE project_id = $1 AND addon_id = $2")
            .bind(project_id)
            .bind(addon_id)
            .fetch_optional(pool)
            .await?;

    let w: Option<WorkspaceAddOnState> = sqlx::query_as(
        "SELECT * FROM workspace_addon_state WHERE workspace_id = $1 AND addon_id = $2",
    )
    .bind(workspace_id)
    .bind(addon_id)
    .fetch_optional(pool)
    .await?;

    let t: Option<TenantAddOnState> =
        sqlx::query_as("SELECT * FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = $2")
            .bind(tenant_id)
            .bind(addon_id)
            .fetch_optional(pool)
            .await?;

    let (enabled, source) = match (p.as_ref(), w.as_ref(), t.as_ref()) {
        // An explicit non-NULL project row wins, whether TRUE or FALSE. The
        // `is_some()` guard handles both cases identically — that is
        // intentional, not a bug.
        (Some(ps), _, _) if ps.enabled.is_some() => {
            let v = ps.enabled.unwrap_or(false);
            (v, AddOnSource::Project)
        }
        // Same for workspace: explicit non-NULL workspace row wins over tenant.
        (_, Some(ws), _) if ws.enabled.is_some() => {
            let v = ws.enabled.unwrap_or(false);
            (v, AddOnSource::Workspace)
        }
        // Tenant `enabled` is non-nullable (`BOOLEAN NOT NULL`).
        (_, _, Some(ts)) => (ts.enabled, AddOnSource::Tenant),
        _ => {
            let def = catalog::find(addon_id)
                .map(|a| a.default_for(Some(archetype)))
                .unwrap_or(false);
            (def, AddOnSource::CatalogDefault)
        }
    };

    let config = deep_merge_configs(
        t.as_ref().map(|x| &x.config),
        w.as_ref().map(|x| &x.config),
        p.as_ref().map(|x| &x.config),
    );

    // Inheritance split for the "Override at project" drawer.
    let inherited_config = Some(deep_merge_configs(
        t.as_ref().map(|x| &x.config),
        w.as_ref().map(|x| &x.config),
        None,
    ));
    let override_config = p.as_ref().map(|x| x.config.clone());

    Ok(EffectiveAddOnState {
        addon_id: addon_id.into(),
        enabled,
        config,
        source,
        inherited_config,
        override_config,
    })
}

/// Bulk variant — returns effective state for ALL catalog entries for one
/// project, intended for the frontend catalog UI.
///
/// **Endpoint addons caller contract:** the three endpoint addons
/// (`endpoint-shield`, `endpoint-ebpf`, `endpoint-audit`) are ALWAYS returned
/// regardless of whether the project's agent has a `device_id` enrolled.
/// The console UI exposes endpoint add-ons in the per-project add-on catalog
/// only when the attached agent has a device link. The caller (console UI /
/// endpoint enrollment pages) filters them out when no device link exists.
/// The resolver does not gate on device presence.
///
/// Single-CTE round trip. The previous implementation called
/// `effective_for_project` once per catalog entry (21 catalog rows × 3
/// state-table SELECTs = 63 queries). The CTE below drives the row set with
/// `unnest($1::text[])` so even addons with NO state at any scope still
/// appear (with all three state columns NULL). One round trip, regardless of
/// catalog size.
pub async fn effective_all_for_project(
    pool: &PgPool,
    project_id: Uuid,
    workspace_id: Uuid,
    tenant_id: &str,
    archetype: Archetype,
    kind: ProjectKind,
) -> Result<Vec<EffectiveAddOnState>, sqlx::Error> {
    // 21-element allocation per call (catalog size); negligible cost. We bind
    // `Vec<String>` because sqlx's runtime `Encode` impl for `Vec<&str>`
    // requires an explicit slice cast that the macro-free path doesn't
    // accept cleanly.
    let addon_ids: Vec<String> = catalog::ADDON_CATALOG
        .iter()
        .map(|a| a.id.to_string())
        .collect();

    // One query, one round trip. `unnest` drives the row set so even addons
    // with NO state at any scope still appear (with all three `enabled`
    // columns NULL → falls through to the catalog default).
    let rows: Vec<EffectiveStateRow> = sqlx::query_as::<_, EffectiveStateRow>(
        r#"
        SELECT
            a.addon_id     AS addon_id,
            p.enabled      AS p_enabled,
            p.config       AS p_config,
            w.enabled      AS w_enabled,
            w.config       AS w_config,
            t.enabled      AS t_enabled,
            t.config       AS t_config
        FROM unnest($1::text[]) AS a(addon_id)
        LEFT JOIN project_addon_state   p
            ON p.project_id   = $2 AND p.addon_id = a.addon_id
        LEFT JOIN workspace_addon_state w
            ON w.workspace_id = $3 AND w.addon_id = a.addon_id
        LEFT JOIN tenant_addon_state    t
            ON t.tenant_id    = $4 AND t.addon_id = a.addon_id
        "#,
    )
    .bind(&addon_ids)
    .bind(project_id)
    .bind(workspace_id)
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;

    let mut out: Vec<EffectiveAddOnState> = Vec::with_capacity(rows.len());
    for r in rows {
        // Skip catalog entries that allow zero scopes — defensive guard;
        // every v1 entry allows at least one.
        if let Some(c) = catalog::find(&r.addon_id) {
            if !c.allows_scope(super::Scope::Project)
                && !c.allows_scope(super::Scope::Workspace)
                && !c.allows_scope(super::Scope::Tenant)
            {
                continue;
            }
            // Kind filter. Empty `allowed_kinds` passes through (cross-plane
            // neutral); plane-specific entries are filtered out when they do
            // not match the project's kind. The `Uuid::nil()` short-circuit:
            // tenant/workspace-scope browse routes call this function with
            // `project_id = Uuid::nil()` and
            // must receive the union of both planes (operators browse the
            // entire marketplace from tenant scope); the kind filter applies
            // at project scope only.
            if project_id != Uuid::nil() && !c.allows_kind(kind) {
                continue;
            }
        }
        out.push(resolve_row(r, archetype));
    }
    Ok(out)
}

/// Single-row resolution shared by `effective_all_for_project`. Mirrors
/// `effective_for_project`'s precedence ladder and Mandatory short-circuit.
fn resolve_row(r: EffectiveStateRow, archetype: Archetype) -> EffectiveAddOnState {
    // Mandatory short-circuit (defense in depth). Mirrors
    // `effective_for_project` byte-for-byte: even if a direct-SQL writer set
    // a tenant row to `enabled=false`, the resolver returns `enabled=true,
    // source=CatalogDefault`. The config layers are still merged so per-
    // scope config overrides remain observable.
    if let Some(c) = catalog::find(&r.addon_id) {
        if matches!(c.default_enabled, super::DefaultState::Mandatory) {
            let config = deep_merge_configs(
                r.t_config.as_ref(),
                r.w_config.as_ref(),
                r.p_config.as_ref(),
            );
            // Inheritance split.
            let inherited_config = Some(deep_merge_configs(
                r.t_config.as_ref(),
                r.w_config.as_ref(),
                None,
            ));
            let override_config = r.p_config.clone();
            return EffectiveAddOnState {
                addon_id: r.addon_id,
                enabled: true,
                config,
                source: AddOnSource::CatalogDefault,
                inherited_config,
                override_config,
            };
        }
    }

    // Explicit non-NULL at a lower scope wins, whether TRUE or FALSE.
    // Project nullable; workspace nullable; tenant non-nullable.
    let (enabled, source) = match (r.p_enabled, r.w_enabled, r.t_enabled) {
        (Some(e), _, _) => (e, AddOnSource::Project),
        (_, Some(e), _) => (e, AddOnSource::Workspace),
        (_, _, Some(e)) => (e, AddOnSource::Tenant),
        _ => {
            let def = catalog::find(&r.addon_id)
                .map(|a| a.default_for(Some(archetype)))
                .unwrap_or(false);
            (def, AddOnSource::CatalogDefault)
        }
    };

    let config = deep_merge_configs(
        r.t_config.as_ref(),
        r.w_config.as_ref(),
        r.p_config.as_ref(),
    );

    // Inheritance split.
    let inherited_config = Some(deep_merge_configs(
        r.t_config.as_ref(),
        r.w_config.as_ref(),
        None,
    ));
    let override_config = r.p_config.clone();

    EffectiveAddOnState {
        addon_id: r.addon_id,
        enabled,
        config,
        source,
        inherited_config,
        override_config,
    }
}

/// CTE row shape for `effective_all_for_project`. Each row corresponds to
/// exactly one catalog `addon_id`; the per-scope `enabled`/`config` columns
/// are nullable because the LEFT JOINs may match nothing.
#[derive(sqlx::FromRow)]
struct EffectiveStateRow {
    addon_id: String,
    p_enabled: Option<bool>,
    p_config: Option<JsonValue>,
    w_enabled: Option<bool>,
    w_config: Option<JsonValue>,
    t_enabled: Option<bool>,
    t_config: Option<JsonValue>,
}

/// Deep-merge config layers in order: tenant → workspace → project (lower
/// scopes override higher scopes per object key).
///
/// The full merge would be
/// `config = deep_merge(catalog.default_config, t_state, w_state, p_state)`.
/// v1 simplification: `AddOn` carries `config_schema` (the JSON Schema
/// contract) but no `default_config` literal — the catalog stores the contract,
/// not default values. Per-addon owners populate sensible defaults at
/// config-write time. Merge layers here are T → W → P only.
fn deep_merge_configs(
    tenant: Option<&JsonValue>,
    workspace: Option<&JsonValue>,
    project: Option<&JsonValue>,
) -> JsonValue {
    let mut out = JsonValue::Object(Default::default());
    for layer in [tenant, workspace, project].into_iter().flatten() {
        merge_into(&mut out, layer);
    }
    out
}

fn merge_into(dst: &mut JsonValue, src: &JsonValue) {
    match (dst, src) {
        (JsonValue::Object(d), JsonValue::Object(s)) => {
            for (k, v) in s {
                merge_into(d.entry(k.clone()).or_insert(JsonValue::Null), v);
            }
        }
        (dst_ref, src_ref) => *dst_ref = src_ref.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn deep_merge_t_plus_p() {
        let t = json!({"a": 1, "b": {"x": 1}});
        let p = json!({"b": {"y": 2}});
        let merged = deep_merge_configs(Some(&t), None, Some(&p));
        assert_eq!(merged, json!({"a": 1, "b": {"x": 1, "y": 2}}));
    }

    #[test]
    fn deep_merge_project_overrides_tenant_at_leaf() {
        let t = json!({"k": "tenant"});
        let p = json!({"k": "project"});
        let merged = deep_merge_configs(Some(&t), None, Some(&p));
        assert_eq!(merged, json!({"k": "project"}));
    }

    #[test]
    fn deep_merge_all_layers_absent_returns_empty_object() {
        let merged = deep_merge_configs(None, None, None);
        assert_eq!(merged, json!({}));
    }

    #[test]
    fn deep_merge_workspace_between_tenant_and_project() {
        let t = json!({"a": 1});
        let w = json!({"b": 2});
        let p = json!({"c": 3});
        let merged = deep_merge_configs(Some(&t), Some(&w), Some(&p));
        assert_eq!(merged, json!({"a": 1, "b": 2, "c": 3}));
    }

    // ---- Integration tests (require live Postgres) ----
    //
    // The resolver_all_four_layers, resolver_null_enabled_inherits, and
    // mandatory_resolver_short_circuit_defense_in_depth tests live in
    // `crates/agentum-integration-tests/tests/ws10_addons_resolver.rs` since
    // `agentum-core` has no `tokio` dev-dep and no live DB harness.
}
