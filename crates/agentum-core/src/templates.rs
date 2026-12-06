//! Workspace templates — static catalog + apply helpers.
//!
//! Each template names a workspace and seeds a fixed set of add-ons. At
//! apply time we filter the add-on list by the target scope (Workspace or
//! Project) using the catalog's `allowed_scopes`. Add-ons whose
//! scope doesn't match the target are skipped and reported back to the
//! caller for transparency (the wizard surfaces them via a Warning header).
//!
//! Templates are code-defined; adding one is a PR. The wizard step-4 picker
//! reads these.

use crate::addons::{catalog, Scope};
use crate::models::project::Archetype;
use serde::Serialize;
use sqlx::{Any, PgPool, Transaction};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct WorkspaceTemplate {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// e.g. "{Tenant} — Customer Support"
    pub suggested_name_pattern: &'static str,
    /// Hint passed to the first-project wizard.
    pub suggested_archetype: Archetype,
    pub default_addons: &'static [DefaultAddOn],
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct DefaultAddOn {
    pub addon_id: &'static str,
    pub enabled: bool,
    /// Literal JSON; parsed at apply time. On parse failure the apply
    /// path falls back to `{}` so a template-author typo never blocks a
    /// workspace/project create at runtime (the inline test
    /// `config_json_strings_parse` guarantees this never happens in
    /// practice).
    pub config_json: &'static str,
}

/// Sentinel written into `workspace_addon_state.enabled_by_email` and
/// `project_addon_state.enabled_by_email` for rows seeded by an apply.
///
/// Shares the `system_*` naming idiom with `BREAK_GLASS_MARKER =
/// "system_break_glass"` (`crates/agentum-api/src/routes/workspaces.rs`)
/// but writes to a DIFFERENT column on DIFFERENT tables (the break-glass
/// path writes `role_grants.granted_by_email`; templates write the two
/// `*_addon_state` tables). Cross-table queries for "everything the system
/// created" must know which marker / column / table to use.
pub const TEMPLATE_MARKER: &str = "system_template";

pub const WORKSPACE_TEMPLATES: &[WorkspaceTemplate] = &[
    WorkspaceTemplate {
        id: "customer-support",
        name: "Customer Support",
        description: "For customer-facing chatbots. Slack alerts, detection, \
                      and behavioral baselines pre-toggled on the first project.",
        suggested_name_pattern: "{Tenant} — Customer Support",
        suggested_archetype: Archetype::InternalCopilot,
        default_addons: &[
            DefaultAddOn {
                addon_id: "addon.sink.slack",
                enabled: true,
                config_json: "{}",
            },
            DefaultAddOn {
                addon_id: "addon.detection.alerts",
                enabled: true,
                config_json: "{}",
            },
            DefaultAddOn {
                addon_id: "addon.observability.behavioral",
                enabled: true,
                config_json: "{}",
            },
        ],
    },
    WorkspaceTemplate {
        id: "internal-tools",
        name: "Internal Tools",
        description: "For employee-facing copilots. Behavioral metrics on by default; \
                      alerting off (employees self-report).",
        suggested_name_pattern: "{Tenant} — Internal Tools",
        suggested_archetype: Archetype::InternalCopilot,
        default_addons: &[DefaultAddOn {
            addon_id: "addon.observability.behavioral",
            enabled: true,
            config_json: "{}",
        }],
    },
    WorkspaceTemplate {
        id: "compliance-sensitive",
        name: "Compliance-Sensitive",
        description: "For regulated environments. PII masking, HITL approvals, \
                      signed revisions, syslog SIEM. `signed-revisions` is tenant-scoped \
                      and must be enabled separately at tenant level.",
        suggested_name_pattern: "{Tenant} — Compliance",
        suggested_archetype: Archetype::PermissionAwareGraph,
        default_addons: &[
            DefaultAddOn {
                addon_id: "addon.sink.syslog",
                enabled: true,
                config_json: "{}",
            },
            DefaultAddOn {
                addon_id: "addon.policy.pii-advanced",
                enabled: true,
                config_json: "{}",
            },
            DefaultAddOn {
                addon_id: "addon.policy.hitl",
                enabled: true,
                config_json: r#"{"approvers": []}"#,
            },
            // NOTE: addon.compliance.signed-revisions is Tenant-only per
            // catalog.rs; intentionally listed so apply_to_workspace /
            // apply_to_project surface it as "skipped" instead of silently
            // omitting. Tenant-level seeding is out of scope here.
            DefaultAddOn {
                addon_id: "addon.compliance.signed-revisions",
                enabled: true,
                config_json: "{}",
            },
        ],
    },
];

pub fn find(id: &str) -> Option<&'static WorkspaceTemplate> {
    WORKSPACE_TEMPLATES.iter().find(|t| t.id == id)
}

/// Per-apply summary returned to the route handler so it can build a
/// Warning header listing skipped add-ons.
#[derive(Debug, Default)]
pub struct ApplyOutcome {
    /// `false` when the `template_id` did not resolve in `WORKSPACE_TEMPLATES`.
    pub template_known: bool,
    /// addon_ids inserted.
    pub applied: Vec<&'static str>,
    /// addon_ids skipped because `allowed_scopes` excluded the target.
    pub skipped_scope: Vec<&'static str>,
    /// addon_ids skipped because the catalog lookup failed.
    pub skipped_missing: Vec<&'static str>,
}

/// SQL used for workspace-scope inserts.
const WORKSPACE_INSERT_SQL: &str = "INSERT INTO workspace_addon_state \
         (workspace_id, addon_id, enabled, config, enabled_at, enabled_by_email) \
     VALUES ($1::uuid, $2, $3, $4::jsonb, NOW(), $5) \
     ON CONFLICT (workspace_id, addon_id) DO NOTHING";

/// SQL used for project-scope inserts.
const PROJECT_INSERT_SQL: &str = "INSERT INTO project_addon_state \
         (project_id, addon_id, enabled, config, enabled_at, enabled_by_email) \
     VALUES ($1::uuid, $2, $3, $4::jsonb, NOW(), $5) \
     ON CONFLICT (project_id, addon_id) DO NOTHING";

/// Resolve `template_id` to a template + per-addon outcome list, filtering
/// by `allowed_scopes` for the target scope. The list returned contains the
/// `(addon_id, enabled, config_str)` tuples the caller should INSERT.
///
/// This is the shared core between the workspace path (pool-based) and the
/// project path (tx-based, called from inside `create_project`'s
/// transaction so template seeds land BEFORE the archetype loop runs).
fn plan_apply(
    template_id: &str,
    target_scope: Scope,
    out: &mut ApplyOutcome,
) -> Option<Vec<(&'static str, bool, String)>> {
    let template = match find(template_id) {
        Some(t) => {
            out.template_known = true;
            t
        }
        None => return None, // out.template_known stays false
    };
    if matches!(target_scope, Scope::Tenant) {
        // Tenant-level add-ons are not auto-seeded. Caller should
        // not invoke with Scope::Tenant.
        return Some(Vec::new());
    }

    let mut plan: Vec<(&'static str, bool, String)> =
        Vec::with_capacity(template.default_addons.len());
    for da in template.default_addons {
        let addon = match catalog::find(da.addon_id) {
            Some(a) => a,
            None => {
                out.skipped_missing.push(da.addon_id);
                continue;
            }
        };
        if !addon.allows_scope(target_scope) {
            out.skipped_scope.push(da.addon_id);
            continue;
        }
        let config: serde_json::Value =
            serde_json::from_str(da.config_json).unwrap_or_else(|_| serde_json::json!({}));
        let config_str = serde_json::to_string(&config).unwrap_or_else(|_| "{}".to_string());
        plan.push((da.addon_id, da.enabled, config_str));
    }
    Some(plan)
}

pub async fn apply_to_workspace(
    pool: &PgPool,
    template_id: &str,
    workspace_id: Uuid,
    actor_email: &str,
) -> Result<ApplyOutcome, sqlx::Error> {
    let mut out = ApplyOutcome::default();
    let plan = match plan_apply(template_id, Scope::Workspace, &mut out) {
        Some(p) => p,
        None => return Ok(out),
    };
    for (addon_id, enabled, config_str) in plan {
        sqlx::query(WORKSPACE_INSERT_SQL)
            .bind(workspace_id.to_string())
            .bind(addon_id)
            .bind(enabled)
            .bind(config_str)
            .bind(actor_email)
            .execute(pool)
            .await?;
        out.applied.push(addon_id);
    }
    Ok(out)
}

/// Apply a template to a project INSIDE an open
/// transaction. Must be called BEFORE `create_project`'s archetype-recs
/// INSERT loop so that template-seeded rows (with
/// `enabled_by_email = 'system_template'` and any custom `config`) win on
/// overlap. The archetype loop's `ON CONFLICT DO NOTHING` then skips
/// duplicates.
///
/// Uses `sqlx::Any` so it shares the same `state.pool` (AnyPool) tx the
/// project-create handler already opened — a Postgres-typed tx would
/// require splitting `create_project` across two pools, which would defeat
/// the whole point of running template apply inside the project tx.
pub async fn apply_to_project(
    tx: &mut Transaction<'_, Any>,
    template_id: &str,
    project_id: Uuid,
    actor_email: &str,
) -> Result<ApplyOutcome, sqlx::Error> {
    let mut out = ApplyOutcome::default();
    let plan = match plan_apply(template_id, Scope::Project, &mut out) {
        Some(p) => p,
        None => return Ok(out),
    };
    for (addon_id, enabled, config_str) in plan {
        sqlx::query(PROJECT_INSERT_SQL)
            .bind(project_id.to_string())
            .bind(addon_id)
            .bind(enabled)
            .bind(config_str)
            .bind(actor_email)
            .execute(&mut **tx)
            .await?;
        out.applied.push(addon_id);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time tax: every template's config_json must be valid JSON.
    /// Catches template-author typos at `cargo test` time, not at runtime.
    #[test]
    fn config_json_strings_parse() {
        for t in WORKSPACE_TEMPLATES {
            for da in t.default_addons {
                serde_json::from_str::<serde_json::Value>(da.config_json).unwrap_or_else(|e| {
                    panic!("template {} addon {} bad JSON: {}", t.id, da.addon_id, e)
                });
            }
        }
    }

    /// Compile-time tax: every referenced addon_id resolves in the catalog.
    /// Catches catalog renames before runtime.
    #[test]
    fn addon_ids_resolve_in_catalog() {
        for t in WORKSPACE_TEMPLATES {
            for da in t.default_addons {
                assert!(
                    catalog::find(da.addon_id).is_some(),
                    "template {} references unknown addon {}",
                    t.id,
                    da.addon_id
                );
            }
        }
    }
}
