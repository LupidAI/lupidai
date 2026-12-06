//! Task D — effective approval tier of shell sub-actions.
//!
//! Effective tier = per-tenant override (`tenant_shell_catalog_overrides`,
//! migration 227) ?? versioned in-code catalog
//! (`agentum_llm_filter::shell_catalog`, the `_shell` variants only).
//!
//! Invariants:
//! - Catalog HARD-FLOOR entries ignore overrides entirely (and the override
//!   API refuses to write them).
//! - An override only changes the APPROVAL tier; parser safety rules are
//!   untouched (they live in `agentum-llm-filter` / the endpoint).
//! - Only concrete `tool:<shell>:<bin>[:<verb>]` ids of a configured shell
//!   tool are tiered; anything else is `Unknown` (⇒ High).

use std::collections::HashMap;

use agentum_llm_filter::{is_hard_floor_shell, tier_of_shell, ShellToolConfig, Tier};
use sqlx::PgPool;
use uuid::Uuid;

/// R01 Gate-2 v2: the form of a configured shell tool's action id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellActionForm {
    /// `tool:<shell>:<bin>[:<verb>]` — the only form that is tiered,
    /// overridable, self-approvable and one-click allowable.
    Local,
    /// `tool:<shell>:aws:<service>:<operation>` (uncatalogued ⇒ `Unknown`).
    AwsOperation,
    /// A program run on another host / container:
    /// `tool:<shell>:@<via>[:@<via>…]:<bin>[:<verb>]` (`@ssm`, `@ssh`,
    /// `@kexec`, `@container`; aws inside: `@ssm:aws:<svc>:<op>`).
    Remote,
    /// `tool:<shell>:@unanalyzable` (or any id with an `@unanalyzable`
    /// segment): covers EVERY command that could not be analysed — never
    /// tiered, overridden or auto-allowed.
    Unanalyzable,
    /// Anything else: base tool, wildcard / umbrella, malformed, a tool that
    /// is not a configured shell tool.
    Other,
}

/// Classify `action` (see [`ShellActionForm`]). No empty part, no `*`, no
/// whitespace anywhere, so the `tool:<shell>:*` hatch is always `Other`.
pub(crate) fn shell_action_form(cfg: &ShellToolConfig, action: &str) -> ShellActionForm {
    let Some((tool, sub)) = action.strip_prefix("tool:").and_then(|r| r.split_once(':')) else {
        return ShellActionForm::Other;
    };
    let parts: Vec<&str> = sub.split(':').collect();
    if !cfg.is_shell_tool(tool)
        || parts
            .iter()
            .any(|p| p.is_empty() || p.contains('*') || p.chars().any(char::is_whitespace))
    {
        return ShellActionForm::Other;
    }
    if parts.iter().any(|p| p.starts_with("@unanalyzable")) {
        return ShellActionForm::Unanalyzable;
    }
    let local: Vec<&str> = parts
        .iter()
        .copied()
        .skip_while(|p| p.starts_with('@'))
        .collect();
    if local.iter().any(|p| p.starts_with('@')) || local.is_empty() {
        return ShellActionForm::Other;
    }
    let local_form = match local.as_slice() {
        ["aws", _, _] => ShellActionForm::AwsOperation,
        [_] | [_, _] => ShellActionForm::Local,
        _ => return ShellActionForm::Other,
    };
    if local.len() < parts.len() {
        ShellActionForm::Remote
    } else {
        local_form
    }
}

/// The `tool:<shell>:<bin>[:<verb>]` program a v2 action runs (remote `@via`
/// segments and the aws operation stripped) — the same local equivalent the
/// endpoint uses for its catalog hard-floor lookup. `None` unless `action`
/// is a [`ShellActionForm::Local`], `AwsOperation` or `Remote` id.
pub(crate) fn local_equivalent(cfg: &ShellToolConfig, action: &str) -> Option<String> {
    match shell_action_form(cfg, action) {
        ShellActionForm::Local | ShellActionForm::AwsOperation | ShellActionForm::Remote => {}
        _ => return None,
    }
    let (tool, sub) = action.strip_prefix("tool:")?.split_once(':')?;
    let rest: Vec<&str> = sub
        .split(':')
        .filter(|p| !p.starts_with('@'))
        .take(2)
        .collect();
    Some(format!("tool:{tool}:{}", rest.join(":")))
}

/// `true` iff `action` is a concrete LOCAL shell sub-action of a configured
/// shell tool: `tool:<shell>:<bin>` or `tool:<shell>:<bin>:<verb>`, no empty
/// part, no `*` anywhere (so the `tool:<shell>:*` allow-all hatch never
/// qualifies), and none of the Gate-2 v2 `@` forms (`@unanalyzable`, remote
/// `@ssm:` / `@ssh:` / `@kexec:` / `@container:`) or `aws:<svc>:<op>`.
pub(crate) fn is_concrete_shell_sub_action(cfg: &ShellToolConfig, action: &str) -> bool {
    shell_action_form(cfg, action) == ShellActionForm::Local
}

/// Parse an override tier from its wire / DB form. Only `low` / `medium` /
/// `high` are valid override targets (`unknown` is not a classification).
pub(crate) fn parse_override_tier(s: &str) -> Option<Tier> {
    match s {
        "low" => Some(Tier::Low),
        "medium" => Some(Tier::Medium),
        "high" => Some(Tier::High),
        _ => None,
    }
}

/// Approval-risk rank (`Unknown` counts as High).
pub(crate) fn risk_rank(t: Tier) -> u8 {
    match t.effective() {
        Tier::Low => 0,
        Tier::Medium => 1,
        _ => 2,
    }
}

/// Effective-tier resolver (catalog + optional per-tenant overrides).
pub(crate) struct TierResolver<'a> {
    cfg: &'a ShellToolConfig,
    overrides: HashMap<String, Tier>,
}

impl<'a> TierResolver<'a> {
    pub(crate) fn catalog_only(cfg: &'a ShellToolConfig) -> Self {
        Self {
            cfg,
            overrides: HashMap::new(),
        }
    }

    pub(crate) fn with_overrides(
        cfg: &'a ShellToolConfig,
        overrides: HashMap<String, Tier>,
    ) -> Self {
        Self { cfg, overrides }
    }

    pub(crate) fn cfg(&self) -> &ShellToolConfig {
        self.cfg
    }

    /// The catalog's own tier (no override).
    pub(crate) fn catalog_tier(&self, action: &str) -> Tier {
        tier_of_shell(self.cfg, action)
    }

    /// `(tier, source)` where source is `catalog` | `override`. Hard floor
    /// ignores overrides; an override only applies to a concrete shell
    /// sub-action.
    pub(crate) fn effective_tier(&self, action: &str) -> (Tier, &'static str) {
        if self.hard_floor(action) || !is_concrete_shell_sub_action(self.cfg, action) {
            return (self.catalog_tier(action), "catalog");
        }
        match self.overrides.get(action) {
            Some(t) => (*t, "override"),
            None => (self.catalog_tier(action), "catalog"),
        }
    }

    /// Catalog hard floor of `action`; a Gate-2 v2 remote / aws form is
    /// hard floor when the program it runs is (`@ssm:docker:ps`).
    pub(crate) fn hard_floor(&self, action: &str) -> bool {
        is_hard_floor_shell(self.cfg, action)
            || local_equivalent(self.cfg, action)
                .is_some_and(|local| local != action && is_hard_floor_shell(self.cfg, &local))
    }
}

/// One persisted override row.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct ShellCatalogOverrideRow {
    pub action: String,
    pub tier: String,
    pub catalog_tier: String,
    pub catalog_version: String,
    pub reason: Option<String>,
    pub created_by: String,
    pub revision_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

type OverrideTuple = (
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<Uuid>,
    chrono::DateTime<chrono::Utc>,
    chrono::DateTime<chrono::Utc>,
);

fn row_from_tuple(t: OverrideTuple) -> ShellCatalogOverrideRow {
    ShellCatalogOverrideRow {
        action: t.0,
        tier: t.1,
        catalog_tier: t.2,
        catalog_version: t.3,
        reason: t.4,
        created_by: t.5,
        revision_id: t.6,
        created_at: t.7,
        updated_at: t.8,
    }
}

const OVERRIDE_COLS: &str = "action, tier, catalog_tier, catalog_version, reason, created_by, \
                             revision_id, created_at, updated_at";

/// All overrides of one tenant, ordered by action.
pub(crate) async fn list_overrides(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<Vec<ShellCatalogOverrideRow>, sqlx::Error> {
    let rows: Vec<OverrideTuple> = sqlx::query_as(&format!(
        "SELECT {OVERRIDE_COLS} FROM tenant_shell_catalog_overrides \
         WHERE tenant_id = $1 ORDER BY action ASC"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(row_from_tuple).collect())
}

/// One override of one tenant.
pub(crate) async fn get_override(
    pool: impl sqlx::PgExecutor<'_>,
    tenant_id: &str,
    action: &str,
) -> Result<Option<ShellCatalogOverrideRow>, sqlx::Error> {
    let row: Option<OverrideTuple> = sqlx::query_as(&format!(
        "SELECT {OVERRIDE_COLS} FROM tenant_shell_catalog_overrides \
         WHERE tenant_id = $1 AND action = $2"
    ))
    .bind(tenant_id)
    .bind(action)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(row_from_tuple))
}

/// Task M #4 — one override row, row-locked (`FOR UPDATE`) until the
/// caller's transaction ends (nothing is locked when there is no row; pair
/// with [`insert_override_if_absent`]).
pub(crate) async fn get_override_for_update(
    conn: &mut sqlx::PgConnection,
    tenant_id: &str,
    action: &str,
) -> Result<Option<ShellCatalogOverrideRow>, sqlx::Error> {
    let row: Option<OverrideTuple> = sqlx::query_as(&format!(
        "SELECT {OVERRIDE_COLS} FROM tenant_shell_catalog_overrides \
         WHERE tenant_id = $1 AND action = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(action)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(row_from_tuple))
}

/// `action → tier` map for a tenant. An unparseable stored tier resolves to
/// `High` (fail-closed: a corrupt override can never lower risk).
pub(crate) async fn load_override_map(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<HashMap<String, Tier>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, tier FROM tenant_shell_catalog_overrides WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(a, t)| (a, parse_override_tier(&t).unwrap_or(Tier::High)))
        .collect())
}

/// Upsert input.
pub(crate) struct OverrideWrite<'a> {
    pub tenant_id: &'a str,
    pub action: &'a str,
    pub tier: Tier,
    pub catalog_tier: Tier,
    pub reason: Option<&'a str>,
    pub created_by: &'a str,
    pub revision_id: Option<Uuid>,
}

pub(crate) async fn upsert_override(
    pool: impl sqlx::PgExecutor<'_>,
    w: &OverrideWrite<'_>,
) -> Result<(), sqlx::Error> {
    write_override(pool, w, false).await.map(|_| ())
}

/// Task M #4 — insert the override only if no row exists
/// (`ON CONFLICT DO NOTHING`): a CAS whose baseline was "no row" uses it so a
/// concurrently inserted row is detected, never clobbered. `true` iff written.
pub(crate) async fn insert_override_if_absent(
    conn: &mut sqlx::PgConnection,
    w: &OverrideWrite<'_>,
) -> Result<bool, sqlx::Error> {
    write_override(conn, w, true).await
}

async fn write_override(
    pool: impl sqlx::PgExecutor<'_>,
    w: &OverrideWrite<'_>,
    only_if_absent: bool,
) -> Result<bool, sqlx::Error> {
    let on_conflict = if only_if_absent {
        "ON CONFLICT (tenant_id, action) DO NOTHING"
    } else {
        "ON CONFLICT (tenant_id, action) DO UPDATE SET \
           tier = EXCLUDED.tier, catalog_tier = EXCLUDED.catalog_tier, \
           catalog_version = EXCLUDED.catalog_version, reason = EXCLUDED.reason, \
           created_by = EXCLUDED.created_by, revision_id = EXCLUDED.revision_id, \
           updated_at = NOW()"
    };
    let res = sqlx::query(&format!(
        "INSERT INTO tenant_shell_catalog_overrides \
           (tenant_id, action, tier, catalog_tier, catalog_version, reason, created_by, revision_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) {on_conflict}"
    ))
    .bind(w.tenant_id)
    .bind(w.action)
    .bind(w.tier.as_str())
    .bind(w.catalog_tier.as_str())
    .bind(agentum_llm_filter::CATALOG_VERSION)
    .bind(w.reason)
    .bind(w.created_by)
    .bind(w.revision_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Returns `true` iff a row was deleted.
pub(crate) async fn delete_override(
    pool: impl sqlx::PgExecutor<'_>,
    tenant_id: &str,
    action: &str,
) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        "DELETE FROM tenant_shell_catalog_overrides WHERE tenant_id = $1 AND action = $2",
    )
    .bind(tenant_id)
    .bind(action)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concrete_shell_sub_action_shape() {
        let cfg = ShellToolConfig::default();
        assert!(is_concrete_shell_sub_action(&cfg, "tool:bash:journalctl"));
        assert!(is_concrete_shell_sub_action(&cfg, "tool:bash:kubectl:get"));
        for bad in [
            "tool:bash",
            "tool:bash:*",
            "tool:bash:kubectl:*",
            "tool:bash:",
            "tool:bash:a:b:c",
            "tool:github:cat",
            "bash:cat",
            "tool:bash:ca t",
            "tool:bash:@unanalyzable",
            "tool:bash:@ssm:cat",
            "tool:bash:@ssm:@ssh:df",
            "tool:bash:aws:ec2:describe-instances",
            "tool:bash:@kexec:ls",
        ] {
            assert!(!is_concrete_shell_sub_action(&cfg, bad), "{bad}");
        }
    }

    /// R01: every Gate-2 v2 action form is classified; `@unanalyzable` and
    /// remote forms are never `Local`.
    #[test]
    fn v2_action_forms() {
        use ShellActionForm as F;
        let cfg = ShellToolConfig::default();
        for (a, want) in [
            ("tool:bash:cat", F::Local),
            ("tool:Bash:kubectl:get", F::Local),
            ("tool:bash:aws:ec2", F::Local),
            ("tool:bash:aws:ec2:describe-instances", F::AwsOperation),
            ("tool:bash:@ssm:cat", F::Remote),
            ("tool:bash:@ssm:systemctl:status", F::Remote),
            ("tool:bash:@ssm:@ssh:df", F::Remote),
            ("tool:bash:@ssm:aws:s3:ls", F::Remote),
            ("tool:bash:@kexec:sh", F::Remote),
            ("tool:bash:@container:ls", F::Remote),
            ("tool:bash:@unanalyzable", F::Unanalyzable),
            ("tool:bash:@ssm:@unanalyzable", F::Unanalyzable),
            ("tool:bash", F::Other),
            ("tool:bash:*", F::Other),
            ("tool:bash:@ssm:*", F::Other),
            ("tool:bash:@ssm", F::Other),
            ("tool:bash:cat:@ssm", F::Other),
            ("tool:bash:a:b:c", F::Other),
            ("tool:github:cat", F::Other),
        ] {
            assert_eq!(shell_action_form(&cfg, a), want, "{a}");
        }
        assert_eq!(
            local_equivalent(&cfg, "tool:bash:@ssm:docker:ps").as_deref(),
            Some("tool:bash:docker:ps")
        );
        assert_eq!(
            local_equivalent(&cfg, "tool:bash:aws:ec2:describe-instances").as_deref(),
            Some("tool:bash:aws:ec2")
        );
        assert_eq!(local_equivalent(&cfg, "tool:bash:@unanalyzable"), None);
        let tiers = TierResolver::with_overrides(&cfg, HashMap::new());
        assert!(tiers.hard_floor("tool:bash:@ssm:docker:ps"));
        assert!(tiers.hard_floor("tool:bash:docker:ps"));
        assert!(!tiers.hard_floor("tool:bash:@ssm:cat"));
    }

    #[test]
    fn override_applies_but_never_to_hard_floor() {
        let cfg = ShellToolConfig::default();
        let floor = agentum_llm_filter::catalog_entries()
            .find(|e| e.hard_floor)
            .map(|e| format!("tool:bash:{}", e.action_suffix()))
            .unwrap();
        let mut o = HashMap::new();
        o.insert(floor.clone(), Tier::Low);
        o.insert("tool:bash:my-uncatalogued-tool".to_string(), Tier::Low);
        o.insert("tool:bash:*".to_string(), Tier::Low);
        let r = TierResolver::with_overrides(&cfg, o);
        assert_eq!(r.effective_tier(&floor), (Tier::High, "catalog"));
        assert_eq!(
            r.effective_tier("tool:bash:my-uncatalogued-tool"),
            (Tier::Low, "override")
        );
        // Wildcard is never a concrete sub-action ⇒ override ignored.
        assert_eq!(r.effective_tier("tool:bash:*"), (Tier::Unknown, "catalog"));
    }

    #[test]
    fn risk_rank_treats_unknown_as_high() {
        assert_eq!(risk_rank(Tier::Unknown), risk_rank(Tier::High));
        assert!(risk_rank(Tier::Low) < risk_rank(Tier::Medium));
        assert_eq!(parse_override_tier("unknown"), None);
    }
}
