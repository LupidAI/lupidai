//! Alert suppression evaluator.
//!
//! Holds the live set of `suppression_rules` for the deployment and
//! answers "should this fire be suppressed?" without an extra DB round
//! trip on every alert. The evaluator is pure data + a hashmap-keyed
//! lookup; it owns no IO state and is safe to clone (`Arc` interior).
//!
//! The on-fire contract is intentionally narrow:
//!
//! - The alert sink calls [`SuppressionEvaluator::first_match`] with the
//!   minimal envelope it knows at fire time (`tenant_id`, `alert_type`,
//!   `severity`, `agent_id`, `tool`, `rule_id`).
//! - The evaluator iterates the tenant's active, non-expired rules and
//!   returns `Some(rule_id)` of the first matching rule, or `None`.
//! - "Match" means every key the rule declared equals the envelope
//!   value. A rule with empty `criteria` matches everything (operator
//!   killswitch) — that is intentional, but tested against and called
//!   out in the API guard so it cannot ship by accident.
//!
//! The evaluator is loaded once at startup and refreshed lazily (the
//! CRUD handler calls [`SuppressionEvaluator::reload_tenant`] after every
//! mutation). Replicas that miss the reload still converge on the next
//! full reload.

use std::sync::Arc;

use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::AgentumError;

/// Scope at which a suppression rule applies. Mirrors the
/// workspace-hierarchy vocabulary so tenant-wide rules still cover
/// every project, while a narrower rule only fires for its declared
/// scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SuppressionScopeKind {
    Tenant,
    Workspace,
    Project,
}

impl SuppressionScopeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Workspace => "workspace",
            Self::Project => "project",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tenant" => Some(Self::Tenant),
            "workspace" => Some(Self::Workspace),
            "project" => Some(Self::Project),
            _ => None,
        }
    }
}

/// One row of the `suppression_rules` table, decoded into something the
/// evaluator can match against without re-parsing JSON on every alert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionRule {
    pub id: Uuid,
    pub tenant_id: String,
    pub scope_kind: SuppressionScopeKind,
    pub scope_id: Option<Uuid>,
    pub criteria: SuppressionCriteria,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub is_active: bool,
}

impl SuppressionRule {
    /// `true` when the rule should be considered by the evaluator at
    /// `now` — active, not expired.
    pub fn is_live(&self, now: DateTime<Utc>) -> bool {
        if !self.is_active {
            return false;
        }
        !matches!(self.expires_at, Some(exp) if exp <= now)
    }

    /// F-28 — `true` when this rule's declared scope covers the firing
    /// described by `env`.
    ///
    /// - A `tenant`-scoped rule covers every firing in the tenant
    ///   (`scope_id` is ignored — tenant-wide is the broadest scope).
    /// - A `workspace`-scoped rule covers only firings whose
    ///   `env.workspace_id` equals the rule's `scope_id`.
    /// - A `project`-scoped rule covers only firings whose
    ///   `env.project_id` equals the rule's `scope_id`.
    ///
    /// A narrower-scoped rule with a `None` `scope_id` (mis-authored) or a
    /// firing that carries no matching scope dimension does **not** match —
    /// fail-safe: a project rule never silences an unscoped / cross-scope
    /// alert. Previously the fire path ignored scope entirely and a
    /// project/workspace rule suppressed tenant-wide (decorative scope).
    pub fn scope_covers(&self, env: &SuppressionEnvelope<'_>) -> bool {
        match self.scope_kind {
            SuppressionScopeKind::Tenant => true,
            SuppressionScopeKind::Workspace => {
                matches!((self.scope_id, env.workspace_id), (Some(s), Some(w)) if s == w)
            }
            SuppressionScopeKind::Project => {
                matches!((self.scope_id, env.project_id), (Some(s), Some(p)) if s == p)
            }
        }
    }
}

/// Allow-listed predicate keys. Every key is an exact-string match
/// against the corresponding field of the alert envelope. Missing /
/// `None` keys mean "don't care".
///
/// Kept deliberately small: every new key widens the attack surface for
/// "rule too broad masks legitimate alerts". When the engine grows beyond
/// exact-match, this struct moves to an enum + a proper DSL.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SuppressionCriteria {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

impl SuppressionCriteria {
    /// `true` when every declared key in `self` exactly matches the
    /// corresponding envelope field. A criteria with **no** declared
    /// keys matches everything — that is a deliberate "off switch" for
    /// a tenant, and the API guard refuses to persist one without an
    /// explicit override flag.
    pub fn matches(&self, env: &SuppressionEnvelope<'_>) -> bool {
        if let Some(ref t) = self.alert_type {
            if env.alert_type != t {
                return false;
            }
        }
        if let Some(ref s) = self.severity {
            if env.severity != s {
                return false;
            }
        }
        if let Some(ref a) = self.agent_id {
            if env.agent_id.unwrap_or("") != a {
                return false;
            }
        }
        if let Some(ref tool) = self.tool {
            if env.tool.unwrap_or("") != tool {
                return false;
            }
        }
        if let Some(ref r) = self.rule_id {
            if env.rule_id.unwrap_or("") != r {
                return false;
            }
        }
        true
    }

    /// `true` if no key is declared — the "matches every alert" case.
    /// The API guard refuses inserts where this returns true unless the
    /// operator explicitly opts in.
    pub fn is_unrestricted(&self) -> bool {
        self.alert_type.is_none()
            && self.severity.is_none()
            && self.agent_id.is_none()
            && self.tool.is_none()
            && self.rule_id.is_none()
    }
}

/// The minimal alert-fire envelope the evaluator needs. Borrowed so the
/// hot path on `AlertSink::fire` allocates nothing.
#[derive(Debug, Clone, Copy)]
pub struct SuppressionEnvelope<'a> {
    pub tenant_id: &'a str,
    pub alert_type: &'a str,
    pub severity: &'a str,
    pub agent_id: Option<&'a str>,
    pub tool: Option<&'a str>,
    pub rule_id: Option<&'a str>,
    /// F-28 — the firing alert's workspace scope (resolved by the caller
    /// from the triggering event / firing rule). `None` ⇒ the firing is
    /// not workspace-scoped, so only a tenant-wide suppression rule can
    /// match it. Used to honour a workspace/project-scoped suppression
    /// rule's `scope_id` at fire time instead of applying it tenant-wide.
    pub workspace_id: Option<Uuid>,
    /// F-28 — the firing alert's project scope. Same contract as
    /// `workspace_id`.
    pub project_id: Option<Uuid>,
}

/// In-memory cache of suppression rules. Cheap to clone (`Arc`
/// interior). Refresh is a single tenant-scoped SELECT; the partial
/// index on `(tenant_id) WHERE is_active = true` keeps it bounded.
#[derive(Clone)]
pub struct SuppressionEvaluator {
    rules: Arc<ArcSwap<Vec<SuppressionRule>>>,
    pool: sqlx::AnyPool,
}

impl SuppressionEvaluator {
    /// Build an empty evaluator backed by `pool`. Callers should
    /// [`Self::reload_all`] after construction so the first fire does
    /// not pay the cold-cache cost.
    pub fn new(pool: sqlx::AnyPool) -> Self {
        Self {
            rules: Arc::new(ArcSwap::new(Arc::new(Vec::new()))),
            pool,
        }
    }

    /// Load every suppression rule (all tenants) from the DB. Used at
    /// startup. Subsequent CRUD-driven changes go through
    /// [`Self::reload_tenant`].
    pub async fn reload_all(&self) -> Result<(), AgentumError> {
        let rows = fetch_rules(&self.pool, None).await?;
        self.rules.store(Arc::new(rows));
        Ok(())
    }

    /// Reload only the given tenant's rules. Cheaper than `reload_all`
    /// on a busy deployment; preferred from CRUD handlers.
    pub async fn reload_tenant(&self, tenant_id: &str) -> Result<(), AgentumError> {
        // Pull the fresh slice for this tenant, then splice it back
        // into the cached vector.
        let fresh = fetch_rules(&self.pool, Some(tenant_id)).await?;
        let current = self.rules.load();
        let mut next: Vec<SuppressionRule> = current
            .iter()
            .filter(|r| r.tenant_id != tenant_id)
            .cloned()
            .collect();
        next.extend(fresh);
        self.rules.store(Arc::new(next));
        Ok(())
    }

    /// Return the first matching live rule id for `env`, if any.
    ///
    /// Ordering: rules are scanned in the order they were loaded from
    /// the DB (creation time ascending). The caller treats "any match"
    /// as "suppressed", so order only matters for the audit trail —
    /// the returned id is the rule the operator can blame.
    pub fn first_match(&self, env: &SuppressionEnvelope<'_>) -> Option<Uuid> {
        let now = Utc::now();
        let snapshot = self.rules.load();
        for rule in snapshot.iter() {
            if rule.tenant_id != env.tenant_id {
                continue;
            }
            if !rule.is_live(now) {
                continue;
            }
            // F-28 — honour the rule's declared scope at fire time. A
            // tenant-scoped rule covers every firing; a
            // workspace/project-scoped rule only covers a firing whose
            // resolved workspace_id / project_id matches the rule's
            // scope_id. Previously this was ignored and a per-project rule
            // suppressed tenant-wide. Scope is checked before criteria so
            // an out-of-scope rule is skipped regardless of its criteria.
            if !rule.scope_covers(env) {
                continue;
            }
            if rule.criteria.matches(env) {
                return Some(rule.id);
            }
        }
        None
    }

    /// Total number of rules currently cached. Diagnostic only.
    pub fn loaded_count(&self) -> usize {
        self.rules.load().len()
    }
}

/// Parse a timestamp read as text via `sqlx::Any` into a `DateTime<Utc>`.
///
/// We read timestamps as `::text` for AnyPool compatibility, but Postgres'
/// `timestamptz::text` rendering uses a space separator and a `±HH` offset
/// (e.g. `2026-06-10 15:29:44.204328+00`), which `parse_from_rfc3339` rejects
/// (it requires the `T` separator and a `±HH:MM` offset). That rejection
/// previously failed the whole suppression-rule warm and silently disabled
/// suppression (WD1 Defect 3).
///
/// Strategy: try strict RFC3339 first (covers SQLite's stored format and any
/// already-normalised values), then fall back to the Postgres `::text` form
/// which accepts a `±HH` offset. Both attempts must succeed on a *valid*
/// timestamp; garbage still errors.
fn parse_pg_timestamptz(raw: &str) -> Result<DateTime<Utc>, chrono::ParseError> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Ok(dt.with_timezone(&Utc));
    }
    // Postgres `timestamptz::text`: `YYYY-MM-DD HH:MM:SS[.ffffff]±HH`.
    // `%#z` accepts a bare-hour offset like `+00`; `%.f` is the optional
    // fractional-seconds component.
    DateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f%#z").map(|dt| dt.with_timezone(&Utc))
}

/// SELECT helper shared by `reload_all` and `reload_tenant`. Reads
/// every column the evaluator needs and decodes via `sqlx::Any` so
/// the same query works against Postgres and SQLite (the test pool).
async fn fetch_rules(
    pool: &sqlx::AnyPool,
    tenant_filter: Option<&str>,
) -> Result<Vec<SuppressionRule>, AgentumError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        tenant_id: String,
        scope_kind: String,
        scope_id: String,
        criteria: String,
        created_by: String,
        created_at: String,
        expires_at: String,
        is_active: i32,
    }

    // `criteria::text` is required for the AnyPool path to decode the
    // JSONB column. Timestamps are likewise read as text and parsed
    // host-side. `is_active::int` because `BOOL` is similarly opaque
    // via AnyPool. COALESCE'd empty strings stand in for SQL NULL on
    // the optional text columns; we restore the semantic Option below.
    let base = "SELECT id::text AS id, tenant_id, scope_kind, \
                COALESCE(scope_id::text, '') AS scope_id, \
                criteria::text AS criteria, created_by, \
                created_at::text AS created_at, \
                COALESCE(expires_at::text, '') AS expires_at, \
                (is_active)::int AS is_active \
                FROM suppression_rules";

    let rows: Vec<Row> = match tenant_filter {
        Some(t) => {
            sqlx::query_as::<_, Row>(&format!("{base} WHERE tenant_id = $1"))
                .bind(t)
                .fetch_all(pool)
                .await?
        }
        None => sqlx::query_as::<_, Row>(base).fetch_all(pool).await?,
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id = Uuid::parse_str(&r.id).map_err(|e| {
            AgentumError::Config(format!("suppression_rules: bad id {}: {e}", r.id))
        })?;
        let scope_kind = SuppressionScopeKind::parse(&r.scope_kind).ok_or_else(|| {
            AgentumError::Config(format!(
                "suppression_rules: bad scope_kind {}",
                r.scope_kind
            ))
        })?;
        let scope_id = if r.scope_id.is_empty() {
            None
        } else {
            Some(Uuid::parse_str(&r.scope_id).map_err(|e| {
                AgentumError::Config(format!(
                    "suppression_rules: bad scope_id {}: {e}",
                    r.scope_id
                ))
            })?)
        };
        let criteria: SuppressionCriteria = serde_json::from_str(&r.criteria).map_err(|e| {
            AgentumError::Config(format!("suppression_rules: bad criteria json: {e}"))
        })?;
        let created_at = parse_pg_timestamptz(&r.created_at).map_err(|e| {
            AgentumError::Config(format!(
                "suppression_rules: bad created_at {}: {e}",
                r.created_at
            ))
        })?;
        let expires_at = if r.expires_at.is_empty() {
            None
        } else {
            Some(parse_pg_timestamptz(&r.expires_at).map_err(|e| {
                AgentumError::Config(format!(
                    "suppression_rules: bad expires_at {}: {e}",
                    r.expires_at
                ))
            })?)
        };
        out.push(SuppressionRule {
            id,
            tenant_id: r.tenant_id,
            scope_kind,
            scope_id,
            criteria,
            created_by: r.created_by,
            created_at,
            expires_at,
            is_active: r.is_active != 0,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pg_timestamptz_accepts_postgres_text_form() {
        // The exact literal that disabled suppression warm in the live stack
        // (WD1 Defect 3): space separator, microsecond fraction, bare-hour
        // `+00` offset.
        let raw = "2026-06-10 15:29:44.204328+00";
        let dt = parse_pg_timestamptz(raw).expect("postgres timestamptz::text must parse");
        assert_eq!(dt.to_rfc3339(), "2026-06-10T15:29:44.204328+00:00");
    }

    #[test]
    fn parse_pg_timestamptz_still_accepts_rfc3339() {
        let raw = "2026-06-10T15:29:44.204328+00:00";
        let dt = parse_pg_timestamptz(raw).expect("rfc3339 must still parse");
        assert_eq!(dt.to_rfc3339(), "2026-06-10T15:29:44.204328+00:00");
    }

    #[test]
    fn parse_pg_timestamptz_accepts_offset_hours() {
        let raw = "2026-06-10 15:29:44+05";
        let dt = parse_pg_timestamptz(raw).expect("non-zero bare-hour offset must parse");
        // 15:29:44 at +05 == 10:29:44 UTC.
        assert_eq!(dt.to_rfc3339(), "2026-06-10T10:29:44+00:00");
    }

    #[test]
    fn parse_pg_timestamptz_rejects_garbage() {
        assert!(parse_pg_timestamptz("not-a-timestamp").is_err());
    }

    fn rule_for(
        tenant: &str,
        criteria: SuppressionCriteria,
        is_active: bool,
        expires_at: Option<DateTime<Utc>>,
    ) -> SuppressionRule {
        SuppressionRule {
            id: Uuid::new_v4(),
            tenant_id: tenant.to_string(),
            scope_kind: SuppressionScopeKind::Tenant,
            scope_id: None,
            criteria,
            created_by: "op@example.com".into(),
            created_at: Utc::now(),
            expires_at,
            is_active,
        }
    }

    fn env<'a>(
        tenant: &'a str,
        alert_type: &'a str,
        severity: &'a str,
        agent: Option<&'a str>,
        tool: Option<&'a str>,
    ) -> SuppressionEnvelope<'a> {
        SuppressionEnvelope {
            tenant_id: tenant,
            alert_type,
            severity,
            agent_id: agent,
            tool,
            rule_id: None,
            workspace_id: None,
            project_id: None,
        }
    }

    fn scoped_rule(
        tenant: &str,
        scope_kind: SuppressionScopeKind,
        scope_id: Option<Uuid>,
    ) -> SuppressionRule {
        SuppressionRule {
            id: Uuid::new_v4(),
            tenant_id: tenant.to_string(),
            scope_kind,
            scope_id,
            criteria: SuppressionCriteria::default(),
            created_by: "op@example.com".into(),
            created_at: Utc::now(),
            expires_at: None,
            is_active: true,
        }
    }

    #[test]
    fn matches_on_declared_keys_only() {
        let c = SuppressionCriteria {
            alert_type: Some("policy_deny".into()),
            severity: Some("info".into()),
            ..Default::default()
        };
        let e = env("t1", "policy_deny", "info", Some("a-1"), Some("bash"));
        assert!(c.matches(&e));

        // Severity mismatch ⇒ no match even though alert_type matches.
        let e2 = env("t1", "policy_deny", "critical", Some("a-1"), Some("bash"));
        assert!(!c.matches(&e2));
    }

    #[test]
    fn matches_treats_missing_agent_as_empty() {
        let c = SuppressionCriteria {
            agent_id: Some("".into()),
            ..Default::default()
        };
        let e_none = env("t1", "policy_deny", "info", None, None);
        assert!(c.matches(&e_none));
        let e_some = env("t1", "policy_deny", "info", Some("a-1"), None);
        assert!(!c.matches(&e_some));
    }

    #[test]
    fn empty_criteria_matches_everything() {
        let c = SuppressionCriteria::default();
        assert!(c.is_unrestricted());
        let e = env("t1", "policy_deny", "info", Some("a-1"), Some("bash"));
        assert!(c.matches(&e));
    }

    #[test]
    fn is_live_honours_active_and_expiry() {
        let now = Utc::now();
        let past = now - chrono::Duration::seconds(60);
        let future = now + chrono::Duration::seconds(60);

        let active_open = rule_for("t1", SuppressionCriteria::default(), true, None);
        assert!(active_open.is_live(now));

        let inactive = rule_for("t1", SuppressionCriteria::default(), false, None);
        assert!(!inactive.is_live(now));

        let expired = rule_for("t1", SuppressionCriteria::default(), true, Some(past));
        assert!(!expired.is_live(now));

        let not_yet_expired = rule_for("t1", SuppressionCriteria::default(), true, Some(future));
        assert!(not_yet_expired.is_live(now));
    }

    #[test]
    fn scope_kind_round_trips() {
        for k in [
            SuppressionScopeKind::Tenant,
            SuppressionScopeKind::Workspace,
            SuppressionScopeKind::Project,
        ] {
            assert_eq!(SuppressionScopeKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(SuppressionScopeKind::parse("bogus"), None);
    }

    // ---- F-28: scope honoured at fire time ----

    #[test]
    fn tenant_scoped_rule_covers_every_firing() {
        let rule = scoped_rule("t1", SuppressionScopeKind::Tenant, Some(Uuid::new_v4()));
        // Tenant scope ignores scope_id and covers a firing regardless of
        // its (or absence of) workspace/project scope.
        let mut e = env("t1", "policy_deny", "info", None, None);
        assert!(rule.scope_covers(&e));
        e.workspace_id = Some(Uuid::new_v4());
        e.project_id = Some(Uuid::new_v4());
        assert!(rule.scope_covers(&e));
    }

    #[test]
    fn workspace_scoped_rule_only_covers_matching_workspace() {
        let ws = Uuid::new_v4();
        let other_ws = Uuid::new_v4();
        let rule = scoped_rule("t1", SuppressionScopeKind::Workspace, Some(ws));

        let mut e = env("t1", "policy_deny", "info", None, None);
        // No workspace on the firing ⇒ a workspace rule does NOT match
        // (fail-safe: never silence an unscoped alert tenant-wide).
        assert!(!rule.scope_covers(&e));
        // Matching workspace ⇒ covered.
        e.workspace_id = Some(ws);
        assert!(rule.scope_covers(&e));
        // Different workspace ⇒ not covered.
        e.workspace_id = Some(other_ws);
        assert!(!rule.scope_covers(&e));
    }

    #[test]
    fn project_scoped_rule_only_covers_matching_project() {
        let proj = Uuid::new_v4();
        let rule = scoped_rule("t1", SuppressionScopeKind::Project, Some(proj));

        let mut e = env("t1", "policy_deny", "info", None, None);
        assert!(!rule.scope_covers(&e));
        e.project_id = Some(proj);
        assert!(rule.scope_covers(&e));
        e.project_id = Some(Uuid::new_v4());
        assert!(!rule.scope_covers(&e));
    }

    #[test]
    fn narrower_scope_with_null_scope_id_never_matches() {
        // A mis-authored workspace/project rule with no scope_id must not
        // fall back to tenant-wide suppression.
        let ws_rule = scoped_rule("t1", SuppressionScopeKind::Workspace, None);
        let proj_rule = scoped_rule("t1", SuppressionScopeKind::Project, None);
        let mut e = env("t1", "policy_deny", "info", None, None);
        e.workspace_id = Some(Uuid::new_v4());
        e.project_id = Some(Uuid::new_v4());
        assert!(!ws_rule.scope_covers(&e));
        assert!(!proj_rule.scope_covers(&e));
    }
}
