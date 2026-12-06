//! ClickHouse risk aggregation — see spec §6.
//!
//! Queries follow the injection-safe pattern from `scheduled_rules::reconstruct_rule_evidence`:
//! tenant_id is sanitized, time bounds are numeric `toDateTime(<unix>)`, and
//! any free-form predicate is built only from validated columns.

use agentum_core::models::risk::{RiskSnapshot, SparklineBucket, TopRule};
use agentum_core::AgentumError;
use chrono::{DateTime, Duration, Utc};
use clickhouse::Row;
use serde::Deserialize;

use crate::risk_score::{breakdown_to_counts, compute_label, weighted_score, Breakdown, Severity};

/// Parse a UI window picker value (`1h` / `24h` / `7d` / `30d`) into
/// (from, to) bounds with `to = now()`.
pub fn window_bounds(window: &str) -> Result<(DateTime<Utc>, DateTime<Utc>), AgentumError> {
    let to = Utc::now();
    let from = match window {
        "1h" => to - Duration::hours(1),
        "24h" => to - Duration::hours(24),
        "7d" => to - Duration::days(7),
        "30d" => to - Duration::days(30),
        other => {
            return Err(AgentumError::BadRequest(format!(
                "invalid_window:{}",
                other
            )))
        }
    };
    Ok((from, to))
}

/// Bucket size (seconds) for sparkline aggregation per window.
/// Minute for ≤24h, hour for 7d, day for 30d (spec §10).
///
/// Callers are expected to validate `window` via [`window_bounds`] first;
/// the `_ => 60` arm is unreachable in practice and exists only so this
/// function stays infallible (i.e. matches the natural "given a window,
/// give me a bucket size" call site without forcing `?` propagation).
pub fn sparkline_granularity_sec(window: &str) -> u32 {
    match window {
        "1h" | "24h" => 60,
        "7d" => 3600,
        "30d" => 86400,
        _ => 60, // unreachable when caller ran window_bounds() first
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskCategory {
    Block,
    Redaction,
    HitlDenial,
    Anomaly,
    Exfil,
    Quota,
}

pub fn classify_event(
    decision: &str,
    event_type: &str,
    classification: Option<&str>,
) -> Option<RiskCategory> {
    // Decision-based classification first (covers Deny / HitlDenied directly).
    match decision {
        "Deny" => return Some(RiskCategory::Block),
        "HitlDenied" => return Some(RiskCategory::HitlDenial),
        _ => {}
    }
    // Redaction is signalled by Allow + non-empty classification (DLP fired)
    // or by event_type starting with "dlp" / "redact".
    if classification.is_some_and(|c| !c.is_empty())
        || event_type.starts_with("dlp")
        || event_type.starts_with("redact")
    {
        return Some(RiskCategory::Redaction);
    }
    if event_type.starts_with("anomaly") {
        return Some(RiskCategory::Anomaly);
    }
    if event_type.starts_with("exfil") || event_type.contains("egress_block") {
        return Some(RiskCategory::Exfil);
    }
    if event_type.starts_with("quota") || event_type.contains("rate_limit") {
        return Some(RiskCategory::Quota);
    }
    None
}

pub fn parse_severity(s: &str) -> Option<Severity> {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" | "med" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ScopeFilter<'a> {
    Tenant,
    Workspace {
        workspace_id: &'a str,
    },
    Project {
        workspace_id: &'a str,
        project_id: &'a str,
    },
    /// Fleet scope is computed in application code by enumerating member
    /// devices upstream and unioning device-scoped queries. This SQL builder
    /// treats `Fleet` scope as project-wide; the `fleet_id` field is
    /// informational only at this layer (fleet membership lives in Postgres,
    /// not in the ClickHouse audit stream). Callers that need true fleet
    /// rollup must dispatch one `Device` query per member device id and sum
    /// the results in Rust.
    Fleet {
        workspace_id: &'a str,
        project_id: &'a str,
        fleet_id: &'a str,
    },
    Device {
        workspace_id: &'a str,
        project_id: &'a str,
        device_id: &'a str,
    },
}

fn sanitise_ident(s: &str) -> String {
    // Strip anything that isn't `[a-zA-Z0-9_-]`. Callers should validate first;
    // this is defence-in-depth so a stray quote never reaches ClickHouse.
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

/// Build a ClickHouse WHERE clause for the audit-events query.
///
/// Both planes share the same scope filters; they only differ by the time
/// column (`ts` on the cloud plane, `occurred_at` on the endpoint plane).
/// `time_col` is passed through `sanitise_ident` defence-in-depth so a
/// caller-typo can never inject SQL even though the only two real callers
/// pass static literals.
fn build_where(
    time_col: &str,
    tenant: &str,
    scope: ScopeFilter<'_>,
    from_unix: i64,
    to_unix: i64,
) -> String {
    let tc = sanitise_ident(time_col);
    let t = sanitise_ident(tenant);
    let mut w = format!(
        "tenant_id = '{}' AND {} >= toDateTime({}) AND {} <= toDateTime({})",
        t, tc, from_unix, tc, to_unix
    );
    match scope {
        ScopeFilter::Tenant => {}
        ScopeFilter::Workspace { workspace_id } => {
            w.push_str(&format!(
                " AND workspace_id = '{}'",
                sanitise_ident(workspace_id)
            ));
        }
        ScopeFilter::Project {
            workspace_id,
            project_id,
        } => {
            w.push_str(&format!(
                " AND workspace_id = '{}' AND project_id = '{}'",
                sanitise_ident(workspace_id),
                sanitise_ident(project_id),
            ));
        }
        ScopeFilter::Fleet {
            workspace_id,
            project_id,
            ..
        } => {
            // Fleet membership lives in Postgres — fleet rollup is computed in
            // application code by summing over the fleet's device_ids. The
            // SQL here just scopes to the project.
            w.push_str(&format!(
                " AND workspace_id = '{}' AND project_id = '{}'",
                sanitise_ident(workspace_id),
                sanitise_ident(project_id),
            ));
        }
        ScopeFilter::Device {
            workspace_id,
            project_id,
            device_id,
        } => {
            w.push_str(&format!(
                " AND workspace_id = '{}' AND project_id = '{}' AND device_id = '{}'",
                sanitise_ident(workspace_id),
                sanitise_ident(project_id),
                sanitise_ident(device_id),
            ));
        }
    }
    w
}

fn cloud_where(tenant: &str, scope: ScopeFilter<'_>, from_unix: i64, to_unix: i64) -> String {
    build_where("ts", tenant, scope, from_unix, to_unix)
}

fn endpoint_where(tenant: &str, scope: ScopeFilter<'_>, from_unix: i64, to_unix: i64) -> String {
    build_where("occurred_at", tenant, scope, from_unix, to_unix)
}

pub fn build_counts_sql(
    tenant_id: &str,
    scope: ScopeFilter<'_>,
    from_unix: i64,
    to_unix: i64,
) -> String {
    let cloud_w = cloud_where(tenant_id, scope, from_unix, to_unix);
    let endpoint_w = endpoint_where(tenant_id, scope, from_unix, to_unix);
    format!(
        "SELECT decision, event_type, classification, severity, count() AS c \
         FROM audit_events WHERE {cloud_w} \
         GROUP BY decision, event_type, classification, severity \
         UNION ALL \
         SELECT decision, event_type, classification, severity, count() AS c \
         FROM endpoint_audit_events WHERE {endpoint_w} \
         GROUP BY decision, event_type, classification, severity"
    )
}

/// One grouped count row from the counts query — a `(decision, event_type,
/// classification, severity)` tuple plus its occurrence count `c`. Folded
/// into [`Breakdown`] by [`fold_rows_into_breakdown`].
#[derive(Debug, Clone, Deserialize, Row)]
pub struct CountRow {
    pub decision: String,
    pub event_type: String,
    pub classification: Option<String>,
    pub severity: Option<String>,
    pub c: u64,
}

/// Fold a batch of `CountRow`s (from `audit_events` / `endpoint_audit_events`)
/// into the structured `Breakdown` shape consumed by `weighted_score` /
/// `compute_label`.
///
/// ## Default-to-Medium contract
///
/// When `severity` is `None` or its string cannot be parsed by
/// [`parse_severity`], the row is folded into the Medium bucket. This is a
/// deliberate fallback: missing severity is treated as a signal worth
/// surfacing (better than dropping it) but not severe enough to risk
/// promoting a tenant to Critical on bad data. Each unknown-severity row is
/// emitted as a `tracing::debug!` so operators can spot upstream producers
/// that are missing the field.
pub fn fold_rows_into_breakdown(rows: Vec<CountRow>) -> Breakdown {
    let mut b = Breakdown::default();
    for r in rows {
        let Some(cat) = classify_event(&r.decision, &r.event_type, r.classification.as_deref())
        else {
            continue;
        };
        let parsed = r.severity.as_deref().and_then(parse_severity);
        if parsed.is_none() {
            tracing::debug!(
                target: "agentum_lifecycle::risk_aggregator",
                severity = ?r.severity,
                decision = %r.decision,
                event_type = %r.event_type,
                "unknown severity — folding into Medium bucket"
            );
        }
        let sev_idx = parsed
            .map(|s| s as usize)
            .unwrap_or(Severity::Medium as usize); // default Medium when missing/unparseable
        let slot = match cat {
            RiskCategory::Block => &mut b.blocks,
            RiskCategory::Redaction => &mut b.redactions,
            RiskCategory::HitlDenial => &mut b.hitl_denials,
            RiskCategory::Anomaly => &mut b.anomalies,
            RiskCategory::Exfil => &mut b.exfil,
            RiskCategory::Quota => &mut b.quota,
        };
        slot[sev_idx] = slot[sev_idx].saturating_add(r.c);
    }
    b
}

/// Execute the counts SQL and fold into a Breakdown.
pub async fn aggregate_breakdown(
    ch: &clickhouse::Client,
    tenant_id: &str,
    scope: ScopeFilter<'_>,
    from_unix: i64,
    to_unix: i64,
) -> Result<Breakdown, AgentumError> {
    let sql = build_counts_sql(tenant_id, scope, from_unix, to_unix);
    let rows = ch
        .query(&sql)
        .fetch_all::<CountRow>()
        .await
        .map_err(|e| AgentumError::AuditQuery(format!("clickhouse:{e}")))?;
    Ok(fold_rows_into_breakdown(rows))
}

pub fn build_sparkline_sql(
    tenant_id: &str,
    scope: ScopeFilter<'_>,
    from_unix: i64,
    to_unix: i64,
    bucket_sec: u32,
) -> String {
    let cloud_w = cloud_where(tenant_id, scope, from_unix, to_unix);
    let endpoint_w = endpoint_where(tenant_id, scope, from_unix, to_unix);
    format!(
        "SELECT toUnixTimestamp(ts_bucket) AS ts, sum(c) AS count FROM ( \
            SELECT toStartOfInterval(ts, INTERVAL {bucket_sec} SECOND) AS ts_bucket, count() AS c \
            FROM audit_events WHERE {cloud_w} GROUP BY ts_bucket \
            UNION ALL \
            SELECT toStartOfInterval(occurred_at, INTERVAL {bucket_sec} SECOND) AS ts_bucket, count() AS c \
            FROM endpoint_audit_events WHERE {endpoint_w} GROUP BY ts_bucket \
         ) GROUP BY ts_bucket ORDER BY ts_bucket"
    )
}

/// One bucket row from the sparkline query — `ts` is the unix timestamp of
/// the bucket start; `count` is the number of audit events that fell into it.
#[derive(Debug, Clone, Deserialize, Row)]
pub struct SparkRow {
    pub ts: u32,
    pub count: u64,
}

pub async fn aggregate_sparkline(
    ch: &clickhouse::Client,
    tenant_id: &str,
    scope: ScopeFilter<'_>,
    from_unix: i64,
    to_unix: i64,
    bucket_sec: u32,
) -> Result<Vec<SparklineBucket>, AgentumError> {
    let sql = build_sparkline_sql(tenant_id, scope, from_unix, to_unix, bucket_sec);
    let rows = ch
        .query(&sql)
        .fetch_all::<SparkRow>()
        .await
        .map_err(|e| AgentumError::AuditQuery(format!("clickhouse:{e}")))?;
    Ok(rows
        .into_iter()
        .map(|r| SparklineBucket {
            ts: r.ts,
            count: r.count,
        })
        .collect())
}

pub fn build_top_rules_sql(
    tenant_id: &str,
    scope: ScopeFilter<'_>,
    from_unix: i64,
    to_unix: i64,
    limit: u32,
) -> String {
    let cloud_w = cloud_where(tenant_id, scope, from_unix, to_unix);
    let endpoint_w = endpoint_where(tenant_id, scope, from_unix, to_unix);
    format!(
        "SELECT rule_id, count() AS hits FROM ( \
            SELECT rule_id FROM audit_events WHERE {cloud_w} AND rule_id != '' \
            UNION ALL \
            SELECT rule_id FROM endpoint_audit_events WHERE {endpoint_w} AND rule_id != '' \
         ) GROUP BY rule_id ORDER BY hits DESC LIMIT {limit}"
    )
}

/// One row from the top-rules query — `rule_id` is the ClickHouse-stored
/// rule UUID (as a string); `hits` is the count of audit events tagged with
/// it. Resolved against Postgres `alert_rules.name` by
/// [`aggregate_top_rules`].
#[derive(Debug, Clone, Deserialize, Row)]
pub struct TopRuleRow {
    pub rule_id: String,
    pub hits: u64,
}

/// Resolve a `Vec<TopRuleRow>` into `Vec<TopRule>` given a pre-built
/// `rule_id → rule_name` lookup map. Pure — no I/O — so the resolution logic
/// is unit-testable without ClickHouse or Postgres in the loop. Rows whose
/// id isn't present in `names` fall back to using the id as the name.
fn resolve_top_rules(
    rows: Vec<TopRuleRow>,
    names: &std::collections::HashMap<String, String>,
) -> Vec<TopRule> {
    rows.into_iter()
        .map(|r| TopRule {
            rule_name: names
                .get(&r.rule_id)
                .cloned()
                .unwrap_or_else(|| r.rule_id.clone()),
            rule_id: r.rule_id,
            hits: r.hits,
        })
        .collect()
}

pub async fn aggregate_top_rules(
    ch: &clickhouse::Client,
    pg: &sqlx::PgPool,
    tenant_id: &str,
    scope: ScopeFilter<'_>,
    from_unix: i64,
    to_unix: i64,
    limit: u32,
) -> Result<Vec<TopRule>, AgentumError> {
    let sql = build_top_rules_sql(tenant_id, scope, from_unix, to_unix, limit);
    let rows = ch
        .query(&sql)
        .fetch_all::<TopRuleRow>()
        .await
        .map_err(|e| AgentumError::AuditQuery(format!("clickhouse:{e}")))?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    // Parse the ClickHouse-string rule_ids to Uuid so the Postgres bind uses
    // the canonical column type (no ::text cast on either side). Invalid
    // ids (shouldn't happen — `rule_id != ''` upstream — but defence in
    // depth) are filtered out before the bind.
    let uuid_ids: Vec<uuid::Uuid> = rows
        .iter()
        .filter_map(|r| uuid::Uuid::parse_str(&r.rule_id).ok())
        .collect();
    let names_map: std::collections::HashMap<String, String> = if uuid_ids.is_empty() {
        std::collections::HashMap::new()
    } else {
        // Resolve rule_id → rule_name from Postgres `alert_rules` table.
        let rows_pg: Vec<(uuid::Uuid, String)> =
            sqlx::query_as("SELECT rule_id, name FROM alert_rules WHERE rule_id = ANY($1)")
                .bind(&uuid_ids)
                .fetch_all(pg)
                .await
                .map_err(AgentumError::from)?;
        rows_pg
            .into_iter()
            .map(|(id, n)| (id.to_string(), n))
            .collect()
    };
    Ok(resolve_top_rules(rows, &names_map))
}

/// Pure helper: fold a `Breakdown` + already-built sparkline + already-resolved
/// top-rules into a wire-shaped `RiskSnapshot`.
///
/// This is the synchronous core that `aggregate_for_scope` wraps once the
/// async ClickHouse + Postgres reads have completed — extracted so the
/// label-and-score math (`compute_label`, `weighted_score`,
/// `breakdown_to_counts`) is unit-testable without touching either
/// datastore. Invariant: the `window` string is passed through verbatim
/// so the caller's UI selector survives the round trip; pick it from the
/// same vocabulary `window_bounds` accepts.
pub fn assemble_snapshot(
    window: &str,
    breakdown: Breakdown,
    sparkline: Vec<SparklineBucket>,
    top_rules: Vec<TopRule>,
) -> RiskSnapshot {
    RiskSnapshot {
        window: window.to_string(),
        label: compute_label(&breakdown),
        weighted_score: weighted_score(&breakdown),
        counts: breakdown_to_counts(&breakdown),
        sparkline,
        top_rules,
    }
}

/// Aggregator entry point — fan out the per-window ClickHouse reads for
/// a single scope and fold the results into a `RiskSnapshot`.
///
/// `scope` walks the same `Tenant > Workspace > Project > Fleet/Device`
/// hierarchy as `agentum_core::models::risk::RiskScope` — at this layer
/// `Fleet` is treated as project-wide (see the `ScopeFilter::Fleet`
/// comment above); callers that need a true fleet rollup must dispatch
/// one `Device` query per member and sum the results in Rust.
/// `include_top_rules` is intended for device-scope detail pages — leave
/// it `false` for higher rollups where rule attribution becomes noise.
///
/// Side-effect ordering: ClickHouse reads first (breakdown + sparkline),
/// then a Postgres lookup for rule-name resolution if `include_top_rules`
/// is set. The synchronous fold is delegated to `assemble_snapshot` so
/// the score-and-label math stays datastore-free.
pub async fn aggregate_for_scope(
    ch: &clickhouse::Client,
    pg: &sqlx::PgPool,
    tenant_id: &str,
    scope: ScopeFilter<'_>,
    window: &str,
    include_top_rules: bool,
) -> Result<RiskSnapshot, AgentumError> {
    let (from, to) = window_bounds(window)?;
    let from_unix = from.timestamp();
    let to_unix = to.timestamp();
    let bucket = sparkline_granularity_sec(window);
    let breakdown = aggregate_breakdown(ch, tenant_id, scope, from_unix, to_unix).await?;
    let sparkline = aggregate_sparkline(ch, tenant_id, scope, from_unix, to_unix, bucket).await?;
    let top_rules = if include_top_rules {
        aggregate_top_rules(ch, pg, tenant_id, scope, from_unix, to_unix, 3).await?
    } else {
        Vec::new()
    };
    Ok(assemble_snapshot(window, breakdown, sparkline, top_rules))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::risk::RiskLabel;

    #[test]
    fn window_24h_parses_to_24_hour_duration() {
        let (from, to) = window_bounds("24h").unwrap();
        assert_eq!((to - from).num_hours(), 24);
    }

    #[test]
    fn window_1h_7d_30d_all_parse() {
        assert!(window_bounds("1h").is_ok());
        assert!(window_bounds("7d").is_ok());
        assert!(window_bounds("30d").is_ok());
    }

    #[test]
    fn unknown_window_returns_error() {
        assert!(window_bounds("3w").is_err());
        assert!(window_bounds("").is_err());
    }

    #[test]
    fn sparkline_granularity_picks_minute_for_short_window() {
        assert_eq!(sparkline_granularity_sec("1h"), 60);
        assert_eq!(sparkline_granularity_sec("24h"), 60);
    }

    #[test]
    fn sparkline_granularity_picks_hour_for_7d_and_day_for_30d() {
        assert_eq!(sparkline_granularity_sec("7d"), 3600);
        assert_eq!(sparkline_granularity_sec("30d"), 86400);
    }

    #[test]
    fn event_type_classifier_recognises_block() {
        assert_eq!(
            classify_event("Deny", "block_rule", None),
            Some(RiskCategory::Block)
        );
    }

    #[test]
    fn event_type_classifier_recognises_redaction() {
        assert_eq!(
            classify_event("Allow", "dlp", Some("pii_email")),
            Some(RiskCategory::Redaction)
        );
    }

    #[test]
    fn event_type_classifier_recognises_hitl_denial() {
        assert_eq!(
            classify_event("HitlDenied", "hitl_review", None),
            Some(RiskCategory::HitlDenial)
        );
    }

    #[test]
    fn event_type_classifier_returns_none_on_clean_allow() {
        assert_eq!(classify_event("Allow", "policy_eval", None), None);
    }

    #[test]
    fn severity_classifier_parses_canonical_strings() {
        assert_eq!(parse_severity("Critical"), Some(Severity::Critical));
        assert_eq!(parse_severity("HIGH"), Some(Severity::High));
        assert_eq!(parse_severity("medium"), Some(Severity::Medium));
        assert_eq!(parse_severity("Low"), Some(Severity::Low));
        assert_eq!(parse_severity("nope"), None);
    }

    #[test]
    fn build_counts_sql_tenant_scope_includes_both_planes() {
        let sql = build_counts_sql(
            "tenant-uuid-here",
            ScopeFilter::Tenant,
            1_700_000_000,
            1_700_086_400,
        );
        assert!(sql.contains("FROM audit_events"));
        assert!(sql.contains("UNION ALL"));
        assert!(sql.contains("FROM endpoint_audit_events"));
        assert!(sql.contains("tenant_id = 'tenant-uuid-here'"));
        assert!(sql.contains("ts >= toDateTime(1700000000)"));
        assert!(sql.contains("ts <= toDateTime(1700086400)"));
    }

    #[test]
    fn build_counts_sql_workspace_scope_adds_workspace_filter() {
        let sql = build_counts_sql(
            "t1",
            ScopeFilter::Workspace {
                workspace_id: "ws-uuid",
            },
            0,
            1,
        );
        assert!(sql.contains("workspace_id = 'ws-uuid'"));
    }

    #[test]
    fn build_counts_sql_project_scope_adds_project_filter() {
        let sql = build_counts_sql(
            "t1",
            ScopeFilter::Project {
                workspace_id: "w",
                project_id: "p",
            },
            0,
            1,
        );
        assert!(sql.contains("project_id = 'p'"));
    }

    #[test]
    fn build_counts_sql_device_scope_uses_occurred_at_for_endpoint_plane() {
        let sql = build_counts_sql(
            "t1",
            ScopeFilter::Device {
                workspace_id: "w",
                project_id: "p",
                device_id: "d",
            },
            0,
            1,
        );
        let endpoint_block = sql.split("UNION ALL").nth(1).unwrap();
        assert!(endpoint_block.contains("occurred_at >="));
        assert!(endpoint_block.contains("device_id = 'd'"));
    }

    #[test]
    fn scope_filter_fleet_produces_project_wide_where_clause() {
        // Fleet scope is a project-wide fallback at this layer (fleet rollup
        // happens in application code, not SQL). Asserting that Fleet and
        // Project produce identical WHERE clauses for the same
        // (tenant, workspace, project) tuple locks that contract.
        let project = ScopeFilter::Project {
            workspace_id: "w1",
            project_id: "p1",
        };
        let fleet = ScopeFilter::Fleet {
            workspace_id: "w1",
            project_id: "p1",
            fleet_id: "fl_abc",
        };
        assert_eq!(
            cloud_where("t1", project, 0, 1),
            cloud_where("t1", fleet, 0, 1),
            "Fleet scope must collapse to project-wide WHERE — fleet_id is ignored here",
        );
        // And the fleet_id must not leak into the SQL.
        let sql = cloud_where("t1", fleet, 0, 1);
        assert!(!sql.contains("fl_abc"), "fleet_id leaked into SQL: {sql}");
        assert!(
            !sql.contains("fleet_id"),
            "unexpected fleet_id column in SQL: {sql}"
        );
    }

    #[test]
    fn cloud_and_endpoint_where_differ_only_by_time_column() {
        // cloud_where uses `ts`, endpoint_where uses `occurred_at`; nothing else.
        let scope = ScopeFilter::Project {
            workspace_id: "w",
            project_id: "p",
        };
        let cloud = cloud_where("t1", scope, 0, 1);
        let endpoint = endpoint_where("t1", scope, 0, 1);
        // Substitute the time column name in the cloud variant and the strings
        // should become identical.
        let expected = cloud
            .replace("ts >=", "occurred_at >=")
            .replace("ts <=", "occurred_at <=");
        assert_eq!(expected, endpoint);
        // And the actual difference is exactly the time column.
        assert!(cloud.contains("ts >="));
        assert!(endpoint.contains("occurred_at >="));
        assert!(!endpoint.contains("ts >="));
    }

    #[test]
    fn build_counts_sql_rejects_quotes_in_tenant_id_inputs() {
        // `sanitise_ident` strips everything outside [A-Za-z0-9_-], so quote,
        // space, and operator characters in caller input can never reach the
        // formatted SQL. The literal `'` characters around the value itself
        // are part of normal SQL string syntax — what we're checking for is
        // an *escaped* quote in the bound value.
        let sql = build_counts_sql("t1' OR 1=1 --", ScopeFilter::Tenant, 0, 1);
        assert!(!sql.contains("OR 1=1"), "leaked operator into SQL: {sql}");
        assert!(!sql.contains(" -- "), "leaked SQL comment into SQL: {sql}");
        // The sanitised tenant should be the alnum-and-dash residue only.
        assert!(
            sql.contains("tenant_id = 't1OR11--'"),
            "unexpected sanitised form: {sql}"
        );
    }

    #[test]
    fn fold_rows_into_breakdown_handles_block_row() {
        let rows = vec![CountRow {
            decision: "Deny".into(),
            event_type: "block".into(),
            classification: None,
            severity: Some("Critical".into()),
            c: 3,
        }];
        let b = fold_rows_into_breakdown(rows);
        assert_eq!(b.blocks[Severity::Critical as usize], 3);
    }

    #[test]
    fn fold_rows_into_breakdown_handles_redaction_with_classification() {
        let rows = vec![CountRow {
            decision: "Allow".into(),
            event_type: "dlp_scan".into(),
            classification: Some("pii_email".into()),
            severity: Some("Medium".into()),
            c: 42,
        }];
        let b = fold_rows_into_breakdown(rows);
        assert_eq!(b.redactions[Severity::Medium as usize], 42);
    }

    #[test]
    fn fold_rows_into_breakdown_unparseable_severity_defaults_to_medium() {
        let rows = vec![CountRow {
            decision: "Deny".into(),
            event_type: "block".into(),
            classification: None,
            severity: Some("garbage".into()),
            c: 5,
        }];
        let b = fold_rows_into_breakdown(rows);
        assert_eq!(b.blocks[Severity::Medium as usize], 5);
    }

    #[test]
    fn fold_rows_into_breakdown_missing_severity_defaults_to_medium() {
        let rows = vec![CountRow {
            decision: "Deny".into(),
            event_type: "block".into(),
            classification: None,
            severity: None,
            c: 7,
        }];
        let b = fold_rows_into_breakdown(rows);
        assert_eq!(b.blocks[Severity::Medium as usize], 7);
    }

    #[test]
    fn fold_rows_into_breakdown_drops_unclassified_allows() {
        let rows = vec![CountRow {
            decision: "Allow".into(),
            event_type: "policy_eval".into(),
            classification: None,
            severity: None,
            c: 9_999,
        }];
        let b = fold_rows_into_breakdown(rows);
        assert_eq!(b.blocks, [0u64; 4]);
        assert_eq!(b.redactions, [0u64; 4]);
    }

    #[test]
    fn build_sparkline_sql_uses_picked_granularity() {
        let sql = build_sparkline_sql("t1", ScopeFilter::Tenant, 0, 86_400, 60);
        assert!(sql.contains("toStartOfInterval(ts, INTERVAL 60 SECOND)"));
        assert!(sql.contains("GROUP BY ts_bucket"));
        assert!(sql.contains("UNION ALL"));
    }

    #[test]
    fn build_sparkline_sql_endpoint_block_uses_occurred_at() {
        let sql = build_sparkline_sql("t1", ScopeFilter::Tenant, 0, 86_400, 3600);
        let endpoint_block = sql.split("UNION ALL").nth(1).unwrap();
        assert!(endpoint_block.contains("toStartOfInterval(occurred_at,"));
    }

    #[test]
    fn build_top_rules_sql_groups_by_rule_id_and_orders_desc() {
        let sql = build_top_rules_sql(
            "t1",
            ScopeFilter::Device {
                workspace_id: "w",
                project_id: "p",
                device_id: "d",
            },
            0,
            1,
            3,
        );
        assert!(sql.contains("GROUP BY rule_id"));
        assert!(sql.contains("ORDER BY hits DESC"));
        assert!(sql.contains("LIMIT 3"));
        assert!(sql.contains("device_id = 'd'"));
    }

    #[test]
    fn resolve_top_rules_returns_empty_when_rows_are_empty() {
        // Pins the "no top rules → no work" contract. When ClickHouse returns
        // zero rows, `aggregate_top_rules` short-circuits to `Vec::new()`
        // without touching Postgres; the resolver itself must agree.
        let names = std::collections::HashMap::new();
        let out = resolve_top_rules(Vec::new(), &names);
        assert!(out.is_empty());
    }

    #[test]
    fn resolve_top_rules_uses_name_map_and_falls_back_to_id() {
        let rows = vec![
            TopRuleRow {
                rule_id: "id-a".into(),
                hits: 10,
            },
            TopRuleRow {
                rule_id: "id-b".into(),
                hits: 5,
            },
        ];
        let mut names = std::collections::HashMap::new();
        names.insert("id-a".to_string(), "Alpha rule".to_string());
        // id-b deliberately missing → should fall back to the raw id.
        let out = resolve_top_rules(rows, &names);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].rule_name, "Alpha rule");
        assert_eq!(out[0].rule_id, "id-a");
        assert_eq!(out[0].hits, 10);
        assert_eq!(out[1].rule_name, "id-b");
        assert_eq!(out[1].rule_id, "id-b");
    }

    #[test]
    fn snapshot_envelope_assembles_from_breakdown_and_sparkline() {
        let mut b = Breakdown::default();
        b.blocks[Severity::Critical as usize] = 1;
        let snap = assemble_snapshot("24h", b, vec![], vec![]);
        assert_eq!(snap.window, "24h");
        assert_eq!(snap.label, RiskLabel::Critical);
        assert_eq!(snap.counts.blocks, 1);
    }
}
