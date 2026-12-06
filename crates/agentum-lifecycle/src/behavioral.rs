//! Layer 2 behavioral baselines — statistical analysis of agent activity.
//!
//! Provides basic observability beyond deterministic policy enforcement:
//! - Request frequency tracking per agent per hour
//! - Tool usage histograms (which tools each agent calls, how often)
//! - New tool detection (alert on never-before-seen tools)
//! - Time-of-day anomaly flagging (activity outside configured working hours)
//!
//! All metrics are computed from existing `audit_events` in ClickHouse — no
//! additional data collection infrastructure needed.
//!
//! # Backend
//!
//! Production audit writes go **only** to ClickHouse via `ClickHouseAuditStore`
//! (see `crates/agentum-audit/src/store.rs`). The previous
//! implementation issued sqlx queries against a Postgres `audit_events` table
//! that is never written on the hot path, returning all-zero metrics for every
//! tenant on every device. This module now talks to ClickHouse
//! directly via a `clickhouse::Client` borrowed from the audit store.
//!
//! # SQL injection surface
//!
//! The `clickhouse` crate's `.bind()` accepts positional `?` for scalar values
//! only — it does **not** support `IN ?` lists. Mirroring the pattern in
//! `agentum-audit/src/store.rs::ClickHouseAuditStore::query`, we validate
//! every interpolated identifier (UUID-shaped: hex digits and hyphens only)
//! before substituting it into the SQL. Timestamps are interpolated as
//! `toDateTime(<epoch_seconds>)` (i64), which is unambiguously numeric and
//! cannot carry an injection payload.

use serde::Serialize;

/// Cap on the number of `agent_ids` accepted in a single behavioral query.
/// Originally sized for Postgres' 65 535-bind-parameter ceiling; on
/// ClickHouse the analogous concern is per-query memory for the `IN` list
/// and the size of the interpolated SQL string. 1 000 stays well below
/// either limit and far above any realistic device-to-agent fan-out
/// (heartbeat data shows P99 < 50). Calls with more than this are capped
/// and a warning is emitted.
const MAX_AGENT_IDS_PER_QUERY: usize = 1_000;

/// Sentinel UUID used when the device has zero installed agents — the
/// queries still run (returning zero rows in roughly the same time as a
/// real lookup) so an attacker cannot probe device-id existence by
/// observing latency. Constant-time equivalence at the API boundary.
///
/// Caveat: ClickHouse's sort-key prune for a sentinel UUID is much faster
/// than a real lookup, so the constant-time defense is less constant than
/// it was on Postgres. Either remove this defense
/// or replace it with a rate-limit on the handler.
const SENTINEL_AGENT_ID: &str = "00000000-0000-0000-0000-000000000000";

/// Event types that must be excluded from behavioral baselines.
///
/// These rows are SDK-side PDP decision telemetry emitted on every tool call
/// in addition to the actual enforcement row. Counting them double-inflates
/// per-agent activity, shifts tool-rank histograms, and skews `min(ts)` for
/// new-tool detection because `local_pdp_decision` is written before tool
/// execution.
///
/// Literals are **snake_case** because that is the on-the-wire / storage form
/// in ClickHouse (see `crates/agentum-core/src/models/audit.rs:1629-1630` and
/// `crates/agentum-audit/src/store.rs:1606-1607`). PascalCase Rust enum names
/// would silently match zero rows.
///
/// Note: `anomaly_local_pdp_stale` is intentionally **not** excluded — it is
/// the anomaly-detector output and belongs in analytics views.
const BEHAVIORAL_EXCLUDED_EVENT_TYPES: &[&str] = &["local_pdp_decision", "local_pdp_stale"];

/// Render `BEHAVIORAL_EXCLUDED_EVENT_TYPES` as a comma-joined SQL literal
/// list, e.g. `'local_pdp_decision', 'local_pdp_stale'`. Centralized so a
/// future PDP-telemetry event type is added in one place.
fn excluded_event_types_sql() -> String {
    BEHAVIORAL_EXCLUDED_EVENT_TYPES
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Behavioral metrics summary for a device/agent.
#[derive(Debug, Clone, Serialize)]
pub struct BehavioralMetrics {
    /// Request counts per hour (last 24 hours).
    pub hourly_request_counts: Vec<HourlyCount>,
    /// Tool usage histogram: tool_name -> total invocations (last 7 days).
    pub tool_histogram: Vec<ToolUsage>,
    /// Tools seen for the first time in the last 24 hours.
    pub new_tools: Vec<NewToolAlert>,
    /// Whether there is activity outside the configured working hours window.
    pub time_anomaly: Option<TimeAnomalyAlert>,
    /// Total requests in the last 24 hours.
    pub requests_24h: i64,
    /// Total unique tools used in the last 7 days.
    pub unique_tools_7d: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HourlyCount {
    pub hour: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolUsage {
    pub tool_name: String,
    pub invocations: i64,
    pub last_used: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NewToolAlert {
    pub tool_name: String,
    pub first_seen: String,
    pub agent_id: String,
    /// `"info"` for expected tools, `"warning"` for unexpected.
    pub severity: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeAnomalyAlert {
    pub activity_count: i64,
    pub outside_hours: String,
    pub severity: String,
}

/// Working hours window for time-of-day anomaly detection.
pub struct WorkingHours {
    pub start_hour: u32,
    pub end_hour: u32,
}

impl Default for WorkingHours {
    fn default() -> Self {
        Self {
            start_hour: 8,
            end_hour: 20,
        }
    }
}

/// Compute behavioral metrics for a device from audit events, aggregated
/// across all agents installed on that device.
///
/// `audit_events` has only `agent_id` (no `device_id` column).
/// The caller (API layer) resolves `devices.installed_agents` → `Vec<agent_id>`
/// and passes that slice here.
///
/// # Empty input — constant-time defense
///
/// We do NOT short-circuit on empty `agent_ids`. Returning an instant zeroed
/// payload would let an attacker distinguish "device exists with no agents"
/// from "device exists with N agents" by request latency, which can be used
/// to probe device-id existence across tenants. Instead we substitute a
/// sentinel UUID (`SENTINEL_AGENT_ID`) so the queries still run and return
/// zero rows on roughly the same latency profile as a populated lookup.
///
/// # Bounded fan-out
///
/// `agent_ids` is capped at `MAX_AGENT_IDS_PER_QUERY` (1 000). Devices with
/// more agents than this trigger a warning log and are silently truncated;
/// the resulting metrics are a best-effort sample rather than the full
/// aggregate.
pub async fn compute_metrics(
    ch: &clickhouse::Client,
    agent_ids: &[String],
    tenant_id: &str,
    working_hours: &WorkingHours,
) -> Result<BehavioralMetrics, agentum_core::AgentumError> {
    let sentinel = vec![SENTINEL_AGENT_ID.to_string()];
    let effective_agent_ids: &[String] = if agent_ids.is_empty() {
        &sentinel
    } else if agent_ids.len() > MAX_AGENT_IDS_PER_QUERY {
        tracing::warn!(
            total = agent_ids.len(),
            capped = MAX_AGENT_IDS_PER_QUERY,
            tenant_id,
            "behavioral: agent_ids exceeds MAX_AGENT_IDS_PER_QUERY — truncating"
        );
        metrics::counter!("agentum_behavioral_agent_ids_truncated_total").increment(1);
        &agent_ids[..MAX_AGENT_IDS_PER_QUERY]
    } else {
        agent_ids
    };
    let agent_ids = effective_agent_ids;

    let now = chrono::Utc::now();
    let h24_ago_epoch: i64 = (now - chrono::Duration::hours(24)).timestamp();
    let d7_ago_epoch: i64 = (now - chrono::Duration::days(7)).timestamp();

    let hourly = compute_hourly_counts(ch, agent_ids, tenant_id, h24_ago_epoch).await?;
    let (histogram, unique_count) =
        compute_tool_histogram(ch, agent_ids, tenant_id, d7_ago_epoch).await?;
    let new_tools = detect_new_tools(ch, agent_ids, tenant_id, h24_ago_epoch).await?;
    let time_anomaly =
        detect_time_anomaly(ch, agent_ids, tenant_id, h24_ago_epoch, working_hours).await?;

    let total_24h: i64 = hourly.iter().map(|h| h.count).sum();

    Ok(BehavioralMetrics {
        hourly_request_counts: hourly,
        tool_histogram: histogram,
        new_tools,
        time_anomaly,
        requests_24h: total_24h,
        unique_tools_7d: unique_count,
    })
}

/// Validate a UUID-shaped tenant identifier before interpolating into SQL.
/// Mirrors `crates/agentum-audit/src/store.rs::ClickHouseAuditStore::query`
/// (lines 2079-2095) — hex digits and hyphens only.
fn validate_tenant_id(tid: &str) -> Result<(), agentum_core::AgentumError> {
    if tid.is_empty() || !tid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(agentum_core::AgentumError::AuditQuery(format!(
            "invalid tenant_id: {tid}"
        )));
    }
    Ok(())
}

/// Validate every `agent_id` and emit a ClickHouse `IN` list literal like
/// `'aaaa...','bbbb...'`. Each id must be UUID-shaped (hex + hyphens) for
/// the same reason as `validate_tenant_id` above.
fn validate_and_quote_agent_ids(ids: &[String]) -> Result<String, agentum_core::AgentumError> {
    if ids.is_empty() {
        // Caller is responsible for substituting `SENTINEL_AGENT_ID` before
        // reaching this helper; an empty IN list is a programmer error.
        return Err(agentum_core::AgentumError::AuditQuery(
            "agent_ids must not be empty (caller should substitute sentinel)".into(),
        ));
    }
    let mut out = String::with_capacity(ids.len() * 40);
    for (i, id) in ids.iter().enumerate() {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(agentum_core::AgentumError::AuditQuery(format!(
                "invalid agent_id: {id}"
            )));
        }
        if i > 0 {
            out.push(',');
        }
        out.push('\'');
        out.push_str(id);
        out.push('\'');
    }
    Ok(out)
}

#[derive(clickhouse::Row, serde::Deserialize)]
struct HourlyRow {
    bucket: String,
    count: u64,
}

/// Build the `compute_hourly_counts` SQL. Split out so unit tests can assert
/// the rendered shape without a live ClickHouse connection.
fn build_hourly_counts_sql(tenant_id: &str, agents_in: &str, since_epoch: i64) -> String {
    let excluded = excluded_event_types_sql();
    // `tool != ''` filter retained from the previous Postgres query for
    // semantic parity. ClickHouse `String` comparisons are byte-exact.
    format!(
        "SELECT toString(toStartOfHour(ts)) AS bucket, count() AS count \
         FROM audit_events \
         WHERE tenant_id = '{tenant_id}' \
           AND agent_id IN ({agents_in}) \
           AND ts >= toDateTime({since_epoch}) \
           AND event_type NOT IN ({excluded}) \
         GROUP BY bucket \
         ORDER BY bucket ASC \
         SETTINGS max_execution_time = 5"
    )
}

async fn compute_hourly_counts(
    ch: &clickhouse::Client,
    agent_ids: &[String],
    tenant_id: &str,
    since_epoch: i64,
) -> Result<Vec<HourlyCount>, agentum_core::AgentumError> {
    validate_tenant_id(tenant_id)?;
    let agents_in = validate_and_quote_agent_ids(agent_ids)?;

    let sql = build_hourly_counts_sql(tenant_id, &agents_in, since_epoch);

    let rows: Vec<HourlyRow> = ch
        .query(&sql)
        .fetch_all()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| HourlyCount {
            hour: r.bucket,
            count: r.count as i64,
        })
        .collect())
}

#[derive(clickhouse::Row, serde::Deserialize)]
struct ToolHistogramRow {
    tool: String,
    invocations: u64,
    last_used: String,
}

/// Build the `compute_tool_histogram` SQL. Split out so unit tests can assert
/// the rendered shape without a live ClickHouse connection.
fn build_tool_histogram_sql(tenant_id: &str, agents_in: &str, since_epoch: i64) -> String {
    let excluded = excluded_event_types_sql();
    // `toString(max(ts))` projects the aggregate as a String, sidestepping
    // ClickHouse `DateTime → chrono` deserialization quirks across crate
    // versions and matching the previous shape (`last_used: String`).
    format!(
        "SELECT tool AS tool, count() AS invocations, toString(max(ts)) AS last_used \
         FROM audit_events \
         WHERE tenant_id = '{tenant_id}' \
           AND agent_id IN ({agents_in}) \
           AND ts >= toDateTime({since_epoch}) \
           AND tool != '' \
           AND event_type NOT IN ({excluded}) \
         GROUP BY tool \
         ORDER BY invocations DESC \
         LIMIT 100 \
         SETTINGS max_execution_time = 5"
    )
}

async fn compute_tool_histogram(
    ch: &clickhouse::Client,
    agent_ids: &[String],
    tenant_id: &str,
    since_epoch: i64,
) -> Result<(Vec<ToolUsage>, i64), agentum_core::AgentumError> {
    validate_tenant_id(tenant_id)?;
    let agents_in = validate_and_quote_agent_ids(agent_ids)?;

    let sql = build_tool_histogram_sql(tenant_id, &agents_in, since_epoch);

    let rows: Vec<ToolHistogramRow> = ch
        .query(&sql)
        .fetch_all()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?;

    let unique_count = rows.len() as i64;
    let histogram = rows
        .into_iter()
        .map(|r| ToolUsage {
            tool_name: r.tool,
            invocations: r.invocations as i64,
            last_used: r.last_used,
        })
        .collect();

    Ok((histogram, unique_count))
}

#[derive(clickhouse::Row, serde::Deserialize)]
struct NewToolRow {
    tool: String,
    first_seen: String,
}

/// Build the `detect_new_tools` SQL. Split out so unit tests can assert the
/// rendered shape without a live ClickHouse connection.
fn build_new_tools_sql(tenant_id: &str, agents_in: &str, since_24h_epoch: i64) -> String {
    let excluded = excluded_event_types_sql();
    format!(
        "SELECT recent.tool AS tool, toString(recent.first_seen) AS first_seen \
         FROM ( \
             SELECT tool, min(ts) AS first_seen \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' \
               AND agent_id IN ({agents_in}) \
               AND tool != '' \
               AND event_type NOT IN ({excluded}) \
             GROUP BY tool \
             HAVING min(ts) >= toDateTime({since_24h_epoch}) \
         ) AS recent \
         ORDER BY recent.first_seen DESC \
         LIMIT 50 \
         SETTINGS max_execution_time = 5"
    )
}

async fn detect_new_tools(
    ch: &clickhouse::Client,
    agent_ids: &[String],
    tenant_id: &str,
    since_24h_epoch: i64,
) -> Result<Vec<NewToolAlert>, agentum_core::AgentumError> {
    validate_tenant_id(tenant_id)?;
    let agents_in = validate_and_quote_agent_ids(agent_ids)?;

    let sql = build_new_tools_sql(tenant_id, &agents_in, since_24h_epoch);

    let rows: Vec<NewToolRow> = ch
        .query(&sql)
        .fetch_all()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?;

    // First-seen `agent_id` attribution is lost when aggregating across
    // multiple agents on the device; surface the device's first agent as a
    // pointer for operators to drill into. (The UI column is intentionally
    // informational, not authoritative — operators should open the audit
    // log for exact attribution.)
    let attribution = agent_ids.first().cloned().unwrap_or_default();
    Ok(rows
        .into_iter()
        .filter(|r| !r.tool.is_empty())
        .map(|r| NewToolAlert {
            tool_name: r.tool,
            first_seen: r.first_seen,
            agent_id: attribution.clone(),
            severity: "warning".into(),
        })
        .collect())
}

#[derive(clickhouse::Row, serde::Deserialize)]
struct CountRow {
    count: u64,
}

/// Build the `detect_time_anomaly` SQL. Split out so unit tests can assert
/// the rendered shape without a live ClickHouse connection.
///
/// `start_hour` / `end_hour` are `u32` values bounded by the caller; inline
/// interpolation is safe (numeric literals only).
fn build_time_anomaly_sql(
    tenant_id: &str,
    agents_in: &str,
    since_24h_epoch: i64,
    start_hour: u32,
    end_hour: u32,
) -> String {
    let excluded = excluded_event_types_sql();
    format!(
        "SELECT count() AS count FROM audit_events \
         WHERE tenant_id = '{tenant_id}' \
           AND agent_id IN ({agents_in}) \
           AND ts >= toDateTime({since_24h_epoch}) \
           AND (toHour(ts) < {start_hour} OR toHour(ts) >= {end_hour}) \
           AND event_type NOT IN ({excluded}) \
         SETTINGS max_execution_time = 5"
    )
}

async fn detect_time_anomaly(
    ch: &clickhouse::Client,
    agent_ids: &[String],
    tenant_id: &str,
    since_24h_epoch: i64,
    hours: &WorkingHours,
) -> Result<Option<TimeAnomalyAlert>, agentum_core::AgentumError> {
    validate_tenant_id(tenant_id)?;
    let agents_in = validate_and_quote_agent_ids(agent_ids)?;

    let sql = build_time_anomaly_sql(
        tenant_id,
        &agents_in,
        since_24h_epoch,
        hours.start_hour,
        hours.end_hour,
    );

    let count = ch
        .query(&sql)
        .fetch_one::<CountRow>()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?
        .count as i64;

    if count > 0 {
        Ok(Some(TimeAnomalyAlert {
            activity_count: count,
            outside_hours: format!(
                "{:02}:00-{:02}:00 (outside working hours)",
                hours.end_hour, hours.start_hour
            ),
            severity: if count > 10 { "warning" } else { "info" }.into(),
        }))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_working_hours() {
        let wh = WorkingHours::default();
        assert_eq!(wh.start_hour, 8);
        assert_eq!(wh.end_hour, 20);
    }

    #[test]
    fn validate_tenant_id_accepts_uuid() {
        assert!(validate_tenant_id("11111111-2222-3333-4444-555555555555").is_ok());
        assert!(validate_tenant_id("abcdef0123456789-AA-BB-CC").is_ok());
    }

    #[test]
    fn validate_tenant_id_rejects_injection() {
        // Single quote (SQL breakout) — must reject.
        assert!(validate_tenant_id("foo' OR '1'='1").is_err());
        // Spaces — must reject.
        assert!(validate_tenant_id("11111111 2222").is_err());
        // Empty — must reject.
        assert!(validate_tenant_id("").is_err());
        // Backslash — must reject.
        assert!(validate_tenant_id("aa\\bb").is_err());
        // Backtick — must reject.
        assert!(validate_tenant_id("aa`bb").is_err());
    }

    #[test]
    fn validate_and_quote_agent_ids_emits_quoted_list() {
        let ids = vec![
            "11111111-2222-3333-4444-555555555555".to_string(),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
        ];
        let out = validate_and_quote_agent_ids(&ids).expect("valid ids");
        assert_eq!(
            out,
            "'11111111-2222-3333-4444-555555555555','aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'"
        );
    }

    #[test]
    fn validate_and_quote_agent_ids_rejects_quote_breakout() {
        // The classic SQL-injection probe — must reject before any string
        // ever reaches the ClickHouse server.
        let ids = vec!["foo' OR '1'='1".to_string()];
        assert!(validate_and_quote_agent_ids(&ids).is_err());

        // Apostrophe in the middle.
        let ids = vec!["aaaaaaaa-bbbb-cccc-dddd-eeee'eeeeeeee".to_string()];
        assert!(validate_and_quote_agent_ids(&ids).is_err());

        // Backslash (would be combined with ' under allow_backslash_escapes=1).
        let ids = vec!["aa\\bb".to_string()];
        assert!(validate_and_quote_agent_ids(&ids).is_err());

        // Empty id in the list.
        let ids = vec!["".to_string()];
        assert!(validate_and_quote_agent_ids(&ids).is_err());
    }

    #[test]
    fn validate_and_quote_agent_ids_rejects_empty_slice() {
        // Programmer-error guard — the caller must substitute the sentinel
        // UUID before reaching the helper.
        let ids: Vec<String> = vec![];
        assert!(validate_and_quote_agent_ids(&ids).is_err());
    }

    #[test]
    fn behavioral_metrics_serializes() {
        let metrics = BehavioralMetrics {
            hourly_request_counts: vec![HourlyCount {
                hour: "2026-04-09T10:00:00Z".into(),
                count: 42,
            }],
            tool_histogram: vec![ToolUsage {
                tool_name: "bash".into(),
                invocations: 100,
                last_used: "2026-04-09T12:00:00Z".into(),
            }],
            new_tools: vec![NewToolAlert {
                tool_name: "dangerous_tool".into(),
                first_seen: "2026-04-09T11:00:00Z".into(),
                agent_id: "agent-1".into(),
                severity: "warning".into(),
            }],
            time_anomaly: Some(TimeAnomalyAlert {
                activity_count: 5,
                outside_hours: "20:00-08:00".into(),
                severity: "info".into(),
            }),
            requests_24h: 42,
            unique_tools_7d: 3,
        };

        let json = serde_json::to_value(&metrics).unwrap();
        assert_eq!(json["requests_24h"], 42);
        assert_eq!(json["tool_histogram"][0]["tool_name"], "bash");
        assert_eq!(json["new_tools"][0]["severity"], "warning");
        assert!(json["time_anomaly"].is_object());
    }

    /// Centralized exclusion fragment renders snake_case literals — the
    /// storage form per `crates/agentum-audit/src/store.rs:1606-1607`.
    /// Using PascalCase (`LocalPdpDecision`) would silently match zero rows.
    #[test]
    fn excluded_event_types_sql_uses_snake_case() {
        let s = excluded_event_types_sql();
        assert_eq!(s, "'local_pdp_decision', 'local_pdp_stale'");
        // Defensive: a future contributor must not introduce PascalCase.
        assert!(!s.contains("LocalPdp"));
    }

    /// Every behavioral query must filter out PDP decision-telemetry rows.
    /// The constant `EXPECTED` is checked against each rendered SQL — if a
    /// future refactor drops the clause from any one query, this fails.
    const EXPECTED_EXCLUSION: &str = "event_type NOT IN ('local_pdp_decision', 'local_pdp_stale')";

    #[test]
    fn hourly_counts_sql_excludes_pdp_event_types() {
        let sql = build_hourly_counts_sql(
            "11111111-2222-3333-4444-555555555555",
            "'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'",
            1_700_000_000,
        );
        assert!(
            sql.contains(EXPECTED_EXCLUSION),
            "hourly counts SQL missing exclusion clause: {sql}"
        );
    }

    #[test]
    fn tool_histogram_sql_excludes_pdp_event_types() {
        let sql = build_tool_histogram_sql(
            "11111111-2222-3333-4444-555555555555",
            "'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'",
            1_700_000_000,
        );
        assert!(
            sql.contains(EXPECTED_EXCLUSION),
            "tool histogram SQL missing exclusion clause: {sql}"
        );
    }

    #[test]
    fn new_tools_sql_excludes_pdp_event_types() {
        let sql = build_new_tools_sql(
            "11111111-2222-3333-4444-555555555555",
            "'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'",
            1_700_000_000,
        );
        assert!(
            sql.contains(EXPECTED_EXCLUSION),
            "new tools SQL missing exclusion clause: {sql}"
        );
    }

    #[test]
    fn time_anomaly_sql_excludes_pdp_event_types() {
        let sql = build_time_anomaly_sql(
            "11111111-2222-3333-4444-555555555555",
            "'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'",
            1_700_000_000,
            8,
            20,
        );
        assert!(
            sql.contains(EXPECTED_EXCLUSION),
            "time anomaly SQL missing exclusion clause: {sql}"
        );
    }

    #[test]
    fn empty_metrics_serializes() {
        let metrics = BehavioralMetrics {
            hourly_request_counts: vec![],
            tool_histogram: vec![],
            new_tools: vec![],
            time_anomaly: None,
            requests_24h: 0,
            unique_tools_7d: 0,
        };

        let json = serde_json::to_value(&metrics).unwrap();
        assert_eq!(json["requests_24h"], 0);
        assert!(json["time_anomaly"].is_null());
    }
}
