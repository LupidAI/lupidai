//! R12b (issue #4 / WS1+WS2) — ONE events query across every plane.
//!
//! The console used 10+ views over five list handlers with different filter
//! sets, offset paging over a one-second `ts` (unstable), page-local facets,
//! a silent `total = 0` on count failure, and only 5 of 18 endpoint kinds.
//! This module is the plane-agnostic model + the pure pieces (cursor, plane
//! and outcome mapping, SQL predicate builders, endpoint summaries) of the
//! unified query; the ClickHouse execution lives in `store.rs`
//! (`ClickHouseAuditStore::query_unified`).
//!
//! Two legs, merged newest-first by the keyset `(ts_us, event_id)`:
//! * `audit_events` — the SDK and LLM-proxy planes. Plane: `proxy` when
//!   `decision_source = 'local_pdp'` (PDP sidecar / R22 reverse proxy, ADR-0014),
//!   else `sdk`. Endpoint events BRIDGED into this table
//!   (`detail.__data_plane = 'endpoint'`) are excluded — the endpoint leg
//!   already has them, with full payloads.
//! * `endpoint_audit_events` — every endpoint kind, plane `endpoint`.
//!
//! Every value interpolated into SQL is shape-validated here first (UUID /
//! identifier alphabets); free text is bound as a `?` parameter.

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

use agentum_core::AgentumError;

/// Max page size.
pub const MAX_LIMIT: u32 = 500;
/// Facet buckets returned per dimension.
pub const FACET_LIMIT: u32 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    Sdk,
    Proxy,
    Endpoint,
}

impl Plane {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sdk" => Some(Self::Sdk),
            "proxy" => Some(Self::Proxy),
            "endpoint" => Some(Self::Endpoint),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sdk => "sdk",
            Self::Proxy => "proxy",
            Self::Endpoint => "endpoint",
        }
    }
    /// Plane of an `audit_events` row. Central's device lifecycle events
    /// (`device_enrolled`, `device_silent`, …) describe the endpoint plane
    /// even though they are written to `audit_events`. Must agree with
    /// [`AUDIT_PLANE_SQL`].
    pub fn of_audit_row(decision_source: &str, event_type: &str) -> Self {
        if event_type.starts_with("device_") {
            Self::Endpoint
        } else if decision_source == "local_pdp" {
            Self::Proxy
        } else {
            Self::Sdk
        }
    }
}

/// [`Plane::of_audit_row`] as a ClickHouse expression over `audit_events`.
pub const AUDIT_PLANE_SQL: &str = "multiIf(startsWith(event_type, 'device_'), 'endpoint', \
     decision_source = 'local_pdp', 'proxy', 'sdk')";

/// Stable keyset position: microsecond timestamp + event id (tiebreak).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cursor {
    pub ts_us: i64,
    pub id: String,
}

impl Cursor {
    /// Wire form `<ts_us>_<event_id>`.
    pub fn encode(&self) -> String {
        format!("{}_{}", self.ts_us, self.id)
    }
    pub fn decode(s: &str) -> Result<Self, AgentumError> {
        let (ts, id) = s
            .split_once('_')
            .ok_or_else(|| AgentumError::BadRequest("malformed cursor".into()))?;
        let ts_us: i64 = ts
            .parse()
            .map_err(|_| AgentumError::BadRequest("malformed cursor".into()))?;
        if id.is_empty() || !is_id(id) {
            return Err(AgentumError::BadRequest("malformed cursor".into()));
        }
        Ok(Self {
            ts_us,
            id: id.to_string(),
        })
    }
    pub fn of(ts: DateTime<Utc>, id: &str) -> Self {
        Self {
            ts_us: ts.timestamp_micros(),
            id: id.to_string(),
        }
    }
}

/// Validated filter set. Empty vectors mean "no filter".
#[derive(Debug, Clone, Default)]
pub struct UnifiedQuery {
    /// The caller's tenant (string form, as stored in `audit_events`).
    pub tenant_id: String,
    /// The same tenant as the endpoint table's UUID (normalised by the API).
    pub endpoint_tenant_uuid: String,
    pub workspace_id: Option<String>,
    /// `None` = no project restriction beyond tenant/workspace; `Some(v)` =
    /// only these projects (empty = nothing visible).
    pub project_ids: Option<Vec<String>>,
    pub planes: Vec<Plane>,
    /// Audit `event_type`s and/or endpoint `kind`s (one vocabulary).
    pub event_types: Vec<String>,
    pub agent_ids: Vec<String>,
    pub device_ids: Vec<String>,
    /// Normalised outcomes (see [`endpoint_outcome_sql`]).
    pub outcomes: Vec<String>,
    pub severities: Vec<String>,
    /// Specific events (deep links to one event).
    pub event_ids: Vec<String>,
    pub session_id: Option<String>,
    pub user_email: Option<String>,
    pub risk_min: Option<f32>,
    pub q: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    /// Page older than this position (DESC paging).
    pub before: Option<Cursor>,
    /// Live mode: only events newer than this position.
    pub after: Option<Cursor>,
    pub limit: u32,
    pub include_simulated: bool,
    /// Compute facet counts (first page only, typically).
    pub facets: bool,
    /// Audit dimension filters (`dim[k]=v`, e.g. a customer pivot). Values
    /// are BOUND; keys are validated identifiers. Endpoint rows carry no
    /// dimensions, so any dimension filter turns the endpoint leg off.
    pub dim: std::collections::BTreeMap<String, String>,
}

/// One event, plane-agnostic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnifiedEvent {
    pub id: String,
    pub ts: DateTime<Utc>,
    pub plane: Plane,
    /// Audit `event_type` or endpoint `kind`.
    pub event_type: String,
    /// Human one-liner (endpoint kinds rendered per kind; audit rows from
    /// type/tool/outcome).
    pub summary: String,
    pub outcome: String,
    pub agent_id: Option<String>,
    pub agent_name: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub session_id: Option<String>,
    pub workspace_id: Option<String>,
    /// Resolved by the API after the query (like `agent_name`).
    #[serde(default)]
    pub workspace_name: Option<String>,
    pub project_id: Option<String>,
    #[serde(default)]
    pub project_name: Option<String>,
    pub tool: Option<String>,
    pub resource: Option<String>,
    pub reason: Option<String>,
    pub risk_score: Option<f32>,
    pub severity: Option<String>,
    pub decision_source: Option<String>,
    pub policy_hash: Option<String>,
    pub advice: Option<String>,
    pub user_email: Option<String>,
    pub trace_id: Option<String>,
    /// Full detail (audit `detail` / endpoint payload) for the detail view.
    pub raw: serde_json::Value,
    pub cursor: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FacetBucket {
    pub value: String,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Facets {
    pub plane: Vec<FacetBucket>,
    pub event_type: Vec<FacetBucket>,
    pub outcome: Vec<FacetBucket>,
    pub agent: Vec<FacetBucket>,
    pub device: Vec<FacetBucket>,
    pub severity: Vec<FacetBucket>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UnifiedPage {
    pub events: Vec<UnifiedEvent>,
    /// Older page (`before=`); `None` at the end.
    pub next_cursor: Option<String>,
    /// Newest position on this page — the live poll's `after=`.
    pub head_cursor: Option<String>,
    /// Exact count for the filters (both legs).
    pub total: u64,
    pub facets: Option<Facets>,
}

// ───── validation ───────────────────────────────────────────────────────────

/// UUID-like ids (hex + `-`).
pub fn is_uuidish(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Event ids / cursor ids (UUIDs, or ULID-ish alnum + `-`/`_`).
pub fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Event-type / outcome / severity tokens.
pub fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Severities are stored `"MEDIUM"` in `audit_events` and `"medium"` in
/// `endpoint_audit_events`; filters, facets and rows all use lowercase.
fn lowered(values: &[String]) -> Vec<String> {
    values.iter().map(|v| v.to_ascii_lowercase()).collect()
}

fn sql_list(values: &[String]) -> String {
    values
        .iter()
        .map(|v| format!("'{v}'"))
        .collect::<Vec<_>>()
        .join(",")
}

impl UnifiedQuery {
    /// Reject anything that would be interpolated unsafely.
    pub fn validate(&self) -> Result<(), AgentumError> {
        let bad = |what: &str, v: &str| AgentumError::BadRequest(format!("invalid {what}: {v}"));
        if !is_uuidish(&self.tenant_id) && !is_token(&self.tenant_id) {
            return Err(bad("tenant", &self.tenant_id));
        }
        if !is_uuidish(&self.endpoint_tenant_uuid) {
            return Err(bad("tenant", &self.endpoint_tenant_uuid));
        }
        for (what, vals, ok) in [
            ("agent_id", &self.agent_ids, is_uuidish as fn(&str) -> bool),
            ("device_id", &self.device_ids, is_uuidish),
            ("event_id", &self.event_ids, is_id),
            ("event_type", &self.event_types, is_token),
            ("outcome", &self.outcomes, is_token),
            ("severity", &self.severities, is_token),
        ] {
            if let Some(v) = vals.iter().find(|v| !ok(v)) {
                return Err(bad(what, v));
            }
        }
        if let Some(w) = &self.workspace_id {
            if !is_uuidish(w) {
                return Err(bad("workspace_id", w));
            }
        }
        if let Some(ps) = &self.project_ids {
            if let Some(p) = ps.iter().find(|p| !is_uuidish(p)) {
                return Err(bad("project_id", p));
            }
        }
        if let Some(s) = &self.session_id {
            if !is_id(s) {
                return Err(bad("session_id", s));
            }
        }
        if let Some(e) = &self.user_email {
            if e.len() > 320 || e.contains('\'') || e.contains('\\') {
                return Err(bad("user_email", e));
            }
        }
        if let Some(k) = self
            .dim
            .keys()
            .find(|k| !(is_token(k) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')))
        {
            return Err(bad("dimension", k));
        }
        if self.before.is_some() && self.after.is_some() {
            return Err(AgentumError::BadRequest(
                "pass either before or after, not both".into(),
            ));
        }
        Ok(())
    }

    pub fn wants(&self, plane: Plane) -> bool {
        self.planes.is_empty() || self.planes.contains(&plane)
    }

    pub fn effective_limit(&self) -> u32 {
        self.limit.clamp(1, MAX_LIMIT)
    }
}

// ───── endpoint outcome / summary (one mapping for SQL and display) ────────

/// The normalised outcome of an endpoint row as a ClickHouse expression over
/// `kind` / `payload`. MUST match [`endpoint_outcome`].
pub fn endpoint_outcome_sql() -> &'static str {
    "multiIf(\
       kind = 'decision_emitted', \
         multiIf(JSONExtractBool(payload, 'kind', 'detail', 'would_block'), 'would_block', \
                 JSONExtractString(payload, 'kind', 'decision') = 'deny', 'denied', \
                 JSONExtractString(payload, 'kind', 'decision') = 'allow', 'allowed', \
                 JSONExtractString(payload, 'kind', 'decision')), \
       kind IN ('process_exec_blocked', 'tls_passthrough_denied'), 'denied', \
       kind = 'kernel_event' AND JSONExtractBool(payload, 'kind', 'blocked'), 'denied', \
       kind = 'tls_passthrough_allowed', 'allowed', \
       kind IN ('prompt_dlp_finding', 'arg_redaction'), 'redacted', \
       kind = 'audit_gap', 'gap', \
       'observed')"
}

/// The same mapping over a parsed payload.
pub fn endpoint_outcome(kind: &str, payload: &serde_json::Value) -> String {
    let k = &payload["kind"];
    match kind {
        "decision_emitted" => {
            if k["detail"]["would_block"].as_bool() == Some(true) {
                "would_block".into()
            } else {
                match k["decision"].as_str().unwrap_or("") {
                    "deny" => "denied".into(),
                    "allow" => "allowed".into(),
                    other => other.into(),
                }
            }
        }
        "process_exec_blocked" | "tls_passthrough_denied" => "denied".into(),
        "kernel_event" if k["blocked"].as_bool() == Some(true) => "denied".into(),
        "tls_passthrough_allowed" => "allowed".into(),
        "prompt_dlp_finding" | "arg_redaction" => "redacted".into(),
        "audit_gap" => "gap".into(),
        _ => "observed".into(),
    }
}

/// Structured, readable fields for EVERY endpoint kind (WS2: no raw JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointView {
    pub summary: String,
    pub tool: Option<String>,
    pub resource: Option<String>,
    pub reason: Option<String>,
}

fn s<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn opt(v: &str) -> Option<String> {
    (!v.is_empty()).then(|| v.to_string())
}

pub fn endpoint_view(kind: &str, payload: &serde_json::Value) -> EndpointView {
    let k = &payload["kind"];
    let exe = payload["exec_path"].as_str().unwrap_or("");
    let mut v = EndpointView::default();
    match kind {
        "request_received" => {
            v.resource = opt(s(k, "host"));
            v.summary = format!(
                "{} {} {}",
                s(k, "method"),
                s(k, "host"),
                opt(s(k, "model"))
                    .map(|m| format!("(model {m})"))
                    .unwrap_or_default()
            )
            .trim()
            .to_string();
        }
        "decision_emitted" => {
            let d = &k["detail"];
            v.tool = opt(s(d, "tool_name"));
            v.resource = opt(s(d, "host"));
            v.reason = opt(s(d, "reason"));
            let decision = endpoint_outcome(kind, payload);
            v.summary = match &v.tool {
                Some(t) => format!("tool {t} {decision}"),
                None => format!("request {decision}"),
            };
            if let Some(r) = &v.reason {
                v.summary.push_str(&format!(" — {r}"));
            }
        }
        "arg_redaction" => {
            v.tool = opt(s(k, "tool_name"));
            v.reason = opt(s(k, "rule_id"));
            v.summary = format!(
                "arguments of {} redacted (rule {})",
                s(k, "tool_name"),
                s(k, "rule_id")
            );
        }
        "shield_state" => {
            v.summary = format!(
                "engine tier {} {}",
                k["tier"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| k["tier"].to_string()),
                if k["attached"].as_bool() == Some(true) {
                    "attached"
                } else {
                    "detached"
                }
            );
            v.reason = opt(s(k, "detail"));
        }
        "kernel_event" => {
            v.resource = Some(format!("{}:{}", s(k, "dest_ip"), k["dest_port"]));
            v.summary = format!(
                "pid {} connect to {}:{}{}",
                k["pid"],
                s(k, "dest_ip"),
                k["dest_port"],
                if k["blocked"].as_bool() == Some(true) {
                    " blocked"
                } else {
                    ""
                }
            );
        }
        "audit_gap" => {
            v.summary = format!("{} audit events lost on the device", k["lost_count"]);
        }
        "tls_passthrough_allowed" | "tls_passthrough_denied" => {
            v.resource = opt(s(k, "sni"));
            v.reason = opt(s(k, "reason"));
            v.summary = format!(
                "TLS to {} {}",
                s(k, "sni"),
                if kind.ends_with("denied") {
                    "denied"
                } else {
                    "passed through"
                }
            );
        }
        "unintercepted_flow" => {
            v.resource = opt(s(k, "sni"));
            v.reason = opt(s(k, "reason"));
            v.summary = format!(
                "uninspected flow to {} from {}",
                if s(k, "sni").is_empty() {
                    s(k, "dest_ip")
                } else {
                    s(k, "sni")
                },
                s(k, "exe_path")
            );
        }
        "tool_call_observed" => {
            v.tool = opt(s(k, "tool_name"));
            v.summary = format!(
                "tool call {} ({} bytes of arguments)",
                s(k, "tool_name"),
                k["arguments_size_bytes"]
            );
        }
        "prompt_dlp_finding" => {
            let kinds: Vec<&str> = k["pii_kinds"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            v.reason = opt(&kinds.join(", "));
            v.summary = format!(
                "{} sensitive finding(s) in a {} prompt{}",
                k["finding_count"],
                s(k, "role"),
                if kinds.is_empty() {
                    String::new()
                } else {
                    format!(": {}", kinds.join(", "))
                }
            );
        }
        "process_exec" => {
            let argv: Vec<&str> = k["argv"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            v.resource = opt(s(k, "exe_path"));
            v.summary = format!(
                "exec {}",
                if argv.is_empty() {
                    s(k, "exe_path").to_string()
                } else {
                    argv.join(" ")
                }
            );
        }
        "process_exec_blocked" => {
            v.resource = opt(s(k, "exe_pattern"));
            v.reason = opt(s(k, "alert_label"));
            v.summary = format!(
                "blocked exec matching {}{}",
                s(k, "exe_pattern"),
                if k["killed"].as_bool() == Some(true) {
                    " (killed)"
                } else {
                    ""
                }
            );
        }
        "tool_result_observed" => {
            v.summary = format!(
                "tool result {} bytes{}",
                k["result_size_bytes"],
                if k["is_error"].as_bool() == Some(true) {
                    " (error)"
                } else {
                    ""
                }
            );
        }
        "prompt_captured" => {
            let n = k["messages"].as_array().map(|a| a.len()).unwrap_or(0);
            v.summary = format!(
                "prompt captured: {n} message(s){}",
                opt(s(k, "model"))
                    .map(|m| format!(", model {m}"))
                    .unwrap_or_default()
            );
        }
        "endpoint_agent_first_sight" => {
            v.resource = opt(s(k, "exec_path"));
            v.summary = format!(
                "new agent seen: {}{}",
                s(k, "exec_path"),
                if k["quarantined"].as_bool() == Some(true) {
                    " (quarantined)"
                } else {
                    ""
                }
            );
        }
        "endpoint_identity_unresolved" => {
            v.resource = opt(s(k, "exec_path"));
            v.summary = format!("unidentified agent process {}", s(k, "exec_path"));
        }
        other => {
            v.summary = other.replace('_', " ");
        }
    }
    if v.resource.is_none() && !exe.is_empty() {
        v.resource = Some(exe.to_string());
    }
    v
}

/// One-liner for an `audit_events` row.
pub fn audit_summary(
    event_type: &str,
    tool: &str,
    outcome: &str,
    detail: &serde_json::Value,
) -> String {
    let base = event_type.replace('_', " ");
    let mut out = if tool.is_empty() {
        base
    } else {
        format!("{base}: {tool}")
    };
    if !outcome.is_empty() {
        out.push_str(&format!(" → {outcome}"));
    }
    if let Some(r) = detail["reason"].as_str().filter(|r| !r.is_empty()) {
        out.push_str(&format!(" — {r}"));
    }
    out
}

// ───── SQL predicate builders (pure, tested) ────────────────────────────────

/// WHERE predicates for the `audit_events` leg (no keyset; the caller adds
/// it). `with_text` reports whether a `?` text bind was emitted (last).
pub fn audit_conditions(q: &UnifiedQuery) -> (Vec<String>, bool) {
    let mut c = vec![format!("tenant_id = '{}'", q.tenant_id)];
    // Bridged endpoint rows live in the endpoint leg.
    c.push("JSONExtractString(detail, '__data_plane') != 'endpoint'".into());
    if !q.planes.is_empty() {
        let wanted: Vec<String> = q.planes.iter().map(|p| p.as_str().to_string()).collect();
        c.push(format!("{AUDIT_PLANE_SQL} IN ({})", sql_list(&wanted)));
    }
    if let Some(w) = &q.workspace_id {
        c.push(format!("workspace_id = '{w}'"));
    }
    if let Some(ps) = &q.project_ids {
        c.push(if ps.is_empty() {
            "0".into()
        } else {
            format!("project_id IN ({})", sql_list(ps))
        });
    }
    if !q.event_types.is_empty() {
        c.push(format!("event_type IN ({})", sql_list(&q.event_types)));
    }
    if !q.agent_ids.is_empty() {
        c.push(format!("agent_id IN ({})", sql_list(&q.agent_ids)));
    }
    if !q.device_ids.is_empty() {
        c.push(format!(
            "JSONExtractString(detail, 'device_id') IN ({})",
            sql_list(&q.device_ids)
        ));
    }
    if !q.outcomes.is_empty() {
        c.push(format!("outcome IN ({})", sql_list(&q.outcomes)));
    }
    if !q.severities.is_empty() {
        c.push(format!(
            "lower(ifNull(severity, '')) IN ({})",
            sql_list(&lowered(&q.severities))
        ));
    }
    if !q.event_ids.is_empty() {
        c.push(format!(
            "toString(event_id) IN ({})",
            sql_list(&q.event_ids)
        ));
    }
    if let Some(sid) = &q.session_id {
        c.push(format!("session_id = '{sid}'"));
    }
    if let Some(e) = &q.user_email {
        c.push(format!("user_email = '{e}'"));
    }
    if let Some(r) = q.risk_min {
        c.push(format!("risk_score >= {}", r.clamp(0.0, 1.0)));
    }
    if let Some(f) = q.from {
        c.push(format!("ts >= toDateTime({})", f.timestamp()));
    }
    if let Some(t) = q.to {
        c.push(format!("ts <= toDateTime({})", t.timestamp()));
    }
    if !q.include_simulated {
        c.push("event_type != 'policy_simulated'".into());
    }
    // Dimension binds come BEFORE the text bind (placeholder order).
    for k in q.dim.keys() {
        c.push(format!("dim_{k} = ?"));
    }
    let text = q.q.as_deref().is_some_and(|t| !t.trim().is_empty());
    if text {
        c.push(
            "positionCaseInsensitiveUTF8(concat(event_type, ' ', tool, ' ', resource, ' ', outcome, ' ', \
             actor, ' ', agent_id, ' ', user_email, ' ', detail), ?) > 0"
                .into(),
        );
    }
    (c, text)
}

/// Keyset predicate for the audit leg.
pub fn audit_keyset(q: &UnifiedQuery) -> Option<String> {
    let key = "(toInt64(toUnixTimestamp(ts)) * 1000000, event_id)";
    if let Some(b) = &q.before {
        return Some(format!(
            "ts <= toDateTime({}) AND {key} < ({}, '{}')",
            b.ts_us.div_euclid(1_000_000),
            b.ts_us,
            b.id
        ));
    }
    q.after.as_ref().map(|a| {
        format!(
            "ts >= toDateTime({}) AND {key} > ({}, '{}')",
            a.ts_us.div_euclid(1_000_000),
            a.ts_us,
            a.id
        )
    })
}

/// WHERE predicates for the `endpoint_audit_events` leg.
pub fn endpoint_conditions(q: &UnifiedQuery) -> (Vec<String>, bool) {
    let mut c = vec![format!("tenant_id = toUUID('{}')", q.endpoint_tenant_uuid)];
    if !q.wants(Plane::Endpoint) {
        c.push("0".into());
    }
    if let Some(w) = &q.workspace_id {
        c.push(format!("toString(workspace_id) = '{w}'"));
    }
    if let Some(ps) = &q.project_ids {
        c.push(if ps.is_empty() {
            "0".into()
        } else {
            format!("toString(project_id) IN ({})", sql_list(ps))
        });
    }
    if !q.event_types.is_empty() {
        c.push(format!("kind IN ({})", sql_list(&q.event_types)));
    }
    if !q.agent_ids.is_empty() {
        c.push(format!(
            "toString(agent_id) IN ({})",
            sql_list(&q.agent_ids)
        ));
    }
    if !q.device_ids.is_empty() {
        c.push(format!(
            "toString(device_id) IN ({})",
            sql_list(&q.device_ids)
        ));
    }
    if !q.outcomes.is_empty() {
        c.push(format!(
            "{} IN ({})",
            endpoint_outcome_sql(),
            sql_list(&q.outcomes)
        ));
    }
    if !q.severities.is_empty() {
        c.push(format!(
            "lower(severity) IN ({})",
            sql_list(&lowered(&q.severities))
        ));
    }
    if !q.event_ids.is_empty() {
        c.push(format!(
            "toString(event_id) IN ({})",
            sql_list(&q.event_ids)
        ));
    }
    if let Some(sid) = &q.session_id {
        c.push(format!(
            "JSONExtractString(payload, 'session_id') = '{sid}'"
        ));
    }
    if q.user_email.is_some() || q.risk_min.is_some() || !q.dim.is_empty() {
        // Endpoint rows carry no operator e-mail, risk score or dimensions.
        c.push("0".into());
    }
    if let Some(f) = q.from {
        c.push(format!(
            "occurred_at >= fromUnixTimestamp64Micro({})",
            f.timestamp_micros()
        ));
    }
    if let Some(t) = q.to {
        c.push(format!(
            "occurred_at <= fromUnixTimestamp64Micro({})",
            t.timestamp_micros()
        ));
    }
    let text = q.q.as_deref().is_some_and(|t| !t.trim().is_empty());
    if text {
        c.push("positionCaseInsensitiveUTF8(concat(kind, ' ', payload), ?) > 0".into());
    }
    (c, text)
}

pub fn endpoint_keyset(q: &UnifiedQuery) -> Option<String> {
    let key = "(toUnixTimestamp64Micro(occurred_at), toString(event_id))";
    if let Some(b) = &q.before {
        return Some(format!("{key} < ({}, '{}')", b.ts_us, b.id));
    }
    q.after
        .as_ref()
        .map(|a| format!("{key} > ({}, '{}')", a.ts_us, a.id))
}

/// `?` bind values for the audit leg, in placeholder order: dimensions (key
/// order), then the free text.
pub fn audit_binds(q: &UnifiedQuery) -> Vec<String> {
    let mut b: Vec<String> = q.dim.values().cloned().collect();
    if let Some(t) = q.q.as_deref().filter(|t| !t.trim().is_empty()) {
        b.push(t.to_string());
    }
    b
}

/// `?` bind values for the endpoint leg (just the free text).
pub fn endpoint_binds(q: &UnifiedQuery) -> Vec<String> {
    q.q.as_deref()
        .filter(|t| !t.trim().is_empty())
        .map(|t| vec![t.to_string()])
        .unwrap_or_default()
}

/// Merge two newest-first legs into one newest-first page of `limit`.
pub fn merge_desc(
    mut a: Vec<UnifiedEvent>,
    b: Vec<UnifiedEvent>,
    limit: usize,
) -> Vec<UnifiedEvent> {
    a.extend(b);
    a.sort_by(|x, y| {
        (y.ts.timestamp_micros(), y.id.as_str()).cmp(&(x.ts.timestamp_micros(), x.id.as_str()))
    });
    a.truncate(limit);
    a
}

/// Sum facet buckets from both legs, biggest first.
pub fn merge_buckets(parts: Vec<Vec<FacetBucket>>, limit: usize) -> Vec<FacetBucket> {
    let mut acc: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for p in parts {
        for b in p {
            *acc.entry(b.value).or_default() += b.count;
        }
    }
    let mut v: Vec<FacetBucket> = acc
        .into_iter()
        .filter(|(k, _)| !k.is_empty())
        .map(|(value, count)| FacetBucket {
            value,
            count,
            label: None,
        })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.value.cmp(&b.value)));
    v.truncate(limit);
    v
}

pub fn micros_to_dt(us: i64) -> DateTime<Utc> {
    Utc.timestamp_micros(us).single().unwrap_or_else(Utc::now)
}

/// R12b — the unified query, implemented by the ClickHouse store.
#[async_trait::async_trait]
pub trait UnifiedEventStore: Send + Sync {
    async fn query_unified(&self, q: &UnifiedQuery) -> Result<UnifiedPage, AgentumError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q() -> UnifiedQuery {
        UnifiedQuery {
            tenant_id: "3f2a1b2c-0000-0000-0000-000000000001".into(),
            endpoint_tenant_uuid: "3f2a1b2c-0000-0000-0000-000000000001".into(),
            limit: 50,
            ..Default::default()
        }
    }

    #[test]
    fn cursor_round_trip_and_rejects_garbage() {
        let c = Cursor {
            ts_us: 1_700_000_000_123_456,
            id: "ab-12".into(),
        };
        assert_eq!(Cursor::decode(&c.encode()).unwrap(), c);
        for bad in ["", "x_y", "12", "12_", "12_a'b", "12_a b"] {
            assert!(Cursor::decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn validation_rejects_injection_shapes() {
        let mut x = q();
        x.event_types = vec!["tool_use_denied".into(), "decision_emitted".into()];
        x.agent_ids = vec!["00000000-0000-0000-0000-000000000002".into()];
        assert!(x.validate().is_ok());
        for mutate in [
            |q: &mut UnifiedQuery| q.event_types = vec!["x') OR 1=1 --".into()],
            |q: &mut UnifiedQuery| q.agent_ids = vec!["not-a-uuid!".into()],
            |q: &mut UnifiedQuery| q.outcomes = vec!["a b".into()],
            |q: &mut UnifiedQuery| q.user_email = Some("a'b@c".into()),
            |q: &mut UnifiedQuery| q.project_ids = Some(vec!["p'".into()]),
            |q: &mut UnifiedQuery| q.session_id = Some("s'".into()),
        ] {
            let mut y = q();
            mutate(&mut y);
            assert!(y.validate().is_err());
        }
        let mut both = q();
        both.before = Some(Cursor {
            ts_us: 1,
            id: "a".into(),
        });
        both.after = Some(Cursor {
            ts_us: 1,
            id: "a".into(),
        });
        assert!(both.validate().is_err());
    }

    #[test]
    fn plane_filters_route_to_the_right_leg() {
        let mut x = q();
        // Endpoint only: the audit leg stays on but narrows to endpoint-plane
        // rows (central's device_* lifecycle events).
        x.planes = vec![Plane::Endpoint];
        assert!(audit_conditions(&x)
            .0
            .contains(&format!("{AUDIT_PLANE_SQL} IN ('endpoint')")));
        assert!(!endpoint_conditions(&x).0.contains(&"0".to_string()));
        x.planes = vec![Plane::Proxy];
        assert!(audit_conditions(&x)
            .0
            .contains(&format!("{AUDIT_PLANE_SQL} IN ('proxy')")));
        assert!(
            endpoint_conditions(&x).0.contains(&"0".to_string()),
            "endpoint leg off"
        );
        x.planes = vec![];
        assert!(!audit_conditions(&x).0.iter().any(|c| c.contains("multiIf")));
        assert_eq!(
            Plane::of_audit_row("local_pdp", "tool_use_allowed"),
            Plane::Proxy
        );
        assert_eq!(
            Plane::of_audit_row("central", "tool_use_denied"),
            Plane::Sdk
        );
        assert_eq!(
            Plane::of_audit_row("central", "device_silent"),
            Plane::Endpoint
        );
        // The SQL and the Rust mapping agree on every branch.
        for (src, ty, plane) in [
            ("local_pdp", "x", "proxy"),
            ("central", "device_enrolled", "endpoint"),
            ("central", "x", "sdk"),
        ] {
            assert_eq!(Plane::of_audit_row(src, ty).as_str(), plane);
        }
        assert!(AUDIT_PLANE_SQL.contains("startsWith(event_type, 'device_')"));
    }

    #[test]
    fn audit_leg_excludes_bridged_endpoint_rows_and_scopes() {
        let mut x = q();
        x.workspace_id = Some("00000000-0000-0000-0000-00000000000a".into());
        x.project_ids = Some(vec![]);
        let (c, text) = audit_conditions(&x);
        assert!(c
            .iter()
            .any(|p| p.contains("__data_plane") && p.contains("!= 'endpoint'")));
        assert!(
            c.contains(&"0".to_string()),
            "empty project allowlist = nothing"
        );
        assert!(!text);
        x.q = Some("rm -rf".into());
        assert!(
            audit_conditions(&x).1,
            "free text is bound, not interpolated"
        );
        assert!(!audit_conditions(&x).0.iter().any(|p| p.contains("rm -rf")));
    }

    #[test]
    fn dimensions_bind_before_text_and_switch_off_the_endpoint_leg() {
        let mut x = q();
        x.dim.insert("customer".into(), "acme".into());
        x.dim.insert("account".into(), "42".into());
        x.q = Some("refund".into());
        let (c, _) = audit_conditions(&x);
        let dims: Vec<&String> = c.iter().filter(|p| p.starts_with("dim_")).collect();
        assert_eq!(dims, vec!["dim_account = ?", "dim_customer = ?"]);
        assert_eq!(audit_binds(&x), vec!["42", "acme", "refund"]);
        assert!(endpoint_conditions(&x).0.contains(&"0".to_string()));
        x.dim.insert("bad key".into(), "v".into());
        assert!(x.validate().is_err());
    }

    #[test]
    fn event_id_filter_hits_both_legs_and_is_shape_checked() {
        let mut x = q();
        x.event_ids = vec!["00000000-0000-0000-0000-0000000000e1".into()];
        assert!(x.validate().is_ok());
        let want = "toString(event_id) IN ('00000000-0000-0000-0000-0000000000e1')".to_string();
        assert!(audit_conditions(&x).0.contains(&want));
        assert!(endpoint_conditions(&x).0.contains(&want));
        x.event_ids = vec!["x') OR 1=1 --".into()];
        assert!(x.validate().is_err());
    }

    #[test]
    fn severity_is_case_insensitive_on_both_legs() {
        let mut x = q();
        x.severities = vec!["MEDIUM".into(), "high".into()];
        assert!(audit_conditions(&x)
            .0
            .contains(&"lower(ifNull(severity, '')) IN ('medium','high')".to_string()));
        assert!(endpoint_conditions(&x)
            .0
            .contains(&"lower(severity) IN ('medium','high')".to_string()));
    }

    #[test]
    fn keyset_is_strict_and_tiebroken_by_id() {
        let mut x = q();
        x.before = Some(Cursor {
            ts_us: 1_700_000_005_000_000,
            id: "e9".into(),
        });
        let a = audit_keyset(&x).unwrap();
        assert!(a.contains("< (1700000005000000, 'e9')") && a.contains("toDateTime(1700000005)"));
        assert!(endpoint_keyset(&x)
            .unwrap()
            .contains("< (1700000005000000, 'e9')"));
        x.before = None;
        x.after = Some(Cursor {
            ts_us: 7,
            id: "z".into(),
        });
        assert!(endpoint_keyset(&x).unwrap().contains("> (7, 'z')"));
    }

    fn ev(us: i64, id: &str, plane: Plane) -> UnifiedEvent {
        UnifiedEvent {
            id: id.into(),
            ts: micros_to_dt(us),
            plane,
            event_type: "x".into(),
            summary: String::new(),
            outcome: String::new(),
            agent_id: None,
            agent_name: None,
            device_id: None,
            device_name: None,
            workspace_name: None,
            project_name: None,
            session_id: None,
            workspace_id: None,
            project_id: None,
            tool: None,
            resource: None,
            reason: None,
            risk_score: None,
            severity: None,
            decision_source: None,
            policy_hash: None,
            advice: None,
            user_email: None,
            trace_id: None,
            raw: serde_json::Value::Null,
            cursor: String::new(),
        }
    }

    #[test]
    fn merge_is_newest_first_with_id_tiebreak() {
        let a = vec![ev(30, "a3", Plane::Sdk), ev(10, "a1", Plane::Sdk)];
        let b = vec![ev(30, "b3", Plane::Endpoint), ev(20, "b2", Plane::Endpoint)];
        let m = merge_desc(a, b, 3);
        let ids: Vec<&str> = m.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["b3", "a3", "b2"]);
    }

    #[test]
    fn facet_buckets_sum_across_legs() {
        let fb = |v: &str, c| FacetBucket {
            value: v.into(),
            count: c,
            label: None,
        };
        let m = merge_buckets(
            vec![
                vec![fb("denied", 3), fb("allowed", 5)],
                vec![fb("denied", 4), fb("", 9)],
            ],
            10,
        );
        assert_eq!(m, vec![fb("denied", 7), fb("allowed", 5)]);
    }

    #[test]
    fn every_endpoint_kind_renders_a_readable_summary() {
        let cases = [
            (
                "request_received",
                r#"{"kind":{"type":"request_received","method":"POST","host":"api.openai.com","model":"gpt-4o"}}"#,
                "POST api.openai.com (model gpt-4o)",
            ),
            (
                "decision_emitted",
                r#"{"kind":{"type":"decision_emitted","decision":"deny","detail":{"tool_name":"bash","reason":"forbid rm","host":"api.anthropic.com"}}}"#,
                "tool bash denied — forbid rm",
            ),
            (
                "arg_redaction",
                r#"{"kind":{"type":"arg_redaction","tool_name":"curl","rule_id":"r1"}}"#,
                "arguments of curl redacted (rule r1)",
            ),
            (
                "shield_state",
                r#"{"kind":{"type":"shield_state","tier":"tier2","attached":true}}"#,
                "engine tier tier2 attached",
            ),
            (
                "kernel_event",
                r#"{"kind":{"type":"kernel_event","pid":7,"dest_ip":"1.2.3.4","dest_port":443,"blocked":true}}"#,
                "pid 7 connect to 1.2.3.4:443 blocked",
            ),
            (
                "audit_gap",
                r#"{"kind":{"type":"audit_gap","lost_count":5}}"#,
                "5 audit events lost on the device",
            ),
            (
                "tls_passthrough_allowed",
                r#"{"kind":{"type":"tls_passthrough_allowed","sni":"1.1.1.1"}}"#,
                "TLS to 1.1.1.1 passed through",
            ),
            (
                "tls_passthrough_denied",
                r#"{"kind":{"type":"tls_passthrough_denied","sni":"evil.example"}}"#,
                "TLS to evil.example denied",
            ),
            (
                "unintercepted_flow",
                r#"{"kind":{"type":"unintercepted_flow","sni":"x.io","exe_path":"/usr/bin/node"}}"#,
                "uninspected flow to x.io from /usr/bin/node",
            ),
            (
                "tool_call_observed",
                r#"{"kind":{"type":"tool_call_observed","tool_name":"read_file","arguments_size_bytes":12}}"#,
                "tool call read_file (12 bytes of arguments)",
            ),
            (
                "prompt_dlp_finding",
                r#"{"kind":{"type":"prompt_dlp_finding","role":"user","finding_count":2,"pii_kinds":["email","ssn"]}}"#,
                "2 sensitive finding(s) in a user prompt: email, ssn",
            ),
            (
                "process_exec",
                r#"{"kind":{"type":"process_exec","exe_path":"/bin/ls","argv":["ls","-la"]}}"#,
                "exec ls -la",
            ),
            (
                "process_exec_blocked",
                r#"{"kind":{"type":"process_exec_blocked","exe_pattern":"*/nc","killed":true}}"#,
                "blocked exec matching */nc (killed)",
            ),
            (
                "tool_result_observed",
                r#"{"kind":{"type":"tool_result_observed","result_size_bytes":99,"is_error":true}}"#,
                "tool result 99 bytes (error)",
            ),
            (
                "prompt_captured",
                r#"{"kind":{"type":"prompt_captured","messages":[{},{}],"model":"m"}}"#,
                "prompt captured: 2 message(s), model m",
            ),
            (
                "endpoint_agent_first_sight",
                r#"{"kind":{"type":"endpoint_agent_first_sight","exec_path":"/opt/claude"}}"#,
                "new agent seen: /opt/claude",
            ),
            (
                "endpoint_identity_unresolved",
                r#"{"kind":{"type":"endpoint_identity_unresolved","exec_path":"/tmp/x"}}"#,
                "unidentified agent process /tmp/x",
            ),
            ("unknown", r#"{"kind":{"type":"unknown"}}"#, "unknown"),
        ];
        assert_eq!(cases.len(), 18, "all 17 kinds + Unknown");
        for (kind, raw, want) in cases {
            let p: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(endpoint_view(kind, &p).summary, want, "{kind}");
        }
    }

    #[test]
    fn endpoint_outcomes_match_the_documented_mapping() {
        let p = |raw: &str| serde_json::from_str::<serde_json::Value>(raw).unwrap();
        assert_eq!(
            endpoint_outcome(
                "decision_emitted",
                &p(r#"{"kind":{"decision":"deny","detail":{}}}"#)
            ),
            "denied"
        );
        assert_eq!(
            endpoint_outcome(
                "decision_emitted",
                &p(r#"{"kind":{"decision":"deny","detail":{"would_block":true}}}"#)
            ),
            "would_block"
        );
        assert_eq!(endpoint_outcome("process_exec_blocked", &p("{}")), "denied");
        assert_eq!(
            endpoint_outcome("kernel_event", &p(r#"{"kind":{"blocked":true}}"#)),
            "denied"
        );
        assert_eq!(endpoint_outcome("prompt_dlp_finding", &p("{}")), "redacted");
        assert_eq!(endpoint_outcome("process_exec", &p("{}")), "observed");
        // The SQL mapping names the same buckets.
        for o in [
            "'denied'",
            "'allowed'",
            "'would_block'",
            "'redacted'",
            "'gap'",
            "'observed'",
        ] {
            assert!(endpoint_outcome_sql().contains(o), "{o}");
        }
    }
}
