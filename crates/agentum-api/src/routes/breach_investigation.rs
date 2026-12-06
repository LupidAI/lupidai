//! Breach-investigation blast-radius report.
//!
//! Gives an incident-response Admin a single-shot "what did this principal
//! touch during this window?" view, plus the regulatory-notification
//! deadlines derived from the tenant's active compliance profile.
//!
//! # Endpoint
//! `POST /api/v1/breach-investigation` (Admin role; SuperAdmin cross-tenant
//! via optional `tenant_id` body field).
//!
//! # Request body
//! ```json
//! {
//!   "compromised_principals": ["agent:<id>", "user:alice@example.com",
//!                              "api_key:<key_id>"],
//!   "time_window": { "from": "<rfc3339>", "to": "<rfc3339>" },
//!   "affected_resource_patterns": ["patient:*"],
//!   "tenant_id": "<uuid>"                                  // SuperAdmin only
//! }
//! ```
//!
//! `time_window` is optional — defaults to the last 7 days. `from`/`to` may
//! be omitted individually; missing `from` defaults to 7d before `to`, missing
//! `to` defaults to now.
//!
//! # Principal matching
//! * `agent:<id>` — direct filter on the `agent_id` column.
//! * `user:<email>` — searches both plaintext and HMAC forms across
//!   `user_email`/`user_id`/`actor` via [`AuditStore::query_for_subject`]
//!   so tenants on HMAC masking still match.
//! * `api_key:<id>` — resolves the `api_keys` row to its owner email and
//!   treats the result as a `user:` principal. Rows that no longer exist
//!   surface an empty match, not a 404, so incident responders can pass a
//!   revoked-key id without the whole report failing.
//!
//! # Response shape (see [`BreachReport`])
//! Counts are over the union of events matched by any principal.
//! `timeline` is capped at [`MAX_TIMELINE_EVENTS`] (500) with most-recent
//! first; `affected_resources` capped at [`MAX_AFFECTED_RESOURCES`] (1 000).
//!
//! # Regulatory deadlines
//! Derived from `tenant_settings.compliance_profile`:
//! * `hipaa` → 60 calendar days (HHS breach notification rule,
//!   45 CFR § 164.408). Countdown from the investigation's creation time.
//! * `gdpr`  → 72 hours (Article 33 controller-to-DPA notification).
//! * `pci_dss` → "immediate to acquirer" (no fixed clock; caller surfaces
//!   the guidance note).
//! * `fedramp` → 30 days (US-CERT high-impact). Conservative default — the
//!   1-hour initial-report window is an operational SLO, not a regulatory
//!   deadline, so it isn't emitted here to avoid over-claiming.
//! * `standard`/`soc2`/`minimal` → no regulatory deadline emitted.
//!
//! # Why no stored "investigation" row?
//! This is a read-only analytic endpoint. Its inputs can be serialised into
//! a saved query by the dashboard if needed, but storing the body on the
//! server is scope creep and would re-introduce PII (subject
//! emails in `compromised_principals`) into the primary DB. The audit trail
//! records a `breach_investigation_opened` event at request time so an
//! auditor can confirm who ran which principal search, when — but it
//! stores only hashed principal counts, never the plaintext.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use axum::{
    extract::{Extension, State},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use std::str::FromStr;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};
use agentum_audit::{hmac_mask, TenantKeyProvider};
use agentum_compliance::ComplianceProfile;
use agentum_core::{models::audit::AuditEvent, AgentumError};

/// Per-principal cap on audit rows pulled from the store. The DoD target is
/// "10 000-event window report in <30 s"; a single Admin firing with five
/// compromised principals therefore rips 50 000 rows off the audit store at
/// worst.
const PER_PRINCIPAL_LIMIT: u32 = 10_000;

/// Hard cap on the number of principals a single investigation can list.
/// Bounds the worst-case audit-store fan-out.
const MAX_PRINCIPALS: usize = 32;

/// Fallback window when `time_window` is omitted entirely.
const DEFAULT_WINDOW_DAYS: i64 = 7;

/// Cap the timeline payload so we don't stream 10 000-row JSON blobs back
/// through the BFF. 500 is enough for an analyst to eyeball the shape and
/// ask follow-up queries via the audit page.
const MAX_TIMELINE_EVENTS: usize = 500;

/// Cap the enumerated affected_resources list for the same reason.
const MAX_AFFECTED_RESOURCES: usize = 1_000;

// ─── Request / response types ───────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct TimeWindow {
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BreachRequest {
    #[serde(default)]
    pub compromised_principals: Vec<String>,
    #[serde(default)]
    pub time_window: Option<TimeWindow>,
    #[serde(default)]
    pub affected_resource_patterns: Vec<String>,
    /// Optional — SuperAdmin can target any tenant; Admin callers must
    /// omit this or pass their own tenant_id. Matches DSAR convention.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TimelineEntry {
    pub ts: String,
    pub event_type: String,
    pub agent_id: String,
    pub actor: String,
    /// Best-effort action identifier. Falls back to `event_type` if the
    /// event has no distinct tool column (e.g. request_start pre-routed).
    pub action: String,
    pub resource: String,
    pub resource_id: Option<String>,
    pub outcome: String,
    /// Sanitised IP — either the raw source_ip (if the tenant's masking
    /// policy surfaces it) or a `partial` mask like `10.0.*.*`.
    pub source_ip: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RegulatoryDeadline {
    /// Regulatory framework key — `"hipaa"`, `"gdpr"`, `"pci_dss"`,
    /// `"fedramp"`. Stable wire contract.
    pub framework: &'static str,
    /// Human-readable citation so legal counsel reviewing the report can
    /// see which statute drives the clock.
    pub citation: &'static str,
    /// Who the notification must go to (e.g. `"HHS"`, `"Supervisory Authority"`).
    pub notification_target: &'static str,
    /// Absolute deadline computed as `investigation_created_at + window`.
    /// Missing when the framework has no fixed clock (e.g. PCI-DSS
    /// "immediate to acquirer").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// Remaining wall-clock hours. Missing for no-deadline frameworks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hours_remaining: Option<i64>,
    /// Remaining calendar days. Present when the framework's natural unit
    /// is days (HIPAA 60d, FedRAMP 30d).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    /// Short note explaining any deviation from the simple deadline shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct BreachReport {
    pub tenant_id: String,
    pub investigation_created_at: String,
    pub time_window: WindowBounds,
    pub compromised_principals: Vec<String>,
    /// Count of distinct resolved user subjects whose audit rows showed up
    /// in the window. For HMAC-masked tenants this is a count of distinct
    /// hmac tokens — still a floor on subject cardinality.
    pub affected_data_subjects: usize,
    /// Up to [`MAX_AFFECTED_RESOURCES`] unique resource identifiers the
    /// principals touched. Built from `resource_id` (preferred — indexed)
    /// with a fallback to `resource` when `resource_id` is null.
    pub affected_resources: Vec<String>,
    pub actions_during_window: usize,
    pub policy_denials_during_window: usize,
    /// Deduplicated source-IP list. Empty when no event in the window
    /// carries a `detail.source_ip` or a joined session source_ip.
    pub unique_ip_sources: Vec<String>,
    pub timeline: Vec<TimelineEntry>,
    pub regulatory_deadlines: Vec<RegulatoryDeadline>,
    /// Effective compliance profile used to build `regulatory_deadlines`.
    /// Surfaces the decision so incident responders can spot a missing
    /// profile activation before filing a notification.
    pub effective_compliance_profile: String,
}

#[derive(Debug, Serialize)]
pub struct WindowBounds {
    pub from: String,
    pub to: String,
}

// ─── Handler ────────────────────────────────────────────────────────────────

/// Credential gate for the breach investigation: tenant Admin, never an
/// agent-scoped key (the report spans every agent, user and IP in the
/// tenant). A read-only key may run it: the report is a forensic read.
fn authorize_breach_investigation(op: &OperatorIdentity) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Admin)?;
    reject_scoped_key(op)?;
    Ok(())
}

/// `POST /breach-investigation` — compute a blast-radius report for one or
/// more compromised principals over a bounded time window.
pub async fn post_breach_investigation(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<BreachRequest>,
) -> Result<Json<BreachReport>, ApiError> {
    authorize_breach_investigation(&op)?;

    if body.compromised_principals.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "compromised_principals is required (at least one of agent:<id> / user:<email> / api_key:<id>)".into(),
        )));
    }
    if body.compromised_principals.len() > MAX_PRINCIPALS {
        return Err(ApiError(AgentumError::Config(format!(
            "too many compromised_principals: {} (max {MAX_PRINCIPALS})",
            body.compromised_principals.len()
        ))));
    }

    let tenant_id = resolve_target_tenant(&op, body.tenant_id.as_deref())?;
    let investigation_created_at = Utc::now();
    let (from, to) = resolve_window(body.time_window.as_ref(), investigation_created_at)?;

    // Resolve each principal — possibly expanding `api_key:<id>` to a
    // `user:<email>` by looking up the api_keys row.
    let mut principals: Vec<Principal> = Vec::new();
    let mut normalised_principal_strs: Vec<String> = Vec::new();
    for raw in &body.compromised_principals {
        let resolved = resolve_principal(&state, &tenant_id, raw).await?;
        normalised_principal_strs.push(resolved.display_string());
        principals.push(resolved);
    }

    // Pull events per principal and merge. For user subjects we reuse the
    // DSAR `query_for_subject` path so HMAC-masked rows are still matched.
    let mut events: Vec<AuditEvent> = Vec::new();
    let mut seen_event_ids: HashSet<uuid::Uuid> = HashSet::new();

    for principal in &principals {
        let rows = match principal {
            Principal::Agent { agent_id, .. } => {
                // The audit store validates agent_id format (UUID). A typo
                // or non-UUID id is a caller-side config error, not a
                // server-side failure — surface as "no matches" so the
                // rest of the investigation's principals still evaluate
                // and the caller sees an empty bucket for this one.
                let empty_dim: std::collections::HashMap<String, String> =
                    std::collections::HashMap::new();
                let res = state
                    .audit_store
                    .query(
                        Some(&tenant_id),
                        Some(agent_id),
                        None,
                        &[], // breach investigation does not filter on event_types.
                        Some(from),
                        Some(to),
                        None,
                        None,
                        None,
                        None, // breach investigation does not filter on tool.
                        &[],
                        None, // breach investigation is tenant-wide; no narrowing.
                        None,
                        // V01a — breach investigation does not narrow by dimension.
                        &empty_dim,
                        PER_PRINCIPAL_LIMIT,
                        0,
                        // Incident response must surface every
                        // action that touched the principal — including
                        // cross-tenant SuperAdmin events.
                        true,
                        // LOG-R1c — this call site does not filter on facet columns.
                        None,
                        None,
                        // SUC-UI-1a — breach investigation does not filter on pivot columns.
                        None,
                        None,
                        None,
                        None,
                    )
                    .await;
                match res {
                    Ok(r) => r,
                    Err(AgentumError::AuditQuery(ref msg))
                        if msg.contains("invalid agent_id") || msg.contains("invalid format") =>
                    {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            agent_id = %agent_id,
                            error = %msg,
                            "breach_investigation: audit store rejected agent_id as malformed — treating as empty match"
                        );
                        Vec::new()
                    }
                    Err(e) => return Err(ApiError(e)),
                }
            }
            Principal::User { email, .. } => {
                // Match both plaintext and HMAC forms so the endpoint works
                // under every masking policy.
                let keys = state
                    .tenant_audit_keys
                    .keys_for(&tenant_id)
                    .await
                    .map_err(ApiError)?;
                let hmac_form = hmac_mask(&keys.hmac_salt, email);
                let candidates = vec![email.clone(), hmac_form];
                let mut subject_rows = state
                    .audit_store
                    .query_for_subject(&tenant_id, &candidates, PER_PRINCIPAL_LIMIT)
                    .await
                    .map_err(ApiError)?;
                // `query_for_subject` is tenant-scoped but does not accept a
                // time window — filter in Rust.
                subject_rows.retain(|e| e.ts >= from && e.ts <= to);
                subject_rows
            }
            Principal::Unresolved { .. } => Vec::new(),
        };
        for ev in rows {
            if seen_event_ids.insert(ev.event_id) {
                events.push(ev);
            }
        }
    }

    // Sort most-recent first so the timeline slice is stable.
    events.sort_by_key(|e| std::cmp::Reverse(e.ts));

    // ─── Aggregations ───────────────────────────────────────────────────
    let actions_during_window = events.len();
    let policy_denials_during_window = events
        .iter()
        .filter(|e| {
            // F-14: reads stored audit rows (post-canonicalization) → the
            // deny/denied dual-spelling is now the single canonical `blocked`.
            e.outcome == "blocked"
                || e.event_type.to_string() == "policy_deny"
                || e.event_type.to_string() == "request_denied"
        })
        .count();

    let affected_resources = collect_affected_resources(
        &events,
        &body.affected_resource_patterns,
        MAX_AFFECTED_RESOURCES,
    );

    let affected_data_subjects = count_unique_subjects(&events);

    let unique_ip_sources = collect_unique_ips(&state, &tenant_id, &events).await;

    let timeline = events
        .iter()
        .take(MAX_TIMELINE_EVENTS)
        .map(|e| TimelineEntry {
            ts: e.ts.to_rfc3339(),
            event_type: e.event_type.to_string(),
            agent_id: e.agent_id.clone(),
            actor: e.actor.clone(),
            action: action_label(e),
            resource: e.resource.clone(),
            resource_id: e.resource_id.clone(),
            outcome: e.outcome.clone(),
            source_ip: extract_source_ip(e),
        })
        .collect::<Vec<_>>();

    // ─── Regulatory deadlines ───────────────────────────────────────────
    let profile = lookup_compliance_profile(&state, &tenant_id).await;
    let regulatory_deadlines = deadlines_for_profile(profile, investigation_created_at);

    // ─── Audit trail ────────────────────────────────────────────────────
    //
    // We deliberately do NOT store the compromised principals verbatim —
    // they may contain subject emails. `detail` carries cardinality counts
    // and a hash of the principal string list so an auditor can prove
    // which *set* of principals a responder searched without re-introducing
    // PII.
    let principals_hash = {
        let mut sorted = normalised_principal_strs.clone();
        sorted.sort();
        let joined = sorted.join(",");
        // Reuse the tenant HMAC salt so the hash is tenant-scoped (can't
        // correlate the same email across tenants).
        match state.tenant_audit_keys.keys_for(&tenant_id).await {
            Ok(keys) => hmac_mask(&keys.hmac_salt, &joined),
            Err(_) => String::new(),
        }
    };
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::BreachInvestigationOpened,
            ts: investigation_created_at,
            tenant_id: tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "breach_investigation_opened".to_string(),
            resource: format!("breach-investigation://{tenant_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.4,
            detail: json!({
                "principal_count": principals.len(),
                "resolved_principal_count": principals
                    .iter()
                    .filter(|p| !matches!(p, Principal::Unresolved { .. }))
                    .count(),
                "principals_hash": principals_hash,
                "window_from": from.to_rfc3339(),
                "window_to":   to.to_rfc3339(),
                "actions_during_window": actions_during_window,
                "policy_denials_during_window": policy_denials_during_window,
                "affected_data_subjects": affected_data_subjects,
                "compliance_profile": profile.as_str(),
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..AuditEvent::default()
        })
        .await;

    Ok(Json(BreachReport {
        tenant_id: tenant_id.clone(),
        investigation_created_at: investigation_created_at.to_rfc3339(),
        time_window: WindowBounds {
            from: from.to_rfc3339(),
            to: to.to_rfc3339(),
        },
        compromised_principals: normalised_principal_strs,
        affected_data_subjects,
        affected_resources,
        actions_during_window,
        policy_denials_during_window,
        unique_ip_sources,
        timeline,
        regulatory_deadlines,
        effective_compliance_profile: profile.as_str().to_string(),
    }))
}

// ─── Tenant / window resolution ─────────────────────────────────────────────

fn resolve_target_tenant(
    op: &OperatorIdentity,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    let requested = requested
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(tid) = requested {
        // RBAC-03b read widen: platform operators may target any tenant for the
        // forensic READ. (The handler still gates entry on require_role(Admin).)
        if op.can_read_all_tenants() || tid == op.tenant_id {
            return Ok(tid);
        }
        return Err(ApiError(AgentumError::PermissionDenied(
            "cross-tenant breach investigation requires a platform role".into(),
        )));
    }
    Ok(op.tenant_id.clone())
}

fn resolve_window(
    w: Option<&TimeWindow>,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let default_from = now - Duration::days(DEFAULT_WINDOW_DAYS);
    let (from, to) = match w {
        None => (default_from, now),
        Some(tw) => {
            let to = match tw.to.as_deref() {
                None => now,
                Some(s) => s.parse::<DateTime<Utc>>().map_err(|e| {
                    ApiError(AgentumError::Config(format!("invalid time_window.to: {e}")))
                })?,
            };
            let from = match tw.from.as_deref() {
                None => to - Duration::days(DEFAULT_WINDOW_DAYS),
                Some(s) => s.parse::<DateTime<Utc>>().map_err(|e| {
                    ApiError(AgentumError::Config(format!(
                        "invalid time_window.from: {e}"
                    )))
                })?,
            };
            (from, to)
        }
    };
    if from > to {
        return Err(ApiError(AgentumError::Config(
            "time_window.from must be <= time_window.to".into(),
        )));
    }
    Ok((from, to))
}

// ─── Principal resolution ───────────────────────────────────────────────────

#[derive(Debug)]
enum Principal {
    Agent {
        agent_id: String,
        raw: String,
    },
    User {
        email: String,
        raw: String,
    },
    /// Principal we accepted on the wire but could not map to any
    /// first-class subject (empty agent uuid, unknown api_key id, …).
    /// Included in the request echo so the caller sees we didn't just
    /// drop their input.
    Unresolved {
        raw: String,
    },
}

impl Principal {
    fn display_string(&self) -> String {
        match self {
            Self::Agent { raw, .. } => raw.clone(),
            Self::User { raw, .. } => raw.clone(),
            Self::Unresolved { raw } => raw.clone(),
        }
    }
}

async fn resolve_principal(
    state: &Arc<AppState>,
    tenant_id: &str,
    raw: &str,
) -> Result<Principal, ApiError> {
    let raw_trim = raw.trim();
    // Split at the FIRST ':' — emails may contain colons in local-parts
    // under RFC 5321, but for breach-investigation inputs the convention
    // is <kind>:<value> with kind being a fixed short token.
    let (kind, value) = match raw_trim.split_once(':') {
        Some((k, v)) => (k, v),
        None => {
            return Err(ApiError(AgentumError::Config(format!(
                "principal '{raw_trim}' missing 'kind:' prefix (expected agent:/user:/api_key:)"
            ))));
        }
    };
    let value = value.trim();
    if value.is_empty() {
        return Err(ApiError(AgentumError::Config(format!(
            "principal '{raw_trim}' has empty value"
        ))));
    }
    match kind {
        "agent" => Ok(Principal::Agent {
            agent_id: value.to_string(),
            raw: raw_trim.to_string(),
        }),
        "user" => Ok(Principal::User {
            email: value.to_string(),
            raw: raw_trim.to_string(),
        }),
        "api_key" => match lookup_api_key_owner(state, tenant_id, value).await? {
            Some(email) => Ok(Principal::User {
                email,
                raw: raw_trim.to_string(),
            }),
            None => Ok(Principal::Unresolved {
                raw: raw_trim.to_string(),
            }),
        },
        other => Err(ApiError(AgentumError::Config(format!(
            "unknown principal kind '{other}' (accepted: agent, user, api_key)"
        )))),
    }
}

async fn lookup_api_key_owner(
    state: &Arc<AppState>,
    tenant_id: &str,
    key_id: &str,
) -> Result<Option<String>, ApiError> {
    let row = sqlx::query("SELECT email FROM api_keys WHERE id = $1 AND tenant_id = $2")
        .bind(key_id)
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    match row {
        Some(r) => {
            let email: String = r.try_get("email").unwrap_or_default();
            if email.is_empty() {
                Ok(None)
            } else {
                Ok(Some(email))
            }
        }
        None => Ok(None),
    }
}

// ─── Aggregation helpers ────────────────────────────────────────────────────

/// Cheap wildcard check matching either an exact value or a `prefix*`
/// pattern. No full glob semantics — this is a human-typed filter in the
/// dashboard, not a DSL. Multiple `*` or interior wildcards fall back to
/// simple substring containment (better UX than a hard rejection).
fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    if pattern.contains('*') {
        let needle = pattern.replace('*', "");
        return value.contains(&needle);
    }
    pattern == value
}

fn collect_affected_resources(
    events: &[AuditEvent],
    patterns: &[String],
    cap: usize,
) -> Vec<String> {
    let mut unique: BTreeSet<String> = BTreeSet::new();
    for ev in events {
        let id = ev
            .resource_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(ev.resource.as_str());
        if id.is_empty() {
            continue;
        }
        if patterns.is_empty() || patterns.iter().any(|p| pattern_matches(p, id)) {
            unique.insert(id.to_string());
        }
    }
    unique.into_iter().take(cap).collect()
}

fn count_unique_subjects(events: &[AuditEvent]) -> usize {
    let mut subjects: HashSet<String> = HashSet::new();
    for ev in events {
        if let Some(em) = ev.user_email.as_deref().filter(|s| !s.is_empty()) {
            subjects.insert(em.to_string());
            continue;
        }
        if let Some(uid) = ev.user_id.as_deref().filter(|s| !s.is_empty()) {
            subjects.insert(uid.to_string());
        }
    }
    subjects.len()
}

fn extract_source_ip(ev: &AuditEvent) -> Option<String> {
    ev.detail
        .get("source_ip")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn action_label(ev: &AuditEvent) -> String {
    if !ev.tool.is_empty() {
        ev.tool.clone()
    } else {
        ev.event_type.to_string()
    }
}

/// Collect unique source-IPs. Primary source: `detail.source_ip` on the
/// audit rows themselves (set by gateway + session handlers). Fallback:
/// join session_ids back onto the `sessions` table for rows that lack
/// `detail.source_ip` (tool_call, policy_allow from some code paths, …).
async fn collect_unique_ips(
    state: &Arc<AppState>,
    tenant_id: &str,
    events: &[AuditEvent],
) -> Vec<String> {
    let mut ips: BTreeSet<String> = BTreeSet::new();
    let mut session_ids_to_probe: BTreeSet<String> = BTreeSet::new();
    for ev in events {
        if let Some(ip) = extract_source_ip(ev) {
            ips.insert(ip);
        } else if !ev.session_id.is_empty() {
            session_ids_to_probe.insert(ev.session_id.clone());
        }
    }
    if session_ids_to_probe.is_empty() {
        return ips.into_iter().collect();
    }
    let session_ids: Vec<String> = session_ids_to_probe.into_iter().collect();
    let placeholders: Vec<String> = (0..session_ids.len())
        .map(|i| format!("${}", i + 2))
        .collect();
    let sql = format!(
        "SELECT COALESCE(source_ip,'') AS source_ip \
         FROM sessions \
         WHERE tenant_id = $1 AND session_id IN ({})",
        placeholders.join(",")
    );
    let mut q = sqlx::query(&sql).bind(tenant_id);
    for sid in &session_ids {
        q = q.bind(sid);
    }
    match q.fetch_all(&state.pool).await {
        Ok(rows) => {
            for r in rows {
                if let Ok(ip) = r.try_get::<String, _>("source_ip") {
                    if !ip.is_empty() {
                        ips.insert(ip);
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                error = %err,
                "breach_investigation: session source_ip probe failed — report may under-report unique_ip_sources"
            );
        }
    }
    ips.into_iter().collect()
}

// ─── Compliance-profile lookup + regulatory deadlines ───────────────────────

async fn lookup_compliance_profile(state: &Arc<AppState>, tenant_id: &str) -> ComplianceProfile {
    let row = sqlx::query("SELECT compliance_profile FROM tenant_settings WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await;
    match row {
        Ok(Some(r)) => r
            .try_get::<Option<String>, _>("compliance_profile")
            .unwrap_or(None)
            .and_then(|s| ComplianceProfile::from_str(s.trim()).ok())
            .unwrap_or(ComplianceProfile::Standard),
        _ => ComplianceProfile::Standard,
    }
}

fn deadlines_for_profile(
    profile: ComplianceProfile,
    created_at: DateTime<Utc>,
) -> Vec<RegulatoryDeadline> {
    match profile {
        ComplianceProfile::Hipaa => vec![hipaa_deadline(created_at)],
        ComplianceProfile::Gdpr => vec![gdpr_deadline(created_at)],
        ComplianceProfile::PciDss => vec![pci_dss_deadline()],
        ComplianceProfile::Fedramp => vec![fedramp_deadline(created_at)],
        ComplianceProfile::Standard | ComplianceProfile::Minimal => Vec::new(),
    }
}

fn hipaa_deadline(created_at: DateTime<Utc>) -> RegulatoryDeadline {
    let deadline = created_at + Duration::days(60);
    let remaining = deadline - Utc::now();
    RegulatoryDeadline {
        framework: "hipaa",
        citation: "HHS Breach Notification Rule (45 CFR § 164.408)",
        notification_target: "HHS Office for Civil Rights + affected individuals",
        deadline: Some(deadline.to_rfc3339()),
        hours_remaining: Some(remaining.num_hours()),
        days_remaining: Some(remaining.num_days()),
        notes: Some(
            "Individual notifications must be sent no later than 60 days after discovery; \
             breaches affecting 500+ residents of a state also require media notice.",
        ),
    }
}

fn gdpr_deadline(created_at: DateTime<Utc>) -> RegulatoryDeadline {
    let deadline = created_at + Duration::hours(72);
    let remaining = deadline - Utc::now();
    RegulatoryDeadline {
        framework: "gdpr",
        citation: "GDPR Article 33 (controller notification to supervisory authority)",
        notification_target: "Lead Supervisory Authority",
        deadline: Some(deadline.to_rfc3339()),
        hours_remaining: Some(remaining.num_hours()),
        days_remaining: None,
        notes: Some(
            "72-hour clock runs from the controller becoming aware of the breach; \
             high-risk breaches also trigger Article 34 individual notification.",
        ),
    }
}

fn pci_dss_deadline() -> RegulatoryDeadline {
    RegulatoryDeadline {
        framework: "pci_dss",
        citation: "PCI-DSS v4.0 Requirement 12.10.5 + card-brand breach procedures",
        notification_target: "Acquiring bank + card brands (Visa / Mastercard / Amex / Discover)",
        deadline: None,
        hours_remaining: None,
        days_remaining: None,
        notes: Some(
            "PCI requires immediate notification to the acquirer on confirmed CHD exposure; \
             there is no fixed statutory clock, but most card-brand rules require engagement \
             with a PFI within 24 hours.",
        ),
    }
}

fn fedramp_deadline(created_at: DateTime<Utc>) -> RegulatoryDeadline {
    let deadline = created_at + Duration::days(30);
    let remaining = deadline - Utc::now();
    RegulatoryDeadline {
        framework: "fedramp",
        citation: "NIST SP 800-61 Rev 2 + FedRAMP Incident Communications Procedure",
        notification_target: "CISA (US-CERT) + agency ISSO + FedRAMP PMO",
        deadline: Some(deadline.to_rfc3339()),
        hours_remaining: Some(remaining.num_hours()),
        days_remaining: Some(remaining.num_days()),
        notes: Some(
            "High-impact incidents have a 1-hour US-CERT initial-report SLO; \
             the 30-day deadline surfaced here is the conservative \
             regulatory-close-out target, not the initial notification.",
        ),
    }
}

// ─── Router ─────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/breach-investigation", post(post_breach_investigation))
}

// ─── Unit tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::audit::AuditEventType;

    // reason: test-only fixture builder mirroring AuditEvent's many fields.
    #[allow(clippy::too_many_arguments)]
    fn sample_event(
        agent_id: &str,
        event_type: AuditEventType,
        outcome: &str,
        resource_id: Option<&str>,
        resource: &str,
        user_email: Option<&str>,
        source_ip: Option<&str>,
        ts: DateTime<Utc>,
    ) -> AuditEvent {
        AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type,
            ts,
            tenant_id: "00000000-0000-0000-0000-000000000001".to_string(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: "admin:alice@test.local".to_string(),
            tool: "http.get".to_string(),
            resource: resource.to_string(),
            outcome: outcome.to_string(),
            rule_id: None,
            risk_score: 0.0,
            detail: source_ip
                .map(|ip| json!({ "source_ip": ip }))
                .unwrap_or_else(|| json!({})),
            user_id: None,
            user_email: user_email.map(|s| s.to_string()),
            user_trust: None,
            resource_id: resource_id.map(|s| s.to_string()),
            ..AuditEvent::default()
        }
    }

    #[test]
    fn window_defaults_to_last_7_days() {
        let now = Utc::now();
        let Ok((from, to)) = resolve_window(None, now) else {
            panic!("expected Ok")
        };
        assert_eq!(to, now);
        assert!((from - (now - Duration::days(7))).num_seconds().abs() < 2);
    }

    #[test]
    fn window_rejects_inverted_range() {
        let now = Utc::now();
        let res = resolve_window(
            Some(&TimeWindow {
                from: Some(now.to_rfc3339()),
                to: Some((now - Duration::hours(1)).to_rfc3339()),
            }),
            now,
        );
        let Err(err) = res else {
            panic!("expected err")
        };
        assert!(err.0.to_string().contains("time_window.from"));
    }

    #[test]
    fn window_accepts_from_only_defaults_to_now() {
        let now = Utc::now();
        let from = now - Duration::hours(3);
        let Ok((f, t)) = resolve_window(
            Some(&TimeWindow {
                from: Some(from.to_rfc3339()),
                to: None,
            }),
            now,
        ) else {
            panic!("expected Ok")
        };
        assert_eq!(f, from);
        assert_eq!(t, now);
    }

    #[test]
    fn window_rejects_invalid_rfc3339() {
        let now = Utc::now();
        let res = resolve_window(
            Some(&TimeWindow {
                from: Some("yesterday".to_string()),
                to: None,
            }),
            now,
        );
        let Err(err) = res else {
            panic!("expected err")
        };
        assert!(err.0.to_string().contains("time_window.from"));
    }

    #[test]
    fn pattern_matches_handles_star_prefix_and_exact() {
        assert!(pattern_matches("*", "anything"));
        assert!(pattern_matches("", "anything"));
        assert!(pattern_matches("patient:*", "patient:P-001"));
        assert!(!pattern_matches("patient:*", "order:O-1"));
        assert!(pattern_matches("patient:P-001", "patient:P-001"));
        assert!(!pattern_matches("patient:P-001", "patient:P-002"));
    }

    #[test]
    fn pattern_matches_interior_star_is_substring() {
        // Fallback shape: pattern "pat*ient" reduces to substring check
        // on the non-star characters. Loose enough for human filters.
        assert!(pattern_matches("pat*ient", "patient"));
        assert!(pattern_matches("pat*ient", "xpatientz"));
    }

    #[test]
    fn collect_affected_resources_dedupes_and_caps() {
        let now = Utc::now();
        let events = vec![
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                Some("patient:P-1"),
                "/x",
                None,
                None,
                now,
            ),
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                Some("patient:P-1"),
                "/x",
                None,
                None,
                now,
            ),
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                Some("patient:P-2"),
                "/x",
                None,
                None,
                now,
            ),
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                None,
                "order:O-1",
                None,
                None,
                now,
            ),
        ];
        // No pattern filter → all 3 unique.
        let all = collect_affected_resources(&events, &[], 10);
        assert_eq!(all.len(), 3);
        // Pattern filter → only patient:* matches.
        let filtered = collect_affected_resources(&events, &["patient:*".to_string()], 10);
        assert_eq!(filtered, vec!["patient:P-1", "patient:P-2"]);
        // Cap honoured.
        let capped = collect_affected_resources(&events, &[], 2);
        assert_eq!(capped.len(), 2);
    }

    #[test]
    fn count_unique_subjects_prefers_email_then_user_id() {
        let now = Utc::now();
        let events = vec![
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                None,
                "/x",
                Some("alice@t"),
                None,
                now,
            ),
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                None,
                "/x",
                Some("alice@t"),
                None,
                now,
            ),
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                None,
                "/x",
                Some("bob@t"),
                None,
                now,
            ),
            sample_event(
                "a",
                AuditEventType::PolicyAllow,
                "allow",
                None,
                "/x",
                None,
                None,
                now,
            ),
        ];
        assert_eq!(count_unique_subjects(&events), 2);
    }

    #[test]
    fn extract_source_ip_reads_detail_field() {
        let now = Utc::now();
        let with_ip = sample_event(
            "a",
            AuditEventType::PolicyAllow,
            "allow",
            None,
            "/x",
            None,
            Some("10.0.1.5"),
            now,
        );
        let without = sample_event(
            "a",
            AuditEventType::PolicyAllow,
            "allow",
            None,
            "/x",
            None,
            None,
            now,
        );
        assert_eq!(extract_source_ip(&with_ip).as_deref(), Some("10.0.1.5"));
        assert_eq!(extract_source_ip(&without), None);
    }

    #[test]
    fn action_label_falls_back_to_event_type_when_tool_empty() {
        let now = Utc::now();
        let mut ev = sample_event(
            "a",
            AuditEventType::PolicyDeny,
            "deny",
            None,
            "/x",
            None,
            None,
            now,
        );
        ev.tool = String::new();
        assert_eq!(action_label(&ev), "policy_deny");
        ev.tool = "custom.tool".to_string();
        assert_eq!(action_label(&ev), "custom.tool");
    }

    #[test]
    fn hipaa_deadline_is_60_days() {
        let created = Utc::now();
        let d = hipaa_deadline(created);
        assert_eq!(d.framework, "hipaa");
        assert!(d.days_remaining.unwrap() >= 59 && d.days_remaining.unwrap() <= 60);
        assert!(d.deadline.is_some());
    }

    #[test]
    fn gdpr_deadline_is_72_hours_no_days() {
        let created = Utc::now();
        let d = gdpr_deadline(created);
        assert_eq!(d.framework, "gdpr");
        assert!(d.hours_remaining.unwrap() >= 71 && d.hours_remaining.unwrap() <= 72);
        assert!(d.days_remaining.is_none());
    }

    #[test]
    fn pci_dss_deadline_has_no_clock() {
        let d = pci_dss_deadline();
        assert!(d.deadline.is_none());
        assert!(d.hours_remaining.is_none());
        assert!(d.notes.is_some());
    }

    #[test]
    fn fedramp_deadline_is_30_days() {
        let created = Utc::now();
        let d = fedramp_deadline(created);
        assert_eq!(d.framework, "fedramp");
        assert!(d.days_remaining.unwrap() >= 29 && d.days_remaining.unwrap() <= 30);
    }

    #[test]
    fn deadlines_for_standard_and_minimal_are_empty() {
        let created = Utc::now();
        assert!(deadlines_for_profile(ComplianceProfile::Standard, created).is_empty());
        assert!(deadlines_for_profile(ComplianceProfile::Minimal, created).is_empty());
    }

    #[test]
    fn deadlines_for_hipaa_emits_single_deadline() {
        let created = Utc::now();
        let list = deadlines_for_profile(ComplianceProfile::Hipaa, created);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].framework, "hipaa");
    }

    fn admin(agent_scope: Option<&str>, scope_features: Option<Vec<String>>) -> OperatorIdentity {
        OperatorIdentity {
            email: "admin@example.test".into(),
            role: OperatorRole::Admin,
            platform_role: crate::middleware::PlatformRole::None,
            tenant_id: "tenant-a".into(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features,
        }
    }

    #[test]
    fn breach_investigation_rejects_agent_scoped_key() {
        let err = authorize_breach_investigation(&admin(Some("agent-1"), None)).unwrap_err();
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "got {:?}",
            err.0
        );
    }

    #[test]
    fn breach_investigation_allows_tenant_admin_and_read_only_key() {
        assert!(authorize_breach_investigation(&admin(None, None)).is_ok());
        assert!(
            authorize_breach_investigation(&admin(None, Some(vec!["read_only".into()]))).is_ok()
        );
    }
}
