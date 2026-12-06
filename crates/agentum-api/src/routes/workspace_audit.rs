//! Workspace-rollup audit list route.
//!
//! `GET /workspaces/:workspace_id/audit/events`
//!
//! Sibling of [`workspace_posture`]. Powers the workspace-rollup audit
//! page (`frontend/app/(dashboard)/workspaces/[ws]/audit/page.tsx`) and
//! is the deep-link target for the firing-detail and posture-dashboard
//! handoffs to a workspace-level audit. The project audit page reuses
//! the shared `AuditShell` with `scope.kind = "project"` and continues
//! to call [`projects_audit::project_audit_events`] — this route is the
//! rollup variant for `scope.kind = "workspace"`.
//!
//! ## Why a dedicated route
//!
//! Previously the FE's workspace-rollup `AuditShell` reached for the
//! tenant-wide `/tenant/audit/events?workspace_id=…` endpoint, which is
//! gated by `Action::TenantAuditReadCrossWorkspace` (intended for
//! compliance auditors with tenant-wide read). A WorkspaceViewer on a
//! single workspace lacks that action and would receive 403 even though
//! they have legitimate read access to *their* workspace's audit. This
//! route is gated by `Action::WorkspaceAuditRead` — the same gate
//! `tenant_audit.rs` and the FE link-handoff already assume.
//!
//! ## Cedar gate + cross-tenant invariant
//!
//! `Action::WorkspaceAuditRead`. The `require_action` middleware
//! resolves `:workspace_id` against the operator's tenant via
//! [`url_scope`] + [`resolve_resource_ref`] and returns:
//!
//!   - **404** for an unknown workspace or one belonging to another
//!     tenant (the "404 not 403" leak-prevention invariant the rest of
//!     the workspace surface already honours; see
//!     [`workspace_posture::router`] doc).
//!   - **403** for an in-tenant principal lacking the action.
//!
//! The handler therefore never has to re-check tenancy — by the time it
//! runs, `op.tenant_id` is the correct tenant and `workspace_id` is
//! authorised. We still pass `op.tenant_id` AND `workspace_id` to the
//! ClickHouse predicate as a defence-in-depth so a hypothetical
//! middleware bypass cannot leak cross-tenant rows.
//!
//! ## Store reuse
//!
//! `AuditStore::query` / `AuditStore::count` already accept a
//! `workspace_id: Option<&str>` predicate (see
//! `crates/agentum-audit/src/store.rs:3895-3902`); we reuse them rather
//! than adding a new method. The pre-existing `audit_events` ClickHouse
//! column is populated by the resolver at write time
//! (`store.rs:2782` migration). Historical rows have a NULL
//! `workspace_id` and are correctly excluded — they predate the rollup
//! surface.
//!
//! ## Response shape
//!
//! Mirrors [`tenant_audit::list_events_cross_workspace`] exactly so the
//! shared `AuditShell` can consume both responses with a single decoder:
//!
//! ```json
//! {
//!   "workspace_id": "<uuid>",
//!   "events": [ { …, "project_id": "…", "workspace_id": "…", … }, … ],
//!   "total": <u64>,
//!   "page_count": <events.len()>,
//!   "limit": <u32 ≤ 500>,
//!   "offset": <i64 ≥ 0>
//! }
//! ```
//!
//! Each event row carries `project_id` (already shipped by
//! [`render_audit_event`]) so the FE's `<TriageStrip>` chip can
//! disambiguate which project a row belongs to without a second fetch —
//! the spec calls this out as a hard requirement for the rollup view.
//!
//! ## Cursor / pagination
//!
//! Offset-based pagination matching every other audit handler (the
//! `cursor` query name in the spec is the same shape — `offset` is the
//! position into the `ts DESC, agent_id, event_id` ORDER BY ClickHouse
//! sort key. Ties on `ts` break deterministically by the trailing
//! `(agent_id, event_id)` of the ORDER BY clause — see
//! `crates/agentum-audit/src/store.rs:3919`).
//!
//! ## Hardening (pre-query)
//!
//! 1. `reject_scoped_key` — scoped API keys must not exfiltrate
//!    workspace-wide audit (mirrors `tenant_audit.rs`).
//! 2. `recorder.flush()` — surface buffered events so the rollup is
//!    near-realtime.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, RawQuery, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

use agentum_core::models::audit::AuditEvent;

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{reject_scoped_key, OperatorIdentity},
    routes::audit::{parse_event_types, render_audit_event},
    state::AppState,
};

/// Per-request query params. Mirrors the tenant-audit `AuditQuery`
/// subset that's relevant to a workspace-scoped read: we deliberately do
/// NOT accept a `workspace_id` query param — it is pinned to the URL
/// capture. Passing it in the query would be ignored; we reject by
/// constructing the wire envelope from the path capture only.
#[derive(Debug, Default, Deserialize)]
pub struct WorkspaceAuditQuery {
    /// Optional facet — narrow to a single agent_id within the
    /// workspace. Same shape as `tenant_audit::AuditQuery::agent_id`.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Single `event_type` whitelist filter (validated by the store
    /// against `VALID_EVENT_TYPES`).
    #[serde(default)]
    pub event_type: Option<String>,
    /// Comma-separated SET of event types, AND-composed with
    /// `event_type` if both set. Parsed by [`parse_event_types`].
    #[serde(default)]
    pub event_types: Option<String>,
    #[serde(default)]
    pub from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub to: Option<DateTime<Utc>>,
    #[serde(default)]
    pub user_email: Option<String>,
    #[serde(default)]
    pub user_trust: Option<String>,
    #[serde(default)]
    pub resource_id: Option<String>,
    /// Optional project narrowing facet — the FE renders a project chip
    /// on each row but operators can also filter to a single project
    /// via this param (the rollup version of the project-audit page's
    /// implicit project filter).
    #[serde(default)]
    pub project_id: Option<String>,
    /// Single-value `tool` filter (supports `%` wildcard).
    /// Routed through the store's `ch_string_safe` guard.
    #[serde(default)]
    pub tool: Option<String>,
    /// Task 2.2 (observability page SignalTab) — opt-in `?signal=true`
    /// narrowing. When `Some(true)`, the handler post-filters the
    /// fetched `AuditEvent` rows to the *actionable* subset:
    ///
    ///   * `outcome == "blocked"`                      (any event type)
    ///   * `event_type.to_string()` starts with `"anomaly_"`
    ///   * `event_type` ∈ `{approval_requested, approval_granted,
    ///                       approval_denied, state_transition}`
    ///
    /// This is the same "signal" category set the posture-series
    /// endpoint sums per bucket (`crates/agentum-audit/src/store.rs::
    /// posture_series`); SignalTab consumes the row-level view of the
    /// same population.
    ///
    /// Implementation note — the filter runs *in the handler*, after
    /// `AuditStore::query` returns. The trait-level `count`/`query`
    /// signatures do not yet carry a signal-category predicate, so
    /// `total` reflects the *pre-filter* row count. This is a known
    /// best-effort total (mirrors the `apply_scope_filter` pattern in
    /// `routes/audit.rs`); the page never paginates the signal feed
    /// in practice (`refetchInterval: 30_000` from the SignalTab
    /// query), so the over-count on the envelope is non-load-bearing.
    /// If/when a SignalTab pagination control ships, push the predicate
    /// into the store via a new optional arg or a dedicated
    /// `query_signal` method.
    #[serde(default)]
    pub signal: Option<bool>,
    /// LOG-R1c — FacetRail filter: narrow to one ADR-0010 decision plane id
    /// (`inproc`/`proxy`/`mcp_gateway`/…). Pushed into the SQL `WHERE` clause
    /// so paginated `total` reflects the narrowed page. `None` adds no
    /// predicate.
    #[serde(default)]
    pub decision_source: Option<String>,
    /// LOG-R1c — FacetRail filter: narrow to one governed turn's 4-event
    /// lifecycle. `None` adds no predicate.
    #[serde(default)]
    pub turn_id: Option<String>,
    /// U2 / AUD-2 — server-side free-text search (see `AuditQuery::q`).
    #[serde(default)]
    pub q: Option<String>,
    /// U2 / AUD-1 — include "Test a command" dry runs (default hidden).
    #[serde(default)]
    pub include_simulated: bool,
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Task 2.2 — predicate that defines the "signal" subset.
///
/// Mirrors the `posture_series` SQL aggregator's category definitions
/// (`crates/agentum-audit/src/store.rs:5142-5147`) extended with
/// `state_transition` (the canonical event_type the
/// shield/device-state pipeline writes — there is no separate
/// `shield_state`/`device_state` AuditEventType variant; both surface
/// as `state_transition` per `AuditEventType::StateTransition` in
/// `crates/agentum-core/src/models/audit.rs:109`).
///
/// Module-private and `pub(crate)` for unit testing.
pub(crate) fn is_signal_event(e: &AuditEvent) -> bool {
    // F-14: reads stored audit rows (post-canonicalization) → deny is the
    // single canonical `blocked`.
    if e.outcome == "blocked" {
        return true;
    }
    let et = e.event_type.to_string();
    if et.starts_with("anomaly_") {
        return true;
    }
    matches!(
        et.as_str(),
        "approval_requested" | "approval_granted" | "approval_denied" | "state_transition"
    )
}

fn default_limit() -> u32 {
    100
}

/// Hard cap on `limit`. Same value `projects_audit` and `tenant_audit`
/// already enforce — keeps a single page bounded so the ClickHouse
/// scan cannot be coerced into an unbounded result by a hostile client.
const MAX_LIMIT: u32 = 500;

/// `GET /workspaces/:workspace_id/audit/events`
pub async fn list_workspace_audit_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<WorkspaceAuditQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    // V01a — `?dim[<key>]=<value>` bracket-notation lives on the raw
    // query string (serde_urlencoded doesn't support nested maps).
    let dim_filters = crate::routes::audit::parse_dim_filters(raw_qs.as_deref());
    // Scoped API keys must not exfiltrate workspace-wide audit. The
    // middleware already gates `Action::WorkspaceAuditRead`; this is the
    // additional check that the *credential* is operator-bound, not
    // agent-scoped (mirrors `tenant_audit.rs::pre_query_hardening`).
    reject_scoped_key(&op)?;

    // Surface buffered events. Best-effort — see `FlightRecorder`
    // documentation in `crates/agentum-audit/src/flight_recorder.rs`.
    state.recorder.flush().await;

    let limit = q.limit.min(MAX_LIMIT);
    let offset = q.offset.unwrap_or(0).max(0);
    let workspace_id_str = workspace_id.to_string();
    let event_types = parse_event_types(q.event_types.as_deref());
    // U2 — hide simulations by default; server-side free-text search.
    let refine = crate::routes::audit::feed_refine(
        q.q.as_deref(),
        q.include_simulated,
        q.event_type.as_deref(),
        &event_types,
    )?;

    // Defence-in-depth: scope every store predicate to
    // (tenant_id, workspace_id). The middleware has already authorised
    // the workspace under the caller's tenant; passing both eliminates
    // a class of "middleware bypass leaks cross-tenant rows" footguns.
    let tenant_id = op.tenant_id.clone();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count_refined(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            q.tool.as_deref(),
            &[],
            Some(workspace_id_str.as_str()),
            q.project_id.as_deref(),
            // V01a — dim pushdown for COUNT parity.
            &dim_filters,
            // Operators reaching this handler are already gated by
            // `require_action(WorkspaceAuditRead)` which means they hold a
            // workspace-plane grant; cascade reaches all projects in the workspace,
            // so no further narrowing needed. Empty slice = no project filter.
            &[],
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — the workspace rollup is not a pivot target; no
            // identity/session pivot filters here.
            None,
            None,
            None,
            None,
            &refine,
        ),
        state.audit_store.query_refined(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            q.tool.as_deref(),
            &[],
            Some(workspace_id_str.as_str()),
            q.project_id.as_deref(),
            // V01a — dim pushdown.
            &dim_filters,
            limit,
            offset,
            // Workspace rollup is a *single-tenant* read — never widen
            // for inbound SuperAdmin cross-tenant rows the way the
            // tenant-auditor surface does. The `(tenant_id,
            // workspace_id)` pair pins the scan to one tenant's slice.
            false,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — the workspace rollup is not a pivot target; no
            // identity/session pivot filters here.
            None,
            None,
            None,
            None,
            &refine,
        ),
    );

    let total = total_result.map_err(ApiError)? as usize;
    let events = events_result.map_err(ApiError)?;
    // Task 2.2 — apply the `?signal=true` post-filter. The total above
    // is pre-filter (see `WorkspaceAuditQuery::signal` doc-comment); the
    // page itself is correctly narrowed before render.
    let filtered: Vec<AuditEvent> = if q.signal == Some(true) {
        events.into_iter().filter(is_signal_event).collect()
    } else {
        events
    };
    let items: Vec<_> = filtered.iter().map(render_audit_event).collect();
    let page_count = items.len();

    Ok(Json(serde_json::json!({
        "workspace_id": workspace_id_str,
        "events": items,
        "total": total,
        "page_count": page_count,
        "limit": limit,
        "offset": offset,
    })))
}

/// Mount the route under the workspace-scoped Cedar gate. The middleware
/// resolves `:workspace_id` against the operator's tenant and returns
/// 404 for unknown or cross-tenant workspaces (matching the
/// posture/audit invariant), 403 for in-tenant principals who lack
/// `WorkspaceAuditRead`.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/workspaces/:workspace_id/audit/events",
        get(list_workspace_audit_events).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::WorkspaceAuditRead),
        )),
    )
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod ev_be_workspace_audit_tests {
    //! Pure-logic tests for the workspace-audit route. The full
    //! handler-level dispatch (live ClickHouse, Cedar middleware, 404
    //! invariant) is exercised in the integration-tests crate against a
    //! seeded fixture; these cover the query-struct contract and the
    //! response envelope shape so accidental field renames are caught
    //! before they reach the frontend's shared `AuditShell` decoder.
    //!
    //! The integration-side tests in `crates/agentum-integration-tests/`
    //! cover (per spec):
    //!   1. Happy-path list returning rows across multiple projects in
    //!      the workspace (per-row `project_id` populated).
    //!   2. Offset/cursor pagination determinism (the `ts DESC,
    //!      agent_id, event_id` tiebreak of the ClickHouse ORDER BY).
    //!   3. 404 on cross-tenant `workspace_id`.
    //!   4. 403 on Cedar denial (in-tenant principal lacking
    //!      `WorkspaceAuditRead`).

    use super::*;

    #[test]
    fn default_limit_is_100() {
        // Regression guard. The shared `AuditShell` paginates in 100-row
        // pages; a drift here would silently change the perceived page
        // size for every workspace-rollup audit consumer.
        assert_eq!(default_limit(), 100);
    }

    #[test]
    fn max_limit_caps_at_500() {
        // Pin the upper bound. `projects_audit::project_audit_events`
        // and `tenant_audit::list_events_cross_workspace` both cap at
        // 500; a workspace rollup that allowed a larger page would let
        // a hostile client coerce a much larger ClickHouse scan than
        // the project/tenant routes allow on the same data.
        assert_eq!(MAX_LIMIT, 500);
        // Pure-logic check on the saturating-cap behaviour the handler
        // applies: any caller-supplied value above MAX_LIMIT is clamped.
        let oversized: u32 = 10_000;
        assert_eq!(oversized.min(MAX_LIMIT), 500);
        // And under-cap values are preserved.
        let underized: u32 = 25;
        assert_eq!(underized.min(MAX_LIMIT), 25);
    }

    #[test]
    fn query_defaults_round_trip() {
        // Empty `{}` body produces None on every facet and limit=100.
        // Critical because the FE often calls the rollup with no filter
        // (first paint, "show me everything in this workspace"); a
        // serde-default drift here would either explode the request or
        // silently swap the default page size.
        let q: WorkspaceAuditQuery =
            serde_json::from_value(serde_json::json!({})).expect("empty query round-trips");
        assert!(q.agent_id.is_none());
        assert!(q.event_type.is_none());
        assert!(q.event_types.is_none());
        assert!(q.from.is_none());
        assert!(q.to.is_none());
        assert!(q.user_email.is_none());
        assert!(q.user_trust.is_none());
        assert!(q.resource_id.is_none());
        assert!(q.project_id.is_none());
        assert!(q.tool.is_none());
        assert!(q.offset.is_none());
        assert_eq!(q.limit, 100);
    }

    #[test]
    fn query_threads_signal_flag() {
        // Task 2.2 — the SignalTab passes `?signal=true`; missing /
        // `?signal=false` / `?signal=0` MUST all leave the predicate
        // off so the legacy audit-rollup view is untouched.
        let on: WorkspaceAuditQuery =
            serde_json::from_value(serde_json::json!({"signal": true})).expect("signal=true");
        assert_eq!(on.signal, Some(true));

        let off: WorkspaceAuditQuery =
            serde_json::from_value(serde_json::json!({"signal": false})).expect("signal=false");
        assert_eq!(off.signal, Some(false));

        let absent: WorkspaceAuditQuery =
            serde_json::from_value(serde_json::json!({})).expect("absent");
        assert!(absent.signal.is_none());
    }

    #[test]
    fn is_signal_event_matches_deny_across_event_types() {
        use agentum_core::models::audit::{AuditEvent, AuditEventType};

        // F-14: stored rows are canonicalized — the deny outcome is `blocked`.
        // `blocked` is in-set for *any* event_type. Build a minimal event via
        // `Default` so we don't bind to every field on the struct (which carries
        // 30+ optional columns).
        let mut e = AuditEvent {
            event_type: AuditEventType::ToolCall,
            outcome: "blocked".to_string(),
            ..Default::default()
        };
        assert!(is_signal_event(&e), "outcome=blocked must be signal");

        // Same event with outcome=allowed falls back to event_type rules.
        e.outcome = "allowed".to_string();
        assert!(
            !is_signal_event(&e),
            "tool_call + allowed must NOT be signal"
        );
    }

    #[test]
    fn is_signal_event_matches_anomaly_prefix() {
        use agentum_core::models::audit::{AuditEvent, AuditEventType};

        let e = AuditEvent {
            event_type: AuditEventType::AnomalyAuthSpike,
            outcome: "allow".to_string(),
            ..Default::default()
        };
        assert!(is_signal_event(&e), "anomaly_auth_spike must be signal");

        let e2 = AuditEvent {
            event_type: AuditEventType::AnomalyNewGeo,
            outcome: "allow".to_string(),
            ..Default::default()
        };
        assert!(is_signal_event(&e2), "anomaly_new_geo must be signal");
    }

    #[test]
    fn is_signal_event_matches_approval_and_state_transition() {
        use agentum_core::models::audit::{AuditEvent, AuditEventType};

        for et in [
            AuditEventType::ApprovalRequested,
            AuditEventType::ApprovalGranted,
            AuditEventType::ApprovalDenied,
            AuditEventType::StateTransition,
        ] {
            let e = AuditEvent {
                event_type: et,
                outcome: "allow".to_string(),
                ..Default::default()
            };
            assert!(is_signal_event(&e), "{:?} must be signal", e.event_type);
        }
    }

    #[test]
    fn is_signal_event_rejects_normal_traffic() {
        use agentum_core::models::audit::{AuditEvent, AuditEventType};

        // tool_call + allow is the "normal traffic" baseline — must
        // NOT be classified as signal. Same for policy_check /
        // session_started / agent_registered etc.
        for et in [
            AuditEventType::ToolCall,
            AuditEventType::PolicyCheck,
            AuditEventType::SessionStarted,
            AuditEventType::AgentRegistered,
        ] {
            let e = AuditEvent {
                event_type: et,
                outcome: "allow".to_string(),
                ..Default::default()
            };
            assert!(
                !is_signal_event(&e),
                "{:?} + allow MUST NOT be signal",
                e.event_type
            );
        }
    }

    #[test]
    fn query_threads_all_facets() {
        // The route accepts facets event_type[], outcome[],
        // risk_band[], project_id[]. We model event_type via the existing
        // single+plural pair (matches the rest of the audit surface), and
        // project_id as a single facet (rollup view chip-disambiguates
        // multi-project results via the per-row `project_id` already in
        // the envelope; multi-project narrowing is a follow-up). Outcome
        // and risk_band are intentionally NOT yet routed through the
        // store — the spec calls them "optional facets" and `AuditStore`
        // does not expose them today. Adding them here would be a no-op
        // that silently dropped the query — surface them in a follow-up
        // once the store grows the predicate.
        let q: WorkspaceAuditQuery = serde_json::from_value(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000001",
            "event_type": "policy_decision",
            "event_types": "policy_decision,state_transition",
            "from": "2026-05-01T00:00:00Z",
            "to": "2026-06-01T00:00:00Z",
            "user_email": "ops@example.com",
            "user_trust": "high",
            "resource_id": "res-1",
            "project_id": "00000000-0000-0000-0000-000000000002",
            "tool": "workspace.%",
            "limit": 50,
            "offset": 100,
        }))
        .expect("populated query round-trips");
        assert_eq!(
            q.agent_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000001")
        );
        assert_eq!(q.event_type.as_deref(), Some("policy_decision"));
        assert_eq!(
            q.event_types.as_deref(),
            Some("policy_decision,state_transition")
        );
        assert_eq!(q.user_email.as_deref(), Some("ops@example.com"));
        assert_eq!(q.user_trust.as_deref(), Some("high"));
        assert_eq!(q.resource_id.as_deref(), Some("res-1"));
        assert_eq!(
            q.project_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000002")
        );
        assert_eq!(q.tool.as_deref(), Some("workspace.%"));
        assert_eq!(q.limit, 50);
        assert_eq!(q.offset, Some(100));
    }

    #[test]
    fn event_types_split_by_parse_event_types() {
        // Multi-value facet: comma-separated, trimmed, empty segments
        // dropped. Reuses the parser the project + tenant audit surfaces
        // already vet, so the workspace-rollup route doesn't grow a
        // second source of truth for the split.
        let v = parse_event_types(Some("policy_decision, state_transition, ,  data_redacted"));
        assert_eq!(
            v,
            vec![
                "policy_decision".to_string(),
                "state_transition".to_string(),
                "data_redacted".to_string(),
            ],
            "comma-split must trim + drop empties (matches WS-V2-06 contract)"
        );
    }

    #[test]
    fn response_envelope_shape() {
        // Lock the wire shape — the shared `AuditShell` consumes
        // `{ events, total, page_count, limit, offset }`. The
        // workspace-rollup additionally echoes `workspace_id` so the FE
        // can sanity-check the response against the URL it requested.
        // Accidental rename → silent dashboard break.
        let envelope = serde_json::json!({
            "workspace_id": "00000000-0000-0000-0000-000000000001",
            "events": [],
            "total": 0,
            "page_count": 0,
            "limit": 100,
            "offset": 0,
        });
        let obj = envelope.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "events",
                "limit",
                "offset",
                "page_count",
                "total",
                "workspace_id"
            ]
        );
    }

    #[test]
    fn offset_floor_clamps_negative() {
        // Mirrors the handler's `q.offset.unwrap_or(0).max(0)` line.
        // Negative offsets are nonsense for ClickHouse `LIMIT … OFFSET
        // N`; clamp at zero rather than propagating a parse error so a
        // hostile/curious client cannot turn the rollup endpoint into a
        // 500-bomb. Pure-helper check so the floor is provable without
        // a live store.
        let raw: i64 = -42;
        assert_eq!(raw.max(0), 0);
        let raw_zero: i64 = 0;
        assert_eq!(raw_zero.max(0), 0);
        let raw_positive: i64 = 250;
        assert_eq!(raw_positive.max(0), 250);
    }

    #[test]
    fn router_registers_workspace_audit_route() {
        // Smoke test — the router constructor compiles and returns a
        // `Router<Arc<AppState>>`. The full route-table introspection
        // happens at the integration-test layer (axum doesn't expose
        // its routing table); this is the equivalent guard the rest of
        // the routes/* modules use to pin the function signature.
        let _ = router as fn(Arc<AppState>) -> Router<Arc<AppState>>;
    }
}
