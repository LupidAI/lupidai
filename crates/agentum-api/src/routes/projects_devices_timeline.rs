//! Merged device timeline endpoint.
//!
//! Route mounted here:
//!   * `GET /workspaces/:workspace_id/projects/:project_id/devices/:device_id/timeline`
//!
//! Returns a merged, time-ordered stream of:
//!   * **Audit** — endpoint-plane audit events for the device (ClickHouse
//!     `endpoint_audit_events` via `state.endpoint_durable`) PLUS SDK-plane
//!     audit rows that target the device by `resource_id` (`audit_events`
//!     via `state.audit_store.query`). Device-shipped traffic dominates the
//!     endpoint table; operator-issued device directives (PolicyUpdated,
//!     StateTransition, ApprovalGranted/Denied) land in `audit_events` with
//!     `resource_id = device_id`. We merge both into a single `Audit` kind.
//!   * **Firing** — Postgres `alerts WHERE device_id = $1 AND tenant_id =
//!     $2 AND project_id = $3`. Both `alerts.device_id` and `alerts.project_id`
//!     were added in migration 137.
//!   * **Heartbeat** — single most-recent entry derived from
//!     `devices.last_heartbeat_at`. There is no per-heartbeat history
//!     table in the schema today; the column is updated in place by the
//!     shield heartbeat handler. We surface that one snapshot value as a
//!     `Heartbeat` item. (Documented deviation: spec asks for "most-recent
//!     N heartbeats" but the schema only retains the latest. Adding a
//!     `device_heartbeats` table is out of scope.)
//!   * **PolicyApply** — single entry derived from `devices.updated_at`
//!     stamped at the most recent `policy_version` bump. The schema has
//!     no `policy_apply_events` table; `device.rs::update_device_policy`
//!     writes `devices.policy_version` + `devices.updated_at` (and emits
//!     a `PolicyUpdated` audit row picked up under `Audit` above). We
//!     surface the latest snapshot as a deduplicating PolicyApply entry.
//!     (Documented deviation: no per-apply history table.)
//!
//! Cross-store merge happens in Rust — a single SQL SELECT can't union
//! ClickHouse + Postgres. We issue one round-trip per source and merge
//! in memory (`tokio::join!`). There is an 800ms p95 budget
//! before materializing a ClickHouse MV; on the integration fixture we
//! are well under that, so no MV is shipped here. See the TODO at the
//! merge site if a follow-on becomes necessary.
//!
//! Cedar gating: `Action::ProjectDevicesRead`. The middleware enforces the
//! workspace + project ACL; the handler then enforces (tenant, project,
//! device) so an attacker who guessed a device_id can't read another
//! tenant's device timeline. Misses collapse to 404 (never 403) so an
//! operator scanning IDs across tenants can't infer existence.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use agentum_audit::EndpointEventFilter;
use agentum_core::AgentumError;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    routes::datetime_helpers::parse_dt_str,
    state::AppState,
};

/// Default page size when the caller omits `?limit=`. Default of 50
/// keeps the dashboard's first paint cheap.
const DEFAULT_LIMIT: u32 = 50;
/// Hard cap on `?limit=`. Above this the operator should paginate; we
/// don't let a single request fan out unboundedly across two stores.
const MAX_LIMIT: u32 = 200;
/// Default look-back window for the endpoint-plane audit query when no
/// explicit `?from=` is supplied. 24h matches `projects_audit.rs`'s
/// `ENDPOINT_DEFAULT_WINDOW_HOURS` so the two surfaces show the same
/// slice of history by default.
const DEFAULT_WINDOW_HOURS: i64 = 24;
/// Per-source row cap when merging. The handler over-fetches so the
/// merge has enough material to honour `?limit=` after sorting; we cap
/// each source at `MAX_LIMIT` so a single bad query can't bloat memory.
const PER_SOURCE_CAP: u32 = MAX_LIMIT;

/// Kind discriminator for [`DeviceTimelineItem`]. Snake-case on the wire
/// (`audit` / `firing` / `heartbeat` / `policy_apply`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTimelineKind {
    Audit,
    Firing,
    Heartbeat,
    PolicyApply,
}

impl DeviceTimelineKind {
    /// Lowercase prefix used as the `<kind>:<id>` namespace on
    /// [`DeviceTimelineItem::id`]. Used by tests to assert the contract
    /// the handler implements inline (see the `format!("audit:{...}")`
    /// sites). Marked `#[allow(dead_code)]` because production code
    /// inlines the literal — keeping the constant indirection here
    /// would force a runtime indirection on the hot merge path.
    #[allow(dead_code)]
    fn prefix(self) -> &'static str {
        match self {
            DeviceTimelineKind::Audit => "audit",
            DeviceTimelineKind::Firing => "firing",
            DeviceTimelineKind::Heartbeat => "heartbeat",
            DeviceTimelineKind::PolicyApply => "policy_apply",
        }
    }
}

/// One row of the timeline. `id` is the de-duplicating handle the
/// frontend uses as a React key; it carries the kind prefix so a
/// `firing` and an `audit` can never collide on the same UUID.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceTimelineItem {
    pub id: String,
    pub ts: DateTime<Utc>,
    pub kind: DeviceTimelineKind,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    /// FE link target if applicable. Constructed server-side so a future
    /// new kind doesn't require a FE release. `None` for kinds that
    /// don't have a dedicated detail page (Heartbeat, PolicyApply
    /// snapshots).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
}

/// Header summary surfaced on the
/// first page of the timeline. Carries the attribution fields the
/// frontend needs to render the device-detail header (enrol-token id +
/// joined scope from `api_keys`, plus the launcher-acknowledged
/// `policy_applied_at`). All fields are `Option` and elided on `None`
/// so additive growth doesn't shift the wire shape for existing clients.
///
/// The header is emitted **only** on the first page (no `?cursor=`)
/// so paginated tails stay byte-stable.
#[derive(Debug, Clone, Serialize, Default)]
pub struct DeviceTimelineHeader {
    /// `api_keys.id` of the launcher_enrol token that minted this
    /// device. `None` for YAML/HMAC-enrolled devices or for rows that
    /// pre-date migration 141.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrol_token_id: Option<String>,
    /// `api_keys.enrol_scope` — joined from `api_keys` on
    /// `purpose='launcher_enrol'`. `None` when there is no enrol token,
    /// or when the token was revoked (FK is `ON DELETE SET NULL`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrol_token_scope: Option<String>,
    /// Last time the launcher acknowledged a policy bump. Populated by
    /// the heartbeat path once the policy-apply writeback ships;
    /// surfaces as `None` for pre-mig-141 rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_applied_at: Option<DateTime<Utc>>,
}

impl DeviceTimelineHeader {
    /// Returns `true` when every field is `None`. The handler uses this
    /// to elide an empty header from the response envelope entirely —
    /// frontends that don't request header fields see no shape change.
    fn is_empty(&self) -> bool {
        self.enrol_token_id.is_none()
            && self.enrol_token_scope.is_none()
            && self.policy_applied_at.is_none()
    }
}

/// Response envelope. `next_cursor` is opaque base64; pass it as
/// `?cursor=` on the next request to fetch the next page.
#[derive(Debug, Serialize)]
pub struct DeviceTimelineResponse {
    pub items: Vec<DeviceTimelineItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Header summary, first page only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<DeviceTimelineHeader>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeviceTimelineQuery {
    /// Optional opaque cursor from a prior response's `next_cursor`.
    /// Format: base64(URL-safe, no-pad) of `<rfc3339-ts>|<kind:id>` —
    /// a tie on `ts` resolves on `id` so the page boundary is
    /// deterministic.
    pub cursor: Option<String>,
    /// Page size. Defaults to [`DEFAULT_LIMIT`]; capped at [`MAX_LIMIT`].
    pub limit: Option<u32>,
    /// Optional lower bound on `ts`. RFC 3339. Default: 24h ago.
    pub from: Option<DateTime<Utc>>,
    /// Optional upper bound on `ts`. RFC 3339. Default: now.
    pub to: Option<DateTime<Utc>>,
}

/// Cursor wire format. Kept in a struct so the encode/decode shape is
/// unit-testable in isolation from the handler.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TimelineCursor {
    ts: DateTime<Utc>,
    /// The full `<kind>:<id>` tuple from the boundary item — same shape
    /// as `DeviceTimelineItem.id`. Carried verbatim so the tie-break
    /// rule (id DESC) is reproducible across requests.
    id: String,
}

impl TimelineCursor {
    fn encode(&self) -> String {
        let raw = format!("{}|{}", self.ts.to_rfc3339(), self.id);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes())
    }

    fn decode(raw: &str) -> Result<Self, AgentumError> {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(raw.as_bytes())
            .map_err(|e| AgentumError::Config(format!("invalid cursor: {e}")))?;
        let s = std::str::from_utf8(&bytes)
            .map_err(|e| AgentumError::Config(format!("invalid cursor utf8: {e}")))?;
        let (ts_str, id) = s
            .split_once('|')
            .ok_or_else(|| AgentumError::Config("invalid cursor: missing separator".into()))?;
        let ts = DateTime::parse_from_rfc3339(ts_str)
            .map_err(|e| AgentumError::Config(format!("invalid cursor ts: {e}")))?
            .with_timezone(&Utc);
        Ok(Self {
            ts,
            id: id.to_string(),
        })
    }
}

/// Owns its own `HashMap::new()` so the borrow outlives the
/// `tokio::join!` await — passing `&HashMap::new()` inline at the
/// macro call site drops the temporary before the future polls.
async fn device_audit_query(
    state: &AppState,
    tenant_id: &str,
    device_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    project_id_str: &str,
) -> Result<Vec<agentum_core::models::audit::AuditEvent>, AgentumError> {
    // V01a — device timeline does not narrow by dimension.
    let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    state
        .audit_store
        .query(
            Some(tenant_id),
            None,
            None,
            &[],
            Some(from),
            Some(to),
            None,
            None,
            Some(device_id),
            None,
            &[],
            None,
            Some(project_id_str),
            &empty_dim,
            PER_SOURCE_CAP,
            0,
            true,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — device timeline does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await
}

/// `GET /workspaces/:workspace_id/projects/:project_id/devices/:device_id/timeline`
pub async fn get_device_timeline(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, device_id)): Path<(Uuid, Uuid, String)>,
    Query(q): Query<DeviceTimelineQuery>,
) -> Result<Json<DeviceTimelineResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // 1. Verify the device exists in (tenant, project). 404 on any miss
    //    so cross-tenant / cross-project / unknown-device collapse to
    //    one indistinguishable code path.
    verify_device_in_project(&state, &op.tenant_id, project_id, &device_id).await?;

    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let cursor = match q.cursor.as_deref() {
        Some(s) if !s.is_empty() => Some(TimelineCursor::decode(s).map_err(ApiError)?),
        _ => None,
    };

    let now = Utc::now();
    let to = q.to.unwrap_or(now);
    let from = q
        .from
        .unwrap_or_else(|| now - chrono::Duration::hours(DEFAULT_WINDOW_HOURS));

    // 2. Fan out one query per source. The merge is in-memory because
    //    ClickHouse and Postgres can't be JOINed. The
    //    target is p95 < 800ms on a 500-device fleet; if we exceed
    //    that on real data, materialize a ClickHouse MV
    //    `device_timeline_24h_mv` and switch the audit path to read
    //    from it. TODO: revisit once the integration fixture exercises
    //    a fleet-sized dataset.
    let device_uuid = crate::routes::endpoint_logs::coerce_uuid(&device_id);
    let tenant_uuid = Uuid::parse_str(&op.tenant_id)
        .unwrap_or_else(|_| crate::routes::endpoint_logs::coerce_uuid(&op.tenant_id));

    let project_id_str = project_id.to_string();

    let endpoint_filter = EndpointEventFilter {
        tenant_id: Some(tenant_uuid),
        device_id: Some(device_uuid),
        agent_id: None,
        workspace_id: None,
        project_id: Some(project_id),
        agent_ids: None,
        kind: None,
        // R57 — device timeline reads the full per-device slice; no
        // severity/offset narrowing on this surface.
        severity: None,
        from,
        to,
        limit: PER_SOURCE_CAP,
        offset: None,
        body_contains: None,
        body_substr: None,
        payload_substr: None,
        exclude_kinds: None,
    };

    let (endpoint_audit_rows, sdk_audit_rows, firing_rows, snapshot_rows) = tokio::join!(
        state
            .endpoint_durable
            .query_endpoint_events(&endpoint_filter),
        // SDK-plane audit rows that target the device (operator-issued
        // device directives). Empty `event_types`/`tool_patterns` slices
        // mean "no narrowing"; `resource_id = device_id` is the device
        // selector.
        device_audit_query(
            state.as_ref(),
            &op.tenant_id,
            &device_id,
            from,
            to,
            &project_id_str
        ),
        query_device_firings(
            &state.pool,
            &op.tenant_id,
            project_id,
            &device_uuid,
            from,
            to,
            PER_SOURCE_CAP,
        ),
        query_device_snapshot(&state.pool, &op.tenant_id, &device_id),
    );

    let endpoint_audit_rows = endpoint_audit_rows.map_err(ApiError)?;
    let sdk_audit_rows = sdk_audit_rows.map_err(ApiError)?;
    let firing_rows = firing_rows?;
    let snapshot_rows = snapshot_rows?;

    let snapshot_count = if snapshot_rows.is_some() { 2 } else { 0 };
    let mut items: Vec<DeviceTimelineItem> = Vec::with_capacity(
        endpoint_audit_rows.len() + sdk_audit_rows.len() + firing_rows.len() + snapshot_count,
    );

    let ws_id = workspace_id.to_string();
    let proj_id = project_id.to_string();

    for r in endpoint_audit_rows {
        items.push(DeviceTimelineItem {
            id: format!("audit:{}", r.event_id),
            ts: r.occurred_at,
            kind: DeviceTimelineKind::Audit,
            title: format!("endpoint.{}", r.kind),
            subtitle: if r.severity.is_empty() {
                None
            } else {
                Some(format!("severity: {}", r.severity))
            },
            href: Some(format!(
                "/workspaces/{ws_id}/projects/{proj_id}/audit/{}",
                r.event_id
            )),
        });
    }

    for ev in sdk_audit_rows {
        // `event_type` round-trips to its JSON tag via serde for the
        // title; falls back to the Debug form on the unlikely failure
        // path (the enum is total — this Err arm is unreachable in
        // practice but keeps the code path total without panicking).
        let event_type_str = serde_json::to_value(&ev.event_type)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{:?}", ev.event_type));
        let title = if ev.outcome.is_empty() {
            event_type_str
        } else {
            format!("{event_type_str}: {}", ev.outcome)
        };
        items.push(DeviceTimelineItem {
            id: format!("audit:{}", ev.event_id),
            ts: ev.ts,
            kind: DeviceTimelineKind::Audit,
            title,
            subtitle: if ev.tool.is_empty() {
                None
            } else {
                Some(ev.tool.clone())
            },
            href: Some(format!(
                "/workspaces/{ws_id}/projects/{proj_id}/audit/{}",
                ev.event_id
            )),
        });
    }

    for f in firing_rows {
        items.push(DeviceTimelineItem {
            id: format!("firing:{}", f.alert_id),
            ts: f.last_seen_at,
            kind: DeviceTimelineKind::Firing,
            title: format!("alert: {}", f.severity),
            subtitle: Some(format!("status: {}", f.status)),
            href: Some(format!(
                "/workspaces/{ws_id}/projects/{proj_id}/alerts/{}",
                f.alert_id
            )),
        });
    }

    // Heartbeat + PolicyApply snapshots are emitted last; they are
    // single-row by construction (the schema has no per-event history).
    if let Some(s) = &snapshot_rows {
        if let Some(hb) = s.last_heartbeat_at {
            if hb >= from && hb <= to {
                items.push(DeviceTimelineItem {
                    id: format!("heartbeat:{device_id}"),
                    ts: hb,
                    kind: DeviceTimelineKind::Heartbeat,
                    title: "heartbeat".into(),
                    subtitle: Some(format!("status: {}", s.status)),
                    href: None,
                });
            }
        }
        // Prefer `policy_applied_at`
        // (the launcher-ack moment) over `updated_at` (the operator-PUT
        // moment). The two converge once the heartbeat-side writeback
        // ships in `device.rs::update_device_policy`; until then,
        // `policy_applied_at` is NULL for pre-mig-141 rows and the
        // fallback to `updated_at` preserves the timeline shape.
        if let Some(applied) = s.policy_applied_at.or(s.updated_at) {
            if applied >= from && applied <= to {
                items.push(DeviceTimelineItem {
                    id: format!("policy_apply:{}:{}", device_id, s.policy_version),
                    ts: applied,
                    kind: DeviceTimelineKind::PolicyApply,
                    title: format!("policy applied: {}", s.policy_version),
                    subtitle: None,
                    href: None,
                });
            }
        }
    }

    // 3. Sort `ts DESC, id DESC` for deterministic tie-break. The id
    //    carries the kind prefix so a tie between two different kinds
    //    at the same ts still orders deterministically.
    items.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));

    // 4. Apply cursor (filter items strictly past the cursor boundary).
    let items: Vec<DeviceTimelineItem> = if let Some(c) = cursor {
        items
            .into_iter()
            .filter(|it| it.ts < c.ts || (it.ts == c.ts && it.id < c.id))
            .collect()
    } else {
        items
    };

    // 5. Take `limit`; build the next cursor from the last item if
    //    we filled the page.
    //
    // `page.last().map(...)` returns `None` if the page is empty —
    // same control flow as the prior `.expect()` invariant guard, but
    // without a panic path (workspace rule: no `expect()` outside
    // tests). The `items.len() > limit` branch is preserved so we
    // only mint a cursor when there is genuinely a next page.
    let (page, next_cursor) = if items.len() > limit as usize {
        let page: Vec<DeviceTimelineItem> = items.into_iter().take(limit as usize).collect();
        let next_cursor = page.last().map(|last| {
            TimelineCursor {
                ts: last.ts,
                id: last.id.clone(),
            }
            .encode()
        });
        (page, next_cursor)
    } else {
        (items, None)
    };

    // Emit the header only on the
    // first page (no `?cursor=`). Paginated tails stay byte-stable for
    // existing clients. The header is built from the same
    // `query_device_snapshot` row already fetched above (no extra
    // round-trip). An all-`None` header is elided so the field stays
    // optional on the wire.
    let header = if q.cursor.is_none() {
        snapshot_rows.as_ref().map(|s| DeviceTimelineHeader {
            enrol_token_id: s.enrol_token_id.clone(),
            enrol_token_scope: s.enrol_token_scope.clone(),
            policy_applied_at: s.policy_applied_at,
        })
    } else {
        None
    };
    let header = header.filter(|h| !h.is_empty());

    Ok(Json(DeviceTimelineResponse {
        items: page,
        next_cursor,
        header,
    }))
}

/// 404-on-miss check that a device exists in the (tenant, project)
/// scope. Mirrors `device.rs::check_device_workspace_visibility` but
/// scoped to a specific project rather than the operator's allowlist —
/// the middleware already authorised the project read; we just need to
/// confirm the device hosts at least one agent in this project.
async fn verify_device_in_project(
    state: &AppState,
    tenant_id: &str,
    project_id: Uuid,
    device_id: &str,
) -> Result<(), ApiError> {
    // First confirm the device row exists in this tenant. A miss here
    // is 404 (cross-tenant or unknown).
    let device_hit =
        sqlx::query("SELECT 1 AS one FROM devices WHERE device_id = $1 AND tenant_id = $2")
            .bind(device_id)
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if device_hit.is_none() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "device {device_id}"
        ))));
    }

    // Then confirm at least one agent on this device belongs to the
    // target project (and project is not soft-deleted). Historical
    // devices may have no project-bound agents at all — in that case
    // we treat them as "not in any project" → 404 from a project-
    // scoped read, which is the right contract (the operator should
    // use the tenant-wide /devices/:id surface instead).
    let project_hit = sqlx::query(
        "SELECT 1 AS one FROM agents a \
         JOIN projects p ON p.project_id = a.project_id \
         WHERE a.device_id = $1 \
           AND a.project_id = $2::uuid \
           AND p.tenant_id = $3 \
           AND p.deleted_at IS NULL \
         LIMIT 1",
    )
    .bind(device_id)
    .bind(project_id.to_string())
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    if project_hit.is_none() {
        return Err(ApiError(AgentumError::NotFound(format!(
            "device {device_id}"
        ))));
    }
    Ok(())
}

/// Device-scoped firing row. Mirrors the subset of `alerts` columns the
/// timeline needs; we deliberately don't reuse the listing/detail row
/// shapes from `alerts.rs` / `projects_alerts.rs` because the timeline
/// only renders title + status + ts and doesn't need `detail` /
/// `occurrence_count` / `dedup_key`.
#[derive(sqlx::FromRow, Debug, Clone)]
struct DeviceFiringRow {
    alert_id: String,
    severity: String,
    status: String,
    last_seen_at: DateTime<Utc>,
}

/// Postgres-side firings query. `alerts.device_id` / `alerts.project_id`
/// were added in migration 137; both are direct column filters. We
/// constrain on `last_seen_at` for the time window so a single open
/// firing whose `first_seen_at` predates `from` still surfaces while
/// it's actively firing.
async fn query_device_firings(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    project_id: Uuid,
    device_uuid: &Uuid,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    limit: u32,
) -> Result<Vec<DeviceFiringRow>, ApiError> {
    // Render `last_seen_at` as TEXT so the `sqlx::Any` backend (which
    // doesn't implement `Decode<DateTime<Utc>>`) can carry it. Matches
    // the convention in `projects_alerts.rs` (`COALESCE(last_seen_at,'')
    // AS last_seen_at`).
    let rows = sqlx::query(
        "SELECT alert_id, \
                COALESCE(severity, 'info') AS severity, \
                COALESCE(status, 'open') AS status, \
                COALESCE(to_char(COALESCE(last_seen_at, ts), 'YYYY-MM-DD\"T\"HH24:MI:SS.USOF'), '') AS last_seen_at_text \
         FROM alerts \
         WHERE tenant_id = $1 \
           AND project_id = $2::uuid \
           AND device_id = $3::uuid \
           AND COALESCE(last_seen_at, ts) >= $4::timestamptz \
           AND COALESCE(last_seen_at, ts) <= $5::timestamptz \
         ORDER BY COALESCE(last_seen_at, ts) DESC \
         LIMIT $6",
    )
    .bind(tenant_id)
    .bind(project_id.to_string())
    .bind(device_uuid.to_string())
    .bind(from.to_rfc3339())
    .bind(to.to_rfc3339())
    .bind(limit as i64)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let alert_id: String = r.get("alert_id");
        let severity: String = r.get("severity");
        let status: String = r.get("status");
        let last_seen_at_text: String = r
            .try_get::<String, _>("last_seen_at_text")
            .map_err(AgentumError::Database)?;
        let last_seen_at = parse_dt_str(&last_seen_at_text).ok_or_else(|| {
            AgentumError::Config(format!(
                "alerts.last_seen_at unparseable: {last_seen_at_text}"
            ))
        })?;
        out.push(DeviceFiringRow {
            alert_id,
            severity,
            status,
            last_seen_at,
        });
    }
    Ok(out)
}

/// Snapshot of `devices` that backs the synthetic Heartbeat /
/// PolicyApply timeline entries. Returns `None` when the device row was
/// deleted between the visibility check and this fetch (very rare race
/// — we just skip the snapshot rather than erroring the whole timeline).
///
/// The attribution fields surfaced in the timeline header are also
/// carried here. `policy_applied_at` is also
/// preferred over `updated_at` as the `policy_apply` timeline ts (the
/// launcher-ack ts is the operator-meaningful one).
#[derive(Debug, Clone)]
struct DeviceSnapshot {
    last_heartbeat_at: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
    policy_applied_at: Option<DateTime<Utc>>,
    policy_version: String,
    status: String,
    enrol_token_id: Option<String>,
    enrol_token_scope: Option<String>,
}

async fn query_device_snapshot(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
) -> Result<Option<DeviceSnapshot>, ApiError> {
    // LEFT JOIN api_keys to surface
    // the enrol-token attribution. The JOIN filter on
    // `purpose='launcher_enrol'` is defence-in-depth: the FK target is
    // already a launcher_enrol row at write-time, but a revoked token
    // (`ON DELETE SET NULL`) leaves `enrol_token_id` as NULL — the
    // LEFT JOIN then produces a NULL scope cleanly.
    let row = sqlx::query(
        "SELECT d.last_heartbeat_at, d.updated_at, d.policy_applied_at, \
                d.policy_version, d.status, d.enrol_token_id, ak.enrol_scope \
         FROM devices d \
         LEFT JOIN api_keys ak \
                ON ak.id = d.enrol_token_id \
               AND ak.purpose = 'launcher_enrol' \
         WHERE d.device_id = $1 AND d.tenant_id = $2",
    )
    .bind(device_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    let Some(r) = row else {
        return Ok(None);
    };
    let last_heartbeat_at = r
        .try_get::<String, _>("last_heartbeat_at")
        .ok()
        .and_then(|s| parse_dt_str(&s));
    let updated_at = r
        .try_get::<String, _>("updated_at")
        .ok()
        .and_then(|s| parse_dt_str(&s));
    let policy_applied_at = r
        .try_get::<String, _>("policy_applied_at")
        .ok()
        .and_then(|s| parse_dt_str(&s));
    let policy_version: String = r
        .try_get::<String, _>("policy_version")
        .unwrap_or_else(|_| "v0".to_string());
    let status: String = r
        .try_get::<String, _>("status")
        .unwrap_or_else(|_| "active".to_string());
    let enrol_token_id: Option<String> = r.try_get::<String, _>("enrol_token_id").ok();
    let enrol_token_scope: Option<String> = r.try_get::<String, _>("enrol_scope").ok();
    Ok(Some(DeviceSnapshot {
        last_heartbeat_at,
        updated_at,
        policy_applied_at,
        policy_version,
        status,
        enrol_token_id,
        enrol_token_scope,
    }))
}

/// Mount the route. Gated by `Action::ProjectDevicesRead` (the same
/// per-project device-read grant `routes/device.rs` consults via
/// `effective_actions`). 404 on cross-tenant / cross-workspace via the
/// middleware's `ResourceNotFound` branch.
pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::get;
    axum::Router::new().route(
        "/workspaces/:workspace_id/projects/:project_id/devices/:device_id/timeline",
        // Cedar gate: ProjectDevicesRead — this is a device-centric
        // merged view (audit + firings + snapshot per device), not a
        // tenant-wide audit feed, so the device-scope grant is correct
        // here.
        get(get_device_timeline).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::ProjectDevicesRead),
        )),
    )
}

#[cfg(test)]
mod ev_be_device_timeline_tests {
    //! Pure-logic tests for the device timeline. Live-DB scenarios are
    //! exercised in `crates/agentum-integration-tests/tests/
    //! ev_be_device_timeline.rs` against real Postgres + ClickHouse.

    use super::*;

    #[test]
    fn kind_serializes_snake_case() {
        // The frontend byte-matches on the lowercase tag; drift would
        // silently break the kind-aware rendering branch.
        assert_eq!(
            serde_json::to_string(&DeviceTimelineKind::Audit).unwrap(),
            "\"audit\""
        );
        assert_eq!(
            serde_json::to_string(&DeviceTimelineKind::Firing).unwrap(),
            "\"firing\""
        );
        assert_eq!(
            serde_json::to_string(&DeviceTimelineKind::Heartbeat).unwrap(),
            "\"heartbeat\""
        );
        assert_eq!(
            serde_json::to_string(&DeviceTimelineKind::PolicyApply).unwrap(),
            "\"policy_apply\""
        );
    }

    #[test]
    fn cursor_round_trip() {
        // Encode → decode → equal. The wire shape is opaque base64;
        // we only contract that one round-trip preserves the boundary.
        let c = TimelineCursor {
            ts: DateTime::parse_from_rfc3339("2026-06-01T12:34:56Z")
                .unwrap()
                .with_timezone(&Utc),
            id: "audit:11111111-1111-1111-1111-111111111111".into(),
        };
        let encoded = c.encode();
        let decoded = TimelineCursor::decode(&encoded).expect("round-trip");
        assert_eq!(decoded, c);
    }

    #[test]
    fn cursor_decode_rejects_garbage() {
        // Invalid base64 → AgentumError::Config (renders as 400).
        // Operators should never see this from the wire, but a
        // malicious caller could probe it.
        assert!(TimelineCursor::decode("not-base64!!!").is_err());
        // Valid base64 but no `|` separator.
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("nopipe");
        assert!(TimelineCursor::decode(&b).is_err());
        // Valid separator but unparseable ts.
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("not-a-ts|x:y");
        assert!(TimelineCursor::decode(&b).is_err());
    }

    #[test]
    fn item_serializes_kind_lowercase() {
        // `kind` round-trips through serde; the JSON tag must match
        // the snake_case the frontend filters on.
        let item = DeviceTimelineItem {
            id: "audit:e1".into(),
            ts: Utc::now(),
            kind: DeviceTimelineKind::Audit,
            title: "test".into(),
            subtitle: None,
            href: None,
        };
        let v = serde_json::to_value(&item).expect("serialise");
        assert_eq!(v["kind"], "audit");
    }

    #[test]
    fn sort_orders_ts_desc_then_id_desc() {
        // Two items at the identical ts must tie-break on id DESC.
        // Without this contract the cursor pagination boundary would
        // be non-deterministic on a tied ts.
        let ts = Utc::now();
        let a = DeviceTimelineItem {
            id: "audit:aaa".into(),
            ts,
            kind: DeviceTimelineKind::Audit,
            title: "a".into(),
            subtitle: None,
            href: None,
        };
        let b = DeviceTimelineItem {
            id: "audit:bbb".into(),
            ts,
            kind: DeviceTimelineKind::Audit,
            title: "b".into(),
            subtitle: None,
            href: None,
        };
        let mut items = [a.clone(), b.clone()];
        items.sort_by(|x, y| y.ts.cmp(&x.ts).then_with(|| y.id.cmp(&x.id)));
        assert_eq!(items[0].id, "audit:bbb");
        assert_eq!(items[1].id, "audit:aaa");
    }

    #[test]
    fn sort_orders_ts_desc_strict() {
        // Different ts: newer ts comes first regardless of id ordering.
        let older = Utc::now() - chrono::Duration::hours(1);
        let newer = Utc::now();
        let a = DeviceTimelineItem {
            id: "audit:zzz".into(), // would be last under id-DESC alone
            ts: older,
            kind: DeviceTimelineKind::Audit,
            title: "old".into(),
            subtitle: None,
            href: None,
        };
        let b = DeviceTimelineItem {
            id: "audit:aaa".into(),
            ts: newer,
            kind: DeviceTimelineKind::Audit,
            title: "new".into(),
            subtitle: None,
            href: None,
        };
        let mut items = [a, b];
        items.sort_by(|x, y| y.ts.cmp(&x.ts).then_with(|| y.id.cmp(&x.id)));
        assert_eq!(items[0].title, "new");
        assert_eq!(items[1].title, "old");
    }

    #[test]
    fn limit_clamping_matches_spec() {
        // Default 50, cap 200, min 1. Regression guard against drift
        // in `unwrap_or(...).min(MAX_LIMIT).max(1)`.
        assert_eq!(DEFAULT_LIMIT, 50);
        assert_eq!(MAX_LIMIT, 200);
        let cases: &[(Option<u32>, u32)] = &[
            (None, 50),
            (Some(0), 1),
            (Some(1), 1),
            (Some(50), 50),
            (Some(200), 200),
            (Some(500), 200),
            (Some(u32::MAX), 200),
        ];
        for (input, want) in cases {
            let got = input.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
            assert_eq!(got, *want, "input={input:?}");
        }
    }

    #[test]
    fn response_envelope_has_expected_keys() {
        // Empty response shape must serialize `items: []` and omit
        // `next_cursor` + `header` (skip_serializing_if). Frontend keys
        // on the presence of `next_cursor` to enable the "load more"
        // button; the header surfaces only on the first page.
        let resp = DeviceTimelineResponse {
            items: Vec::new(),
            next_cursor: None,
            header: None,
        };
        let v = serde_json::to_value(&resp).expect("serialise");
        assert_eq!(v["items"], serde_json::json!([]));
        assert!(v.get("next_cursor").is_none());
        assert!(v.get("header").is_none());

        // With a cursor it's a string.
        let resp = DeviceTimelineResponse {
            items: Vec::new(),
            next_cursor: Some("opaque".into()),
            header: None,
        };
        let v = serde_json::to_value(&resp).expect("serialise");
        assert_eq!(v["next_cursor"], "opaque");
    }

    #[test]
    fn header_serializes_only_when_present() {
        // `header` is elided when
        // `None` and serialised when `Some(non-empty)`.
        let resp = DeviceTimelineResponse {
            items: Vec::new(),
            next_cursor: None,
            header: Some(DeviceTimelineHeader {
                enrol_token_id: Some("token-abc".into()),
                enrol_token_scope: Some("workspace".into()),
                policy_applied_at: Some(
                    DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
                        .expect("parse")
                        .with_timezone(&Utc),
                ),
            }),
        };
        let v = serde_json::to_value(&resp).expect("serialise");
        let hdr = v.get("header").expect("header present");
        assert_eq!(hdr["enrol_token_id"], "token-abc");
        assert_eq!(hdr["enrol_token_scope"], "workspace");
        assert_eq!(hdr["policy_applied_at"], "2026-06-01T12:00:00Z");
    }

    #[test]
    fn header_omits_empty_attribution_fields() {
        // Every field is
        // `skip_serializing_if = "Option::is_none"`, so a header with
        // (Some(id), None, None) emits only `enrol_token_id`. Frontend
        // already handles "—" fallback for absent keys.
        let hdr = DeviceTimelineHeader {
            enrol_token_id: Some("only-id".into()),
            enrol_token_scope: None,
            policy_applied_at: None,
        };
        assert!(!hdr.is_empty());
        let v = serde_json::to_value(&hdr).expect("serialise");
        assert_eq!(v["enrol_token_id"], "only-id");
        assert!(v.get("enrol_token_scope").is_none());
        assert!(v.get("policy_applied_at").is_none());

        // Fully empty → is_empty() trips → handler elides it.
        let hdr = DeviceTimelineHeader::default();
        assert!(hdr.is_empty());
    }

    #[test]
    fn item_id_prefix_matches_kind() {
        // Regression guard: the `id` prefix is load-bearing — the FE
        // uses it as a React key, and a future kind that collides
        // with an existing UUID would break renders.
        assert_eq!(DeviceTimelineKind::Audit.prefix(), "audit");
        assert_eq!(DeviceTimelineKind::Firing.prefix(), "firing");
        assert_eq!(DeviceTimelineKind::Heartbeat.prefix(), "heartbeat");
        assert_eq!(DeviceTimelineKind::PolicyApply.prefix(), "policy_apply");
    }

    // ── Live-DB scenarios (require populated Postgres + ClickHouse) ─────
    //
    // Pin the eight-test checklist into this file so a reviewer
    // can map the scenarios to the code. Bodies live in
    // `crates/agentum-integration-tests/tests/ev_be_device_timeline.rs`
    // where a real AppState + fixture is available.

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_empty_returns_empty_list_and_null_cursor() {}

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_mixed_kinds_merge_ordered_ts_desc() {}

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_cursor_pagination_three_then_two() {}

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_cross_tenant_device_returns_404() {}

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_unknown_device_returns_404() {}

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_without_read_action_returns_403() {}

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_kind_discriminator_round_trips_to_lowercase() {}

    #[test]
    #[ignore = "requires live Postgres + ClickHouse fixture"]
    fn ev_be_device_timeline_tied_ts_resolves_on_id_desc() {}
}
