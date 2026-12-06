use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use uuid::Uuid;

use agentum_core::AgentumError;

/// Postgres `LISTEN`/`NOTIFY` channel that carries HITL pending-queue deltas
/// across API replicas. When replica A enqueues (or decides) an approval
/// request it both writes the durable row to `approval_requests` /
/// `approval_decisions` AND fires `pg_notify(HITL_PENDING_NOTIFY_CHANNEL, ..)`.
/// Every other replica runs a `PgListener` on this channel
/// (`run_hitl_pending_sync_bridge`) and rehydrates / finalises its own
/// in-memory `DashMap` so the dashboard sees the same pending set regardless of
/// which replica the operator is connected to.
///
/// Payload is a small JSON envelope (no PII), one of:
/// ```json
/// { "action": "enqueue", "request_id": "<uuid>", "tenant_id": "<uuid>" }
/// { "action": "decide",  "request_id": "<uuid>", "tenant_id": "<uuid>", "status": "approved|denied|timeout" }
/// ```
pub const HITL_PENDING_NOTIFY_CHANNEL: &str = "agentum_hitl_pending";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    #[serde(rename = "timeout")]
    TimedOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub agent_id: String,
    /// Tenant that owns this request. Used to scope list/decide operations to a tenant.
    /// `#[serde(default)]` keeps backwards-compatible deserialization when reading
    /// older payloads that were serialised before this field existed.
    #[serde(default)]
    pub tenant_id: String,
    /// Scope tags populated from the route handler's AgentResolver at
    /// request creation. Persisted to `approval_requests.workspace_id` /
    /// `project_id` (added in migration 116). `#[serde(default)]` keeps
    /// deserialisation backward-compatible with older payloads, which
    /// fall through as `None` (tenant-wide; visible to anyone with
    /// TenantRead — same semantics as the tenant-wide audit pattern).
    #[serde(default)]
    pub workspace_id: Option<Uuid>,
    #[serde(default)]
    pub project_id: Option<Uuid>,
    pub action: String,
    pub resource: String,
    pub context: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub status: ApprovalStatus,
    pub decided_at: Option<DateTime<Utc>>,
    /// Final decider (the approver whose decision sealed the request, or the
    /// denier on first-denial-wins). For the full list of approvers see
    /// `approvals_received`; single-approver requests populate both.
    pub decided_by: Option<String>,
    pub reason: Option<String>,
    /// Number of distinct approvers that must approve before the request is
    /// finalised as `Approved`. A single denial still finalises as `Denied`
    /// regardless of how many approvers are required.
    #[serde(default = "default_required_approvals")]
    pub required_approvals: u32,
    /// Per-approver decisions accumulated so far. On a denial the denier's
    /// entry is appended and the request terminates as `Denied`. On an
    /// approval the entry is appended; the request terminates as `Approved`
    /// once `approvals_received.len() >= required_approvals` and every entry
    /// here is `approved == true` (the vec never contains a denial that did
    /// not terminate the request).
    #[serde(default)]
    pub approvals_received: Vec<ApprovalDecision>,
}

fn default_required_approvals() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub approved: bool,
    pub decided_by: String,
    pub reason: Option<String>,
}

struct PendingEntry {
    request: ApprovalRequest,
    tx: Option<oneshot::Sender<ApprovalDecision>>,
}

/// Human-in-the-loop approval gate.
/// Agents call `request_approval` and await it — blocks until human decides or timeout.
/// Dashboard calls `decide` to send the decision.
///
/// `DashMap` replaces `tokio::Mutex<HashMap>` so reads (`list_pending`, `get`)
/// no longer block writers (`decide`) or vice-versa.  Each shard is independently
/// locked, eliminating head-of-line blocking between unrelated request IDs.
pub struct HumanApprovalGate {
    pending: Arc<DashMap<String, PendingEntry>>,
    timeout: Duration,
    pool: Option<sqlx::AnyPool>,
}

/// Fire a best-effort `pg_notify` on [`HITL_PENDING_NOTIFY_CHANNEL`] so peer
/// replicas can rehydrate / finalise their in-memory pending queue.
///
/// This is intentionally fail-soft: on a SQLite-backed `AnyPool` (test
/// harness) `SELECT pg_notify(...)` is not a known function and the call
/// errors — that error is downgraded to a `warn!` so unit tests using SQLite
/// are unaffected. On a real Postgres `AnyPool` it fans the envelope out to
/// every LISTENing replica. A transient Postgres failure here only widens the
/// cross-replica fill window until the next NOTIFY or the periodic cold-start
/// reload; the durable row was already written by the caller.
async fn fire_notify(pool: &sqlx::AnyPool, payload: &str) {
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(HITL_PENDING_NOTIFY_CHANNEL)
        .bind(payload)
        .execute(pool)
        .await
    {
        tracing::warn!(error = %e, "HITL: pg_notify failed — cross-replica fill may lag");
    }
}

impl HumanApprovalGate {
    pub fn new(timeout: Duration) -> Self {
        Self {
            pending: Arc::new(DashMap::new()),
            timeout,
            pool: None,
        }
    }

    pub fn with_pool(timeout: Duration, pool: sqlx::AnyPool) -> Self {
        Self {
            pending: Arc::new(DashMap::new()),
            timeout,
            pool: Some(pool),
        }
    }

    /// Load pending requests from DB on startup (restores requests that survived a restart).
    /// Restored requests have no live sender (tx = None), so they cannot unblock a waiting agent,
    /// but they are visible to dashboard operators who can call `decide`.
    pub async fn load_pending_from_db(&self) {
        let Some(ref pool) = self.pool else { return };

        // Safety cap: LIMIT 10 000 prevents OOM on installations with a large backlog.
        // In practice pending requests are rare (human must approve) so this cap
        // is never reached; if it is, operators should bulk-deny via the DB directly.
        // Explicitly enumerate every column we need. The previous
        // SELECT omitted `tenant_id`, `required_approvals`, `workspace_id`,
        // and `project_id`; `try_get("tenant_id")` silently fell back to ""
        // for rehydrated requests, breaking tenant isolation across process
        // restarts. Including all four here closes that latent bug as a
        // side-effect of adding the new scope columns. The `::text` casts
        // on `workspace_id` / `project_id` are required because the gate's
        // pool is `sqlx::AnyPool`, which cannot decode Postgres's native
        // `UUID` column type — text is the lowest-common-denominator
        // shape that survives Any/Postgres/SQLite.
        let rows = sqlx::query(
            "SELECT request_id, agent_id, tenant_id, tool, resource, reason, \
             requested_at, status, required_approvals, \
             workspace_id::text AS workspace_id, project_id::text AS project_id \
             FROM approval_requests WHERE status = 'pending' \
             ORDER BY requested_at ASC LIMIT 10000",
        )
        .fetch_all(pool)
        .await
        .unwrap_or_default();

        if rows.len() == 10_000 {
            tracing::warn!(
                "load_pending_from_db: reached 10 000-row cap — some pending requests \
                 were not loaded into memory; operators should review the DB directly"
            );
        }

        for row in rows {
            use sqlx::Row;
            let request_id: String = row.get("request_id");
            let agent_id: String = row.get("agent_id");
            let tool: String = row.get("tool");
            let resource: Option<String> = row.try_get("resource").ok().flatten();
            let reason: Option<String> = row.try_get("reason").ok().flatten();
            let requested_at: String = row.get("requested_at");

            let tenant_id: String = row.try_get("tenant_id").ok().flatten().unwrap_or_default();
            // `required_approvals` was added in migration 041. Rows written
            // before the migration ran default to 1 (single-approver, the
            // earlier behaviour). `try_get` with a None fallback keeps
            // loading robust against older sqlite-backed test DBs that lack
            // the column entirely.
            let required_approvals: u32 = row
                .try_get::<i32, _>("required_approvals")
                .ok()
                .map(|n| n.max(1) as u32)
                .unwrap_or(1);

            // `workspace_id` and `project_id` are nullable UUID
            // columns added in migration 116. `try_get` is forgiving so
            // older rows (NULL or column-absent on older sqlite test
            // DBs) deserialise as `None` — semantically "tenant-wide".
            let workspace_id: Option<Uuid> = row
                .try_get::<Option<String>, _>("workspace_id")
                .ok()
                .flatten()
                .and_then(|s| Uuid::parse_str(&s).ok());
            let project_id: Option<Uuid> = row
                .try_get::<Option<String>, _>("project_id")
                .ok()
                .flatten()
                .and_then(|s| Uuid::parse_str(&s).ok());

            let mut req = ApprovalRequest {
                request_id: request_id.clone(),
                agent_id,
                tenant_id,
                workspace_id,
                project_id,
                action: tool,
                resource: resource.unwrap_or_default(),
                context: serde_json::from_str(&reason.unwrap_or_default())
                    .unwrap_or(serde_json::Value::Null),
                created_at: chrono::DateTime::parse_from_rfc3339(&requested_at)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|e| {
                        tracing::warn!(raw = %requested_at, error = %e, "HITL timestamp parse failed — returning Unix epoch as sentinel");
                        chrono::DateTime::UNIX_EPOCH
                    }),
                status: ApprovalStatus::Pending,
                decided_at: None,
                decided_by: None,
                reason: None,
                required_approvals,
                approvals_received: Vec::new(),
            };

            // Rehydrate partial-approval state (e.g. 1 of 2 already
            // approved before a restart) so the in-memory gate still
            // enforces the remaining approvers.
            let decision_rows = sqlx::query(
                "SELECT approved, decided_by, reason FROM approval_decisions \
                 WHERE request_id = $1 ORDER BY decided_at ASC",
            )
            .bind(&req.request_id)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            for d in decision_rows {
                let approved: i16 = d.try_get("approved").unwrap_or(0);
                let decided_by: String = d.try_get("decided_by").unwrap_or_default();
                let reason: Option<String> = d.try_get("reason").ok().flatten();
                req.approvals_received.push(ApprovalDecision {
                    approved: approved != 0,
                    decided_by,
                    reason,
                });
            }

            // Restored requests from DB have no live sender (tx = None)
            self.pending.insert(
                request_id,
                PendingEntry {
                    request: req,
                    tx: None,
                },
            );
        }
    }

    /// Register a new approval request without blocking. Returns the
    /// generated `request_id`. Used by the SDK-facing `POST /hitl/agent/requests`
    /// route — the SDK polls the request's status afterwards rather than
    /// holding an HTTP connection open for the whole approval window.
    ///
    /// Persists to the DB if a pool is configured. Spawns a background task
    /// that marks the request as `TimedOut` after `timeout_override` (or the
    /// gate's default) so dangling pending entries don't leak forever.
    // reason: this is the public HITL approval entry point and each parameter
    // maps 1:1 to a Cedar advice / route field; bundling into a struct here
    // would require touching every call site without simplifying the contract.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_request(
        &self,
        agent_id: &str,
        action: &str,
        resource: &str,
        context: serde_json::Value,
        tenant_id: &str,
        // Scope tags resolved at the route handler via
        // `state.agent_resolver.resolve(agent_id)`. `None` is the
        // legitimate "tenant-wide" / "agent not attached to a project"
        // case. The gate stays scope-agnostic; it just stores what the
        // caller resolved. Avoids a circular
        // `agentum-authz` ↔ `agentum-core` dep.
        workspace_id: Option<Uuid>,
        project_id: Option<Uuid>,
        session_id: Option<&str>,
        reason: Option<&str>,
        timeout_override: Option<Duration>,
        required_approvals: u32,
    ) -> Result<String, AgentumError> {
        let request_id = Uuid::new_v4().to_string();
        let timeout = timeout_override.unwrap_or(self.timeout);
        // Clamp at the gate layer too — belt-and-braces against a buggy caller.
        // The route layer is the primary validator (1..=10, rejects 0).
        let required_approvals = required_approvals.clamp(1, 10);

        let request = ApprovalRequest {
            request_id: request_id.clone(),
            agent_id: agent_id.to_string(),
            tenant_id: tenant_id.to_string(),
            workspace_id,
            project_id,
            action: action.to_string(),
            resource: resource.to_string(),
            context: context.clone(),
            created_at: Utc::now(),
            status: ApprovalStatus::Pending,
            decided_at: None,
            decided_by: None,
            reason: None,
            required_approvals,
            approvals_received: Vec::new(),
        };

        // No oneshot — SDK polls instead of blocking the HTTP request.
        self.pending
            .insert(request_id.clone(), PendingEntry { request, tx: None });

        // Persist to DB. The session_id and human-supplied reason are stored
        // for dashboard context — `reason` is the operator-visible message,
        // distinct from the JSON `context` we already fold into the same
        // column (see request_approval).
        if let Some(ref pool) = self.pool {
            let now_str = Utc::now().to_rfc3339();
            let timeout_at =
                (Utc::now() + chrono::Duration::seconds(timeout.as_secs() as i64)).to_rfc3339();
            // Reason precedence: explicit `reason` arg first (richer human
            // string), else fall back to the serialised context object.
            let reason_str = match reason {
                Some(r) if !r.is_empty() => r.to_string(),
                _ => context.to_string(),
            };
            let session_id_owned = session_id.unwrap_or("").to_string();
            // Bind workspace_id / project_id as Option<String> through
            // an explicit `::uuid` cast. AnyPool can't bind native `Uuid`
            // values; using `NULLIF($N,'')::uuid` lets us round-trip both
            // None (empty string → SQL NULL) and Some(uuid) (text → cast).
            let workspace_id_str = workspace_id.map(|u| u.to_string()).unwrap_or_default();
            let project_id_str = project_id.map(|u| u.to_string()).unwrap_or_default();
            if let Err(e) = sqlx::query(
                "INSERT INTO approval_requests (request_id, tenant_id, agent_id, session_id, tool, resource, reason, requested_at, timeout_at, status, required_approvals, workspace_id, project_id) VALUES ($1, $2, $3, NULLIF($4,''), $5, $6, $7, $8, $9, 'pending', $10, NULLIF($11,'')::uuid, NULLIF($12,'')::uuid) ON CONFLICT DO NOTHING"
            )
            .bind(&request_id)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(session_id_owned)
            .bind(action)
            .bind(resource)
            .bind(reason_str)
            .bind(now_str)
            .bind(timeout_at)
            .bind(required_approvals as i32)
            .bind(workspace_id_str)
            .bind(project_id_str)
            .execute(pool)
            .await
            {
                tracing::warn!(
                    request_id,
                    agent_id,
                    error = %e,
                    "HITL: failed to persist agent-created approval_request — request exists in-memory only"
                );
            }

            // Cross-replica fill: tell peer replicas to rehydrate this new
            // pending row so the dashboard shows it regardless of which
            // replica the operator is connected to (OPEN-01).
            let notify_payload = serde_json::json!({
                "action": "enqueue",
                "request_id": request_id,
                "tenant_id": tenant_id,
            })
            .to_string();
            fire_notify(pool, &notify_payload).await;
        }

        // Background timeout sweeper. Marks the entry as TimedOut so SDK
        // polls observe the terminal status. We intentionally keep the
        // in-memory entry around (unlike `request_approval`) so the SDK can
        // still see the result on its next poll. A separate periodic cleanup
        // task (future work) can age out TimedOut entries; for now the leak
        // is bounded by realistic approval volumes.
        let pending = self.pending.clone();
        let pool = self.pool.clone();
        let req_id = request_id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            if let Some(mut entry) = pending.get_mut(&req_id) {
                if entry.request.status == ApprovalStatus::Pending {
                    entry.request.status = ApprovalStatus::TimedOut;
                    entry.request.decided_at = Some(Utc::now());
                    if let Some(pool) = pool {
                        let _ = sqlx::query(
                            "UPDATE approval_requests SET status = 'timeout' WHERE request_id = $1 AND status = 'pending'"
                        )
                        .bind(&req_id)
                        .execute(&pool)
                        .await;
                    }
                }
            }
        });

        Ok(request_id)
    }

    /// Submit a request and block until approved/denied/timed-out.
    // `workspace_id` / `project_id` are resolved at the route handler
    // via `state.agent_resolver.resolve(agent_id)`. `None` is the legitimate
    // "tenant-wide" / "agent not attached to a project" case. The gate stays
    // scope-agnostic; it just stores what the caller resolved.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_approval(
        &self,
        agent_id: &str,
        action: &str,
        resource: &str,
        context: serde_json::Value,
        tenant_id: &str,
        workspace_id: Option<Uuid>,
        project_id: Option<Uuid>,
    ) -> Result<ApprovalStatus, AgentumError> {
        let request_id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel::<ApprovalDecision>();

        let request = ApprovalRequest {
            request_id: request_id.clone(),
            agent_id: agent_id.to_string(),
            tenant_id: tenant_id.to_string(),
            workspace_id,
            project_id,
            action: action.to_string(),
            resource: resource.to_string(),
            context: context.clone(),
            created_at: Utc::now(),
            status: ApprovalStatus::Pending,
            decided_at: None,
            decided_by: None,
            reason: None,
            // Blocking oneshot path is single-approver only; the multi-approver
            // flow is served via `create_request` + polling.
            required_approvals: 1,
            approvals_received: Vec::new(),
        };

        self.pending.insert(
            request_id.clone(),
            PendingEntry {
                request,
                tx: Some(tx),
            },
        );

        // Persist to DB if pool is available — log warning on failure but don't abort the
        // in-memory gate (the agent blocking is more important than DB durability here)
        if let Some(ref pool) = self.pool {
            let now_str = Utc::now().to_rfc3339();
            let timeout_at = (Utc::now()
                + chrono::Duration::seconds(self.timeout.as_secs() as i64))
            .to_rfc3339();
            let context_json = context.to_string();
            // Mirror create_request: text-cast through `::uuid` for AnyPool.
            let workspace_id_str = workspace_id.map(|u| u.to_string()).unwrap_or_default();
            let project_id_str = project_id.map(|u| u.to_string()).unwrap_or_default();
            if let Err(e) = sqlx::query(
                "INSERT INTO approval_requests (request_id, tenant_id, agent_id, tool, resource, reason, requested_at, timeout_at, status, workspace_id, project_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', NULLIF($9,'')::uuid, NULLIF($10,'')::uuid) ON CONFLICT DO NOTHING"
            )
            .bind(&request_id)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(action)
            .bind(resource)
            .bind(context_json)
            .bind(now_str)
            .bind(timeout_at)
            .bind(workspace_id_str)
            .bind(project_id_str)
            .execute(pool)
            .await
            {
                tracing::warn!(
                    request_id,
                    agent_id,
                    error = %e,
                    "HITL: failed to persist approval_request to DB — request exists in-memory only"
                );
            }

            // Cross-replica fill (OPEN-01): peers rehydrate this pending row
            // with `tx: None` so a dashboard on another replica can list and
            // decide it. The local oneshot stays process-local; the
            // cross-replica wake-up flows back via `apply_terminal_from_notify`.
            let notify_payload = serde_json::json!({
                "action": "enqueue",
                "request_id": request_id,
                "tenant_id": tenant_id,
            })
            .to_string();
            fire_notify(pool, &notify_payload).await;
        }

        // Wait for decision or timeout
        let outcome = tokio::time::timeout(self.timeout, rx).await;

        let status = match outcome {
            Ok(Ok(decision)) => {
                if decision.approved {
                    ApprovalStatus::Approved
                } else {
                    ApprovalStatus::Denied
                }
            }
            Ok(Err(_)) => {
                // sender dropped — treat as denied
                ApprovalStatus::Denied
            }
            Err(_) => ApprovalStatus::TimedOut,
        };

        // Update stored request with final status.
        // Timed-out entries are removed immediately: decide() rejects non-Pending
        // requests, so a timed-out entry can never be acted on.  The DB holds the
        // durable record.  Without this removal the map grows without bound, leaking
        // ~1 KB per entry (request context + oneshot channel) for every slow operator.
        match &status {
            ApprovalStatus::TimedOut => {
                self.pending.remove(&request_id);
            }
            _ => {
                if let Some(mut entry) = self.pending.get_mut(&request_id) {
                    entry.request.status = status.clone();
                    entry.request.decided_at = Some(Utc::now());
                }
            }
        }

        Ok(status)
    }

    /// Human operator calls this to approve or deny a pending request.
    ///
    /// Multi-approver semantics:
    ///  * **Deny short-circuits** — any single denial finalises the request
    ///    as `Denied`, regardless of how many approvers are required.
    ///  * **Approval accumulates** — each distinct approver's approval is
    ///    pushed onto `approvals_received`. Once the count reaches
    ///    `required_approvals`, the request finalises as `Approved`.
    ///  * **Idempotent re-approval** — if `decision.decided_by` has already
    ///    approved this request, the call is a no-op (returns Ok without
    ///    re-persisting or re-sending the oneshot). This keeps the decide
    ///    endpoint retry-safe under dashboard double-click / network-retry
    ///    scenarios. A second caller with the *same* email cannot push the
    ///    count past the threshold on their own.
    ///  * **Mixed approve-then-deny** — if the same approver first approved
    ///    and then denies, the denial is recorded and the request finalises
    ///    as Denied (denies are always authoritative).
    pub async fn decide(
        &self,
        request_id: &str,
        decision: ApprovalDecision,
    ) -> Result<(), AgentumError> {
        // Snapshot the current state and classify the incoming decision.
        // `Snapshot` carries what we need to execute the DB writes outside
        // the DashMap shard lock (holding the lock across `.await` would
        // deadlock the runtime on contention).
        enum Action {
            /// Same approver re-approving — do nothing, return Ok.
            NoOp,
            /// Accumulate the approval but stay `Pending`.
            Accumulate,
            /// Finalise the request. `final_status` is Approved or Denied.
            Finalise { final_status: ApprovalStatus },
        }

        // `notify_tenant_id` is captured under the read lock so the
        // cross-replica NOTIFY can carry the owning tenant (peers can still
        // re-query by request_id if absent).
        let (action, notify_tenant_id) = {
            let entry = self.pending.get(request_id).ok_or_else(|| {
                AgentumError::Gateway(format!("approval request not found: {request_id}"))
            })?;
            if entry.request.status != ApprovalStatus::Pending {
                return Err(AgentumError::Gateway(format!(
                    "request {request_id} is already {:?}",
                    entry.request.status
                )));
            }
            let notify_tenant_id = entry.request.tenant_id.clone();

            let action = if !decision.approved {
                // Any denial finalises immediately.
                Action::Finalise {
                    final_status: ApprovalStatus::Denied,
                }
            } else {
                // Idempotency check — same approver, same decision direction.
                // A prior *denial* from this email would have terminated the
                // request, so anything in `approvals_received` is an approval.
                let already_approved = entry
                    .request
                    .approvals_received
                    .iter()
                    .any(|d| d.decided_by == decision.decided_by);
                if already_approved {
                    Action::NoOp
                } else {
                    let next_count = entry.request.approvals_received.len() as u32 + 1;
                    if next_count >= entry.request.required_approvals {
                        Action::Finalise {
                            final_status: ApprovalStatus::Approved,
                        }
                    } else {
                        Action::Accumulate
                    }
                }
            };
            (action, notify_tenant_id)
        }; // shard read-lock released here

        if matches!(action, Action::NoOp) {
            // No state change; nothing to persist. The caller sees Ok(()),
            // the dashboard re-query shows the same in-memory state.
            return Ok(());
        }

        // Persist to DB FIRST — if the write fails we return an error and the
        // agent/dashboard can retry. The `approval_decisions` row records
        // *this* individual decision; the `approval_requests` UPDATE only
        // runs when the request terminates.
        if let Some(ref pool) = self.pool {
            let decided_at = Utc::now().to_rfc3339();
            let comment = decision.reason.as_deref().unwrap_or("").to_string();

            // Always record the individual decision (approve or deny) on
            // terminal transitions + on accumulate. `ON CONFLICT DO NOTHING`
            // (on `(request_id, decided_by)`) is defence-in-depth against a
            // stale in-memory check; the in-memory idempotency check above
            // already covers the happy path.
            let approved_flag: i16 = if decision.approved { 1 } else { 0 };
            if let Err(e) = sqlx::query(
                "INSERT INTO approval_decisions (request_id, approved, decided_by, reason, decided_at) VALUES ($1, $2, $3, NULLIF($4, ''), $5) ON CONFLICT DO NOTHING"
            )
            .bind(request_id)
            .bind(approved_flag)
            .bind(&decision.decided_by)
            .bind(&comment)
            .bind(&decided_at)
            .execute(pool)
            .await
            {
                // approval_decisions table may not exist yet on pre-migration-041 deployments.
                // Fall back to updating only approval_requests (single-approver behaviour).
                tracing::warn!(
                    request_id,
                    error = %e,
                    "HITL: failed to insert approval_decisions row — pre-migration-041 schema? continuing with approval_requests only"
                );
            }

            if let Action::Finalise { ref final_status } = action {
                let status_str = match final_status {
                    ApprovalStatus::Approved => "approved",
                    ApprovalStatus::Denied => "denied",
                    // Terminal sweeper states aren't produced by decide().
                    _ => "pending",
                };
                sqlx::query(
                    "UPDATE approval_requests SET status = $1, decided_by = $2, decided_at = $3, comment = NULLIF($4, '') WHERE request_id = $5"
                )
                .bind(status_str)
                .bind(&decision.decided_by)
                .bind(&decided_at)
                .bind(&comment)
                .bind(request_id)
                .execute(pool)
                .await
                .map_err(AgentumError::Database)?;

                // Cross-replica wake-up (OPEN-01): tell peers the request
                // reached a terminal status so a replica holding a blocking
                // `request_approval` caller can unblock it, and dashboards on
                // other replicas drop it from their pending list.
                let notify_payload = serde_json::json!({
                    "action": "decide",
                    "request_id": request_id,
                    "tenant_id": notify_tenant_id,
                    "status": status_str,
                })
                .to_string();
                fire_notify(pool, &notify_payload).await;
            }
        }

        // Apply the in-memory transition. Hold the write-lock only for this
        // block — the oneshot send happens after release so a slow receiver
        // can't stall the DashMap shard.
        let (tx, outbound_decision) = {
            let mut entry = match self.pending.get_mut(request_id) {
                Some(e) => e,
                None => return Ok(()), // raced with timeout removal — already gone
            };

            match &action {
                Action::NoOp => (None, None),
                Action::Accumulate => {
                    entry.request.approvals_received.push(decision.clone());
                    // Request stays Pending; dashboard sees progress via
                    // `approvals_received.len()` / `required_approvals`.
                    (None, None)
                }
                Action::Finalise { final_status } => {
                    entry.request.approvals_received.push(decision.clone());
                    entry.request.decided_by = Some(decision.decided_by.clone());
                    entry.request.reason = decision.reason.clone();
                    entry.request.decided_at = Some(Utc::now());
                    entry.request.status = final_status.clone();
                    (entry.tx.take(), Some(decision))
                }
            }
        }; // shard write-lock released here

        if let (Some(tx), Some(d)) = (tx, outbound_decision) {
            let _ = tx.send(d);
        }

        Ok(())
    }

    /// List all pending (unanswered) requests across all tenants.
    /// Use `list_pending_for_tenant` for tenant-scoped dashboard views.
    pub fn list_pending(&self) -> Vec<ApprovalRequest> {
        self.pending
            .iter()
            .filter(|e| e.request.status == ApprovalStatus::Pending)
            .map(|e| e.request.clone())
            .collect()
    }

    /// List pending requests scoped to a single tenant.
    /// SuperAdmins should call `list_pending()` to see all tenants.
    pub fn list_pending_for_tenant(&self, tenant_id: &str) -> Vec<ApprovalRequest> {
        self.pending
            .iter()
            .filter(|e| {
                e.request.status == ApprovalStatus::Pending && e.request.tenant_id == tenant_id
            })
            .map(|e| e.request.clone())
            .collect()
    }

    /// Tenant-scoped + optional project-allowlist filter.
    ///
    /// Semantics:
    /// * `allowed_project_ids = None` → SuperAdmin path; no project filter, all
    ///   tenant requests visible (use `list_pending()` for cross-tenant view).
    /// * `allowed_project_ids = Some(&[])` → deny-all (operator has no
    ///   project-scoped grants); only tenant-wide requests (`project_id =
    ///   None`) remain visible. Matches the tenant-wide audit semantics:
    ///   tenant-wide rows pre-date the workspace concept and stay visible to
    ///   anyone with TenantRead.
    /// * `allowed_project_ids = Some(&[ids])` → visible iff the request's
    ///   `project_id ∈ ids` OR `project_id is None` (tenant-wide).
    pub fn list_pending_for_tenant_filtered(
        &self,
        tenant_id: &str,
        allowed_project_ids: Option<&[Uuid]>,
    ) -> Vec<ApprovalRequest> {
        self.pending
            .iter()
            .filter(|e| {
                let r = &e.request;
                if r.status != ApprovalStatus::Pending || r.tenant_id != tenant_id {
                    return false;
                }
                match (allowed_project_ids, r.project_id) {
                    // SuperAdmin / unfiltered tenant view.
                    (None, _) => true,
                    // Tenant-wide request is visible to anyone with TenantRead.
                    (Some(_), None) => true,
                    // Project-scoped request: must be in the operator's allowlist.
                    (Some(allow), Some(pid)) => allow.contains(&pid),
                }
            })
            .map(|e| e.request.clone())
            .collect()
    }

    /// Get a specific request by ID.
    pub fn get(&self, request_id: &str) -> Option<ApprovalRequest> {
        self.pending.get(request_id).map(|e| e.request.clone())
    }

    /// Rehydrate a single pending request from the DB into the in-memory map.
    ///
    /// Cross-replica fill (OPEN-01): when a peer replica enqueues a new
    /// approval and fires `pg_notify(HITL_PENDING_NOTIFY_CHANNEL, {action:
    /// "enqueue", ..})`, the listening bridge calls this to make the request
    /// visible (list + decide) on this replica too. Scoped to one row, this
    /// mirrors the inner loop of [`load_pending_from_db`]. Guarded with
    /// `entry(..).or_insert_with(..)` so it never overwrites a live entry
    /// (e.g. one carrying a blocking oneshot on the replica that created it);
    /// the rehydrated copy always has `tx: None`.
    pub async fn load_single_from_db(&self, request_id: &str) {
        let Some(ref pool) = self.pool else { return };

        // Skip the DB round-trip if we already hold this entry — avoids
        // clobbering a live oneshot and keeps duplicate NOTIFYs cheap.
        if self.pending.contains_key(request_id) {
            return;
        }

        use sqlx::Row;
        let row = sqlx::query(
            "SELECT request_id, agent_id, tenant_id, tool, resource, reason, \
             requested_at, status, required_approvals, \
             workspace_id::text AS workspace_id, project_id::text AS project_id \
             FROM approval_requests WHERE request_id = $1 AND status = 'pending'",
        )
        .bind(request_id)
        .fetch_optional(pool)
        .await
        .unwrap_or_default();

        let Some(row) = row else { return };

        let request_id_s: String = row.get("request_id");
        let agent_id: String = row.get("agent_id");
        let tool: String = row.get("tool");
        let resource: Option<String> = row.try_get("resource").ok().flatten();
        let reason: Option<String> = row.try_get("reason").ok().flatten();
        let requested_at: String = row.get("requested_at");
        let tenant_id: String = row.try_get("tenant_id").ok().flatten().unwrap_or_default();
        let required_approvals: u32 = row
            .try_get::<i32, _>("required_approvals")
            .ok()
            .map(|n| n.max(1) as u32)
            .unwrap_or(1);
        let workspace_id: Option<Uuid> = row
            .try_get::<Option<String>, _>("workspace_id")
            .ok()
            .flatten()
            .and_then(|s| Uuid::parse_str(&s).ok());
        let project_id: Option<Uuid> = row
            .try_get::<Option<String>, _>("project_id")
            .ok()
            .flatten()
            .and_then(|s| Uuid::parse_str(&s).ok());

        let mut req = ApprovalRequest {
            request_id: request_id_s.clone(),
            agent_id,
            tenant_id,
            workspace_id,
            project_id,
            action: tool,
            resource: resource.unwrap_or_default(),
            context: serde_json::from_str(&reason.unwrap_or_default())
                .unwrap_or(serde_json::Value::Null),
            created_at: chrono::DateTime::parse_from_rfc3339(&requested_at)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|e| {
                    tracing::warn!(raw = %requested_at, error = %e, "HITL timestamp parse failed — returning Unix epoch as sentinel");
                    chrono::DateTime::UNIX_EPOCH
                }),
            status: ApprovalStatus::Pending,
            decided_at: None,
            decided_by: None,
            reason: None,
            required_approvals,
            approvals_received: Vec::new(),
        };

        // Rehydrate partial-approval state so the remaining approvers are
        // still enforced after the fill.
        let decision_rows = sqlx::query(
            "SELECT approved, decided_by, reason FROM approval_decisions \
             WHERE request_id = $1 ORDER BY decided_at ASC",
        )
        .bind(&req.request_id)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        for d in decision_rows {
            let approved: i16 = d.try_get("approved").unwrap_or(0);
            let decided_by: String = d.try_get("decided_by").unwrap_or_default();
            let reason: Option<String> = d.try_get("reason").ok().flatten();
            req.approvals_received.push(ApprovalDecision {
                approved: approved != 0,
                decided_by,
                reason,
            });
        }

        // `or_insert_with` so a concurrent live insert (the creating replica)
        // wins over the rehydrated `tx: None` copy.
        self.pending
            .entry(request_id_s)
            .or_insert_with(|| PendingEntry {
                request: req,
                tx: None,
            });
    }

    /// Apply a terminal decision received via cross-replica NOTIFY (OPEN-01).
    ///
    /// The DB is already authoritative (the deciding replica wrote the
    /// `approval_requests` UPDATE before firing the NOTIFY); this only syncs
    /// the in-memory copy on a peer. If this replica happens to hold a
    /// blocking `request_approval` caller (its `tx` is `Some`), the oneshot is
    /// fired so the waiting agent unblocks instead of hanging until timeout.
    ///
    /// No-op if the request isn't in this replica's map, if it's already
    /// terminal, or if `status` isn't a recognised terminal value.
    pub fn apply_terminal_from_notify(&self, request_id: &str, status: &str) {
        let final_status = match status {
            "approved" => ApprovalStatus::Approved,
            "denied" => ApprovalStatus::Denied,
            "timeout" => ApprovalStatus::TimedOut,
            _ => return,
        };

        let tx = {
            let Some(mut entry) = self.pending.get_mut(request_id) else {
                return;
            };
            if entry.request.status != ApprovalStatus::Pending {
                return;
            }
            entry.request.status = final_status.clone();
            entry.request.decided_at = Some(Utc::now());
            entry.tx.take()
        }; // shard write-lock released before the oneshot send

        if let Some(tx) = tx {
            let approved = final_status == ApprovalStatus::Approved;
            let _ = tx.send(ApprovalDecision {
                approved,
                decided_by: String::new(),
                reason: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn approve_unblocks_agent() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let gate2 = gate.clone();

        // Spawn the "agent" waiting for approval
        let agent_handle = tokio::spawn(async move {
            gate2
                .request_approval(
                    "agent-1",
                    "tool:stripe.charges.create",
                    "stripe-api",
                    serde_json::json!({"amount": 9999}),
                    agentum_core::SYSTEM_TENANT_ID_STR,
                    None,
                    None,
                )
                .await
                .unwrap()
        });

        // Give agent time to register the request
        tokio::time::sleep(Duration::from_millis(50)).await;

        let pending = gate.list_pending();
        assert_eq!(pending.len(), 1);
        let req_id = pending[0].request_id.clone();

        // Human approves
        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "operator@example.com".to_string(),
                reason: Some("reviewed and approved".to_string()),
            },
        )
        .await
        .unwrap();

        let status = agent_handle.await.unwrap();
        assert_eq!(status, ApprovalStatus::Approved);
    }

    #[tokio::test]
    async fn deny_unblocks_agent() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let gate2 = gate.clone();

        let agent_handle = tokio::spawn(async move {
            gate2
                .request_approval(
                    "agent-1",
                    "tool:delete_all",
                    "db",
                    serde_json::json!({}),
                    agentum_core::SYSTEM_TENANT_ID_STR,
                    None,
                    None,
                )
                .await
                .unwrap()
        });

        tokio::time::sleep(Duration::from_millis(50)).await;

        let pending = gate.list_pending();
        let req_id = pending[0].request_id.clone();

        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: false,
                decided_by: "admin@example.com".to_string(),
                reason: Some("too dangerous".to_string()),
            },
        )
        .await
        .unwrap();

        let status = agent_handle.await.unwrap();
        assert_eq!(status, ApprovalStatus::Denied);
    }

    #[tokio::test]
    async fn timeout_returns_timed_out() {
        let gate = HumanApprovalGate::new(Duration::from_millis(100));

        let status = gate
            .request_approval(
                "agent-x",
                "tool:slow",
                "api",
                serde_json::json!({}),
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
            )
            .await
            .unwrap();

        assert_eq!(status, ApprovalStatus::TimedOut);
    }

    #[tokio::test]
    async fn create_request_returns_id_and_supports_decide() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let req_id = gate
            .create_request(
                "agent-x",
                "http.post",
                "api.example.com",
                serde_json::json!({"path": "/sensitive"}),
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                Some("sess-1"),
                Some("Agent wants to call sensitive endpoint"),
                None,
                1,
            )
            .await
            .unwrap();

        let pending = gate.list_pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].request_id, req_id);
        assert_eq!(pending[0].agent_id, "agent-x");

        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "operator@example.com".into(),
                reason: None,
            },
        )
        .await
        .unwrap();

        let req = gate.get(&req_id).unwrap();
        assert_eq!(req.status, ApprovalStatus::Approved);
    }

    #[tokio::test]
    async fn create_request_marks_timed_out_on_timeout() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_millis(50)));
        let req_id = gate
            .create_request(
                "agent-x",
                "http.delete",
                "api.example.com",
                serde_json::Value::Null,
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                1,
            )
            .await
            .unwrap();

        // Sweeper fires after 50ms; allow margin so the test isn't flaky.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let req = gate
            .get(&req_id)
            .expect("entry should still be present after timeout for SDK polling");
        assert_eq!(req.status, ApprovalStatus::TimedOut);
        assert!(req.decided_at.is_some());
    }

    #[tokio::test]
    async fn decide_on_nonexistent_request_errors() {
        let gate = HumanApprovalGate::new(Duration::from_secs(5));
        let result = gate
            .decide(
                "nonexistent-id",
                ApprovalDecision {
                    approved: true,
                    decided_by: "op".to_string(),
                    reason: None,
                },
            )
            .await;
        assert!(result.is_err());
    }

    // ── Multi-approver ─────────────────────────────────────────────────────

    async fn create_two_approver_request(gate: &Arc<HumanApprovalGate>) -> String {
        gate.create_request(
            "agent-multi",
            "http.post",
            "api.example.com",
            serde_json::json!({"amount": 50_000}),
            agentum_core::SYSTEM_TENANT_ID_STR,
            None,
            None,
            Some("sess-multi"),
            Some("High-value claim needs dual approval"),
            None,
            2,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn multi_approver_requires_all_approvals_before_finalising() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let req_id = create_two_approver_request(&gate).await;

        // First approval — request stays pending, progress advances.
        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "alice@example.com".into(),
                reason: None,
            },
        )
        .await
        .unwrap();

        let after_first = gate.get(&req_id).unwrap();
        assert_eq!(after_first.status, ApprovalStatus::Pending);
        assert_eq!(after_first.approvals_received.len(), 1);
        assert_eq!(
            after_first.approvals_received[0].decided_by,
            "alice@example.com"
        );
        assert_eq!(after_first.required_approvals, 2);

        // Second approver — request finalises.
        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "bob@example.com".into(),
                reason: Some("reviewed and co-signed".into()),
            },
        )
        .await
        .unwrap();

        let after_second = gate.get(&req_id).unwrap();
        assert_eq!(after_second.status, ApprovalStatus::Approved);
        assert_eq!(after_second.approvals_received.len(), 2);
        assert!(after_second
            .approvals_received
            .iter()
            .any(|d| d.decided_by == "alice@example.com"));
        assert!(after_second
            .approvals_received
            .iter()
            .any(|d| d.decided_by == "bob@example.com"));
    }

    #[tokio::test]
    async fn multi_approver_same_approver_twice_is_noop() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let req_id = create_two_approver_request(&gate).await;

        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "alice@example.com".into(),
                reason: None,
            },
        )
        .await
        .unwrap();

        // Same approver again — should be a no-op (idempotent). Cannot
        // single-handedly push the count to `required_approvals`.
        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "alice@example.com".into(),
                reason: None,
            },
        )
        .await
        .unwrap();

        let req = gate.get(&req_id).unwrap();
        assert_eq!(req.status, ApprovalStatus::Pending);
        assert_eq!(req.approvals_received.len(), 1);
    }

    #[tokio::test]
    async fn multi_approver_single_denial_finalises_immediately() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let req_id = create_two_approver_request(&gate).await;

        // First approver approves.
        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "alice@example.com".into(),
                reason: None,
            },
        )
        .await
        .unwrap();

        // Second approver denies — deny short-circuits even though the
        // request was 1/2 and an approve would also have finalised it.
        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: false,
                decided_by: "bob@example.com".into(),
                reason: Some("insufficient justification".into()),
            },
        )
        .await
        .unwrap();

        let req = gate.get(&req_id).unwrap();
        assert_eq!(req.status, ApprovalStatus::Denied);
        assert_eq!(req.decided_by.as_deref(), Some("bob@example.com"));
        // Both decisions are recorded for audit purposes.
        assert_eq!(req.approvals_received.len(), 2);
    }

    #[tokio::test]
    async fn multi_approver_denial_wins_before_any_approval() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let req_id = create_two_approver_request(&gate).await;

        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: false,
                decided_by: "alice@example.com".into(),
                reason: Some("policy violation".into()),
            },
        )
        .await
        .unwrap();

        let req = gate.get(&req_id).unwrap();
        assert_eq!(req.status, ApprovalStatus::Denied);
    }

    #[tokio::test]
    async fn multi_approver_required_value_is_clamped_to_one_through_ten() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        // Gate layer clamps `0` up to 1 and `999` down to 10 (defence against
        // buggy callers; the route layer validates 1..=10 before this point).
        let req_id_low = gate
            .create_request(
                "agent-x",
                "a",
                "r",
                serde_json::Value::Null,
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                0,
            )
            .await
            .unwrap();
        assert_eq!(gate.get(&req_id_low).unwrap().required_approvals, 1);

        let req_id_high = gate
            .create_request(
                "agent-x",
                "a",
                "r",
                serde_json::Value::Null,
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                999,
            )
            .await
            .unwrap();
        assert_eq!(gate.get(&req_id_high).unwrap().required_approvals, 10);
    }

    #[tokio::test]
    async fn multi_approver_oneshot_fires_only_on_finalisation() {
        // Exercises the blocking `request_approval` waiter path: it uses
        // required_approvals=1, so a single decide should unblock it. This
        // guards against a regression where the new multi-approver branch
        // accidentally stops firing the oneshot for single-approver requests.
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(5)));
        let gate_for_agent = gate.clone();

        let handle = tokio::spawn(async move {
            gate_for_agent
                .request_approval(
                    "agent-one",
                    "tool:x",
                    "res",
                    serde_json::Value::Null,
                    agentum_core::SYSTEM_TENANT_ID_STR,
                    None,
                    None,
                )
                .await
                .unwrap()
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let pending = gate.list_pending();
        assert_eq!(pending.len(), 1);
        let req_id = pending[0].request_id.clone();
        assert_eq!(pending[0].required_approvals, 1);

        gate.decide(
            &req_id,
            ApprovalDecision {
                approved: true,
                decided_by: "operator@example.com".into(),
                reason: None,
            },
        )
        .await
        .unwrap();

        let status = handle.await.unwrap();
        assert_eq!(status, ApprovalStatus::Approved);
    }

    // ── Cross-replica persistence + notify (OPEN-01) ───────────────────────

    /// Cross-replica wake-up (in-memory, no DB needed).
    ///
    /// A blocking `request_approval` caller is registered on this replica's
    /// gate. When a peer replica's operator decides, that replica fires the
    /// `agentum_hitl_pending` NOTIFY; the bridge here calls
    /// `apply_terminal_from_notify`, which must wake the local blocking caller
    /// exactly as a local `decide` would — without any DB decide call. This is
    /// the path that the bare workspace test suite (no SQLite driver) can
    /// exercise; the DB-backed enqueue fill is covered by the `#[ignore]`d
    /// Postgres test below.
    #[tokio::test]
    async fn cross_replica_decide_wakes_blocker() {
        let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(60)));
        let gate2 = gate.clone();

        // A blocking agent waits on this replica's oneshot.
        let agent_handle = tokio::spawn(async move {
            gate2
                .request_approval(
                    "agent-1",
                    "tool:stripe.charges.create",
                    "stripe-api",
                    serde_json::json!({"amount": 9999}),
                    agentum_core::SYSTEM_TENANT_ID_STR,
                    None,
                    None,
                )
                .await
                .unwrap()
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let req_id = gate.list_pending()[0].request_id.clone();

        // A peer replica's operator approved → this replica receives the
        // NOTIFY and applies it in-memory, which must wake the blocking
        // caller. No real `decide` call is made here.
        gate.apply_terminal_from_notify(&req_id, "approved");

        let status = agent_handle.await.unwrap();
        assert_eq!(status, ApprovalStatus::Approved);
    }

    /// `apply_terminal_from_notify` is a no-op when the request is absent or
    /// already terminal, and ignores unrecognised statuses. Pure in-memory.
    #[tokio::test]
    async fn apply_terminal_from_notify_is_safe_noop() {
        let gate = HumanApprovalGate::new(Duration::from_secs(60));
        // Absent request — no panic, no insert.
        gate.apply_terminal_from_notify("missing-id", "approved");
        assert!(gate.get("missing-id").is_none());

        // Seed a pending request via the non-blocking path (no pool).
        let req_id = gate
            .create_request(
                "agent-x",
                "http.post",
                "api.example.com",
                serde_json::Value::Null,
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                1,
            )
            .await
            .unwrap();

        // Unknown status string — left untouched.
        gate.apply_terminal_from_notify(&req_id, "bogus");
        assert_eq!(gate.get(&req_id).unwrap().status, ApprovalStatus::Pending);

        // Recognised terminal — applied.
        gate.apply_terminal_from_notify(&req_id, "denied");
        assert_eq!(gate.get(&req_id).unwrap().status, ApprovalStatus::Denied);

        // Already terminal — second NOTIFY is a no-op (status unchanged).
        gate.apply_terminal_from_notify(&req_id, "approved");
        assert_eq!(gate.get(&req_id).unwrap().status, ApprovalStatus::Denied);
    }

    /// DB-backed cross-replica enqueue fill. Requires a live Postgres via
    /// `TEST_DATABASE_URL` (the workspace `sqlx` build has no SQLite driver),
    /// mirroring the `cache_warmup` test gating. Replica A persists a pending
    /// request; replica B (same pool, empty map) rehydrates it via
    /// `load_single_from_db` on receipt of the enqueue NOTIFY.
    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn cross_replica_enqueue_visible() {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        // `max_connections(1)` so the per-connection `SET search_path` sticks
        // for every query in the test (mirrors `cache_warmup::setup_db`). This
        // test has no blocking `request_approval` caller, so a single
        // connection can't deadlock.
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to TEST_DATABASE_URL");
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create test schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("run migrations");

        // Replica A enqueues a request (persists to the shared DB).
        let gate_a = HumanApprovalGate::with_pool(Duration::from_secs(60), pool.clone());
        let req_id = gate_a
            .create_request(
                "agent-x",
                "http.post",
                "api.example.com",
                serde_json::json!({"path": "/sensitive"}),
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                Some("sess-1"),
                Some("needs approval"),
                None,
                1,
            )
            .await
            .unwrap();

        // Replica B shares the pool but has an empty in-memory map.
        let gate_b = HumanApprovalGate::with_pool(Duration::from_secs(60), pool.clone());
        assert!(gate_b.get(&req_id).is_none());

        // Simulate the NOTIFY-driven fill on replica B.
        gate_b.load_single_from_db(&req_id).await;

        let filled = gate_b
            .get(&req_id)
            .expect("replica B should see the request");
        assert_eq!(filled.status, ApprovalStatus::Pending);
        assert_eq!(filled.agent_id, "agent-x");
        assert_eq!(filled.tenant_id, agentum_core::SYSTEM_TENANT_ID_STR);
        // Idempotent: a duplicate NOTIFY must not double-insert or clobber.
        gate_b.load_single_from_db(&req_id).await;
        assert_eq!(gate_b.list_pending().len(), 1);

        sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
            .execute(&pool)
            .await
            .ok();
    }
}
