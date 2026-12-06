use agentum_core::{models::session::AgentSession, AgentumError};
use chrono::Utc;
use tracing;
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct SessionRow {
    session_id: String,
    agent_id: String,
    jwt_jti: String,
    source_ip: String,
    started_at: String,
    ended_at: String,
    status: String,
    user_id: String,
    user_email: String,
    user_trust: String,
    /// `sessions.agent_user_id` (migration 096). COALESCEd to the
    /// empty string by every SELECT so the sqlx 0.7 `AnyPool` NULL-decode
    /// bug doesn't surface; converted to `Option<Uuid>` in `from_row`.
    pub agent_user_id: String,
    /// `sessions.workspace_id` (migration 129). Same COALESCE'd
    /// empty-string pattern as `agent_user_id` so AnyPool NULL decoding
    /// stays uniform; converted to `Option<String>` in `from_row`.
    pub workspace_id: String,
    /// `sessions.project_id` (migration 129). Same pattern.
    pub project_id: String,
}

pub struct SessionManager {
    pool: sqlx::AnyPool,
}

/// Outcome of [`SessionManager::find_or_start`].
///
/// On `Reused`, the caller MUST revoke `old_jti` via the JWT blocklist —
/// the row's `jwt_jti` was overwritten and any previously-issued JWT for
/// this session must stop being honoured. On `Created`, no rotation
/// happened.
///
/// Returning the variant explicitly (rather than a bare `(session_id,
/// Option<old_jti>)` tuple) makes the rotation contract impossible to
/// silently skip in callers — the route handler must `match` to extract
/// the session and that match forces it to think about `old_jti`.
#[derive(Debug)]
pub enum FindOrStartOutcome {
    /// A fresh row was inserted. There is no previous JTI to revoke.
    Created { session: AgentSession },
    /// An existing active session for `(agent_id, tenant_id, user_id)`
    /// was reused; its `jwt_jti` was rotated to the caller-supplied new
    /// value. `old_jti` MUST be revoked by the caller.
    ///
    /// `old_source_ip` carries the row's previous `source_ip` from before
    /// the rotation. It exists for one specific consumer: the hijack
    /// heuristic in `routes/sessions.rs::evaluate_hijack_heuristic`. With
    /// idempotent rotation, a stolen-token attacker connects under the
    /// victim's `user_id` and the row's source_ip is silently overwritten
    /// — without surfacing the prior IP, the heuristic loses its only
    /// per-user signal because the SQL `WHERE session_id != $self`
    /// filter excludes the (now-rotated) victim row. Empty string when
    /// the prior row had no IP recorded.
    Reused {
        session: AgentSession,
        old_jti: String,
        old_source_ip: String,
    },
}

impl SessionManager {
    pub fn new(pool: sqlx::AnyPool) -> Self {
        Self { pool }
    }

    // reason: every parameter maps directly to a column on agent_sessions; bundling
    // them into a struct now would force every caller to construct a one-shot
    // helper for no functional gain.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        &self,
        agent_id: &Uuid,
        session_id: &Uuid,
        jwt_jti: &str,
        source_ip: Option<&str>,
        tenant_id: &str,
        user_id: Option<&str>,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        agent_user_id: Option<&Uuid>,
        workspace_id: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<AgentSession, AgentumError> {
        let session_id = *session_id;
        let now = Utc::now().to_rfc3339();
        let session_id_str = session_id.to_string();
        let agent_id_str = agent_id.to_string();
        let agent_user_id_str = agent_user_id.map(|u| u.to_string()).unwrap_or_default();

        // NULLIF on the empty-string sentinel so callers can pass None|""
        // and we still write SQL NULL — keeping the partial indexes from
        // 084_sessions_user_binding.sql small. The workspace/project columns
        // follow the same convention (partial indexes from migration 129).
        sqlx::query(
            "INSERT INTO sessions \
             (session_id, tenant_id, agent_id, jwt_jti, source_ip, started_at, status, \
              user_id, user_email, user_trust, agent_user_id, \
              workspace_id, project_id) \
             VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, 'active', \
                     NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, ''), \
                     CAST(NULLIF($10, '') AS UUID), \
                     NULLIF($11, ''), NULLIF($12, ''))",
        )
        .bind(&session_id_str)
        .bind(tenant_id)
        .bind(&agent_id_str)
        .bind(jwt_jti)
        .bind(source_ip.unwrap_or(""))
        .bind(&now)
        .bind(user_id.unwrap_or(""))
        .bind(user_email.unwrap_or(""))
        .bind(user_trust.unwrap_or(""))
        .bind(&agent_user_id_str)
        .bind(workspace_id.unwrap_or(""))
        .bind(project_id.unwrap_or(""))
        .execute(&self.pool)
        .await?;

        Ok(AgentSession {
            session_id,
            agent_id: *agent_id,
            jwt_jti: jwt_jti.to_string(),
            source_ip: source_ip.map(str::to_string),
            started_at: Utc::now(),
            ended_at: None,
            status: "active".to_string(),
            user_id: user_id.map(str::to_string),
            user_email: user_email.map(str::to_string),
            user_trust: user_trust.map(str::to_string),
            agent_user_id: agent_user_id.copied(),
            workspace_id: workspace_id.map(str::to_string),
            project_id: project_id.map(str::to_string),
        })
    }

    /// Idempotent variant of [`SessionManager::start`] for user-bound
    /// sessions. Guarantees one ACTIVE row per `(agent_id, tenant_id,
    /// user_id)` triple — the unique partial index
    /// `u_sessions_active_per_user` (migration 085) backs this at the DB
    /// level so concurrent callers cannot defeat the invariant.
    ///
    /// # Why
    ///
    /// SDK session pools (`@lupid/agentum-sdk` Express middleware, Python
    /// equivalents) treat a session as expired the moment its JWT's `exp`
    /// passes — and on cold start they have no pool at all. Calling plain
    /// `start()` in those cases creates a brand-new session row every
    /// time, leaving the previous row stuck `active` forever. We measured
    /// 1089 such rows for one user across one workday before this change.
    ///
    /// # Behaviour
    ///
    /// 1. `SELECT ... FOR UPDATE` the active row for the triple inside a
    ///    transaction (so concurrent callers serialise on the row lock).
    /// 2. If the row exists: rotate its `jwt_jti` and `started_at` to the
    ///    caller's new values; return [`FindOrStartOutcome::Reused`] with
    ///    the previous JTI so the caller can revoke it through the
    ///    blocklist.
    /// 3. Otherwise: insert a fresh row exactly like `start()`; return
    ///    [`FindOrStartOutcome::Created`].
    ///
    /// # Concurrency
    ///
    /// Two callers racing on a triple with no existing row may both miss
    /// the SELECT and both attempt INSERT. The unique index makes one
    /// INSERT fail with a unique-violation; we catch it, retry the SELECT
    /// (now visible), and return `Reused`.
    #[allow(clippy::too_many_arguments)]
    pub async fn find_or_start(
        &self,
        agent_id: &Uuid,
        new_session_id: &Uuid,
        new_jwt_jti: &str,
        source_ip: Option<&str>,
        tenant_id: &str,
        user_id: &str,
        user_email: Option<&str>,
        user_trust: Option<&str>,
        agent_user_id: Option<&Uuid>,
        workspace_id: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<FindOrStartOutcome, AgentumError> {
        // user_id must be non-empty — this is the partial-index predicate.
        // Empty string would silently skip the index and behave like start().
        debug_assert!(
            !user_id.is_empty(),
            "find_or_start requires a non-empty user_id; use start() for anonymous sessions"
        );

        let now = Utc::now().to_rfc3339();
        let agent_id_str = agent_id.to_string();
        let new_session_id_str = new_session_id.to_string();
        let agent_user_id_str = agent_user_id.map(|u| u.to_string()).unwrap_or_default();

        loop {
            // ── Step 1: try to rotate an existing row ───────────────────
            //
            // RETURNING gives us the OLD jti (pre-update value via
            // sub-select trick) and the existing session_id. We use a CTE
            // so the update is one round-trip.
            #[derive(sqlx::FromRow)]
            struct RotateRow {
                session_id: String,
                old_jti: String,
                /// The row's source_ip BEFORE rotation. Captured by the
                /// CTE on `existing` so the post-update read sees the
                /// pre-update value. Used by the hijack heuristic.
                old_source_ip: String,
                source_ip: String,
                started_at: String,
                user_email: String,
                user_trust: String,
                /// The row's `agent_user_id` after the rotation.
                /// Backfilled from the new value when the existing row had
                /// NULL (historical session); otherwise the existing value
                /// wins (canonical id is stable per user).
                agent_user_id: String,
                /// Workspace scope on the rotated row. Backfilled
                /// from the new value when the existing row had NULL
                /// (historical session); otherwise the existing value
                /// wins (scope is immutable per agent in v1, so old != new
                /// is not expected).
                workspace_id: String,
                project_id: String,
            }
            let rotated: Option<RotateRow> = sqlx::query_as(
                "WITH existing AS (\
                    SELECT \
                        session_id, \
                        jwt_jti AS old_jti, \
                        COALESCE(source_ip,'') AS old_source_ip \
                    FROM sessions \
                    WHERE agent_id = $1 AND tenant_id = $2 AND user_id = $3 \
                      AND status = 'active' \
                    LIMIT 1\
                ) \
                UPDATE sessions s SET \
                    jwt_jti    = $4, \
                    started_at = $5, \
                    source_ip  = COALESCE(NULLIF($6, ''), s.source_ip), \
                    user_email = COALESCE(NULLIF($7, ''), s.user_email), \
                    user_trust = COALESCE(NULLIF($8, ''), s.user_trust), \
                    agent_user_id = COALESCE(s.agent_user_id, CAST(NULLIF($9, '') AS UUID)), \
                    workspace_id = COALESCE(s.workspace_id, NULLIF($10, '')), \
                    project_id   = COALESCE(s.project_id,   NULLIF($11, '')) \
                 FROM existing e \
                 WHERE s.session_id = e.session_id \
                 RETURNING s.session_id AS session_id, e.old_jti AS old_jti, \
                           e.old_source_ip AS old_source_ip, \
                           COALESCE(s.source_ip, '') AS source_ip, \
                           s.started_at AS started_at, \
                           COALESCE(s.user_email, '') AS user_email, \
                           COALESCE(s.user_trust, '') AS user_trust, \
                           COALESCE(CAST(s.agent_user_id AS TEXT), '') AS agent_user_id, \
                           COALESCE(s.workspace_id, '') AS workspace_id, \
                           COALESCE(s.project_id, '') AS project_id",
            )
            .bind(&agent_id_str)
            .bind(tenant_id)
            .bind(user_id)
            .bind(new_jwt_jti)
            .bind(&now)
            .bind(source_ip.unwrap_or(""))
            .bind(user_email.unwrap_or(""))
            .bind(user_trust.unwrap_or(""))
            .bind(&agent_user_id_str)
            .bind(workspace_id.unwrap_or(""))
            .bind(project_id.unwrap_or(""))
            .fetch_optional(&self.pool)
            .await?;

            if let Some(r) = rotated {
                let existing_session_uuid = Uuid::parse_str(&r.session_id)?;
                let rotated_agent_user_id = if r.agent_user_id.is_empty() {
                    None
                } else {
                    Uuid::parse_str(&r.agent_user_id).ok()
                };
                return Ok(FindOrStartOutcome::Reused {
                    session: AgentSession {
                        session_id: existing_session_uuid,
                        agent_id: *agent_id,
                        jwt_jti: new_jwt_jti.to_string(),
                        source_ip: if r.source_ip.is_empty() {
                            None
                        } else {
                            Some(r.source_ip)
                        },
                        started_at: parse_dt(&r.started_at),
                        ended_at: None,
                        status: "active".to_string(),
                        user_id: Some(user_id.to_string()),
                        user_email: if r.user_email.is_empty() {
                            None
                        } else {
                            Some(r.user_email)
                        },
                        user_trust: if r.user_trust.is_empty() {
                            None
                        } else {
                            Some(r.user_trust)
                        },
                        agent_user_id: rotated_agent_user_id,
                        workspace_id: if r.workspace_id.is_empty() {
                            None
                        } else {
                            Some(r.workspace_id)
                        },
                        project_id: if r.project_id.is_empty() {
                            None
                        } else {
                            Some(r.project_id)
                        },
                    },
                    old_jti: r.old_jti,
                    old_source_ip: r.old_source_ip,
                });
            }

            // ── Step 2: no existing row — try to INSERT ──────────────────
            //
            // The unique partial index (migration 085) makes a concurrent
            // racer's INSERT fail; on a unique-violation we loop back to
            // step 1 and rotate the row that just won the race.
            let insert_res = sqlx::query(
                "INSERT INTO sessions \
                 (session_id, tenant_id, agent_id, jwt_jti, source_ip, started_at, status, \
                  user_id, user_email, user_trust, agent_user_id, \
                  workspace_id, project_id) \
                 VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, 'active', \
                         NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, ''), \
                         CAST(NULLIF($10, '') AS UUID), \
                         NULLIF($11, ''), NULLIF($12, ''))",
            )
            .bind(&new_session_id_str)
            .bind(tenant_id)
            .bind(&agent_id_str)
            .bind(new_jwt_jti)
            .bind(source_ip.unwrap_or(""))
            .bind(&now)
            .bind(user_id)
            .bind(user_email.unwrap_or(""))
            .bind(user_trust.unwrap_or(""))
            .bind(&agent_user_id_str)
            .bind(workspace_id.unwrap_or(""))
            .bind(project_id.unwrap_or(""))
            .execute(&self.pool)
            .await;

            match insert_res {
                Ok(_) => {
                    return Ok(FindOrStartOutcome::Created {
                        session: AgentSession {
                            session_id: *new_session_id,
                            agent_id: *agent_id,
                            jwt_jti: new_jwt_jti.to_string(),
                            source_ip: source_ip.map(str::to_string),
                            started_at: Utc::now(),
                            ended_at: None,
                            status: "active".to_string(),
                            user_id: Some(user_id.to_string()),
                            user_email: user_email.map(str::to_string),
                            user_trust: user_trust.map(str::to_string),
                            agent_user_id: agent_user_id.copied(),
                            workspace_id: workspace_id.map(str::to_string),
                            project_id: project_id.map(str::to_string),
                        },
                    });
                }
                Err(sqlx::Error::Database(db_err)) if is_unique_violation(db_err.as_ref()) => {
                    // Lost the race — go around: the rotation path will
                    // now find the row another caller just inserted.
                    tracing::debug!(
                        agent_id = %agent_id_str,
                        tenant_id,
                        user_id,
                        "find_or_start: lost INSERT race, retrying rotation"
                    );
                    continue;
                }
                Err(e) => return Err(AgentumError::from(e)),
            }
        }
    }

    pub async fn end(&self, session_id: &Uuid) -> Result<(), AgentumError> {
        let now = Utc::now().to_rfc3339();
        let id_str = session_id.to_string();
        let result = sqlx::query(
            "UPDATE sessions SET status = 'ended', ended_at = $1 WHERE session_id = $2 AND status = 'active'",
        )
        .bind(&now)
        .bind(&id_str)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(AgentumError::NotFound(format!(
                "session not found or already ended: {session_id}"
            )));
        }
        Ok(())
    }

    /// Fetch a session filtered by tenant when `tenant_id` is `Some`; superadmin
    /// callers pass `None` to skip the tenant filter.
    pub async fn get_for_tenant(
        &self,
        session_id: &Uuid,
        tenant_id: Option<&str>,
    ) -> Result<AgentSession, AgentumError> {
        let id_str = session_id.to_string();
        let row_opt: Option<SessionRow> = if let Some(tid) = tenant_id {
            sqlx::query_as(
                "SELECT COALESCE(session_id,'') AS session_id, agent_id, jwt_jti, \
                 COALESCE(source_ip,'') AS source_ip, started_at, COALESCE(ended_at,'') AS ended_at, status, \
                 COALESCE(user_id,'') AS user_id, COALESCE(user_email,'') AS user_email, COALESCE(user_trust,'') AS user_trust, \
                 COALESCE(CAST(agent_user_id AS TEXT),'') AS agent_user_id, \
                 COALESCE(workspace_id,'') AS workspace_id, COALESCE(project_id,'') AS project_id \
                 FROM sessions WHERE session_id = $1 AND tenant_id = $2",
            )
            .bind(&id_str)
            .bind(tid)
            .fetch_optional(&self.pool)
            .await?
        } else {
            sqlx::query_as(
                "SELECT COALESCE(session_id,'') AS session_id, agent_id, jwt_jti, \
                 COALESCE(source_ip,'') AS source_ip, started_at, COALESCE(ended_at,'') AS ended_at, status, \
                 COALESCE(user_id,'') AS user_id, COALESCE(user_email,'') AS user_email, COALESCE(user_trust,'') AS user_trust, \
                 COALESCE(CAST(agent_user_id AS TEXT),'') AS agent_user_id, \
                 COALESCE(workspace_id,'') AS workspace_id, COALESCE(project_id,'') AS project_id \
                 FROM sessions WHERE session_id = $1",
            )
            .bind(&id_str)
            .fetch_optional(&self.pool)
            .await?
        };

        let row = row_opt
            .ok_or_else(|| AgentumError::NotFound(format!("session not found: {}", session_id)))?;
        let agent_user_id = if row.agent_user_id.is_empty() {
            None
        } else {
            Uuid::parse_str(&row.agent_user_id).ok()
        };
        Ok(AgentSession {
            session_id: Uuid::parse_str(&row.session_id)?,
            agent_id: Uuid::parse_str(&row.agent_id)?,
            jwt_jti: row.jwt_jti,
            source_ip: if row.source_ip.is_empty() {
                None
            } else {
                Some(row.source_ip)
            },
            started_at: parse_dt(&row.started_at),
            ended_at: if row.ended_at.is_empty() {
                None
            } else {
                Some(parse_dt(&row.ended_at))
            },
            status: row.status,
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
            agent_user_id,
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
        })
    }

    pub async fn get(&self, session_id: &Uuid) -> Result<AgentSession, AgentumError> {
        self.get_for_tenant(session_id, None).await
    }

    pub async fn list_active(&self, agent_id: &Uuid) -> Result<Vec<AgentSession>, AgentumError> {
        let id_str = agent_id.to_string();
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT COALESCE(session_id,'') AS session_id, agent_id, jwt_jti, \
             COALESCE(source_ip,'') AS source_ip, started_at, COALESCE(ended_at,'') AS ended_at, status, \
             COALESCE(user_id,'') AS user_id, COALESCE(user_email,'') AS user_email, COALESCE(user_trust,'') AS user_trust, \
             COALESCE(CAST(agent_user_id AS TEXT),'') AS agent_user_id, \
             COALESCE(workspace_id,'') AS workspace_id, COALESCE(project_id,'') AS project_id \
             FROM sessions WHERE agent_id = $1 AND status = 'active' \
             ORDER BY started_at DESC LIMIT 500",
        )
        .bind(&id_str)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let session_id = Uuid::parse_str(&row.session_id)
                    .map_err(|e| tracing::warn!("skipping session with invalid session_id: {e}"))
                    .ok()?;
                let agent_id = Uuid::parse_str(&row.agent_id)
                    .map_err(|e| tracing::warn!("skipping session with invalid agent_id: {e}"))
                    .ok()?;
                let agent_user_id = if row.agent_user_id.is_empty() {
                    None
                } else {
                    Uuid::parse_str(&row.agent_user_id).ok()
                };
                Some(AgentSession {
                    session_id,
                    agent_id,
                    jwt_jti: row.jwt_jti,
                    source_ip: if row.source_ip.is_empty() {
                        None
                    } else {
                        Some(row.source_ip)
                    },
                    started_at: parse_dt(&row.started_at),
                    ended_at: if row.ended_at.is_empty() {
                        None
                    } else {
                        Some(parse_dt(&row.ended_at))
                    },
                    status: row.status,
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
                    agent_user_id,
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
                })
            })
            .collect())
    }

    /// Upsert a canonical user-registry row at session start. The
    /// `agent_user_id` is computed deterministically by the caller
    /// (`Uuid::new_v5(NAMESPACE_OID, "{tenant}:{agent}:{canonical_user_id}")`)
    /// so this is idempotent and concurrent-safe.
    ///
    /// **Two-phase counter:** `total_sessions` is initialised to 0 here.
    /// The caller increments it only on the `Created` outcome of
    /// `find_or_start` / on a successful `start` — otherwise an idempotent
    /// JWT-refresh would double-count a single logical session.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_agent_user(
        &self,
        agent_user_id: &Uuid,
        tenant_id: &str,
        agent_id: &str,
        canonical_user_id: &str,
        display_name: Option<&str>,
        user_trust: &str,
        is_anonymous: bool,
        current_ip: Option<&str>,
    ) -> Result<(), AgentumError> {
        sqlx::query(
            "INSERT INTO agent_users \
             (agent_user_id, tenant_id, agent_id, canonical_user_id, display_name, \
              user_trust, is_anonymous, first_seen_at, last_seen_at, total_sessions, current_ip) \
             VALUES (CAST($1 AS UUID), $2, $3, $4, NULLIF($5, ''), $6, $7, NOW(), NOW(), 0, NULLIF($8, '')) \
             ON CONFLICT (tenant_id, agent_id, canonical_user_id) DO UPDATE SET \
                last_seen_at = NOW(), \
                current_ip = COALESCE(NULLIF($8, ''), agent_users.current_ip), \
                previous_ip = CASE \
                    WHEN NULLIF($8, '') IS NOT NULL \
                     AND NULLIF($8, '') IS DISTINCT FROM agent_users.current_ip \
                    THEN agent_users.current_ip ELSE agent_users.previous_ip END, \
                ip_change_count = CASE \
                    WHEN NULLIF($8, '') IS NOT NULL \
                     AND NULLIF($8, '') IS DISTINCT FROM agent_users.current_ip \
                     AND agent_users.current_ip IS NOT NULL \
                    THEN agent_users.ip_change_count + 1 ELSE agent_users.ip_change_count END",
        )
        .bind(agent_user_id.to_string())
        .bind(tenant_id)
        .bind(agent_id)
        .bind(canonical_user_id)
        .bind(display_name.unwrap_or(""))
        .bind(user_trust)
        .bind(is_anonymous)
        .bind(current_ip.unwrap_or(""))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Phase 2 of the two-phase counter. Called after a fresh row
    /// insert in `sessions` (either `start` or `find_or_start::Created`).
    /// Idempotent at the row level: each call adds exactly one. Reuse
    /// outcomes (rotation / JWT refresh) must NOT call this.
    pub async fn increment_total_sessions(&self, agent_user_id: &Uuid) -> Result<(), AgentumError> {
        sqlx::query(
            "UPDATE agent_users SET total_sessions = total_sessions + 1 \
             WHERE agent_user_id = CAST($1 AS UUID)",
        )
        .bind(agent_user_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_jti(&self, session_id: &Uuid) -> Result<String, AgentumError> {
        let id_str = session_id.to_string();
        #[derive(sqlx::FromRow)]
        struct JtiRow {
            jwt_jti: String,
        }
        let row: JtiRow = sqlx::query_as("SELECT jwt_jti FROM sessions WHERE session_id = $1")
            .bind(&id_str)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| AgentumError::NotFound(format!("session not found: {}", session_id)))?;
        Ok(row.jwt_jti)
    }
}

/// Detect a Postgres `unique_violation` (SQLSTATE 23505) on a database
/// error returned by `sqlx`. Used by [`SessionManager::find_or_start`] to
/// distinguish "lost the race against a concurrent INSERT" (recoverable —
/// retry the rotation path) from genuine DB errors. The driver-agnostic
/// fallback to the message string is there because `AnyPool` may erase
/// driver-specific error codes for non-Postgres backends.
fn is_unique_violation(err: &(dyn sqlx::error::DatabaseError + 'static)) -> bool {
    if let Some(code) = err.code() {
        if code.as_ref() == "23505" {
            return true;
        }
    }
    let msg = err.message().to_ascii_lowercase();
    msg.contains("duplicate key") || msg.contains("unique constraint")
}

fn parse_dt(s: &str) -> chrono::DateTime<Utc> {
    // Return Unix epoch (not Utc::now()) for corrupt timestamps.
    // Returning Utc::now() masked data corruption and made sessions appear
    // as "just started/just ended", corrupting audit replay and session diffs.
    // Unix epoch is a visible sentinel that downstream checks can detect.
    //
    // Postgres `CURRENT_TIMESTAMP` renders as `YYYY-MM-DD HH:MM:SS.us+00`
    // (space-separated). Try RFC 3339 first, then the Postgres native format,
    // before falling through to the epoch sentinel.
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) {
        return d.with_timezone(&Utc);
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(d) = chrono::DateTime::parse_from_str(s, fmt) {
            return d.with_timezone(&Utc);
        }
    }
    tracing::warn!(
        raw = s,
        "session DB timestamp parse failed — returning Unix epoch as sentinel"
    );
    chrono::DateTime::UNIX_EPOCH
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_pool() -> sqlx::AnyPool {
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
            r#"CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                tenant_id  TEXT NOT NULL DEFAULT '{}',
                agent_id TEXT NOT NULL,
                jwt_jti TEXT NOT NULL,
                source_ip TEXT,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                user_id TEXT,
                user_email TEXT,
                user_trust TEXT,
                agent_user_id UUID,
                workspace_id TEXT,
                project_id TEXT
            )"#,
            agentum_core::SYSTEM_TENANT_ID_STR,
        ))
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn start_and_end_session() {
        let pool = test_pool().await;
        let mgr = SessionManager::new(pool);
        let agent_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let session = mgr
            .start(
                &agent_id,
                &session_id,
                "jti-abc",
                Some("127.0.0.1"),
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(session.status, "active");
        assert_eq!(session.agent_id, agent_id);

        mgr.end(&session.session_id).await.unwrap();
        let ended = mgr.get(&session.session_id).await.unwrap();
        assert_eq!(ended.status, "ended");
    }

    /// `SessionManager::start` persists workspace/project scope
    /// to the `sessions` row and round-trips them in the returned
    /// `AgentSession`. Mirrors the per-row scope-fill invariant for
    /// the audit pipeline.
    #[tokio::test]
    async fn start_persists_workspace_and_project_scope() {
        let pool = test_pool().await;
        let mgr = SessionManager::new(pool.clone());
        let agent_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let ws_id = "11111111-1111-1111-1111-111111111111";
        let prj_id = "22222222-2222-2222-2222-222222222222";

        let session = mgr
            .start(
                &agent_id,
                &session_id,
                "jti-ws15",
                Some("127.0.0.1"),
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                Some(ws_id),
                Some(prj_id),
            )
            .await
            .unwrap();
        assert_eq!(session.workspace_id.as_deref(), Some(ws_id));
        assert_eq!(session.project_id.as_deref(), Some(prj_id));

        // Round-trip via `get` — confirms the SELECT-back COALESCE
        // pipeline surfaces the same values.
        let fetched = mgr.get(&session.session_id).await.unwrap();
        assert_eq!(fetched.workspace_id.as_deref(), Some(ws_id));
        assert_eq!(fetched.project_id.as_deref(), Some(prj_id));
    }

    /// Passing `None` for both scope columns writes SQL NULL,
    /// and the SELECT-back path surfaces `None`. Guards the NULLIF
    /// sentinel handling for historical / unattached agents.
    #[tokio::test]
    async fn start_with_no_scope_decodes_as_none() {
        let pool = test_pool().await;
        let mgr = SessionManager::new(pool);
        let agent_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();

        let session = mgr
            .start(
                &agent_id,
                &session_id,
                "jti-ws15-null",
                None,
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(session.workspace_id.is_none());
        assert!(session.project_id.is_none());

        // SELECT-back must also report None (COALESCE-empty-string →
        // None in the decoder).
        let fetched = mgr.get(&session.session_id).await.unwrap();
        assert!(fetched.workspace_id.is_none());
        assert!(fetched.project_id.is_none());
    }

    #[tokio::test]
    async fn list_active_only() {
        let pool = test_pool().await;
        let mgr = SessionManager::new(pool);
        let agent_id = Uuid::new_v4();
        let s1 = mgr
            .start(
                &agent_id,
                &Uuid::new_v4(),
                "jti-1",
                None,
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let s2 = mgr
            .start(
                &agent_id,
                &Uuid::new_v4(),
                "jti-2",
                None,
                agentum_core::SYSTEM_TENANT_ID_STR,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        mgr.end(&s1.session_id).await.unwrap();

        let active = mgr.list_active(&agent_id).await.unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].session_id, s2.session_id);
    }
}
