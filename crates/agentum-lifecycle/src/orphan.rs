use chrono::{DateTime, Utc};
use uuid::Uuid;

use agentum_core::AgentumError;

/// A single agent that has been classified as orphaned — active in the registry
/// but with no recent (or any) activity.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OrphanAgent {
    pub agent_id: String,
    pub name: String,
    pub owner_email: String,
    pub last_active: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub days_inactive: i64,
}

/// Maximum number of orphaned agents returned by [`OrphanDetector::detect`].
///
/// The underlying SQL query uses `LIMIT 1001`; if exactly 1001 rows are
/// returned the result was truncated.  The route handler exposes a
/// `"truncated"` flag when `orphans.len() == MAX_ORPHAN_RESULTS + 1`.
pub const MAX_ORPHAN_RESULTS: usize = 1_000;

/// Detects agents whose `status` is `'active'` but whose `last_active` timestamp
/// is either NULL or older than `threshold_days` days, **and** whose `created_at`
/// is also older than `threshold_days` days (so freshly-registered agents are
/// never flagged before they have had a chance to become active).
pub struct OrphanDetector {
    pool: sqlx::AnyPool,
    threshold_days: i64,
    tenant_id: String,
    /// Optional workspace filter. When `Some`, the detector JOINs
    /// `projects` and restricts results to the named workspace. When
    /// `None`, behavior is unchanged — preserves the contract of the
    /// inline lifecycle-crate tests (which do not create a `projects`
    /// table).
    workspace_id: Option<Uuid>,
}

impl OrphanDetector {
    /// Create a new detector.
    ///
    /// * `pool`           – shared database connection pool
    /// * `threshold_days` – number of days of inactivity before an agent is
    ///   considered orphaned
    /// * `tenant_id`      – restrict detection to this tenant's agents
    /// * `workspace_id`   – optional workspace filter. When `Some`, JOIN
    ///   `projects` ON `project_id` and predicate on
    ///   `workspace_id`. When `None`, return every tenant-active orphan.
    pub fn new(
        pool: sqlx::AnyPool,
        threshold_days: i64,
        tenant_id: &str,
        workspace_id: Option<Uuid>,
    ) -> Self {
        Self {
            pool,
            threshold_days,
            tenant_id: tenant_id.to_string(),
            workspace_id,
        }
    }

    /// Return every agent that qualifies as orphaned according to the configured
    /// threshold.  The query runs directly against the `agents` table so that
    /// this can be called without spinning up the full `AgentRegistry`.
    ///
    /// At most [`MAX_ORPHAN_RESULTS`] agents are returned.  If the tenant has
    /// more orphans than that cap, the result is silently truncated at the DB
    /// level.  Callers that need to know whether truncation occurred should
    /// compare `result.len() == MAX_ORPHAN_RESULTS`.
    pub async fn detect(&self) -> Result<Vec<OrphanAgent>, AgentumError> {
        // Compute the cutoff timestamp in Rust for cross-DB compatibility.
        let cutoff = (Utc::now() - chrono::Duration::days(self.threshold_days)).to_rfc3339();

        #[derive(sqlx::FromRow)]
        struct AgentOrphanRow {
            agent_id: String,
            name: String,
            owner_email: String,
            last_active: String,
            created_at: String,
        }

        // When a workspace filter is set, JOIN `projects` and predicate
        // on `workspace_id`. The JOIN is omitted
        // entirely when `workspace_id` is `None` so the inline tests (which
        // do not create a `projects` table) keep working.
        let rows: Vec<AgentOrphanRow> = if let Some(ws_id) = self.workspace_id {
            sqlx::query_as(
                r#"SELECT COALESCE(a.agent_id,'') AS agent_id, a.name, a.owner_email,
                          COALESCE(a.last_active,'') AS last_active, a.created_at
                   FROM agents a
                   JOIN projects p ON p.project_id = a.project_id
                   WHERE a.tenant_id = $1
                     AND a.status = 'active'
                     AND (
                       a.last_active IS NULL
                       OR a.last_active < $2
                     )
                     AND a.created_at < $3
                     AND p.workspace_id = $4::uuid
                   LIMIT 1001"#,
            )
            .bind(&self.tenant_id)
            .bind(&cutoff)
            .bind(&cutoff)
            .bind(ws_id.to_string())
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query_as(
                r#"SELECT COALESCE(agent_id,'') AS agent_id, name, owner_email,
                          COALESCE(last_active,'') AS last_active, created_at
                   FROM agents
                   WHERE tenant_id = $1
                     AND status = 'active'
                     AND (
                       last_active IS NULL
                       OR last_active < $2
                     )
                     AND created_at < $3
                   LIMIT 1001"#,
            )
            .bind(&self.tenant_id)
            .bind(&cutoff)
            .bind(&cutoff)
            .fetch_all(&self.pool)
            .await?
        };

        let now = Utc::now();
        let mut orphans = Vec::with_capacity(rows.len());

        for row in rows {
            let agent_id = row.agent_id;
            let name = row.name;
            let owner_email = row.owner_email;

            // `created_at` is stored as an RFC-3339 / ISO-8601 text column.
            let created_at: DateTime<Utc> = row.created_at.parse().map_err(|_| {
                AgentumError::AuditQuery(format!(
                    "orphan detector: cannot parse created_at for agent {agent_id}"
                ))
            })?;

            // `last_active` is empty string when NULL in DB (COALESCE sentinel).
            let last_active: Option<DateTime<Utc>> = if row.last_active.is_empty() {
                None
            } else {
                Some(row.last_active.parse::<DateTime<Utc>>().map_err(|_| {
                    AgentumError::AuditQuery(format!(
                        "orphan detector: cannot parse last_active for agent {agent_id}"
                    ))
                })?)
            };
            let _ = &cutoff; // suppress unused warning

            // How many days has this agent been inactive?
            // If it has never been active we count from creation.
            let reference = last_active.unwrap_or(created_at);
            let days_inactive = (now - reference).num_days();

            orphans.push(OrphanAgent {
                agent_id,
                name,
                owner_email,
                last_active,
                created_at,
                days_inactive,
            });
        }

        Ok(orphans)
    }

    /// Detect orphaned agents and, for each one found, persist a `"warning"`
    /// severity alert of type `"orphan_agent_detected"` via the supplied
    /// [`AlertNotifier`].
    ///
    /// **Deduplication**: if an unacked `orphan_agent_detected` alert already
    /// exists for an agent, a new alert is not created. This prevents alert
    /// storms when the endpoint is called repeatedly before operators have had
    /// a chance to acknowledge existing alerts.
    ///
    /// Returns `(orphans, alerts_created)` — the list of currently orphaned
    /// agents and the number of new alerts that were actually inserted.
    pub async fn detect_and_alert(
        &self,
        notifier: &crate::notifier::AlertNotifier,
    ) -> Result<(Vec<OrphanAgent>, usize), AgentumError> {
        let orphans = self.detect().await?;
        if orphans.is_empty() {
            return Ok((orphans, 0));
        }
        let mut alerts_created: usize = 0;

        // Fetch all orphan agent IDs that already have an unacked alert in one query
        // instead of issuing one COUNT(*) per orphan (eliminates N+1 round-trips).
        let orphan_ids: Vec<String> = orphans.iter().map(|o| o.agent_id.clone()).collect();
        let already_alerted: std::collections::HashSet<String> = {
            #[derive(sqlx::FromRow)]
            struct Row {
                agent_id: String,
            }
            let placeholders = orphan_ids
                .iter()
                .enumerate()
                .map(|(i, _)| format!("${}", i + 1))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT agent_id FROM alerts \
                 WHERE agent_id IN ({placeholders}) \
                 AND alert_type = 'orphan_agent_detected' AND acked = 0"
            );
            let mut q = sqlx::query_as::<_, Row>(&sql);
            for id in &orphan_ids {
                q = q.bind(id);
            }
            q.fetch_all(&self.pool)
                .await
                .map_err(AgentumError::Database)?
                .into_iter()
                .map(|r| r.agent_id)
                .collect()
        };

        for orphan in &orphans {
            if already_alerted.contains(&orphan.agent_id) {
                continue;
            }

            let title = format!(
                "Orphan agent detected: {} ({} days inactive)",
                orphan.name, orphan.days_inactive
            );
            let detail = serde_json::json!({
                "agent_id":     orphan.agent_id,
                "name":         orphan.name,
                "owner_email":  orphan.owner_email,
                "last_active":  orphan.last_active.map(|dt| dt.to_rfc3339()),
                "created_at":   orphan.created_at.to_rfc3339(),
                "days_inactive": orphan.days_inactive,
            });

            notifier
                .warning(
                    &title,
                    "orphan_agent_detected",
                    Some(&orphan.agent_id),
                    detail,
                )
                .await?;
            alerts_created += 1;
        }

        Ok((orphans, alerts_created))
    }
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
            "CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT '{}',
                name TEXT NOT NULL,
                owner_email TEXT NOT NULL,
                purpose TEXT NOT NULL DEFAULT '',
                framework TEXT NOT NULL DEFAULT 'custom',
                declared_tools TEXT NOT NULL DEFAULT '[]',
                data_classes TEXT NOT NULL DEFAULT '[]',
                trust_level TEXT NOT NULL DEFAULT 'medium',
                status TEXT NOT NULL DEFAULT 'active',
                version INTEGER NOT NULL DEFAULT 1,
                public_key_pem TEXT NOT NULL,
                private_key_enc TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_active TEXT,
                shared_user_model BOOLEAN NOT NULL DEFAULT FALSE,
                capabilities TEXT NOT NULL DEFAULT '{{}}',
                auth_mode TEXT NOT NULL DEFAULT 'authenticated'
            )",
            agentum_core::SYSTEM_TENANT_ID_STR,
        ))
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
                agent_id TEXT,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT DEFAULT '{}',
                acked INTEGER DEFAULT 0,
                acked_by TEXT,
                acked_at TEXT,
                status TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open','investigating','resolved','false_positive','suppressed')),
                incident_id TEXT,
                assigned_to TEXT,
                first_seen_at TEXT,
                last_seen_at TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1,
                dedup_key TEXT,
                -- 2026-06-03 Task 1.3 — first-class column copies (mig 137 + 147).
                rule_id UUID,
                workspace_id UUID,
                project_id UUID,
                -- 2026-06-07 R50 — mirror mig 137 device_id column.
                device_id UUID
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS u_alerts_open_dedup \
                ON alerts (tenant_id, dedup_key) \
                WHERE status IN ('open','investigating')",
        )
        .execute(&pool)
        .await
        .unwrap();

        pool
    }

    /// Insert a minimal agent row for testing.  `days_old` controls how far in
    /// the past `created_at` (and optionally `last_active`) are set.
    async fn insert_agent(
        pool: &sqlx::AnyPool,
        agent_id: &str,
        status: &str,
        days_old: i64,
        last_active_days_ago: Option<i64>,
    ) {
        let created_at = Utc::now() - chrono::Duration::days(days_old);
        let last_active =
            last_active_days_ago.map(|d| (Utc::now() - chrono::Duration::days(d)).to_rfc3339());

        // Use two separate SQL strings to avoid the sqlx::AnyPool binary protocol issue
        // where `Option<String>` alternates between NULL and non-NULL on the same
        // prepared statement — PostgreSQL rejects the binary format when the type is
        // inferred as "unknown" (OID 0) from the first NULL bind.
        let created_str = created_at.to_rfc3339();
        if let Some(ref la) = last_active {
            sqlx::query(
                "INSERT INTO agents
                   (agent_id, name, owner_email, purpose, public_key_pem, private_key_enc,
                    created_at, updated_at, last_active, status)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(agent_id)
            .bind(format!("Agent {agent_id}"))
            .bind("owner@example.com")
            .bind("testing")
            .bind("pem")
            .bind("enc")
            .bind(&created_str)
            .bind(&created_str)
            .bind(la.as_str())
            .bind(status)
            .execute(pool)
            .await
            .unwrap();
        } else {
            sqlx::query(
                "INSERT INTO agents
                   (agent_id, name, owner_email, purpose, public_key_pem, private_key_enc,
                    created_at, updated_at, status)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(agent_id)
            .bind(format!("Agent {agent_id}"))
            .bind("owner@example.com")
            .bind("testing")
            .bind("pem")
            .bind("enc")
            .bind(&created_str)
            .bind(&created_str)
            .bind(status)
            .execute(pool)
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn detects_never_active_agent() {
        let pool = test_pool().await;
        // Created 60 days ago, never active → should be flagged with threshold 30.
        insert_agent(&pool, "a1", "active", 60, None).await;

        let detector = OrphanDetector::new(pool, 30, agentum_core::SYSTEM_TENANT_ID_STR, None);
        let orphans = detector.detect().await.unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].agent_id, "a1");
    }

    #[tokio::test]
    async fn detects_stale_last_active() {
        let pool = test_pool().await;
        // Created 60 days ago, last active 45 days ago → should be flagged with threshold 30.
        insert_agent(&pool, "a2", "active", 60, Some(45)).await;

        let detector = OrphanDetector::new(pool, 30, agentum_core::SYSTEM_TENANT_ID_STR, None);
        let orphans = detector.detect().await.unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].agent_id, "a2");
        assert!(orphans[0].days_inactive >= 44);
    }

    #[tokio::test]
    async fn skips_recently_active_agent() {
        let pool = test_pool().await;
        // Created 60 days ago but last active 5 days ago → should NOT be flagged.
        insert_agent(&pool, "a3", "active", 60, Some(5)).await;

        let detector = OrphanDetector::new(pool, 30, agentum_core::SYSTEM_TENANT_ID_STR, None);
        let orphans = detector.detect().await.unwrap();
        assert!(orphans.is_empty());
    }

    #[tokio::test]
    async fn skips_new_agent_never_active() {
        let pool = test_pool().await;
        // Created only 5 days ago and never active → should NOT be flagged.
        insert_agent(&pool, "a4", "active", 5, None).await;

        let detector = OrphanDetector::new(pool, 30, agentum_core::SYSTEM_TENANT_ID_STR, None);
        let orphans = detector.detect().await.unwrap();
        assert!(orphans.is_empty());
    }

    #[tokio::test]
    async fn skips_non_active_status() {
        let pool = test_pool().await;
        // Suspended agent that is also stale → should NOT be flagged.
        insert_agent(&pool, "a5", "suspended", 60, None).await;

        let detector = OrphanDetector::new(pool, 30, agentum_core::SYSTEM_TENANT_ID_STR, None);
        let orphans = detector.detect().await.unwrap();
        assert!(orphans.is_empty());
    }

    #[tokio::test]
    async fn detect_and_alert_creates_alerts() {
        let pool = test_pool().await;
        insert_agent(&pool, "a6", "active", 60, None).await;
        insert_agent(&pool, "a7", "active", 60, Some(50)).await;

        let detector =
            OrphanDetector::new(pool.clone(), 30, agentum_core::SYSTEM_TENANT_ID_STR, None);
        let notifier = crate::notifier::AlertNotifier::new(pool.clone(), None);

        let (orphans, alerts_created) = detector.detect_and_alert(&notifier).await.unwrap();
        assert_eq!(orphans.len(), 2);
        assert_eq!(alerts_created, 2);

        let alerts = notifier
            .list(false, agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert_eq!(alerts.len(), 2);
        assert!(alerts
            .iter()
            .all(|a| a.alert_type == "orphan_agent_detected" && a.severity == "warning"));
    }

    #[tokio::test]
    async fn detect_and_alert_deduplicates_unacked_alerts() {
        let pool = test_pool().await;
        insert_agent(&pool, "a8", "active", 60, None).await;

        let detector =
            OrphanDetector::new(pool.clone(), 30, agentum_core::SYSTEM_TENANT_ID_STR, None);
        let notifier = crate::notifier::AlertNotifier::new(pool.clone(), None);

        // First call: alert created.
        let (_, created_first) = detector.detect_and_alert(&notifier).await.unwrap();
        assert_eq!(created_first, 1);

        // Second call: unacked alert already exists, skip.
        let (orphans, created_second) = detector.detect_and_alert(&notifier).await.unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(
            created_second, 0,
            "should not create duplicate unacked alert"
        );

        // Total alert rows still just 1.
        let all_alerts = notifier
            .list(false, agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert_eq!(all_alerts.len(), 1);
    }
}
