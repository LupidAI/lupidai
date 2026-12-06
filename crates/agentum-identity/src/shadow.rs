use agentum_core::{models::shadow::ShadowAgent, AgentumError};
use chrono::Utc;
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct ShadowIdRow {
    shadow_id: String,
}

pub struct ShadowDetector {
    pool: sqlx::AnyPool,
}

impl ShadowDetector {
    pub fn new(pool: sqlx::AnyPool) -> Self {
        Self { pool }
    }

    /// Detect agent framework from request headers.
    ///
    /// Matches known AI coding agent and framework User-Agent substrings.
    /// Ordered most-specific-first so "openai-python" matches before a
    /// hypothetical "openai" suffix in another client.
    pub fn fingerprint_from_user_agent(user_agent: &str) -> Option<String> {
        let lower = user_agent.to_lowercase();
        for framework in &[
            // AI coding agents
            "codex",
            "claude-code",
            "cursor",
            "aider",
            "continue",
            "cody",
            "copilot",
            // Agent frameworks
            "langchain",
            "crewai",
            "autogen",
            // SDK clients
            "openai-python",
            "openai-node",
            "anthropic-python",
            "anthropic-sdk",
            "python-httpx",
        ] {
            if lower.contains(framework) {
                return Some(framework.to_string());
            }
        }
        None
    }

    /// Record a shadow agent observation using an atomic upsert.
    ///
    /// The UNIQUE constraint on `(tenant_id, source_ip, endpoint)` (migration 022
    /// replaced the old global constraint from migration 016) lets us replace the
    /// old SELECT-then-INSERT/UPDATE pattern — which had a TOCTOU race under
    /// concurrent requests — with a single statement the database resolves atomically.
    pub async fn record(
        &self,
        source_ip: &str,
        endpoint: &str,
        detected_framework: Option<&str>,
        tenant_id: &str,
    ) -> Result<String, AgentumError> {
        let now = Utc::now().to_rfc3339();
        let new_id = Uuid::new_v4().to_string();

        // Atomic upsert + RETURNING in a single statement: eliminates the separate
        // SELECT that was needed to retrieve the canonical shadow_id on the conflict
        // path. PostgreSQL supports RETURNING, so this works with the AnyPool abstraction.
        let row: ShadowIdRow = sqlx::query_as(
            "INSERT INTO shadow_agents \
             (shadow_id, tenant_id, source_ip, endpoint, detected_framework, first_seen, last_seen, request_count, promoted) \
             VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, $7, 1, 0) \
             ON CONFLICT (tenant_id, source_ip, endpoint) DO UPDATE SET \
               request_count = shadow_agents.request_count + 1, \
               last_seen = excluded.last_seen, \
               detected_framework = COALESCE(excluded.detected_framework, shadow_agents.detected_framework), \
               promoted = 0 \
             RETURNING COALESCE(shadow_id, '') AS shadow_id",
        )
        .bind(&new_id)
        .bind(tenant_id)
        .bind(source_ip)
        .bind(endpoint)
        .bind(detected_framework.unwrap_or(""))
        .bind(&now)
        .bind(&now)
        .fetch_one(&self.pool)
        .await?;

        Ok(row.shadow_id)
    }

    /// Promote a shadow agent (mark as registered).
    /// `tenant_id` is required to prevent cross-tenant IDOR.
    pub async fn promote(&self, shadow_id: &str, tenant_id: &str) -> Result<(), AgentumError> {
        let result = sqlx::query(
            "UPDATE shadow_agents SET promoted = 1 WHERE shadow_id = $1 AND tenant_id = $2",
        )
        .bind(shadow_id)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(AgentumError::NotFound(format!(
                "shadow agent not found: {shadow_id}"
            )));
        }
        Ok(())
    }

    /// List unregistered shadow agents scoped to a tenant.
    pub async fn list_unregistered(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ShadowAgent>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct Row {
            shadow_id: String,
            source_ip: String,
            detected_framework: String,
            endpoint: String,
            first_seen: String,
            last_seen: String,
            request_count: i64,
            promoted: i64,
        }

        let rows: Vec<Row> = sqlx::query_as(
            "SELECT COALESCE(shadow_id,'') AS shadow_id, COALESCE(source_ip,'') AS source_ip, \
             COALESCE(detected_framework,'') AS detected_framework, COALESCE(endpoint,'') AS endpoint, \
             first_seen, last_seen, COALESCE(request_count,1) AS request_count, COALESCE(promoted,0) AS promoted \
             FROM shadow_agents WHERE promoted = 0 AND tenant_id = $1 ORDER BY last_seen DESC LIMIT 1000",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        fn parse_dt(s: &str) -> chrono::DateTime<Utc> {
            // Return Unix epoch (not Utc::now()) on parse failure: a corrupted
            // timestamp becomes an obvious 1970 sentinel rather than appearing
            // fresh, which would mask data corruption in time-sorted queries.
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|e| {
                    tracing::warn!(raw = s, error = %e, "shadow_agent timestamp parse failed — returning Unix epoch as sentinel");
                    chrono::DateTime::UNIX_EPOCH
                })
        }

        Ok(rows
            .into_iter()
            .map(|r| ShadowAgent {
                shadow_id: r.shadow_id,
                source_ip: if r.source_ip.is_empty() {
                    None
                } else {
                    Some(r.source_ip)
                },
                detected_framework: if r.detected_framework.is_empty() {
                    None
                } else {
                    Some(r.detected_framework)
                },
                endpoint: if r.endpoint.is_empty() {
                    None
                } else {
                    Some(r.endpoint)
                },
                first_seen: parse_dt(&r.first_seen),
                last_seen: parse_dt(&r.last_seen),
                request_count: r.request_count,
                promoted: r.promoted != 0,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_detects_langchain() {
        let ua = "python-httpx/0.23 langchain/0.1.0";
        assert_eq!(
            ShadowDetector::fingerprint_from_user_agent(ua),
            Some("langchain".to_string())
        );
    }

    #[test]
    fn fingerprint_returns_none_for_unknown() {
        assert!(ShadowDetector::fingerprint_from_user_agent("curl/7.88").is_none());
    }
}
