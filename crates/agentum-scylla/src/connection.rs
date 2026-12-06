use std::sync::Arc;
use std::time::Duration;

use scylla::{
    execution_profile::ExecutionProfileHandle,
    prepared_statement::PreparedStatement,
    transport::{
        execution_profile::ExecutionProfile,
        speculative_execution::SimpleSpeculativeExecutionPolicy,
    },
    Session, SessionBuilder,
};

/// Validate a CQL keyspace / table name: must start with a letter and contain
/// only ASCII alphanumeric characters or underscores. Rejects names that would
/// allow CQL injection when interpolated into `format!()` query strings.
pub fn validate_keyspace_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("keyspace name must not be empty");
    }
    let mut chars = name.chars();
    if !chars.next().unwrap().is_ascii_alphabetic() {
        return Err("keyspace name must start with a letter");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("keyspace name must contain only letters, digits, or underscores");
    }
    // CQL identifiers have a maximum length of 48 characters.
    if name.len() > 48 {
        return Err("keyspace name must not exceed 48 characters");
    }
    Ok(())
}

/// Bring an already-populated `agentum.sessions` table up to the current
/// shape by issuing the per-column ALTERs that pair with the
/// `CREATE TABLE IF NOT EXISTS` block in [`ScyllaPool::connect`].
///
/// `CREATE TABLE IF NOT EXISTS` is a no-op when the table exists, so it
/// will not add new columns on an upgrade. Older Scylla releases lack
/// `ADD COLUMN IF NOT EXISTS`, so we swallow "already exists" /
/// "conflicts with" errors explicitly and surface anything else. The
/// `apply_schema` test path does NOT call this helper because the test
/// `CREATE TABLE` already contains the columns.
///
/// Two of the appended columns:
/// - `device_id TEXT` — present on endpoint-plane sessions, NULL on
///   SDK-plane sessions.
/// - `kind TEXT` — `"agent"` or `"endpoint"`. NULL on historical
///   rows; the read path treats NULL as `"agent"` for back-compat
///   (every historical row was necessarily SDK-plane because the
///   endpoint plane had no session writer before this).
async fn ensure_session_columns(session: &Session, keyspace: &str) -> anyhow::Result<()> {
    // `keyspace` was validated by `validate_keyspace_name` at the
    // top of `ScyllaPool::connect`.
    let stmts = [
        format!("ALTER TABLE {keyspace}.sessions ADD workspace_id TEXT"),
        format!("ALTER TABLE {keyspace}.sessions ADD project_id   TEXT"),
        format!("ALTER TABLE {keyspace}.sessions ADD device_id    TEXT"),
        format!("ALTER TABLE {keyspace}.sessions ADD kind         TEXT"),
        // OPEN-02: tenant_id for cross-tenant isolation / direct-CQL auditability.
        format!("ALTER TABLE {keyspace}.sessions ADD tenant_id    TEXT"),
    ];
    for stmt in &stmts {
        if let Err(e) = session.query_unpaged(stmt.as_str(), &[]).await {
            let msg = e.to_string().to_lowercase();
            if msg.contains("already exists") || msg.contains("conflicts with") {
                tracing::debug!(stmt = %stmt, "WS-15/WS-MC-07 ALTER no-op (column exists)");
                continue;
            }
            return Err(e.into());
        }
    }
    Ok(())
}

/// OPEN-02: bring an already-populated `agentum.credential_leases` table up to
/// current shape by adding the `tenant_id` column. Mirrors
/// [`ensure_session_columns`]; swallows "already exists" / "conflicts with"
/// errors so the ALTER is idempotent across restarts and Scylla versions
/// lacking `ADD COLUMN IF NOT EXISTS`.
async fn ensure_lease_columns(session: &Session, keyspace: &str) -> anyhow::Result<()> {
    let stmts = [format!(
        "ALTER TABLE {keyspace}.credential_leases ADD tenant_id TEXT"
    )];
    for stmt in &stmts {
        if let Err(e) = session.query_unpaged(stmt.as_str(), &[]).await {
            let msg = e.to_string().to_lowercase();
            if msg.contains("already exists") || msg.contains("conflicts with") {
                tracing::debug!(stmt = %stmt, "OPEN-02 ALTER no-op (column exists)");
                continue;
            }
            return Err(e.into());
        }
    }
    Ok(())
}

/// OPEN-02: bring an already-populated `agentum.agent_cache` table up to current
/// shape by adding the `tenant_id` column. Same idempotent ALTER pattern as
/// [`ensure_session_columns`].
async fn ensure_agent_cache_columns(session: &Session, keyspace: &str) -> anyhow::Result<()> {
    let stmts = [format!(
        "ALTER TABLE {keyspace}.agent_cache ADD tenant_id TEXT"
    )];
    for stmt in &stmts {
        if let Err(e) = session.query_unpaged(stmt.as_str(), &[]).await {
            let msg = e.to_string().to_lowercase();
            if msg.contains("already exists") || msg.contains("conflicts with") {
                tracing::debug!(stmt = %stmt, "OPEN-02 ALTER no-op (column exists)");
                continue;
            }
            return Err(e.into());
        }
    }
    Ok(())
}

/// Prepared statements for hot-path CQL queries.
/// Prepared once at connection time; each subsequent `execute_unpaged()` call
/// skips the CQL parser and query planner on the server — measurable at >1K RPS.
pub struct Prepared {
    // credential_leases
    pub lease_insert: PreparedStatement,
    pub lease_revoke: PreparedStatement,
    pub lease_list_active: PreparedStatement,
    // sessions
    pub session_start: PreparedStatement,
    pub session_end: PreparedStatement,
    pub session_list_active: PreparedStatement,
    // agent_cache (hot-path gateway auth)
    pub agent_cache_upsert: PreparedStatement,
    pub agent_cache_get: PreparedStatement,
    pub agent_cache_invalidate: PreparedStatement,
}

/// Newtype around a ScyllaDB session so callers don't depend on scylla directly.
pub struct ScyllaPool {
    pub session: Session,
    pub keyspace: String,
    /// Pre-compiled CQL statements — eliminates per-call parse+plan overhead.
    pub prepared: Prepared,
}

impl ScyllaPool {
    /// Connect to ScyllaDB, create the keyspace if needed, and return a pool.
    ///
    /// `nodes`    — e.g. `["127.0.0.1:9042"]`
    /// `keyspace` — e.g. `"agentum"`
    pub async fn connect(nodes: &[String], keyspace: &str) -> anyhow::Result<Self> {
        // Validate the keyspace name before interpolating it into CQL strings.
        // CQL identifiers must be alphanumeric + underscore and must start with a letter.
        // An invalid name here would allow CQL injection via format!() interpolation.
        validate_keyspace_name(keyspace)
            .map_err(|e| anyhow::anyhow!("invalid ScyllaDB keyspace name: {e}"))?;
        // Build an execution profile applied to every statement in this pool:
        //
        // • consistency = LocalOne — returns on the first replica acknowledgement within
        //   the local DC, minimising cross-DC latency for single-DC deployments.
        //
        // • speculative execution (SimpleSpeculativeExecutionPolicy) — after 20 ms with
        //   no response, a second request is hedged to an alternative replica. Whichever
        //   replies first wins and the other is cancelled.  This trades ~2-3 % extra load
        //   for dramatically lower P99: a slow replica (GC pause, shard saturation) no
        //   longer stalls the caller.  Only applies to idempotent statements (reads and
        //   idempotent writes), which is the correct default in ScyllaDB.
        let exec_profile: ExecutionProfileHandle = ExecutionProfile::builder()
            .consistency(scylla::frame::types::Consistency::LocalOne)
            .speculative_execution_policy(Some(Arc::new(SimpleSpeculativeExecutionPolicy {
                max_retry_count: 1,
                retry_interval: Duration::from_millis(20),
            })))
            // Hard cap per request: prevents a crashed/partitioned node from stalling
            // callers indefinitely. 500 ms is generous for a local-DC read/write;
            // the speculative retry at 20 ms already covers slow-replica cases.
            .request_timeout(Some(Duration::from_millis(500)))
            .build()
            .into_handle();

        let session = SessionBuilder::new()
            .known_nodes(nodes)
            .default_execution_profile_handle(exec_profile)
            .build()
            .await?;

        // Create keyspace with SimpleStrategy for single-DC deployments.
        // SimpleStrategy RF=1 is development-only.
        // For production, override via AGENTUM__SCYLLA_KEYSPACE_REPLICATION env var
        // or use NetworkTopologyStrategy with RF≥2:
        //   {'class': 'NetworkTopologyStrategy', 'datacenter1': 3}
        session
            .query_unpaged(
                format!(
                    "CREATE KEYSPACE IF NOT EXISTS {} WITH replication = \
                     {{'class': 'SimpleStrategy', 'replication_factor': 1}}",
                    keyspace
                ),
                &[],
            )
            .await
            .ok(); // Ignore error — keyspace may already exist

        // Create tables before preparing statements. PreparedStatement compilation
        // requires the target table to exist — if apply_schema() ran after connect()
        // the prepare calls would fail against a fresh keyspace. Both locations use
        // IF NOT EXISTS so the DDL is idempotent across restarts.
        let ks = keyspace;
        session
            .query_unpaged(
                format!(
                    "CREATE TABLE IF NOT EXISTS {ks}.credential_leases (
                        agent_id     TEXT,
                        lease_id     UUID,
                        service_name TEXT,
                        cred_type    TEXT,
                        backend      TEXT,
                        issued_at    TIMESTAMP,
                        expires_at   TIMESTAMP,
                        revoked_at   TIMESTAMP,
                        status       TEXT,
                        tenant_id    TEXT,
                        PRIMARY KEY  (agent_id, lease_id)
                    ) WITH default_time_to_live = 172800
                      AND compaction = {{
                          'class': 'TimeWindowCompactionStrategy',
                          'compaction_window_size': '1',
                          'compaction_window_unit': 'HOURS'
                      }}"
                ),
                &[],
            )
            .await
            .ok();
        session
            .query_unpaged(
                format!(
                    "CREATE TABLE IF NOT EXISTS {ks}.sessions (
                        agent_id     TEXT,
                        session_id   UUID,
                        jwt_jti      TEXT,
                        source_ip    TEXT,
                        started_at   TIMESTAMP,
                        ended_at     TIMESTAMP,
                        status       TEXT,
                        workspace_id TEXT,
                        project_id   TEXT,
                        device_id    TEXT,
                        kind         TEXT,
                        tenant_id    TEXT,
                        PRIMARY KEY (agent_id, session_id)
                    ) WITH CLUSTERING ORDER BY (session_id DESC)
                      AND default_time_to_live = 604800"
                ),
                &[],
            )
            .await
            .ok();

        // For already-populated keyspaces, `CREATE TABLE IF NOT EXISTS`
        // is a no-op and does NOT add the new columns. Issue ALTERs to
        // bring an existing table up to current shape. Older Scylla lacks
        // `ADD COLUMN IF NOT EXISTS`, so we swallow "already exists" /
        // "conflicts with" errors and surface anything else.
        ensure_session_columns(&session, keyspace).await?;
        // OPEN-02: bring credential_leases up to current shape too.
        ensure_lease_columns(&session, keyspace).await?;
        // NOTE: agent_cache columns are ensured AFTER its CREATE TABLE below.
        // On a COLD keyspace the table does not exist yet, so issuing the
        // ALTER here fails with "unconfigured table agent_cache" and crash-
        // loops boot (caught on a fresh Scylla volume). CREATE-then-ALTER is
        // correct for both cold (CREATE makes it w/ current columns → ALTER
        // no-ops) and warm (CREATE no-ops → ALTER adds missing columns).
        // NOTE: jwt_jti secondary index removed — high-cardinality secondary indexes in
        // ScyllaDB fan out to all shards on every lookup. No code path queries sessions
        // by jwt_jti in ScyllaDB; revocation uses the PostgreSQL blocklist CTE instead.
        session
            .query_unpaged(
                format!(
                    "CREATE TABLE IF NOT EXISTS {ks}.agent_cache (
                        agent_id       TEXT PRIMARY KEY,
                        status         TEXT,
                        public_key_pem TEXT,
                        trust_level    TEXT,
                        updated_at     TIMESTAMP,
                        tenant_id      TEXT
                    ) WITH default_time_to_live = 1800"
                ),
                &[],
            )
            .await
            .ok();
        // OPEN-02 (moved): now that agent_cache exists, bring an already-
        // populated table up to current shape. No-op on the cold-created
        // table above (its CREATE already declares tenant_id).
        ensure_agent_cache_columns(&session, keyspace).await?;
        let lease_insert = session
            .prepare(format!(
                "INSERT INTO {ks}.credential_leases \
                 (agent_id, lease_id, service_name, cred_type, backend, \
                  issued_at, expires_at, status, tenant_id) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)"
            ))
            .await?;

        let lease_revoke = session
            .prepare(format!(
                "UPDATE {ks}.credential_leases \
                 SET status = 'revoked', revoked_at = ? \
                 WHERE agent_id = ? AND lease_id = ?"
            ))
            .await?;

        // Fetch all leases for the agent — ALLOW FILTERING removed.
        // The `status = 'active'` predicate is applied in Rust after the fetch.
        // Per-agent partitions are bounded by 24h TTL so the full-partition read
        // is always small and far cheaper than forcing a server-side predicate scan.
        let lease_list_active = session
            .prepare(format!(
                "SELECT agent_id, lease_id, service_name, cred_type, backend, \
                        issued_at, expires_at, revoked_at, status, tenant_id \
                 FROM {ks}.credential_leases \
                 WHERE agent_id = ?"
            ))
            .await?;

        let session_start = session
            .prepare(format!(
                "INSERT INTO {ks}.sessions \
                 (agent_id, session_id, jwt_jti, source_ip, started_at, status, \
                  workspace_id, project_id, device_id, kind, tenant_id) \
                 VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)"
            ))
            .await?;

        let session_end = session
            .prepare(format!(
                "UPDATE {ks}.sessions \
                 SET status = 'ended', ended_at = ? \
                 WHERE agent_id = ? AND session_id = ?"
            ))
            .await?;

        // Fetch all sessions for the agent — ALLOW FILTERING removed.
        // Status filtering is done in Rust; the partition read is O(sessions in last 24h).
        //
        // SELECT column list MUST match the `ScyllaSession` `FromRow`
        // derive order. The struct carries `workspace_id` / `project_id`
        // and `device_id` / `kind`; omitting them here makes the
        // `FromRow` decode fail and `list_active` silently returns an
        // empty Vec.
        let session_list_active = session
            .prepare(format!(
                "SELECT agent_id, session_id, jwt_jti, source_ip, \
                        started_at, ended_at, status, \
                        workspace_id, project_id, device_id, kind, tenant_id \
                 FROM {ks}.sessions \
                 WHERE agent_id = ?"
            ))
            .await?;

        let agent_cache_upsert = session
            .prepare(format!(
                "INSERT INTO {ks}.agent_cache \
                 (agent_id, status, public_key_pem, trust_level, updated_at, tenant_id) \
                 VALUES (?, ?, ?, ?, ?, ?) \
                 USING TTL 1800" // 30-minute hot-path TTL
            ))
            .await?;

        let agent_cache_get = session
            .prepare(format!(
                "SELECT agent_id, status, public_key_pem, trust_level, updated_at, tenant_id \
                 FROM {ks}.agent_cache \
                 WHERE agent_id = ?"
            ))
            .await?;

        let agent_cache_invalidate = session
            .prepare(format!("DELETE FROM {ks}.agent_cache WHERE agent_id = ?"))
            .await?;

        Ok(Self {
            session,
            keyspace: keyspace.to_string(),
            prepared: Prepared {
                lease_insert,
                lease_revoke,
                lease_list_active,
                session_start,
                session_end,
                session_list_active,
                agent_cache_upsert,
                agent_cache_get,
                agent_cache_invalidate,
            },
        })
    }

    /// Apply all DDL statements needed by this crate.
    pub async fn apply_schema(&self) -> anyhow::Result<()> {
        let ks = &self.keyspace;

        self.session
            .query_unpaged(
                format!(
                    "CREATE TABLE IF NOT EXISTS {ks}.credential_leases (
                        agent_id     TEXT,
                        lease_id     UUID,
                        service_name TEXT,
                        cred_type    TEXT,
                        backend      TEXT,
                        issued_at    TIMESTAMP,
                        expires_at   TIMESTAMP,
                        revoked_at   TIMESTAMP,
                        status       TEXT,
                        tenant_id    TEXT,
                        PRIMARY KEY  (agent_id, lease_id)
                    ) WITH default_time_to_live = 172800
                      AND compaction = {{
                          'class': 'TimeWindowCompactionStrategy',
                          'compaction_window_size': '1',
                          'compaction_window_unit': 'HOURS'
                      }}"
                ),
                &[],
            )
            .await?;

        self.session
            .query_unpaged(
                format!(
                    "CREATE TABLE IF NOT EXISTS {ks}.sessions (
                        agent_id     TEXT,
                        session_id   UUID,
                        jwt_jti      TEXT,
                        source_ip    TEXT,
                        started_at   TIMESTAMP,
                        ended_at     TIMESTAMP,
                        status       TEXT,
                        workspace_id TEXT,
                        project_id   TEXT,
                        device_id    TEXT,
                        kind         TEXT,
                        tenant_id    TEXT,
                        PRIMARY KEY (agent_id, session_id)
                    ) WITH CLUSTERING ORDER BY (session_id DESC)
                      AND default_time_to_live = 604800"
                ),
                &[],
            )
            .await?;

        // Secondary index on jwt_jti so JwtVerifier can find a session by JTI.
        // agent_cache: 30-minute TTL hot copy for gateway auth fast-path.
        // Stores agent status, public key PEM, and trust level so the gateway
        // can verify JWTs at ScyllaDB latency (~200ns) instead of PostgreSQL (~1-2ms).
        // TTL ensures stale entries auto-expire; explicit invalidation happens on status change.
        self.session
            .query_unpaged(
                format!(
                    "CREATE TABLE IF NOT EXISTS {ks}.agent_cache (
                        agent_id       TEXT PRIMARY KEY,
                        status         TEXT,
                        public_key_pem TEXT,
                        trust_level    TEXT,
                        updated_at     TIMESTAMP,
                        tenant_id      TEXT
                    ) WITH default_time_to_live = 1800"
                ),
                &[],
            )
            .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::validate_keyspace_name;

    #[test]
    fn valid_keyspace_names() {
        assert!(validate_keyspace_name("agentum").is_ok());
        assert!(validate_keyspace_name("agentum_prod").is_ok());
        assert!(validate_keyspace_name("a1b2c3").is_ok());
        assert!(validate_keyspace_name("k").is_ok());
    }

    #[test]
    fn rejects_empty() {
        assert!(validate_keyspace_name("").is_err());
    }

    #[test]
    fn rejects_starts_with_digit() {
        assert!(validate_keyspace_name("1keyspace").is_err());
    }

    #[test]
    fn rejects_special_chars_that_could_inject() {
        assert!(validate_keyspace_name("ks; DROP KEYSPACE agentum; --").is_err());
        assert!(validate_keyspace_name("ks'injected").is_err());
        assert!(validate_keyspace_name("ks-hyphen").is_err());
        assert!(validate_keyspace_name("ks.dot").is_err());
    }

    #[test]
    fn rejects_too_long() {
        let long = "a".repeat(49);
        assert!(validate_keyspace_name(&long).is_err());
    }
}
