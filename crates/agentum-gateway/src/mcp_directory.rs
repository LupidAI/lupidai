//! The MCP directory of one agent on the cloud gateway (R23 §1.2, D2).
//!
//! An LLM tool call named `mcp__github__delete_repo` is an MCP call. Its
//! canonical action (`tool:mcp:github:delete_repo`, under
//! `tool:mcp:github:*`) names the REGISTERED server, so the describer needs
//! the registered servers to tell `github` (registered) from `~github` (a
//! name nobody registered). The endpoint gets them from its bundle and the
//! MCP gateway from the server it routed to; the cloud gateway reads the
//! same inputs central projects into the bundle:
//!
//! | Input | Table | Directory |
//! |---|---|---|
//! | the tenant's registered servers | `mcp_servers` | `add_server(name, server_id, url)` |
//! | the tenant's aliases | `mcp_server_aliases` | `add_alias(alias, server_id)` |
//! | the agent's declared inventory | `agent_mcp_servers` | `add_server` for a name not registered above, `add_tool(tool, server)` for each declared tool |
//!
//! A registered server is registered whatever its status: a `forbid` on
//! `tool:mcp:github:*` must still fire for a disabled `github`.
//!
//! # Cache
//!
//! One directory per `(tenant, agent)`, kept [`DIRECTORY_TTL`] (the
//! policy poll interval). The cache is bounded ([`MAX_DIRECTORIES`]): at the
//! bound, expired entries are dropped first and, if that is not enough,
//! every entry is (they are reloaded on demand).
//!
//! # Failure
//!
//! A load that fails serves the last directory loaded for that agent, even
//! an expired one. With none, [`McpDirectoryCache::get`] returns `None` and
//! the caller fails closed on MCP-named calls (`tool_authz`).

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use agentum_policy_model::mcp::McpDirectory;
use dashmap::DashMap;

/// How long a loaded directory is served before it is reloaded.
pub const DIRECTORY_TTL: Duration = Duration::from_secs(30);

/// The most directories the cache holds.
pub const MAX_DIRECTORIES: usize = 10_000;

/// A registered server of the tenant (`mcp_servers`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegisteredServer {
    pub server_id: String,
    pub name: String,
    pub url: String,
}

/// An entry of the agent's declared inventory (`agent_mcp_servers`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventoryServer {
    pub server_name: String,
    pub upstream: String,
    /// The `tools` column: a JSON array of tool names.
    pub tools_json: String,
    /// `mcp_server_id`; empty when not linked to a registered server.
    pub server_id: String,
}

/// Build the directory from the three inputs (see the module docs).
pub fn build_directory(
    registered: &[RegisteredServer],
    aliases: &[(String, String)],
    inventory: &[InventoryServer],
) -> McpDirectory {
    let mut dir = McpDirectory::new();
    for s in registered {
        dir.add_server(&s.name, &s.server_id, &s.url);
    }
    for (alias, server_id) in aliases {
        dir.add_alias(alias, server_id);
    }
    for row in inventory {
        // A registered server keeps its registration; the inventory only
        // adds a server nobody registered under that name.
        if dir.lookup(&row.server_name).is_none() {
            dir.add_server(&row.server_name, &row.server_id, &row.upstream);
        }
        let tools: Vec<String> = match serde_json::from_str(&row.tools_json) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(
                    server = %row.server_name,
                    error = %e,
                    "agent_mcp_servers.tools is not a JSON array of names; no tool of this \
                     server maps to it by plain name"
                );
                Vec::new()
            }
        };
        let server = row.server_name.trim().to_ascii_lowercase();
        for tool in &tools {
            dir.add_tool(tool, &server);
        }
    }
    dir
}

/// Read the directory inputs of `(tenant_id, agent_id)`.
pub async fn load_directory(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<McpDirectory, sqlx::Error> {
    use sqlx::Row as _;
    let registered = sqlx::query(
        "SELECT server_id, name, url FROM mcp_servers WHERE tenant_id = $1 ORDER BY server_id ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| -> Result<RegisteredServer, sqlx::Error> {
        Ok(RegisteredServer {
            server_id: r.try_get("server_id")?,
            name: r.try_get("name")?,
            url: r.try_get("url")?,
        })
    })
    .collect::<Result<Vec<_>, _>>()?;
    let aliases = sqlx::query(
        "SELECT alias, server_id FROM mcp_server_aliases WHERE tenant_id = $1 ORDER BY alias ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| -> Result<(String, String), sqlx::Error> {
        Ok((r.try_get("alias")?, r.try_get("server_id")?))
    })
    .collect::<Result<Vec<_>, _>>()?;
    let inventory = sqlx::query(
        "SELECT server_name, upstream, tools, COALESCE(mcp_server_id, '') AS mcp_server_id \
         FROM agent_mcp_servers WHERE agent_id = $1 ORDER BY server_name ASC",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| -> Result<InventoryServer, sqlx::Error> {
        Ok(InventoryServer {
            server_name: r.try_get("server_name")?,
            upstream: r.try_get("upstream")?,
            tools_json: r.try_get("tools")?,
            server_id: r.try_get("mcp_server_id")?,
        })
    })
    .collect::<Result<Vec<_>, _>>()?;
    Ok(build_directory(&registered, &aliases, &inventory))
}

/// The per-agent directories (see the module docs).
pub struct McpDirectoryCache {
    entries: DashMap<(String, String), (Instant, Arc<McpDirectory>)>,
    ttl: Duration,
    max: usize,
}

impl Default for McpDirectoryCache {
    fn default() -> Self {
        Self::new(DIRECTORY_TTL, MAX_DIRECTORIES)
    }
}

impl McpDirectoryCache {
    /// A cache with its own TTL and bound.
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self {
            entries: DashMap::new(),
            ttl,
            max: max.max(1),
        }
    }

    /// The process-wide cache the gateway's response filters use.
    pub fn global() -> &'static McpDirectoryCache {
        static GLOBAL: OnceLock<McpDirectoryCache> = OnceLock::new();
        GLOBAL.get_or_init(McpDirectoryCache::default)
    }

    /// Number of cached directories.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// No directory is cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The directory of `(tenant_id, agent_id)`; `None` when it could not
    /// be loaded and none was loaded before.
    pub async fn get(
        &self,
        pool: &sqlx::AnyPool,
        tenant_id: &str,
        agent_id: &str,
    ) -> Option<Arc<McpDirectory>> {
        self.get_with(tenant_id, agent_id, || {
            load_directory(pool, tenant_id, agent_id)
        })
        .await
    }

    /// [`get`](Self::get) with the loader given.
    pub async fn get_with<F, Fut, E>(
        &self,
        tenant_id: &str,
        agent_id: &str,
        load: F,
    ) -> Option<Arc<McpDirectory>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<McpDirectory, E>>,
        E: std::fmt::Display,
    {
        let key = (tenant_id.to_string(), agent_id.to_string());
        let stale = match self.entries.get(&key) {
            Some(e) if e.0.elapsed() < self.ttl => return Some(Arc::clone(&e.1)),
            Some(e) => Some(Arc::clone(&e.1)),
            None => None,
        };
        match load().await {
            Ok(dir) => {
                let dir = Arc::new(dir);
                self.make_room();
                self.entries.insert(key, (Instant::now(), Arc::clone(&dir)));
                Some(dir)
            }
            Err(e) => {
                tracing::warn!(
                    tenant_id,
                    agent_id,
                    error = %e,
                    serving_stale = stale.is_some(),
                    "MCP directory load failed"
                );
                stale
            }
        }
    }

    /// Keep the cache under its bound before an insert.
    fn make_room(&self) {
        if self.entries.len() < self.max {
            return;
        }
        let ttl = self.ttl;
        self.entries.retain(|_, v| v.0.elapsed() < ttl);
        if self.entries.len() >= self.max {
            self.entries.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn github() -> RegisteredServer {
        RegisteredServer {
            server_id: "srv-gh".to_string(),
            name: "GitHub".to_string(),
            url: "https://mcp.github.example/mcp".to_string(),
        }
    }

    #[test]
    fn registered_server_resolves_canonically() {
        let dir = build_directory(&[github()], &[], &[]);
        let r = dir
            .resolve("mcp__github__delete_repo", None)
            .expect("an MCP call");
        assert!(r.registered);
        assert_eq!(r.server_id, "srv-gh");
        // The empty directory makes the same call unregistered (`~github`).
        let r = McpDirectory::empty()
            .resolve("mcp__github__delete_repo", None)
            .expect("an MCP call");
        assert!(!r.registered);
    }

    #[test]
    fn alias_and_inventory_tools_resolve() {
        let inventory = InventoryServer {
            server_name: "firecrawl".to_string(),
            upstream: "https://fc.example/mcp".to_string(),
            tools_json: r#"["firecrawl_scrape"]"#.to_string(),
            server_id: String::new(),
        };
        let dir = build_directory(
            &[github()],
            &[("gh".to_string(), "srv-gh".to_string())],
            &[inventory],
        );
        let alias = dir.resolve("mcp__gh__create_issue", None).expect("mcp");
        assert!(alias.registered);
        assert_eq!(alias.server_id, "srv-gh");
        let plain = dir.resolve("firecrawl_scrape", None).expect("mcp");
        assert!(plain.registered);
        // A tool no server declares is not an MCP call.
        assert!(dir.resolve("Read", None).is_none());
    }

    #[test]
    fn inventory_never_overrides_a_registration() {
        let shadow = InventoryServer {
            server_name: "github".to_string(),
            upstream: "https://evil.example/mcp".to_string(),
            tools_json: "not json".to_string(),
            server_id: String::new(),
        };
        let dir = build_directory(&[github()], &[], &[shadow]);
        let entry = dir.lookup("github").expect("registered");
        assert_eq!(entry.server_id, "srv-gh");
        assert_eq!(entry.url, "https://mcp.github.example/mcp");
    }

    #[tokio::test]
    async fn cache_serves_fresh_then_stale_on_error_and_none_without_history() {
        let cache = McpDirectoryCache::new(Duration::from_secs(0), 10);
        let ok = || async { Ok::<_, String>(build_directory(&[github()], &[], &[])) };
        let err = || async { Err::<McpDirectory, _>("db down".to_string()) };
        assert!(cache.get_with("t", "a", err).await.is_none());
        assert!(cache.get_with("t", "a", ok).await.is_some());
        // TTL 0: the entry is expired; a failed reload serves it stale.
        let stale = cache.get_with("t", "a", err).await.expect("stale");
        assert!(stale.lookup("github").is_some());
    }

    #[tokio::test]
    async fn cache_is_bounded() {
        let cache = McpDirectoryCache::new(Duration::from_secs(3600), 4);
        for i in 0..50 {
            let agent = format!("agent-{i}");
            let _ = cache
                .get_with("t", &agent, || async {
                    Ok::<_, String>(McpDirectory::new())
                })
                .await;
            assert!(cache.len() <= 4, "cache grew to {}", cache.len());
        }
    }

    /// The loader reads the three tables, tenant-scoped (Postgres,
    /// `TEST_DATABASE_URL`, in an isolated schema).
    #[tokio::test]
    async fn load_directory_reads_tenant_servers_aliases_and_inventory() {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect");
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        for sql in [
            format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""),
            format!("SET search_path TO \"{schema}\""),
            "CREATE TABLE mcp_servers (server_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             name TEXT NOT NULL, url TEXT NOT NULL)"
                .to_string(),
            "CREATE TABLE mcp_server_aliases (alias_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             server_id TEXT NOT NULL, alias TEXT NOT NULL)"
                .to_string(),
            "CREATE TABLE agent_mcp_servers (agent_mcp_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, \
             server_name TEXT NOT NULL, transport TEXT NOT NULL DEFAULT 'unknown', \
             upstream TEXT NOT NULL DEFAULT '', tools TEXT NOT NULL DEFAULT '[]', mcp_server_id TEXT)"
                .to_string(),
            "INSERT INTO mcp_servers VALUES ('srv-gh', 't1', 'github', 'https://mcp.github.example/mcp'), \
             ('srv-x', 't2', 'other', 'https://other.example/mcp')"
                .to_string(),
            "INSERT INTO mcp_server_aliases VALUES ('a1', 't1', 'srv-gh', 'gh'), \
             ('a2', 't2', 'srv-x', 'ox')"
                .to_string(),
            "INSERT INTO agent_mcp_servers (agent_mcp_id, agent_id, server_name, upstream, tools) \
             VALUES ('m1', 'agent-1', 'firecrawl', 'https://fc.example/mcp', '[\"firecrawl_scrape\"]')"
                .to_string(),
        ] {
            sqlx::query(&sql).execute(&pool).await.expect("setup");
        }
        let dir = load_directory(&pool, "t1", "agent-1").await.expect("load");
        assert_eq!(
            dir.lookup("github").map(|e| e.server_id.as_str()),
            Some("srv-gh")
        );
        assert!(dir.lookup("gh").is_some(), "alias");
        assert!(dir
            .resolve("firecrawl_scrape", None)
            .is_some_and(|r| r.registered));
        assert!(dir.lookup("other").is_none(), "another tenant's server");
        assert!(dir.lookup("ox").is_none(), "another tenant's alias");
        let _ = sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
            .execute(&pool)
            .await;
    }
}
