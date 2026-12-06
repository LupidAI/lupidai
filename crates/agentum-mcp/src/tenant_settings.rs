//! Per-tenant MCP gateway behavior overrides.
//!
//! The gateway has three observe-mode fallthrough branches (see
//! [`crate::server_store::AccessCheck`] variants `ServerNotRegistered` /
//! `AgentNotAuthorized` / `ToolNotAllowed`) where historically the request
//! was forwarded upstream *without* API-key injection.  That default is
//! surprising for operators who expect observe mode to be strictly
//! read-only, so migration 046 adds `tenant_settings.mcp_observe_unauth_behavior`
//! which lets a tenant opt in to a safer behavior.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use moka::future::Cache;

/// How the MCP gateway should treat observe-mode fallthrough requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObserveUnauthBehavior {
    /// Historical behavior: forward upstream with no API-key injection and
    /// emit a loud `warn!` log on every hit.
    ForwardNoKey,
    /// Block the request with `401 Unauthorized` so misconfigured clients
    /// see a clear signal instead of a silent forward.
    Return401,
    /// Forward upstream with no API-key injection but add the response
    /// header `X-Agentum-Observe-Unauth: true` so downstream tooling can
    /// flag the unauthenticated call.
    Return200WithWarningHeader,
}

impl ObserveUnauthBehavior {
    /// Backward-compatible default used when no per-tenant override is set.
    pub const DEFAULT: Self = Self::ForwardNoKey;

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ForwardNoKey => "forward_no_key",
            Self::Return401 => "return_401",
            Self::Return200WithWarningHeader => "return_200_with_warning_header",
        }
    }
}

impl FromStr for ObserveUnauthBehavior {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "forward_no_key" => Ok(Self::ForwardNoKey),
            "return_401" => Ok(Self::Return401),
            "return_200_with_warning_header" => Ok(Self::Return200WithWarningHeader),
            _ => Err(()),
        }
    }
}

/// Response header emitted when [`ObserveUnauthBehavior::Return200WithWarningHeader`]
/// triggers — lets downstream tooling distinguish an Agentum-unauthenticated
/// forward from a normal upstream response.
pub const OBSERVE_UNAUTH_HEADER: &str = "X-Agentum-Observe-Unauth";

/// Cache + DB resolver for [`ObserveUnauthBehavior`].
///
/// Keeps the gateway hot path free of repeated `tenant_settings` lookups.
/// TTL is 60 s to match [`crate::server_store`]'s access-check cache.
#[derive(Clone)]
pub struct TenantSettingsResolver {
    pool: sqlx::AnyPool,
    cache: Cache<String, ObserveUnauthBehavior>,
}

impl TenantSettingsResolver {
    pub fn new(pool: sqlx::AnyPool) -> Arc<Self> {
        Arc::new(Self {
            pool,
            cache: Cache::builder()
                .max_capacity(4096)
                .time_to_live(Duration::from_secs(60))
                .build(),
        })
    }

    /// Resolve the observe-unauth behavior for `tenant_id`.  Returns
    /// [`ObserveUnauthBehavior::DEFAULT`] when the tenant has no row or the
    /// column is NULL / an unrecognised string.
    pub async fn observe_unauth_behavior(&self, tenant_id: &str) -> ObserveUnauthBehavior {
        if tenant_id.is_empty() {
            return ObserveUnauthBehavior::DEFAULT;
        }
        if let Some(b) = self.cache.get(tenant_id).await {
            return b;
        }
        let resolved = self.fetch(tenant_id).await;
        self.cache.insert(tenant_id.to_string(), resolved).await;
        resolved
    }

    async fn fetch(&self, tenant_id: &str) -> ObserveUnauthBehavior {
        let row = sqlx::query(
            "SELECT mcp_observe_unauth_behavior FROM tenant_settings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await;
        let Ok(Some(r)) = row else {
            return ObserveUnauthBehavior::DEFAULT;
        };
        use sqlx::Row as _;
        let raw = r
            .try_get::<Option<String>, _>("mcp_observe_unauth_behavior")
            .unwrap_or(None);
        match raw.and_then(|s| ObserveUnauthBehavior::from_str(&s).ok()) {
            Some(b) => b,
            None => ObserveUnauthBehavior::DEFAULT,
        }
    }

    /// Evict a single tenant's cached value.  Call this after a PUT on the
    /// tenant-settings route so the gateway picks up the change immediately.
    pub async fn invalidate(&self, tenant_id: &str) {
        self.cache.invalidate(tenant_id).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trip() {
        for b in [
            ObserveUnauthBehavior::ForwardNoKey,
            ObserveUnauthBehavior::Return401,
            ObserveUnauthBehavior::Return200WithWarningHeader,
        ] {
            let s = b.as_str();
            assert_eq!(ObserveUnauthBehavior::from_str(s).unwrap(), b);
        }
    }

    #[test]
    fn unknown_string_is_rejected() {
        assert!(ObserveUnauthBehavior::from_str("nope").is_err());
        assert!(ObserveUnauthBehavior::from_str("").is_err());
    }

    #[test]
    fn default_is_forward_no_key() {
        assert_eq!(
            ObserveUnauthBehavior::DEFAULT,
            ObserveUnauthBehavior::ForwardNoKey
        );
    }
}
