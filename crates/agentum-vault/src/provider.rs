use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use agentum_core::AgentumError;

/// A short-lived credential issued to an agent for one service call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralCredential {
    /// Unique lease identifier (UUIDv4).
    pub lease_id: String,
    /// The secret value the agent injects into its HTTP request.
    pub value: String,
    /// UTC expiry — agent must not use the credential after this time.
    pub expires_at: DateTime<Utc>,
    /// Credential type, e.g. "api_key", "bearer_token", "basic_password".
    pub credential_type: String,
    /// HTTP header name, e.g. "Authorization", "X-Api-Key".
    pub header_name: String,
    /// Which backend issued this credential (static, hashicorp, aws, azure).
    pub backend: String,
}

impl EphemeralCredential {
    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.expires_at
    }

    /// Whether this lease was issued as non-expiring (its `expires_at` is the
    /// far-future sentinel — see [`non_expiring_sentinel`]).
    pub fn is_non_expiring(&self) -> bool {
        self.expires_at >= non_expiring_sentinel()
    }
}

/// Requested lifetime for a freshly-issued lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseDuration {
    /// Use the backend's configured default TTL.
    Default,
    /// Expire after exactly this many seconds (clamped to ≥ 1 by the backend).
    Seconds(i64),
    /// Never expires. Implemented as a far-future sentinel `expires_at` so the
    /// existing expiry (`is_expired`), eviction sweep, and cold-cache
    /// `active_lease_target` checks all treat it as perpetually live — no schema
    /// change, no nullable timestamps. The operator can still revoke it
    /// explicitly at any time. Use for long-lived service credentials that must
    /// not silently stop working after a fixed window.
    NonExpiring,
}

/// Fixed far-future timestamp (9999-12-31T23:59:59Z) marking a non-expiring
/// lease. Chosen so `expires_at` string comparisons (`expires_at <= now`,
/// `expires_at > now`) and `DateTime` comparisons both classify it as "in the
/// future forever". Never panics: falls back to ~10k years out if the constant
/// timestamp is ever rejected by the platform's `DateTime`.
pub fn non_expiring_sentinel() -> DateTime<Utc> {
    DateTime::from_timestamp(253_402_300_799, 0)
        .unwrap_or_else(|| Utc::now() + chrono::Duration::days(3_650_000))
}

/// Resolve a [`LeaseDuration`] into a concrete `expires_at`, given the backend's
/// default TTL in seconds. Shared by every backend so non-expiring + custom-TTL
/// leases behave identically regardless of provider.
pub fn expires_at_for(duration: LeaseDuration, default_ttl_seconds: i64) -> DateTime<Utc> {
    match duration {
        LeaseDuration::Default => {
            Utc::now() + chrono::Duration::seconds(default_ttl_seconds.max(1))
        }
        LeaseDuration::Seconds(n) => Utc::now() + chrono::Duration::seconds(n.max(1)),
        LeaseDuration::NonExpiring => non_expiring_sentinel(),
    }
}

/// Core trait that every vault backend must implement.
///
/// A backend receives an agent_id + service_name and returns a short-lived
/// credential. It is also responsible for revoking a lease when asked.
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    /// Issue a new ephemeral credential for `agent_id` accessing `service_name`,
    /// using the backend's configured default TTL.
    async fn fetch(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<EphemeralCredential, AgentumError>;

    /// Issue a credential with an explicit [`LeaseDuration`] (custom TTL or
    /// non-expiring). Default impl ignores the requested duration and falls back
    /// to [`fetch`] (the backend's default TTL), so a backend that has not opted
    /// in keeps its previous behaviour. Backends that mint their own
    /// `expires_at` (e.g. the static fallback) override this to honour the
    /// duration via [`expires_at_for`].
    async fn fetch_with_duration(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
        duration: LeaseDuration,
    ) -> Result<EphemeralCredential, AgentumError> {
        let _ = duration;
        self.fetch(agent_id, service_name, tenant_id).await
    }

    /// Revoke a previously issued credential by lease_id.
    /// Backends that cannot actually revoke (e.g. static API keys) should
    /// mark the lease as revoked in the local tracker only.
    async fn revoke(&self, lease_id: &str) -> Result<(), AgentumError>;

    /// Resolve an external secret addressed by an opaque, backend-specific
    /// `reference` string. Used by the MCP gateway to
    /// fetch credentials for upstream MCP servers from a customer-controlled
    /// secrets manager (AWS Secrets Manager ARN/name, HashiCorp Vault path,
    /// Azure Key Vault secret URL) at injection time, rather than reading
    /// from `mcp_servers.api_key_enc`. Returns the raw plaintext secret
    /// — the caller decides how to inject it into the upstream HTTP request.
    ///
    /// Distinct from [`fetch`]: that path issues an *ephemeral* credential
    /// scoped to an `agent_id`/`service_name` pair (with a lease). This path
    /// resolves a *fixed* external secret with no lease tracking — the
    /// gateway maintains its own per-server cache.
    ///
    /// Default impl returns `Err(AgentumError::Config)` so providers that
    /// don't support external-reference fetches (e.g. the static fallback)
    /// surface a clean error rather than a misleading panic.
    async fn fetch_by_reference(&self, reference: &str) -> Result<String, AgentumError> {
        let _ = reference;
        Err(AgentumError::Config(format!(
            "{} backend does not support external-reference credential fetches",
            self.backend_name()
        )))
    }

    /// Re-derive the secret value for an existing lease's `(agent_id,
    /// service_name)` **without** minting a new lease.
    ///
    /// The lease secret is never persisted — only lease *metadata* lives in
    /// `credential_leases`; the value lives in the issuing `VaultService`'s
    /// in-memory cache. `VaultService::resolve_placeholder` calls this when that
    /// cache is cold — after a process restart, or when the resolving instance
    /// is not the one that issued the lease — to recover the secret from the
    /// durable backing store. The caller has already validated (in SQL) that the
    /// lease exists, is `active`, unexpired, and owned by the presented
    /// `tenant_id`; this method only re-fetches the secret material.
    ///
    /// REQUIRED (VAULT-SEC-2): every backend must implement cold-cache
    /// re-derivation. Previously this had a defaulted `Err(NotFound)` body,
    /// which silently broke cross-replica / post-restart resolution for any
    /// backend that didn't override it (every cloud backend) — producing a
    /// production 401. Making it a required method is a compile-time forcing
    /// function so a future backend cannot ship a broken cold-cache path.
    async fn resolve_secret_value(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<String, AgentumError>;

    /// Human-readable backend identifier.
    fn backend_name(&self) -> &str;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred_with(expires_at: DateTime<Utc>) -> EphemeralCredential {
        EphemeralCredential {
            lease_id: "l".into(),
            value: "v".into(),
            expires_at,
            credential_type: "api_key".into(),
            header_name: "X-Api-Key".into(),
            backend: "static".into(),
        }
    }

    #[test]
    fn non_expiring_lease_never_expires() {
        let exp = expires_at_for(LeaseDuration::NonExpiring, 3600);
        assert_eq!(exp, non_expiring_sentinel());
        let cred = cred_with(exp);
        assert!(
            !cred.is_expired(),
            "non-expiring lease must never read as expired"
        );
        assert!(cred.is_non_expiring());
        // The sentinel must sort AFTER any real timestamp as an rfc3339 string,
        // so the SQL eviction/`active_lease_target` comparisons keep it live.
        assert!(exp.to_rfc3339() > Utc::now().to_rfc3339());
    }

    #[test]
    fn custom_and_default_ttls_are_bounded_and_expiring() {
        let now = Utc::now();
        let custom = expires_at_for(LeaseDuration::Seconds(120), 3600);
        assert!(custom > now && custom < now + chrono::Duration::seconds(125));
        let def = expires_at_for(LeaseDuration::Default, 3600);
        assert!(def > now + chrono::Duration::seconds(3500));
        // Non-positive custom TTL is clamped to >= 1s (never minted in the past).
        assert!(expires_at_for(LeaseDuration::Seconds(0), 3600) > now);
        assert!(!cred_with(def).is_non_expiring());
    }
}
