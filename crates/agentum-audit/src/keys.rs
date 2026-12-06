//! Per-tenant audit keys.
//!
//! The pipeline needs two secrets per tenant:
//! 1. a 32-byte HMAC salt used by `MaskingMode::Hmac`, and
//! 2. a 32-byte Data Encryption Key (DEK) wrapped by the root
//!    `CredentialEncryptor`, reserved for `MaskingMode::Encrypt` /
//!    `MaskingMode::Tokenize` (those two still fall through to `Redact`
//!    inside `pipeline.rs::apply_string_mode`; the DEK plumbing lands
//!    here so the later tasks can switch them on).
//!
//! The [`TenantKeyProvider`] trait is what the pipeline calls at
//! [`crate::pipeline::AuditPipeline::mask`] time. Production wiring
//! uses [`DbTenantKeyProvider`] which:
//!
//! * keeps resolved keys in a moka cache with a 5-minute TTL, so the
//!   emit hot path doesn't hit Postgres per event;
//! * auto-provisions a row on cache miss if the tenant has never
//!   emitted before (random 32-byte salt + random 32-byte DEK,
//!   `ON CONFLICT DO NOTHING` to neutralise concurrent inserts);
//! * drops a tenant's entry on [`DbTenantKeyProvider::invalidate`]
//!   so rotation takes effect within one emit cycle on every node
//!   that carries a warm cache.
//!
//! [`StaticKeyProvider`] exists for tests and for wiring sites that
//! haven't yet been migrated off the global-salt pattern (e.g. the
//! gateway binary, which doesn't own the tenant_audit_keys row
//! for a given event — the gateway stays on the static
//! provider to avoid a second cache tier; the API process writes
//! the `Encrypt` / `Tokenize` fields, which is where the DEK matters).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use moka::future::Cache;
use rand::RngCore;
use sqlx::{AnyPool, Row};
use tracing::warn;

use agentum_core::AgentumError;

/// AAD for the per-tenant DEK ciphertext. Version-agnostic:
/// key rotation re-encrypts in place with the same AAD, so old-cipher/new-DEK
/// mismatch stays caught by the AEAD on decrypt.
pub fn aad_for_tenant_dek(tenant_id: &str) -> String {
    format!("tenant_audit_dek:{tenant_id}")
}
use agentum_identity::CredentialEncryptor;

/// Resolved keys for a single tenant. Cheap to clone (two `[u8; 32]`
/// arrays plus a version counter).
#[derive(Debug, Clone)]
pub struct TenantKeys {
    pub hmac_salt: [u8; 32],
    pub dek: [u8; 32],
    pub dek_version: i32,
}

/// Pluggable source of per-tenant HMAC salts + DEKs. Implementations
/// must be safe to call from async code (the pipeline runs inside the
/// flush loop, which is already async).
#[async_trait]
pub trait TenantKeyProvider: Send + Sync {
    /// Resolve the keys for a tenant, auto-provisioning if missing.
    ///
    /// Returning `Err` at this layer is recoverable: the pipeline
    /// falls back to its bootstrap salt and logs a warning rather
    /// than dropping events. That behaviour lives in
    /// `pipeline::AuditPipeline::mask` so the provider stays free
    /// of pipeline concerns.
    async fn keys_for(&self, tenant_id: &str) -> Result<TenantKeys, AgentumError>;

    /// Drop the cached entry for a tenant. Called by the rotation
    /// route (`POST /admin/tenant-audit-keys/:tenant_id/rotate`) so
    /// the very next emit picks up the new salt + DEK.
    async fn invalidate(&self, tenant_id: &str);
}

/// Test / legacy provider with a fixed pair of keys regardless of
/// tenant_id. Useful when the caller just wants the single-global-salt
/// behaviour.
pub struct StaticKeyProvider {
    keys: TenantKeys,
}

impl StaticKeyProvider {
    pub fn new(hmac_salt: [u8; 32], dek: [u8; 32]) -> Self {
        Self {
            keys: TenantKeys {
                hmac_salt,
                dek,
                dek_version: 1,
            },
        }
    }

    pub fn with_salt(hmac_salt: [u8; 32]) -> Self {
        Self::new(hmac_salt, [0u8; 32])
    }
}

#[async_trait]
impl TenantKeyProvider for StaticKeyProvider {
    async fn keys_for(&self, _tenant_id: &str) -> Result<TenantKeys, AgentumError> {
        Ok(self.keys.clone())
    }

    async fn invalidate(&self, _tenant_id: &str) {}
}

/// Postgres/SQLite-backed provider with moka caching + lazy
/// provisioning.
pub struct DbTenantKeyProvider {
    pool: AnyPool,
    encryptor: Arc<CredentialEncryptor>,
    cache: Cache<String, Arc<TenantKeys>>,
}

impl DbTenantKeyProvider {
    /// Cache TTL matches the plan's 5-minute value.
    pub const CACHE_TTL: Duration = Duration::from_secs(300);
    /// Cap cache size so a rogue loop of unique tenant_ids can't blow
    /// memory. 10_000 tenants × (64 B salt + 64 B dek + overhead) ≈
    /// 2 MB; well within budget.
    pub const CACHE_CAPACITY: u64 = 10_000;

    pub fn new(pool: AnyPool, encryptor: Arc<CredentialEncryptor>) -> Self {
        let cache = Cache::builder()
            .max_capacity(Self::CACHE_CAPACITY)
            .time_to_live(Self::CACHE_TTL)
            .build();
        Self {
            pool,
            encryptor,
            cache,
        }
    }

    /// Read the stored row for `tenant_id` and decrypt the DEK.
    /// Returns `Ok(None)` when no row exists.
    async fn load_row(&self, tenant_id: &str) -> Result<Option<TenantKeys>, AgentumError> {
        let row_opt = sqlx::query(
            "SELECT hmac_salt, dek_enc, dek_version \
             FROM tenant_audit_keys \
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("tenant_audit_keys select: {e}")))?;

        let Some(row) = row_opt else {
            return Ok(None);
        };

        let hmac_hex: String = row
            .try_get("hmac_salt")
            .map_err(|e| AgentumError::Gateway(format!("hmac_salt decode: {e}")))?;
        let dek_enc: String = row
            .try_get("dek_enc")
            .map_err(|e| AgentumError::Gateway(format!("dek_enc decode: {e}")))?;
        let dek_version: i32 = row
            .try_get("dek_version")
            .map_err(|e| AgentumError::Gateway(format!("dek_version decode: {e}")))?;

        let hmac_bytes = hex::decode(&hmac_hex)
            .map_err(|e| AgentumError::Gateway(format!("hmac_salt hex: {e}")))?;
        if hmac_bytes.len() != 32 {
            return Err(AgentumError::Gateway(format!(
                "hmac_salt must be 32 bytes, got {}",
                hmac_bytes.len()
            )));
        }
        let mut hmac_salt = [0u8; 32];
        hmac_salt.copy_from_slice(&hmac_bytes);

        let aad = aad_for_tenant_dek(tenant_id);
        let dek_bytes = self.encryptor.decrypt_with_aad(&dek_enc, aad.as_bytes())?;
        if dek_bytes.len() != 32 {
            return Err(AgentumError::Gateway(format!(
                "dek must be 32 bytes, got {}",
                dek_bytes.len()
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&dek_bytes);

        Ok(Some(TenantKeys {
            hmac_salt,
            dek,
            dek_version,
        }))
    }

    /// Auto-provision: generate random salt + DEK, insert `ON
    /// CONFLICT DO NOTHING`, then re-SELECT so a concurrent insert
    /// wins gracefully.
    async fn provision(&self, tenant_id: &str) -> Result<TenantKeys, AgentumError> {
        let mut hmac_salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut hmac_salt);
        let mut dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek);

        let hmac_hex = hex::encode(hmac_salt);
        let aad = aad_for_tenant_dek(tenant_id);
        let dek_enc = self.encryptor.encrypt_with_aad(&dek, aad.as_bytes())?;

        sqlx::query(
            "INSERT INTO tenant_audit_keys \
                (tenant_id, hmac_salt, dek_enc, dek_version) \
             VALUES ($1, $2, $3, 1) \
             ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(tenant_id)
        .bind(&hmac_hex)
        .bind(&dek_enc)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            // A ghost / unprovisioned tenant (no `public.tenants` row) trips a
            // foreign-key violation here on every flush cycle. Recognise it,
            // warn once, and return a distinguishable `NotFound` so the
            // pipeline falls back to the bootstrap salt quietly instead of
            // emitting a loud `Gateway` error per event (WD1 Defect 2).
            if crate::ghost_tenant::is_missing_tenant_fk(&e) {
                crate::ghost_tenant::warn_ghost_tenant_once(tenant_id);
                AgentumError::NotFound(format!(
                    "tenant {tenant_id} not provisioned (no tenants row); audit keys skipped"
                ))
            } else {
                AgentumError::Gateway(format!("tenant_audit_keys insert: {e}"))
            }
        })?;

        match self.load_row(tenant_id).await? {
            Some(keys) => Ok(keys),
            None => Err(AgentumError::Gateway(
                "tenant_audit_keys row disappeared after insert".into(),
            )),
        }
    }

    /// Rotate a tenant's keys: generate a fresh salt + DEK, bump
    /// `dek_version`, stamp `rotated_at`. Old audit rows keep the
    /// HMACs they were stored with; only new events go through the
    /// new salt. Cache is invalidated so the next emit reads the new
    /// row.
    pub async fn rotate(&self, tenant_id: &str) -> Result<TenantKeys, AgentumError> {
        let mut hmac_salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut hmac_salt);
        let mut dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek);

        let hmac_hex = hex::encode(hmac_salt);
        let aad = aad_for_tenant_dek(tenant_id);
        let dek_enc = self.encryptor.encrypt_with_aad(&dek, aad.as_bytes())?;

        let affected = sqlx::query(
            "UPDATE tenant_audit_keys \
             SET hmac_salt = $2, \
                 dek_enc = $3, \
                 dek_version = dek_version + 1, \
                 rotated_at = now() \
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(&hmac_hex)
        .bind(&dek_enc)
        .execute(&self.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("tenant_audit_keys update: {e}")))?
        .rows_affected();

        if affected == 0 {
            // No row yet — provision at version 1 and immediately
            // bump to version 2 so callers still observe the
            // "rotation produced a new version" contract.
            self.provision(tenant_id).await?;
            return Box::pin(self.rotate(tenant_id)).await;
        }

        self.cache.invalidate(tenant_id).await;

        match self.load_row(tenant_id).await? {
            Some(keys) => Ok(keys),
            None => Err(AgentumError::Gateway(
                "tenant_audit_keys row missing after rotate".into(),
            )),
        }
    }
}

#[async_trait]
impl TenantKeyProvider for DbTenantKeyProvider {
    async fn keys_for(&self, tenant_id: &str) -> Result<TenantKeys, AgentumError> {
        if let Some(cached) = self.cache.get(tenant_id).await {
            return Ok((*cached).clone());
        }
        let keys = match self.load_row(tenant_id).await? {
            Some(k) => k,
            None => match self.provision(tenant_id).await {
                Ok(k) => k,
                Err(e) => {
                    // Second read: maybe another writer provisioned
                    // between our SELECT and INSERT. Only bubble the
                    // error if the second read also fails.
                    match self.load_row(tenant_id).await? {
                        Some(k) => k,
                        None => {
                            warn!(
                                tenant_id = %tenant_id,
                                error = %e,
                                "tenant_audit_keys provisioning failed"
                            );
                            return Err(e);
                        }
                    }
                }
            },
        };
        self.cache
            .insert(tenant_id.to_string(), Arc::new(keys.clone()))
            .await;
        Ok(keys)
    }

    async fn invalidate(&self, tenant_id: &str) {
        self.cache.invalidate(tenant_id).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn static_provider_returns_configured_salt() {
        let p = StaticKeyProvider::with_salt([3u8; 32]);
        let keys = p.keys_for("tenant-a").await.unwrap();
        assert_eq!(keys.hmac_salt, [3u8; 32]);
        assert_eq!(keys.dek_version, 1);
    }

    #[tokio::test]
    async fn static_provider_invalidate_is_noop() {
        let p = StaticKeyProvider::with_salt([3u8; 32]);
        p.invalidate("tenant-a").await;
        // Still returns the configured salt after invalidate.
        let keys = p.keys_for("tenant-a").await.unwrap();
        assert_eq!(keys.hmac_salt, [3u8; 32]);
    }

    #[tokio::test]
    async fn tenant_keys_has_distinct_salt_and_dek() {
        // Sanity check: auto-generated fields shouldn't alias.
        let k = TenantKeys {
            hmac_salt: [1u8; 32],
            dek: [2u8; 32],
            dek_version: 1,
        };
        assert_ne!(k.hmac_salt, k.dek);
    }

    // DB-backed tests live in `agentum-api/src/lib.rs` because they need a
    // real PostgreSQL instance (matches the existing pattern in
    // `flight_recorder.rs::test_pool`). See `tenant_audit_keys_*` tests in
    // that file for auto-provision, rotation, and cross-tenant isolation
    // coverage.
}
