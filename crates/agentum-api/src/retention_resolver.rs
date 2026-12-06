//! Per-tenant retention-policy resolver.
//!
//! Bridges [`agentum_audit::RetentionPolicyResolver`] to the compliance
//! profile system. Lives in agentum-api (not agentum-audit) because the
//! compliance crate depends on agentum-audit — putting the resolver in
//! audit would create a circular workspace dependency.

use std::path::PathBuf;
use std::str::FromStr;

use async_trait::async_trait;
use sqlx::{AnyPool, Row};

use agentum_audit::{RetentionConfig, RetentionPolicyResolver, TenantRetentionPolicy};
use agentum_compliance::{
    effective_retention_days, profile_spec, ComplianceOverrides, ComplianceProfile,
};
use agentum_core::AgentumError;

pub struct DbRetentionPolicyResolver {
    pool: AnyPool,
    config: RetentionConfig,
}

impl DbRetentionPolicyResolver {
    pub fn new(pool: AnyPool, config: RetentionConfig) -> Self {
        Self { pool, config }
    }

    pub fn config(&self) -> &RetentionConfig {
        &self.config
    }

    fn fallback_policy(&self, tenant_id: &str) -> TenantRetentionPolicy {
        let spec = profile_spec(ComplianceProfile::Standard);
        TenantRetentionPolicy {
            tenant_id: tenant_id.to_string(),
            hot_days: spec.retention_hot_days,
            cold_days: spec.retention_cold_days,
            cold_dir: self.config.default_cold_dir.join(tenant_id),
        }
    }
}

#[async_trait]
impl RetentionPolicyResolver for DbRetentionPolicyResolver {
    async fn resolve(&self, tenant_id: &str) -> Result<TenantRetentionPolicy, AgentumError> {
        let row_opt = sqlx::query(
            "SELECT compliance_profile, compliance_overrides, retention_cold_storage_dir \
             FROM tenant_settings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(AgentumError::Database)?;

        let (profile, overrides, override_dir) = if let Some(r) = row_opt {
            let profile_raw = r
                .try_get::<Option<String>, _>("compliance_profile")
                .unwrap_or(None)
                .filter(|s| !s.is_empty());
            let overrides_raw = r
                .try_get::<Option<String>, _>("compliance_overrides")
                .unwrap_or(None);
            let override_dir = r
                .try_get::<Option<String>, _>("retention_cold_storage_dir")
                .unwrap_or(None)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let profile = profile_raw
                .as_deref()
                .and_then(|s| ComplianceProfile::from_str(s).ok())
                .unwrap_or(ComplianceProfile::Standard);
            let overrides: ComplianceOverrides = overrides_raw
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            (profile, overrides, override_dir)
        } else {
            return Ok(self.fallback_policy(tenant_id));
        };

        let (hot_days, cold_days) = effective_retention_days(profile, &overrides);

        let cold_dir = override_dir.unwrap_or_else(|| self.config.default_cold_dir.clone());
        let cold_dir = cold_dir.join(tenant_id);

        Ok(TenantRetentionPolicy {
            tenant_id: tenant_id.to_string(),
            hot_days,
            cold_days,
            cold_dir,
        })
    }

    async fn list_tenants(&self) -> Result<Vec<String>, AgentumError> {
        let rows = sqlx::query("SELECT tenant_id FROM tenants")
            .fetch_all(&self.pool)
            .await
            .map_err(AgentumError::Database)?;
        let mut ids = Vec::with_capacity(rows.len());
        for r in rows {
            if let Ok(tid) = r.try_get::<String, _>("tenant_id") {
                if !tid.is_empty() {
                    ids.push(tid);
                }
            }
        }
        Ok(ids)
    }
}
