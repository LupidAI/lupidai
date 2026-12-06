//! DB-backed [`agentum_audit::PolicyProvider`] driven by each tenant's
//! `compliance_profile` + `compliance_overrides` columns on
//! `tenant_settings`.
//!
//! The core [`agentum_audit::PolicyProvider`] trait is **sync** — the
//! audit-masking pipeline calls `policy_for(&tenant_id)` in the middle
//! of its masking loop. DB reads are async, so this module maintains an
//! in-process `DashMap` cache that:
//!
//! * serves hits in ~100 ns (synchronous lookup),
//! * returns the audit crate's `MaskingPolicy::standard_default()` on a
//!   cache miss — matches the `standard` profile floor, safe for any
//!   tenant that hasn't been explicitly configured,
//! * is primed by the route handler at activation time via
//!   [`DbCompliancePolicyProvider::invalidate_and_preload`], which
//!   atomically replaces the cache entry with the synthesized policy,
//! * is also repopulated on demand by an asynchronous background helper
//!   the state layer calls at startup to warm every tenant that already
//!   has a profile configured in the DB.
//!
//! The cache-miss fallback to `standard_default()` guarantees that even
//! if the DB is temporarily unreachable, we never leak cleartext with a
//! weaker policy than SOC 2 baseline — the worst case is that a
//! HIPAA-configured tenant briefly sees HMAC/Redact masking instead of
//! Encrypt masking until the background preload completes.

use std::sync::Arc;

use agentum_audit::{MaskingPolicy, PolicyProvider};
use agentum_compliance::{effective_masking_policy, ComplianceOverrides, ComplianceProfile};
use dashmap::DashMap;
use sqlx::{AnyPool, Row};
use std::str::FromStr;

/// DB-backed compliance policy provider.
///
/// Thread-safe; intended to be shared via `Arc` from [`crate::AppState`].
pub struct DbCompliancePolicyProvider {
    pool: AnyPool,
    cache: DashMap<String, Arc<MaskingPolicy>>,
}

impl DbCompliancePolicyProvider {
    pub fn new(pool: AnyPool) -> Self {
        Self {
            pool,
            cache: DashMap::new(),
        }
    }

    /// Load the `(profile, overrides)` pair for a tenant. Returns
    /// `Ok(None)` when no row exists, in which case the provider uses
    /// `standard` / `{}`.
    async fn load(
        &self,
        tenant_id: &str,
    ) -> Result<Option<(ComplianceProfile, ComplianceOverrides)>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT compliance_profile, compliance_overrides \
             FROM tenant_settings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };

        let profile_str: Option<String> = r
            .try_get::<Option<String>, _>("compliance_profile")
            .unwrap_or(None)
            .filter(|s| !s.is_empty());
        let overrides_str: Option<String> = r
            .try_get::<Option<String>, _>("compliance_overrides")
            .unwrap_or(None);

        // Malformed profile names and malformed override JSON previously
        // both silently fell back to defaults — a tenant
        // with a corrupt `compliance_overrides` row would receive the
        // bare profile floor with no operator visibility, weaker masking
        // than configured. Now we log + emit a metric on parse failure
        // so operations can alert on corrupt rows, while still failing
        // SAFE (Standard profile + empty overrides) to keep audit
        // emission flowing rather than crashing the tenant. Crashing
        // would lose audit events; degrading-but-visible is the right
        // trade-off for an audit pipeline.
        let profile = match profile_str {
            None => ComplianceProfile::Standard,
            Some(s) => match ComplianceProfile::from_str(&s) {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        stored_value = %s,
                        error = %e,
                        "compliance_provider: malformed compliance_profile column; \
                         falling back to Standard. This indicates a corrupt or \
                         out-of-date row — operations should reconcile against \
                         tenant_settings"
                    );
                    metrics::counter!(
                        "agentum_compliance_load_failure_total",
                        "reason" => "invalid_profile_name",
                    )
                    .increment(1);
                    ComplianceProfile::Standard
                }
            },
        };
        let overrides: ComplianceOverrides = match overrides_str {
            None => ComplianceOverrides::default(),
            Some(s) if s.trim().is_empty() => ComplianceOverrides::default(),
            Some(s) => match serde_json::from_str::<ComplianceOverrides>(&s) {
                Ok(o) => o,
                Err(e) => {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        profile = %profile.as_str(),
                        error = %e,
                        // Truncate the stored value so we don't dump a
                        // multi-KB JSON blob into the log on every load.
                        stored_value_truncated = %s.chars().take(256).collect::<String>(),
                        "compliance_provider: malformed compliance_overrides JSON; \
                         falling back to empty overrides (profile floor only). \
                         Tenant gets WEAKER protection than configured until row \
                         is repaired"
                    );
                    metrics::counter!(
                        "agentum_compliance_load_failure_total",
                        "reason" => "invalid_overrides_json",
                    )
                    .increment(1);
                    ComplianceOverrides::default()
                }
            },
        };
        Ok(Some((profile, overrides)))
    }

    /// Synthesize the [`MaskingPolicy`] for a tenant by pulling its
    /// compliance row from the DB and merging overrides. Called by
    /// [`Self::invalidate_and_preload`] and [`Self::warm_all`].
    ///
    /// Returns the standard-profile policy when the tenant has no row.
    async fn compute_policy(&self, tenant_id: &str) -> Result<Arc<MaskingPolicy>, sqlx::Error> {
        let (profile, overrides) = self
            .load(tenant_id)
            .await?
            .unwrap_or((ComplianceProfile::Standard, ComplianceOverrides::default()));
        Ok(Arc::new(effective_masking_policy(profile, &overrides)))
    }

    /// Invalidate the cached entry for a tenant and atomically reload
    /// it from the DB. Called by the `PUT /admin/tenant-settings/:id`
    /// handler after a successful update so subsequent audit events
    /// pick up the new policy immediately.
    ///
    /// A DB error surfaces as a logged warning; the cache entry is
    /// dropped so the next `policy_for()` call returns
    /// `standard_default()` until the next write or warm cycle.
    pub async fn invalidate_and_preload(&self, tenant_id: &str) {
        match self.compute_policy(tenant_id).await {
            Ok(policy) => {
                self.cache.insert(tenant_id.to_string(), policy);
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    error = %err,
                    "compliance policy reload failed — cache cleared; using standard default"
                );
                self.cache.remove(tenant_id);
            }
        }
    }

    /// Drop the cached entry for a tenant without reloading.
    /// Next `policy_for()` call returns `standard_default()` until the
    /// entry is re-populated by `invalidate_and_preload` or `warm_all`.
    pub fn invalidate(&self, tenant_id: &str) {
        self.cache.remove(tenant_id);
    }

    /// Read every tenant's compliance row from the DB and populate the
    /// cache. Called at startup from [`crate::AppState::new`] so the
    /// first event after boot already uses the correct policy.
    pub async fn warm_all(&self) -> Result<usize, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT tenant_id FROM tenant_settings \
             WHERE compliance_profile IS NOT NULL AND compliance_profile <> ''",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut warmed = 0usize;
        for r in rows {
            let Ok(tenant_id) = r.try_get::<String, _>("tenant_id") else {
                continue;
            };
            if let Ok(policy) = self.compute_policy(&tenant_id).await {
                self.cache.insert(tenant_id, policy);
                warmed += 1;
            }
        }
        Ok(warmed)
    }

    /// Snapshot the currently cached policy for a tenant. Used by tests
    /// and for dashboard "what-will-be-applied" previews.
    pub fn cached_policy(&self, tenant_id: &str) -> Option<Arc<MaskingPolicy>> {
        self.cache.get(tenant_id).map(|entry| Arc::clone(&*entry))
    }
}

impl PolicyProvider for DbCompliancePolicyProvider {
    fn policy_for(&self, tenant_id: &str) -> Arc<MaskingPolicy> {
        if let Some(entry) = self.cache.get(tenant_id) {
            return Arc::clone(&*entry);
        }
        // No cached entry (new tenant, empty tenant_id, or DB outage).
        // Return the audit-crate's standard default — identical to the
        // `standard` profile floor, so no tenant ever sees weaker
        // masking than the SOC 2 baseline through this fallback.
        Arc::new(MaskingPolicy::standard_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_audit::MaskingMode;
    use agentum_compliance::profile_spec;

    #[test]
    fn fallback_matches_standard_default() {
        let fallback = MaskingPolicy::standard_default();
        let standard_profile =
            effective_masking_policy(ComplianceProfile::Standard, &ComplianceOverrides::default());
        assert_eq!(fallback.default, standard_profile.default);
        assert_eq!(fallback.detail_pii, standard_profile.detail_pii);
        assert_eq!(
            fallback.fields.get("user_email"),
            standard_profile.fields.get("user_email")
        );
    }

    #[test]
    fn profile_spec_consistency() {
        // Sanity check — the 6-profile catalog is intact.
        let names: Vec<&str> = agentum_compliance::profiles::ALL_PROFILES
            .iter()
            .map(|p| profile_spec(*p).name)
            .collect();
        assert_eq!(
            names,
            vec!["standard", "hipaa", "pci_dss", "gdpr", "fedramp", "minimal"]
        );
    }

    #[test]
    fn hipaa_policy_encrypts_user_email() {
        let policy =
            effective_masking_policy(ComplianceProfile::Hipaa, &ComplianceOverrides::default());
        assert_eq!(policy.fields.get("user_email"), Some(&MaskingMode::Encrypt));
    }
}
