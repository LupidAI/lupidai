//! DB-backed [`agentum_audit::AnomalyTenantResolver`].
//!
//! Reads per-tenant anomaly-detection configuration from `tenant_settings`
//! (migrations 040 + 054 + 058). The resolver returns an
//! `AnomalyTenantContext` the anomaly engine uses to decide which rules
//! to evaluate and how to interpret the off-hours window.
//!
//! Cache shape mirrors [`crate::compliance_provider::DbCompliancePolicyProvider`]
//! — a `DashMap` keyed by `tenant_id` with a 60-second TTL so the engine's
//! hot path doesn't round-trip the DB on every event.

use std::sync::Arc;
use std::time::{Duration, Instant};

use agentum_audit::{parse_business_days, AnomalyTenantContext, AnomalyTenantResolver};
use async_trait::async_trait;
use dashmap::DashMap;
use sqlx::{AnyPool, Row};

/// How long a resolved context stays in cache. 60 s matches `siem_dispatcher`
/// and related per-tenant caches — long enough to absorb event bursts,
/// short enough to reflect admin setting changes within a minute.
const CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Entry {
    ctx: Arc<AnomalyTenantContext>,
    expires_at: Instant,
}

pub struct DbAnomalyTenantResolver {
    pool: AnyPool,
    cache: DashMap<String, Entry>,
}

impl DbAnomalyTenantResolver {
    pub fn new(pool: AnyPool) -> Self {
        Self {
            pool,
            cache: DashMap::new(),
        }
    }

    async fn load(&self, tenant_id: &str) -> AnomalyTenantContext {
        // Column list intentionally conservative — we only need the profile
        // and the business-hours fields. Row-absent / column-absent defaults
        // mirror the migration 058 defaults so a fresh tenant behaves
        // identically to one that explicitly set "standard" + 9-17 UTC.
        let row = sqlx::query(
            "SELECT compliance_profile, business_hours_start, business_hours_end, \
                    business_hours_days, business_hours_timezone \
             FROM tenant_settings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten();

        let mut ctx = AnomalyTenantContext::default_for(tenant_id);

        if let Some(r) = row {
            if let Ok(Some(profile)) = r.try_get::<Option<String>, _>("compliance_profile") {
                if !profile.is_empty() {
                    ctx.compliance_profile = profile;
                }
            }
            // SMALLINT may come back as i32 or i64 through sqlx::Any.
            if let Ok(v) = r.try_get::<i32, _>("business_hours_start") {
                ctx.business_hours_start = v.clamp(0, 23) as u8;
            } else if let Ok(v) = r.try_get::<i64, _>("business_hours_start") {
                ctx.business_hours_start = v.clamp(0, 23) as u8;
            }
            if let Ok(v) = r.try_get::<i32, _>("business_hours_end") {
                ctx.business_hours_end = v.clamp(1, 24) as u8;
            } else if let Ok(v) = r.try_get::<i64, _>("business_hours_end") {
                ctx.business_hours_end = v.clamp(1, 24) as u8;
            }
            if let Ok(raw) = r.try_get::<String, _>("business_hours_days") {
                if !raw.is_empty() {
                    ctx.business_days = parse_business_days(&raw);
                }
            }
            if let Ok(tz) = r.try_get::<String, _>("business_hours_timezone") {
                if !tz.is_empty() {
                    ctx.business_timezone = tz;
                }
            }
        }

        ctx
    }

    /// Drop the cached entry for a tenant. Called by `PUT /admin/tenant-settings`
    /// and `PUT /admin/tenant-settings/:id/business-hours` so business-hours
    /// edits take effect immediately.
    pub fn invalidate(&self, tenant_id: &str) {
        self.cache.remove(tenant_id);
    }
}

#[async_trait]
impl AnomalyTenantResolver for DbAnomalyTenantResolver {
    async fn resolve(&self, tenant_id: &str) -> AnomalyTenantContext {
        if let Some(entry) = self.cache.get(tenant_id) {
            if entry.expires_at > Instant::now() {
                return (*entry.ctx).clone();
            }
        }
        let ctx = self.load(tenant_id).await;
        self.cache.insert(
            tenant_id.to_string(),
            Entry {
                ctx: Arc::new(ctx.clone()),
                expires_at: Instant::now() + CACHE_TTL,
            },
        );
        ctx
    }
}
