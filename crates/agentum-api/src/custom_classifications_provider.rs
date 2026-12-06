//! DB-backed [`agentum_audit::CustomClassifications`] (migration 055).
//!
//! Reads per-tenant classification rules from `tenant_classifications` and
//! compiles them (regex → `regex::Regex`) into a [`DashMap`] cache keyed
//! by `tenant_id`. The masking pipeline calls
//! [`CustomClassifications::classifications_for`] synchronously inside its
//! annotation loop; that trait cannot be async, so the DB round-trip
//! happens only at startup (`warm_all`) and on CRUD writes
//! (`invalidate_and_reload`). Tenants without a cached entry get an empty
//! rule set.
//!
//! Cache miss fallback: returns the empty rule vec. Two consequences:
//! * A tenant whose rules haven't been warmed yet sees only the built-in
//!   PII scanner until the cache populates. Safe (no data loss, no leaks).
//! * A tenant that has never configured any custom rules pays zero
//!   overhead (the `classifications_for` call returns an Arc to the
//!   preallocated empty Vec).

use std::sync::Arc;

use agentum_audit::{CustomClassificationRule, CustomClassifications};
use agentum_core::models::audit::FieldSensitivity;
use dashmap::DashMap;
use regex::Regex;
use sqlx::{AnyPool, Row};

/// DB-backed custom classifications provider. Wrap in [`Arc`] and share
/// via [`crate::AppState::custom_classifications`].
pub struct DbCustomClassifications {
    pool: AnyPool,
    cache: DashMap<String, Arc<Vec<CustomClassificationRule>>>,
    empty: Arc<Vec<CustomClassificationRule>>,
}

impl DbCustomClassifications {
    pub fn new(pool: AnyPool) -> Self {
        Self {
            pool,
            cache: DashMap::new(),
            empty: Arc::new(Vec::new()),
        }
    }

    /// Load every tenant's rules from the DB into the cache. Called at
    /// startup so the first audit event after boot already sees the
    /// configured rules. Returns the number of tenants warmed.
    pub async fn warm_all(&self) -> Result<usize, sqlx::Error> {
        let rows = sqlx::query("SELECT DISTINCT tenant_id FROM tenant_classifications")
            .fetch_all(&self.pool)
            .await?;

        let mut warmed = 0usize;
        for r in rows {
            let Ok(tenant_id) = r.try_get::<String, _>("tenant_id") else {
                continue;
            };
            if self.reload_tenant(&tenant_id).await.is_ok() {
                warmed += 1;
            }
        }
        Ok(warmed)
    }

    /// Read every rule for `tenant_id` from the DB, compile regexes, and
    /// swap the cached entry atomically. Logs and drops malformed rows
    /// so a single bad row doesn't poison the whole tenant's set.
    pub async fn invalidate_and_reload(&self, tenant_id: &str) {
        match self.reload_tenant(tenant_id).await {
            Ok(n) => {
                tracing::debug!(
                    tenant_id = %tenant_id,
                    rule_count = n,
                    "custom classifications reloaded"
                );
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    error = %err,
                    "custom classifications reload failed — cache cleared"
                );
                self.cache.remove(tenant_id);
            }
        }
    }

    /// Drop the cache entry without reloading. Used by the delete-all
    /// path and by tests.
    pub fn invalidate(&self, tenant_id: &str) {
        self.cache.remove(tenant_id);
    }

    async fn reload_tenant(&self, tenant_id: &str) -> Result<usize, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, label, pattern, field_paths, sensitivity \
             FROM tenant_classifications WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        let mut compiled: Vec<CustomClassificationRule> = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("id").unwrap_or_default();
            let label: String = r.try_get("label").unwrap_or_default();
            let pattern_raw: Option<String> = r.try_get("pattern").ok();
            let field_paths_raw: String = r.try_get("field_paths").unwrap_or_else(|_| "[]".into());
            let sensitivity_raw: String = r.try_get("sensitivity").unwrap_or_else(|_| "pii".into());

            if label.is_empty() {
                continue;
            }

            // Compile the regex if present. Malformed patterns are skipped
            // with a warn — the API layer validates at write time so this
            // is a defense-in-depth guard, not a normal path.
            let pattern = match pattern_raw.as_deref() {
                Some(p) if !p.is_empty() => match Regex::new(p) {
                    Ok(re) => Some(re),
                    Err(e) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            label = %label,
                            error = %e,
                            "skipping classification rule with invalid regex"
                        );
                        continue;
                    }
                },
                _ => None,
            };

            let field_paths: Vec<String> =
                serde_json::from_str(&field_paths_raw).unwrap_or_default();

            if pattern.is_none() && field_paths.is_empty() {
                // No-op rule; skip defensively even though the API layer
                // rejects these at write time.
                continue;
            }

            let sensitivity = parse_sensitivity(&sensitivity_raw);

            compiled.push(CustomClassificationRule {
                id,
                label,
                pattern,
                field_paths,
                sensitivity,
            });
        }

        let count = compiled.len();
        self.cache.insert(tenant_id.to_string(), Arc::new(compiled));
        Ok(count)
    }

    /// Snapshot helper — mostly for tests and dashboard "what's cached?"
    /// previews.
    pub fn cached_rules(&self, tenant_id: &str) -> Option<Arc<Vec<CustomClassificationRule>>> {
        self.cache.get(tenant_id).map(|entry| Arc::clone(&*entry))
    }
}

impl CustomClassifications for DbCustomClassifications {
    fn classifications_for(&self, tenant_id: &str) -> Arc<Vec<CustomClassificationRule>> {
        self.cache
            .get(tenant_id)
            .map(|entry| Arc::clone(&*entry))
            .unwrap_or_else(|| Arc::clone(&self.empty))
    }
}

/// Parse a `FieldSensitivity` wire-name. Unknown strings degrade to `Pii`
/// (safer than `Public` if the API layer's validator ever misses a bad
/// value — the rule still lands in the PII bucket).
pub fn parse_sensitivity(s: &str) -> FieldSensitivity {
    match s {
        "public" => FieldSensitivity::Public,
        "internal" => FieldSensitivity::Internal,
        "pii" => FieldSensitivity::Pii,
        "phi" => FieldSensitivity::Phi,
        "pci" => FieldSensitivity::Pci,
        "secret" => FieldSensitivity::Secret,
        _ => FieldSensitivity::Pii,
    }
}

/// Reverse of [`parse_sensitivity`] — used by the route layer when
/// serialising a rule back to the API client.
pub fn sensitivity_as_str(s: FieldSensitivity) -> &'static str {
    match s {
        FieldSensitivity::Public => "public",
        FieldSensitivity::Internal => "internal",
        FieldSensitivity::Pii => "pii",
        FieldSensitivity::Phi => "phi",
        FieldSensitivity::Pci => "pci",
        FieldSensitivity::Secret => "secret",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_sensitivity_degrades_to_pii() {
        assert!(matches!(parse_sensitivity("weird"), FieldSensitivity::Pii));
    }

    #[test]
    fn roundtrip_sensitivity() {
        for s in ["public", "internal", "pii", "phi", "pci", "secret"] {
            let parsed = parse_sensitivity(s);
            assert_eq!(sensitivity_as_str(parsed), s);
        }
    }
}
