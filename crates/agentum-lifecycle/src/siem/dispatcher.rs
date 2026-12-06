//! Per-tenant SIEM engine cache + fire-and-forget dispatch.
//!
//! Reads siem_config from DB, builds `SIEMDeliveryEngine` per tenant,
//! and caches the engine for 60 s to avoid per-event DB round-trips.
//! All SIEM errors are logged at WARN but never propagated to the caller
//! — SIEM delivery must never slow down or break the hot path.

use std::str::FromStr;
use std::sync::Arc;

use moka::future::Cache;

use agentum_identity::CredentialEncryptor;

use super::{
    config::{RetryPolicy, SIEMBackend, SIEMConfig, TriggerType},
    delivery::{SIEMDeliveryEngine, SentinelDcrContext},
    json::StructuredJSONFormatter,
    sentinel_dcr::{
        SentinelAadCredentials, SentinelDcrAuth, SentinelDcrEndpoint, SentinelDcrFormatter,
    },
    NotificationTrigger,
};

pub struct SIEMDispatcher {
    pool: sqlx::AnyPool,
    encryptor: Arc<CredentialEncryptor>,
    /// `None` = no config or disabled for this tenant (normal, not an error).
    engine_cache: Cache<String, Option<Arc<SIEMDeliveryEngine>>>,
    /// OPEN-45 (S04): per-named-sink engine cache. Key = `"{tenant_id}::{sink_name}"`.
    /// `None` = the named sink row is missing or disabled (normal skip, not
    /// an error). Larger capacity than `engine_cache` because a tenant can
    /// own many named sinks. Same 60 s TTL — config edits propagate within
    /// the window (a `pg_notify`-driven invalidation is a documented follow-on).
    named_engine_cache: Cache<String, Option<Arc<SIEMDeliveryEngine>>>,
    /// R38 — effective add-on enable-state cache. When present, delivery is
    /// skipped for a tenant whose `addon.sink.core` or `addon.sink.slack`
    /// add-on is explicitly disabled. `None` (no cache wired) and an absent
    /// entry both fail-OPEN (delivery proceeds, subject to `siem_config.enabled`).
    addon_state_cache: Option<Arc<agentum_core::addons::AddonStateCache>>,
}

impl SIEMDispatcher {
    pub fn new(pool: sqlx::AnyPool, encryptor: Arc<CredentialEncryptor>) -> Self {
        let cache = Cache::builder()
            .max_capacity(256)
            .time_to_live(std::time::Duration::from_secs(60))
            .build();
        let named_cache = Cache::builder()
            .max_capacity(1024)
            .time_to_live(std::time::Duration::from_secs(60))
            .build();
        Self {
            pool,
            encryptor,
            engine_cache: cache,
            named_engine_cache: named_cache,
            addon_state_cache: None,
        }
    }

    /// Attach the effective add-on enable-state cache (R38). When attached,
    /// delivery is gated on `addon.sink.core` (the sink backbone) AND
    /// `addon.sink.slack` (the specific sink). Both must be enabled (or
    /// unknown — fail-OPEN) for delivery to proceed; `siem_config.enabled`
    /// remains the other required condition.
    pub fn with_addon_state_cache(
        mut self,
        cache: Arc<agentum_core::addons::AddonStateCache>,
    ) -> Self {
        self.addon_state_cache = Some(cache);
        self
    }

    /// `true` when the sink add-ons permit delivery for this tenant.
    /// Fail-OPEN: no cache wired or an unknown entry returns `true`. Only an
    /// explicit `Some(false)` for `addon.sink.core` or `addon.sink.slack`
    /// (keyed by `tenant_id`) gates delivery off.
    fn sink_addons_enabled_for(&self, tenant_id: &str) -> bool {
        sink_addons_enabled_for_tenant(self.addon_state_cache.as_deref(), tenant_id)
    }

    /// Fire-and-forget: spawns a tokio task to deliver the trigger.
    /// Errors are logged but not propagated — caller must not block on SIEM.
    pub fn dispatch(&self, trigger: NotificationTrigger) {
        // R38 — short-circuit when a sink add-on is explicitly disabled for
        // the tenant. Fail-OPEN on unknown so a cold cache never silently
        // drops delivery. `siem_config.enabled` is still required downstream.
        if !self.sink_addons_enabled_for(trigger.tenant_id()) {
            tracing::debug!(
                tenant_id = %trigger.tenant_id(),
                "R38: addon.sink.core/slack disabled for tenant — skipping SIEM delivery"
            );
            return;
        }
        let pool = self.pool.clone();
        let encryptor = self.encryptor.clone();
        let cache = self.engine_cache.clone();
        tokio::spawn(async move {
            let tenant_id = trigger.tenant_id().to_string();
            let engine_opt = cache
                .get_with(
                    tenant_id.clone(),
                    load_engine_for_tenant(&pool, &encryptor, &tenant_id),
                )
                .await;
            match engine_opt {
                Some(engine) => {
                    if let Err(e) = engine.deliver(&trigger).await {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            error = %e,
                            "SIEM delivery failed"
                        );
                    }
                }
                None => {
                    // No SIEM config for this tenant — normal, silent skip.
                }
            }
        });
    }

    /// OPEN-45 (S04): fire-and-forget delivery to a *named* sink (a row in
    /// the `sinks` table referenced by an alert rule's `action.sinks`).
    /// Spawns a tokio task; errors are logged at WARN and never propagated —
    /// the caller is the hot alert-fire path (`AlertSink::fire`) and SIEM
    /// delivery must never slow it down or surface a failure.
    ///
    /// Reuses the full retry / circuit-breaker / DLQ machinery in
    /// `SIEMDeliveryEngine` — this method only resolves `sink_name` → engine
    /// (cached 60 s) and calls `engine.deliver()`.
    ///
    /// Adding a new sink *kind* is a small, isolated change: extend
    /// [`build_engine_from_sink_config`] with one more `match` arm. The
    /// `sinks.kind` CHECK constraint (`slack | webhook | syslog`) and this
    /// dispatch path need no further edits.
    pub fn dispatch_to_named_sink(
        &self,
        tenant_id: &str,
        sink_name: &str,
        trigger: NotificationTrigger,
    ) {
        let cache_key = format!("{tenant_id}::{sink_name}");
        let pool = self.pool.clone();
        let encryptor = self.encryptor.clone();
        let cache = self.named_engine_cache.clone();
        let tid = tenant_id.to_string();
        let sname = sink_name.to_string();
        tokio::spawn(async move {
            let engine_opt = cache
                .get_with(
                    cache_key,
                    load_engine_for_named_sink(&pool, &encryptor, &tid, &sname),
                )
                .await;
            match engine_opt {
                Some(engine) => {
                    if let Err(e) = engine.deliver(&trigger).await {
                        tracing::warn!(
                            tenant_id = %tid, sink_name = %sname,
                            error = %e, "OPEN-45: named sink delivery failed"
                        );
                    }
                }
                None => {
                    tracing::warn!(
                        tenant_id = %tid, sink_name = %sname,
                        "OPEN-45: named sink not found or disabled"
                    );
                }
            }
        });
    }
}

/// Materialize a tenant's SIEM delivery engine from `siem_config`.
///
/// Returns `None` when the row is missing, `enabled = 0`, or `endpoint_url`
/// is empty. Shared between the live dispatcher and the operator-triggered
/// `POST /siem/test` handler so a single code path picks the formatter,
/// decrypts secrets, and assembles backend-specific delivery context.
///
/// Pull is forward-compatible: optional ECS/Sentinel/webhook columns are
/// read with `try_get`-defaulted reads — the function works against both
/// pre-migration-095 and post-migration-095 schemas.
pub async fn load_engine_for_tenant(
    pool: &sqlx::AnyPool,
    encryptor: &CredentialEncryptor,
    tenant_id: &str,
) -> Option<Arc<SIEMDeliveryEngine>> {
    use sqlx::Row;

    // SELECT * (with explicit column list) so we can read the new nullable
    // columns added by migration 095 without breaking on older schemas —
    // any try_get failure falls back to None / default.
    // `json_shape` column dropped (migration 104). Wire shape is now
    // selected exclusively by the `backend` value: `structured_json` -> v1
    // flat envelope, `elastic_ecs` -> ECS dotted fields. Two sources of
    // truth was one too many.
    let row = sqlx::query(
        "SELECT backend, endpoint_url, auth_token_encrypted, enabled_triggers, \
         risk_threshold, max_retries, enabled, webhook_secret_encrypted, \
         sentinel_dce_host, sentinel_dcr_immutable_id, sentinel_stream_name, \
         sentinel_aad_tenant_id, sentinel_aad_client_id, sentinel_aad_client_secret_encrypted, \
         COALESCE(slack_webhook_url_encrypted, '') AS slack_webhook_url_encrypted \
         FROM siem_config WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .ok()??;

    let enabled: i64 = row.try_get("enabled").unwrap_or(0);
    if enabled == 0 {
        return None;
    }

    let stored_endpoint_url: String = row.try_get("endpoint_url").unwrap_or_default();
    let slack_webhook_url_encrypted: String = row
        .try_get("slack_webhook_url_encrypted")
        .unwrap_or_default();

    let backend_str: String = row
        .try_get("backend")
        .unwrap_or_else(|_| "structured_json".into());
    let auth_token_encrypted: String = row.try_get("auth_token_encrypted").unwrap_or_default();
    let auth_token = if !auth_token_encrypted.is_empty() {
        // The bearer auth_token is encrypted with the per-tenant AAD binding
        // `siem:{tenant_id}:auth_token` (see the matching `aad_for_siem_auth`
        // helper in `agentum-api::routes::siem`). Decrypt must use the same
        // AAD, with a plain-`decrypt()` fallback for rows written before the
        // AAD migration (mirrors the Sentinel client-secret path below).
        let auth_aad = format!("siem:{tenant_id}:auth_token");
        encryptor
            .decrypt_with_aad(&auth_token_encrypted, auth_aad.as_bytes())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .or_else(|| {
                encryptor
                    .decrypt(&auth_token_encrypted)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let webhook_secret_encrypted: String = row
        .try_get::<Option<String>, _>("webhook_secret_encrypted")
        .ok()
        .flatten()
        .unwrap_or_default();
    let webhook_secret = if !webhook_secret_encrypted.is_empty() {
        // HMAC webhook-signing secret is encrypted with the per-tenant AAD
        // binding `siem:{tenant_id}:webhook_secret` (matching
        // `aad_for_siem_webhook_secret`). Same AAD-first-then-legacy posture.
        let secret_aad = format!("siem:{tenant_id}:webhook_secret");
        encryptor
            .decrypt_with_aad(&webhook_secret_encrypted, secret_aad.as_bytes())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .or_else(|| {
                encryptor
                    .decrypt(&webhook_secret_encrypted)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let enabled_triggers_json: String = row.try_get("enabled_triggers").unwrap_or_else(|_| {
        r#"["policy_deny","risk_threshold","lifecycle","compliance_critical"]"#.into()
    });
    let enabled_triggers: Vec<TriggerType> = serde_json::from_str(&enabled_triggers_json)
        .unwrap_or_else(|_| {
            vec![
                TriggerType::PolicyDeny,
                TriggerType::RiskThreshold,
                TriggerType::Lifecycle,
                TriggerType::ComplianceCritical,
            ]
        });

    let risk_threshold: f64 = row.try_get("risk_threshold").unwrap_or(0.7);
    let max_retries: i64 = row.try_get("max_retries").unwrap_or(3);

    // F-53: resolve via the canonical `SIEMBackend::FromStr` (config.rs) rather
    // than a hand-rolled match, so the dispatcher and the PUT-config validator
    // can never disagree on a backend name (the old match silently omitted the
    // `slack` arm, routing Slack sinks to StructuredJson). Unknown spellings
    // still fail soft to StructuredJson, matching the prior default.
    let backend =
        SIEMBackend::from_str(backend_str.as_str()).unwrap_or(SIEMBackend::StructuredJson);

    // Sentinel DCR builds its own URL from DCE host + DCR id + stream;
    // `endpoint_url` is unused for this backend. For every other backend an
    // empty (or undecryptable) endpoint is a misconfiguration — skip dispatch.
    let endpoint_url = if matches!(backend, SIEMBackend::SentinelDcr) {
        stored_endpoint_url
    } else {
        resolve_endpoint_url(
            encryptor,
            tenant_id,
            &backend,
            &stored_endpoint_url,
            &slack_webhook_url_encrypted,
        )?
    };

    let config = SIEMConfig {
        backend: backend.clone(),
        endpoint_url,
        auth_token,
        webhook_secret,
        enabled_triggers,
        risk_threshold,
        retry_policy: RetryPolicy {
            max_retries: max_retries as u32,
            ..Default::default()
        },
        enabled: true,
    };

    let formatter: Box<dyn super::SIEMFormatter> = match backend {
        SIEMBackend::SplunkHec => Box::new(super::splunk::SplunkHECFormatter::default()),
        SIEMBackend::SentinelCef => Box::new(super::cef::CEFFormatter),
        SIEMBackend::StructuredJson => Box::new(StructuredJSONFormatter::default()),
        SIEMBackend::Ocsf => Box::new(super::ocsf::OCSFFormatter),
        SIEMBackend::ElasticEcs => Box::new(StructuredJSONFormatter::ecs()),
        SIEMBackend::SentinelDcr => {
            // Stream name is selectable per-DCR; the customer's DCR definition
            // pins the schema, so the formatter is the same regardless.
            Box::new(SentinelDcrFormatter)
        }
        SIEMBackend::Wazuh => Box::new(super::wazuh::WazuhFormatter),
        // Slack Incoming Webhook + Block Kit formatter.
        SIEMBackend::Slack => Box::new(super::slack::SlackFormatter::default()),
    };

    let mut engine = SIEMDeliveryEngine::new(formatter, config, Some(pool.clone()));

    if matches!(backend, SIEMBackend::SentinelDcr) {
        let dce_host: String = row
            .try_get::<Option<String>, _>("sentinel_dce_host")
            .ok()
            .flatten()
            .unwrap_or_default();
        let dcr_immutable_id: String = row
            .try_get::<Option<String>, _>("sentinel_dcr_immutable_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let stream_name: String = row
            .try_get::<Option<String>, _>("sentinel_stream_name")
            .ok()
            .flatten()
            .unwrap_or_default();
        let aad_tenant_id: String = row
            .try_get::<Option<String>, _>("sentinel_aad_tenant_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let aad_client_id: String = row
            .try_get::<Option<String>, _>("sentinel_aad_client_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let secret_enc: String = row
            .try_get::<Option<String>, _>("sentinel_aad_client_secret_encrypted")
            .ok()
            .flatten()
            .unwrap_or_default();

        if dce_host.is_empty()
            || dcr_immutable_id.is_empty()
            || stream_name.is_empty()
            || aad_tenant_id.is_empty()
            || aad_client_id.is_empty()
            || secret_enc.is_empty()
        {
            tracing::warn!(
                tenant_id,
                "Sentinel DCR backend selected but required columns are empty; skipping dispatch"
            );
            return None;
        }

        // The Sentinel AAD client secret is encrypted with the per-tenant
        // AAD binding `siem:{tenant_id}:sentinel_aad_client_secret` (see the
        // matching `aad_for_siem_sentinel_secret` helper in
        // `agentum-api::routes::siem`). Decrypt must use the same AAD.
        let sentinel_aad = format!("siem:{tenant_id}:sentinel_aad_client_secret");
        let aad_client_secret = encryptor
            .decrypt_with_aad(&secret_enc, sentinel_aad.as_bytes())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .or_else(|| {
                // Backward-compat: rows written before this release used
                // the plain `decrypt()` form. Try the legacy path so a
                // rolling upgrade doesn't break in-flight tenants.
                encryptor
                    .decrypt(&secret_enc)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            })
            .unwrap_or_default();
        if aad_client_secret.is_empty() {
            tracing::warn!(
                tenant_id,
                "Sentinel DCR client secret failed to decrypt; skipping"
            );
            return None;
        }

        engine = engine.with_sentinel(SentinelDcrContext {
            endpoint: SentinelDcrEndpoint {
                dce_host,
                dcr_immutable_id,
                stream_name,
            },
            auth: Arc::new(SentinelDcrAuth::new(SentinelAadCredentials {
                aad_tenant_id,
                client_id: aad_client_id,
                client_secret: aad_client_secret,
            })),
        });
    }

    Some(Arc::new(engine))
}

/// Resolve the URL a `siem_config` row delivers to.
///
/// For the `slack` backend the webhook URL is the credential, so it lives
/// encrypted in `slack_webhook_url_encrypted` (AAD
/// [`super::config::slack_webhook_url_aad`]) and `endpoint_url` holds only a
/// redacted display form. A Slack row with no ciphertext predates that and
/// still carries the plaintext URL in `endpoint_url`, which keeps working.
/// Every other backend stores its URL in `endpoint_url`.
///
/// Returns `None` (skip delivery) when there is no usable URL: empty, a
/// redacted display form, or a Slack ciphertext that fails to decrypt
/// (fail closed: never fall back to another URL).
pub fn resolve_endpoint_url(
    encryptor: &CredentialEncryptor,
    tenant_id: &str,
    backend: &SIEMBackend,
    endpoint_url: &str,
    slack_webhook_url_encrypted: &str,
) -> Option<String> {
    if matches!(backend, SIEMBackend::Slack) && !slack_webhook_url_encrypted.is_empty() {
        let aad = super::config::slack_webhook_url_aad(tenant_id);
        return match encryptor
            .decrypt_with_aad(slack_webhook_url_encrypted, aad.as_bytes())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|u| !u.is_empty())
        {
            Some(url) => Some(url),
            None => {
                tracing::warn!(
                    tenant_id,
                    "Slack webhook URL failed to decrypt; skipping SIEM dispatch"
                );
                None
            }
        };
    }
    if endpoint_url.is_empty() || super::config::is_redacted_endpoint_url(endpoint_url) {
        return None;
    }
    Some(endpoint_url.to_string())
}

/// OPEN-45 (S04): materialize a `SIEMDeliveryEngine` for one *named* sink
/// (a row in the `sinks` table). Decrypts the per-sink AES-GCM config blob
/// (AAD = `"sink:{tenant_id}:{sink_id}"`) and hands the typed JSON to
/// [`build_engine_from_sink_config`].
///
/// Returns `None` when the row is missing, `enabled = false`, decryption
/// fails, or the config is malformed — every path is a normal "skip
/// delivery" (logged by the caller), never a panic. Shared by the live
/// dispatcher (cached) and, in Phase 2, the operator-triggered
/// `POST /admin/sinks/:id/test` handler (uncached).
pub async fn load_engine_for_named_sink(
    pool: &sqlx::AnyPool,
    encryptor: &CredentialEncryptor,
    tenant_id: &str,
    sink_name: &str,
) -> Option<Arc<SIEMDeliveryEngine>> {
    use sqlx::Row;

    let row = sqlx::query(
        "SELECT sink_id::text AS sink_id, kind, config_encrypted, (enabled)::int AS enabled \
         FROM sinks WHERE tenant_id = $1::uuid AND name = $2",
    )
    .bind(tenant_id)
    .bind(sink_name)
    .fetch_optional(pool)
    .await
    .ok()??;

    // `enabled` projected `::int` (0/1) — the `sqlx::Any` driver cannot
    // decode the Postgres `BOOL` type (same posture as `RULE_ROW_COLUMNS`).
    if row.try_get::<i32, _>("enabled").unwrap_or(0) == 0 {
        return None;
    }
    let kind: String = row.try_get("kind").unwrap_or_default();
    let sink_id: String = row.try_get("sink_id").unwrap_or_default();
    let config_enc: String = row.try_get("config_encrypted").unwrap_or_default();
    let aad = format!("sink:{tenant_id}:{sink_id}");
    let config_bytes = encryptor
        .decrypt_with_aad(&config_enc, aad.as_bytes())
        .ok()?;
    let config_json: serde_json::Value = serde_json::from_slice(&config_bytes).ok()?;
    build_engine_from_sink_config(pool, &kind, &config_json)
}

/// OPEN-45 (S04): map a sink `kind` + decrypted config JSON onto one of the
/// existing `SIEMDeliveryEngine` shapes (formatter + `SIEMConfig`). All the
/// retry / backoff / DLQ / HMAC machinery is already in `SIEMDeliveryEngine`;
/// this is purely the wiring that picks a formatter and fills `SIEMConfig`.
///
/// **Extension point** — adding a sink kind is one new `match` arm here plus
/// widening the `sinks.kind` CHECK constraint. `slack` is the Phase 1
/// (S01) sink; `webhook` (S03) and `syslog` (S02) build engines here too so
/// the dispatcher is complete, but their management API is Phase 2/3.
fn build_engine_from_sink_config(
    pool: &sqlx::AnyPool,
    kind: &str,
    config: &serde_json::Value,
) -> Option<Arc<SIEMDeliveryEngine>> {
    let all_triggers = vec![
        TriggerType::PolicyDeny,
        TriggerType::RiskThreshold,
        TriggerType::Lifecycle,
        TriggerType::ComplianceCritical,
    ];
    match kind {
        // S01 — Slack Incoming Webhook + Block Kit. The webhook URL is the
        // bearer secret; the delivery engine suppresses the Authorization
        // header and the X-Agentum-* HMAC headers for the Slack backend
        // (WD3 — commit 9cf5c711 — preserved: incoming-webhook POST carries
        // no Authorization header).
        "slack" => {
            let url = config["webhook_url"].as_str()?.to_string();
            let cfg = SIEMConfig {
                backend: SIEMBackend::Slack,
                endpoint_url: url,
                enabled_triggers: all_triggers,
                retry_policy: RetryPolicy::default(),
                enabled: true,
                ..SIEMConfig::default()
            };
            Some(Arc::new(SIEMDeliveryEngine::new(
                Box::new(super::slack::SlackFormatter::default()),
                cfg,
                Some(pool.clone()),
            )))
        }
        // S03 — generic HTTPS-POST webhook (management API lands in Phase 2).
        "webhook" => {
            let url = config["url"].as_str()?.to_string();
            let auth_kind = config["auth_kind"].as_str().unwrap_or("none");
            let auth_token = if auth_kind == "header" {
                config["header_value"].as_str().unwrap_or("").to_string()
            } else {
                String::new()
            };
            let webhook_secret = if auth_kind == "hmac" {
                config["hmac_secret"].as_str().unwrap_or("").to_string()
            } else {
                String::new()
            };
            let template = config["body_template"]
                .as_str()
                .unwrap_or("agentum_envelope");
            let backend = match template {
                "splunk_hec" => SIEMBackend::SplunkHec,
                "elastic_ecs" => SIEMBackend::ElasticEcs,
                "ocsf" => SIEMBackend::Ocsf,
                "wazuh" => SIEMBackend::Wazuh,
                _ => SIEMBackend::StructuredJson,
            };
            let formatter: Box<dyn super::SIEMFormatter> = match &backend {
                SIEMBackend::SplunkHec => Box::new(super::splunk::SplunkHECFormatter::default()),
                SIEMBackend::ElasticEcs => Box::new(StructuredJSONFormatter::ecs()),
                SIEMBackend::Ocsf => Box::new(super::ocsf::OCSFFormatter),
                SIEMBackend::Wazuh => Box::new(super::wazuh::WazuhFormatter),
                _ => Box::new(StructuredJSONFormatter::default()),
            };
            let cfg = SIEMConfig {
                backend,
                endpoint_url: url,
                auth_token,
                webhook_secret,
                enabled_triggers: all_triggers,
                risk_threshold: 0.7,
                retry_policy: RetryPolicy::default(),
                enabled: true,
            };
            Some(Arc::new(SIEMDeliveryEngine::new(
                formatter,
                cfg,
                Some(pool.clone()),
            )))
        }
        // S02 — syslog/CEF (management API lands in Phase 3). The `tcps://`
        // / `tcp://` / `udp://` URL scheme routes `SIEMDeliveryEngine::deliver`
        // to its syslog transport automatically — no extra wiring.
        "syslog" => {
            let host = config["host"].as_str()?.to_string();
            let port = config["port"].as_u64().unwrap_or(6514) as u16;
            let proto = config["protocol"].as_str().unwrap_or("tcps");
            let scheme = match proto {
                "tcp" => "tcp",
                "udp" => "udp",
                _ => "tcps",
            };
            let endpoint_url = format!("{scheme}://{host}:{port}");
            let fmt_str = config["format"].as_str().unwrap_or("ocsf_json");
            let (backend, formatter): (SIEMBackend, Box<dyn super::SIEMFormatter>) =
                if fmt_str == "cef" {
                    (SIEMBackend::SentinelCef, Box::new(super::cef::CEFFormatter))
                } else {
                    (SIEMBackend::Wazuh, Box::new(super::wazuh::WazuhFormatter))
                };
            let cfg = SIEMConfig {
                backend,
                endpoint_url,
                enabled_triggers: all_triggers,
                retry_policy: RetryPolicy::default(),
                enabled: true,
                ..SIEMConfig::default()
            };
            Some(Arc::new(SIEMDeliveryEngine::new(
                formatter,
                cfg,
                Some(pool.clone()),
            )))
        }
        other => {
            tracing::warn!(kind = %other, "OPEN-45: unknown sink kind; skipping");
            None
        }
    }
}

/// R38 gate predicate: `true` when the sink add-ons permit SIEM delivery for
/// `tenant_id`. Fail-OPEN — no cache wired (`None`) or an unknown entry
/// permits delivery. Both `addon.sink.core` (the sink backbone) AND
/// `addon.sink.slack` (the specific sink) must hold (or be unknown); an
/// explicit `Some(false)` for either gates delivery off. Free function so the
/// decision is unit-testable without a full `SIEMDispatcher`.
fn sink_addons_enabled_for_tenant(
    cache: Option<&agentum_core::addons::AddonStateCache>,
    tenant_id: &str,
) -> bool {
    let Some(cache) = cache else { return true };
    let core_ok = cache
        .is_enabled(tenant_id, "addon.sink.core")
        .unwrap_or(true);
    let slack_ok = cache
        .is_enabled(tenant_id, "addon.sink.slack")
        .unwrap_or(true);
    core_ok && slack_ok
}

#[cfg(test)]
mod r38_tests {
    use super::sink_addons_enabled_for_tenant;
    use agentum_core::addons::AddonStateCache;

    #[test]
    fn no_cache_wired_fails_open() {
        assert!(sink_addons_enabled_for_tenant(None, "t1"));
    }

    #[test]
    fn unknown_tenant_fails_open() {
        let cache = AddonStateCache::new();
        cache.set("other", "addon.sink.core", false);
        assert!(sink_addons_enabled_for_tenant(Some(&cache), "t1"));
    }

    #[test]
    fn sink_core_disabled_gates_off() {
        let cache = AddonStateCache::new();
        cache.set("t1", "addon.sink.core", false);
        // slack unknown (fail-OPEN) but core explicitly off → gated.
        assert!(!sink_addons_enabled_for_tenant(Some(&cache), "t1"));
    }

    #[test]
    fn sink_slack_disabled_gates_off() {
        let cache = AddonStateCache::new();
        cache.set("t1", "addon.sink.core", true);
        cache.set("t1", "addon.sink.slack", false);
        assert!(!sink_addons_enabled_for_tenant(Some(&cache), "t1"));
    }

    #[test]
    fn both_enabled_delivers() {
        let cache = AddonStateCache::new();
        cache.set("t1", "addon.sink.core", true);
        cache.set("t1", "addon.sink.slack", true);
        assert!(sink_addons_enabled_for_tenant(Some(&cache), "t1"));
    }
}

/// OPEN-45 (S04): `build_engine_from_sink_config` maps a decrypted sink
/// config blob onto the right `SIEMDeliveryEngine` shape. These need no DB
/// (`pool.clone()` is the only use of the pool in the builder), so an
/// in-memory SQLite `AnyPool` is sufficient.
#[cfg(test)]
mod open45_tests {
    use super::build_engine_from_sink_config;
    use crate::siem::config::SIEMBackend;

    /// `build_engine_from_sink_config` only `clone()`s the pool into the
    /// engine — it never issues a query — so a *lazy* pool (no connection
    /// established) is enough and keeps these tests DB-free. We use the
    /// postgres driver (already linked) over a dummy URL; nothing connects.
    fn lazy_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool (no connection made)")
    }

    #[tokio::test]
    async fn slack_kind_builds_slack_engine() {
        let pool = lazy_pool();
        let cfg = serde_json::json!({"webhook_url": "https://hooks.slack.com/services/T/B/X"});
        let engine = build_engine_from_sink_config(&pool, "slack", &cfg)
            .expect("slack config builds an engine");
        assert_eq!(engine.backend(), &SIEMBackend::Slack);
        assert_eq!(
            engine.endpoint_url(),
            "https://hooks.slack.com/services/T/B/X"
        );
    }

    #[tokio::test]
    async fn slack_kind_missing_url_is_none() {
        let pool = lazy_pool();
        let cfg = serde_json::json!({});
        assert!(build_engine_from_sink_config(&pool, "slack", &cfg).is_none());
    }

    #[tokio::test]
    async fn syslog_kind_defaults_to_tcps_scheme() {
        let pool = lazy_pool();
        let cfg = serde_json::json!({"host": "siem.example.com", "port": 6514});
        let engine = build_engine_from_sink_config(&pool, "syslog", &cfg)
            .expect("syslog config builds an engine");
        // delivery.rs routes any tcps:// / tcp:// / udp:// URL to the syslog
        // transport, so the scheme is the load-bearing assertion.
        assert!(
            engine.endpoint_url().starts_with("tcps://"),
            "got {}",
            engine.endpoint_url()
        );
        assert_eq!(engine.endpoint_url(), "tcps://siem.example.com:6514");
    }

    #[tokio::test]
    async fn syslog_kind_honors_udp_and_cef() {
        let pool = lazy_pool();
        let cfg = serde_json::json!({
            "host": "1.2.3.4", "port": 514, "protocol": "udp", "format": "cef"
        });
        let engine = build_engine_from_sink_config(&pool, "syslog", &cfg)
            .expect("syslog config builds an engine");
        assert_eq!(engine.endpoint_url(), "udp://1.2.3.4:514");
        assert_eq!(engine.backend(), &SIEMBackend::SentinelCef);
    }

    #[tokio::test]
    async fn webhook_kind_picks_backend_from_template() {
        let pool = lazy_pool();
        let cfg = serde_json::json!({
            "url": "https://example.com/hook", "body_template": "ocsf"
        });
        let engine = build_engine_from_sink_config(&pool, "webhook", &cfg)
            .expect("webhook config builds an engine");
        assert_eq!(engine.backend(), &SIEMBackend::Ocsf);
        assert_eq!(engine.endpoint_url(), "https://example.com/hook");
    }

    #[tokio::test]
    async fn unknown_kind_is_none() {
        let pool = lazy_pool();
        let cfg = serde_json::json!({"url": "https://x"});
        assert!(build_engine_from_sink_config(&pool, "pagerduty", &cfg).is_none());
    }
}

/// F-53 (C3-FIX-6): the legacy `siem_config`-row dispatcher resolves the
/// backend string via the canonical `SIEMBackend::FromStr` (config.rs), so a
/// tenant configured with `backend = "slack"` reaches the `SlackFormatter`
/// (which suppresses `Authorization` / `X-Agentum-*` headers in the delivery
/// engine) instead of falling through to `StructuredJson`. These guard the
/// exact resolution expression used in `build_engine_from_db_config`.
#[cfg(test)]
mod f53_backend_resolution_tests {
    use crate::siem::config::SIEMBackend;
    use std::str::FromStr;

    /// Mirrors the dispatcher's resolution: `from_str(...).unwrap_or(StructuredJson)`.
    fn resolve(backend_str: &str) -> SIEMBackend {
        SIEMBackend::from_str(backend_str).unwrap_or(SIEMBackend::StructuredJson)
    }

    #[test]
    fn slack_resolves_to_slack_not_structured_json() {
        assert_eq!(resolve("slack"), SIEMBackend::Slack);
        assert_ne!(resolve("slack"), SIEMBackend::StructuredJson);
    }

    #[test]
    fn slack_backend_drives_delivery_header_suppression() {
        // The delivery engine suppresses Authorization / X-Agentum-* headers
        // when `config.backend == Slack` (delivery.rs). Routing "slack" to any
        // other backend reintroduces those headers, which Slack rejects.
        let backend = resolve("slack");
        assert!(
            matches!(backend, SIEMBackend::Slack),
            "slack must resolve to the Slack backend so delivery suppresses auth headers, got {backend}"
        );
    }

    #[test]
    fn known_backends_round_trip() {
        // Every accepted spelling resolves to its own variant; only the literal
        // "structured_json" spelling lands on StructuredJson.
        for name in SIEMBackend::ACCEPTED {
            let resolved = resolve(name);
            if *name == "structured_json" {
                assert_eq!(resolved, SIEMBackend::StructuredJson);
            } else {
                assert_ne!(
                    resolved,
                    SIEMBackend::StructuredJson,
                    "accepted backend {name} fell through to the StructuredJson default"
                );
            }
        }
    }

    #[test]
    fn unknown_backend_fails_soft_to_structured_json() {
        assert_eq!(resolve("pagerduty"), SIEMBackend::StructuredJson);
    }
}

/// Slack webhook URL at rest: `resolve_endpoint_url` decrypts the dedicated
/// column, keeps legacy plaintext rows working, and fails closed.
#[cfg(test)]
mod slack_webhook_url_tests {
    use super::resolve_endpoint_url;
    use crate::siem::config::{redact_endpoint_url, slack_webhook_url_aad, SIEMBackend};
    use agentum_identity::CredentialEncryptor;

    const URL: &str = "https://hooks.slack.com/services/T000/B000/secret-token";

    #[test]
    fn slack_url_decrypts_from_the_encrypted_column() {
        let (enc, _) = CredentialEncryptor::generate();
        let ct = enc
            .encrypt_with_aad(URL.as_bytes(), slack_webhook_url_aad("t1").as_bytes())
            .unwrap();
        let display = redact_endpoint_url(&SIEMBackend::Slack, URL);
        assert_eq!(
            resolve_endpoint_url(&enc, "t1", &SIEMBackend::Slack, &display, &ct).as_deref(),
            Some(URL)
        );
    }

    #[test]
    fn slack_ciphertext_bound_to_another_tenant_fails_closed() {
        let (enc, _) = CredentialEncryptor::generate();
        let ct = enc
            .encrypt_with_aad(URL.as_bytes(), slack_webhook_url_aad("t1").as_bytes())
            .unwrap();
        // Must NOT fall back to the stored endpoint_url either.
        assert!(resolve_endpoint_url(&enc, "t2", &SIEMBackend::Slack, URL, &ct).is_none());
    }

    #[test]
    fn legacy_plaintext_slack_row_still_delivers() {
        let (enc, _) = CredentialEncryptor::generate();
        assert_eq!(
            resolve_endpoint_url(&enc, "t1", &SIEMBackend::Slack, URL, "").as_deref(),
            Some(URL)
        );
    }

    #[test]
    fn redacted_or_empty_endpoint_is_never_delivered_to() {
        let (enc, _) = CredentialEncryptor::generate();
        let display = redact_endpoint_url(&SIEMBackend::Slack, URL);
        assert!(resolve_endpoint_url(&enc, "t1", &SIEMBackend::Slack, &display, "").is_none());
        assert!(resolve_endpoint_url(&enc, "t1", &SIEMBackend::SplunkHec, "", "").is_none());
    }

    #[test]
    fn other_backends_use_endpoint_url() {
        let (enc, _) = CredentialEncryptor::generate();
        let url = "https://splunk.example.com:8088/services/collector";
        assert_eq!(
            resolve_endpoint_url(&enc, "t1", &SIEMBackend::SplunkHec, url, "").as_deref(),
            Some(url)
        );
    }
}
