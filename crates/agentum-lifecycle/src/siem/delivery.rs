//! SIEM event delivery engine with exponential backoff retry and dead-letter queue.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::config::{SIEMBackend, SIEMConfig};
use super::sentinel_dcr::{SentinelDcrAuth, SentinelDcrEndpoint};
use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

type HmacSha256 = Hmac<Sha256>;

/// Delivery metrics for monitoring SIEM health.
pub struct SIEMMetrics {
    pub events_sent: AtomicU64,
    pub events_failed: AtomicU64,
    pub events_dlq: AtomicU64,
    pub last_success_at: AtomicI64,
    pub last_error: Mutex<Option<String>>,
}

impl SIEMMetrics {
    pub fn new() -> Self {
        Self {
            events_sent: AtomicU64::new(0),
            events_failed: AtomicU64::new(0),
            events_dlq: AtomicU64::new(0),
            last_success_at: AtomicI64::new(0),
            last_error: Mutex::new(None),
        }
    }

    /// Return a JSON-serializable snapshot of the metrics.
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "events_sent": self.events_sent.load(Ordering::Relaxed),
            "events_failed": self.events_failed.load(Ordering::Relaxed),
            "events_dlq": self.events_dlq.load(Ordering::Relaxed),
            "last_success_at": self.last_success_at.load(Ordering::Relaxed),
            "last_error": self.last_error.lock().ok().and_then(|e| e.clone()),
        })
    }
}

impl Default for SIEMMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-tenant Prometheus metric emission. `outcome` ∈ {success, retry, failure}.
/// Histogram buckets match the existing audit-write histogram in agentum-api;
/// 5ms..30s spans cover both fast in-region SIEM POSTs and worst-case timeouts.
fn record_metrics(tenant_id: &str, backend: &str, outcome: &'static str, elapsed: Duration) {
    metrics::counter!(
        "siem_dispatch_total",
        "tenant_id" => tenant_id.to_string(),
        "backend"   => backend.to_string(),
        "outcome"   => outcome,
    )
    .increment(1);

    metrics::histogram!(
        "siem_dispatch_latency_seconds",
        "tenant_id" => tenant_id.to_string(),
        "backend"   => backend.to_string(),
        "outcome"   => outcome,
    )
    .record(elapsed.as_secs_f64());
}

/// Delivers formatted SIEM events to the configured endpoint with retry + DLQ.
pub struct SIEMDeliveryEngine {
    formatter: Box<dyn SIEMFormatter>,
    client: reqwest::Client,
    config: SIEMConfig,
    pub metrics: SIEMMetrics,
    /// Database pool for DLQ persistence. If None, DLQ is dropped (not persisted).
    pool: Option<sqlx::AnyPool>,
    /// Sentinel DCR side-channel: AAD `client_credentials` token cache +
    /// ingestion endpoint coordinates. `None` for non-Sentinel backends.
    sentinel: Option<SentinelDcrContext>,
}

/// Bundles the Sentinel-specific delivery parameters that don't fit into
/// the generic `SIEMConfig` + `SIEMFormatter` contract.
pub struct SentinelDcrContext {
    pub endpoint: SentinelDcrEndpoint,
    pub auth: Arc<SentinelDcrAuth>,
}

impl SIEMDeliveryEngine {
    pub fn new(
        formatter: Box<dyn SIEMFormatter>,
        config: SIEMConfig,
        pool: Option<sqlx::AnyPool>,
    ) -> Self {
        Self {
            formatter,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap_or_default(),
            config,
            metrics: SIEMMetrics::new(),
            pool,
            sentinel: None,
        }
    }

    /// Attach Sentinel DCR delivery context. Only meaningful when
    /// `config.backend == SIEMBackend::SentinelDcr`.
    pub fn with_sentinel(mut self, ctx: SentinelDcrContext) -> Self {
        self.sentinel = Some(ctx);
        self
    }

    /// The configured backend (OPEN-45: lets the named-sink dispatcher tests
    /// assert which engine shape `build_engine_from_sink_config` produced).
    pub fn backend(&self) -> &SIEMBackend {
        &self.config.backend
    }

    /// The resolved endpoint URL (OPEN-45: lets tests assert the syslog
    /// `tcps://`/`tcp://`/`udp://` scheme routing without reaching into the
    /// private `config`).
    pub fn endpoint_url(&self) -> &str {
        &self.config.endpoint_url
    }

    /// Deliver a notification trigger to the configured SIEM endpoint.
    /// Retries with exponential backoff. On exhausted retries, enqueues to DLQ.
    pub async fn deliver(&self, trigger: &NotificationTrigger) -> Result<(), anyhow::Error> {
        if !self.config.enabled {
            return Ok(());
        }

        // Check if this trigger type is enabled
        let trigger_type = match trigger {
            NotificationTrigger::PolicyDeny(_) => super::config::TriggerType::PolicyDeny,
            NotificationTrigger::RiskThreshold(_) => super::config::TriggerType::RiskThreshold,
            NotificationTrigger::LifecycleAlert(_) => super::config::TriggerType::Lifecycle,
            NotificationTrigger::ComplianceCritical(_) => {
                super::config::TriggerType::ComplianceCritical
            }
        };
        if !self.config.enabled_triggers.contains(&trigger_type) {
            return Ok(());
        }

        // Detect syslog transport (udp://, tcp://, tcps://)
        if self.config.endpoint_url.starts_with("udp://")
            || self.config.endpoint_url.starts_with("tcp://")
            || self.config.endpoint_url.starts_with("tcps://")
        {
            return self.deliver_via_syslog(trigger).await;
        }

        let payload = self.formatter.format(trigger)?;
        let tenant_id = trigger.tenant_id().to_string();
        let backend_label = self.config.backend.to_string();

        let mut attempt = 0u32;
        let mut backoff = Duration::from_millis(self.config.retry_policy.initial_backoff_ms);

        loop {
            attempt += 1;
            let started = Instant::now();
            match self.send_payload(&payload).await {
                Ok(_) => {
                    self.metrics.events_sent.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .last_success_at
                        .store(Utc::now().timestamp(), Ordering::Relaxed);
                    record_metrics(&tenant_id, &backend_label, "success", started.elapsed());
                    return Ok(());
                }
                Err(e) if attempt <= self.config.retry_policy.max_retries => {
                    record_metrics(&tenant_id, &backend_label, "retry", started.elapsed());
                    tracing::warn!(
                        attempt,
                        max = self.config.retry_policy.max_retries,
                        error = %e,
                        "SIEM delivery failed, retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = std::cmp::min(
                        Duration::from_millis(self.config.retry_policy.max_backoff_ms),
                        backoff.mul_f64(self.config.retry_policy.backoff_multiplier),
                    );
                }
                Err(e) => {
                    tracing::error!(
                        attempts = attempt,
                        error = %e,
                        "SIEM delivery exhausted retries"
                    );
                    self.metrics.events_failed.fetch_add(1, Ordering::Relaxed);
                    self.metrics.events_dlq.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut g) = self.metrics.last_error.lock() {
                        *g = Some(e.to_string());
                    }
                    record_metrics(&tenant_id, &backend_label, "failure", started.elapsed());
                    metrics::counter!(
                        "siem_dispatch_dlq_total",
                        "tenant_id" => tenant_id.clone(),
                        "backend"   => backend_label.clone(),
                    )
                    .increment(1);

                    // Enqueue to DLQ if DB is available
                    if let Err(dlq_err) = self.enqueue_dlq(trigger, &e.to_string()).await {
                        tracing::error!(error = %dlq_err, "failed to enqueue to SIEM DLQ");
                    }
                    return Err(e);
                }
            }
        }
    }

    async fn deliver_via_syslog(&self, trigger: &NotificationTrigger) -> Result<(), anyhow::Error> {
        use super::syslog::{MessageFormat, SyslogTransport};

        let transport = SyslogTransport::parse_url(&self.config.endpoint_url)?;

        // Determine message format: CEF backend uses CEF, all others use JSON
        let msg_format = match self.config.backend {
            super::config::SIEMBackend::SentinelCef => MessageFormat::Cef,
            _ => MessageFormat::Json,
        };

        let mut attempt = 0u32;
        let mut backoff = Duration::from_millis(self.config.retry_policy.initial_backoff_ms);

        loop {
            attempt += 1;
            match transport
                .send(trigger, self.formatter.as_ref(), msg_format)
                .await
            {
                Ok(_) => {
                    self.metrics.events_sent.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .last_success_at
                        .store(Utc::now().timestamp(), Ordering::Relaxed);
                    return Ok(());
                }
                Err(e) if attempt <= self.config.retry_policy.max_retries => {
                    tracing::warn!(
                        attempt,
                        max = self.config.retry_policy.max_retries,
                        error = %e,
                        "Syslog delivery failed, retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = std::cmp::min(
                        Duration::from_millis(self.config.retry_policy.max_backoff_ms),
                        backoff.mul_f64(self.config.retry_policy.backoff_multiplier),
                    );
                }
                Err(e) => {
                    tracing::error!(
                        attempts = attempt,
                        error = %e,
                        "Syslog delivery exhausted retries"
                    );
                    self.metrics.events_failed.fetch_add(1, Ordering::Relaxed);
                    self.metrics.events_dlq.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut g) = self.metrics.last_error.lock() {
                        *g = Some(e.to_string());
                    }
                    let tenant_id = trigger.tenant_id().to_string();
                    let backend_label = self.config.backend.to_string();
                    record_metrics(&tenant_id, &backend_label, "failure", Duration::ZERO);
                    metrics::counter!(
                        "siem_dispatch_dlq_total",
                        "tenant_id" => tenant_id,
                        "backend"   => backend_label,
                    )
                    .increment(1);

                    // Enqueue to DLQ
                    if let Err(dlq_err) = self.enqueue_dlq(trigger, &e.to_string()).await {
                        tracing::error!(error = %dlq_err, "failed to enqueue to SIEM DLQ");
                    }
                    return Err(e);
                }
            }
        }
    }

    async fn send_payload(&self, payload: &SIEMPayload) -> Result<(), anyhow::Error> {
        // Sentinel DCR has its own auth/URL contract: AAD bearer + ingestion
        // path under the DCE host. Branch early so the generic auth-token /
        // webhook-HMAC logic below stays untouched.
        if matches!(self.config.backend, SIEMBackend::SentinelDcr) {
            return self.send_payload_sentinel(payload).await;
        }

        // Generate nonce + timestamp + HMAC signature
        let nonce = uuid::Uuid::new_v4().to_string();
        let timestamp = Utc::now().timestamp().to_string();

        let mut req = self
            .client
            .post(&self.config.endpoint_url)
            .header("Content-Type", self.formatter.content_type())
            .body(payload.body.clone());

        // Slack incoming webhooks carry the secret in the URL itself and
        // reject unknown headers; attaching a bearer also leaks the tenant
        // token to Slack. Suppress both the Authorization header and the
        // X-Agentum-* HMAC headers for the Slack backend even when
        // auth_token / webhook_secret are populated.
        let is_slack_webhook = matches!(self.config.backend, SIEMBackend::Slack);

        // Add auth header based on backend type
        if !is_slack_webhook && !self.config.auth_token.is_empty() {
            match self.config.backend {
                super::config::SIEMBackend::SplunkHec => {
                    req = req.header(
                        "Authorization",
                        format!("Splunk {}", self.config.auth_token),
                    );
                }
                _ => {
                    req = req.header(
                        "Authorization",
                        format!("Bearer {}", self.config.auth_token),
                    );
                }
            }
        }

        // Add webhook signature headers if secret is configured
        if !is_slack_webhook && !self.config.webhook_secret.is_empty() {
            let signature = Self::compute_hmac_signature(
                &self.config.webhook_secret,
                &nonce,
                &timestamp,
                &payload.body,
            )?;
            req = req
                .header("X-Agentum-Signature", format!("sha256={}", signature))
                .header("X-Agentum-Nonce", &nonce)
                .header("X-Agentum-Timestamp", &timestamp);
        }

        // Add extra headers from the payload
        for (name, value) in &payload.headers {
            req = req.header(name.as_str(), value.as_str());
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("SIEM endpoint returned {}: {}", status, body);
        }
        Ok(())
    }

    /// Sentinel DCR delivery: AAD `client_credentials` bearer token + POST
    /// to the DCE ingestion path. On 401, invalidate the cached token,
    /// re-acquire once, and retry the data POST.
    async fn send_payload_sentinel(&self, payload: &SIEMPayload) -> Result<(), anyhow::Error> {
        let ctx = self
            .sentinel
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Sentinel DCR backend missing delivery context"))?;

        let url = ctx.endpoint.ingest_url();
        let token = ctx.auth.token(&self.client).await?;

        let resp = self
            .client
            .post(&url)
            .header("Content-Type", self.formatter.content_type())
            .header("Authorization", format!("Bearer {token}"))
            .body(payload.body.clone())
            .send()
            .await?;

        if resp.status().as_u16() == 401 {
            // Token may be stale or revoked — invalidate cache, refresh, retry once.
            ctx.auth.invalidate();
            let fresh = ctx.auth.refresh(&self.client).await?;
            let retry = self
                .client
                .post(&url)
                .header("Content-Type", self.formatter.content_type())
                .header("Authorization", format!("Bearer {fresh}"))
                .body(payload.body.clone())
                .send()
                .await?;
            if !retry.status().is_success() {
                let status = retry.status();
                let body = retry.text().await.unwrap_or_default();
                anyhow::bail!(
                    "Sentinel DCR endpoint returned {} after re-auth: {}",
                    status,
                    body
                );
            }
            return Ok(());
        }

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("Sentinel DCR endpoint returned {}: {}", status, body);
        }
        Ok(())
    }

    /// Compute HMAC-SHA256 signature for webhook body.
    /// Message format: nonce || "." || timestamp || "." || body
    /// Returns hex-encoded signature.
    fn compute_hmac_signature(
        secret: &str,
        nonce: &str,
        timestamp: &str,
        body: &[u8],
    ) -> Result<String, anyhow::Error> {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid HMAC key: {}", e))?;

        mac.update(nonce.as_bytes());
        mac.update(b".");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);

        let result = mac.finalize();
        Ok(hex::encode(result.into_bytes()))
    }

    async fn enqueue_dlq(
        &self,
        trigger: &NotificationTrigger,
        error: &str,
    ) -> Result<(), anyhow::Error> {
        let Some(ref pool) = self.pool else {
            tracing::warn!("SIEM DLQ: no database pool configured, dropping failed event");
            return Ok(());
        };

        let id = uuid::Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let payload_json = serde_json::to_string(trigger).unwrap_or_else(|_| "{}".to_string());

        sqlx::query(
            "INSERT INTO siem_dead_letter_queue (id, tenant_id, trigger_type, payload, error, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&id)
        .bind(trigger.tenant_id())
        .bind(trigger.category())
        .bind(&payload_json)
        .bind(error)
        .bind(&now)
        .execute(pool)
        .await?;

        tracing::info!(dlq_id = %id, "SIEM event enqueued to dead-letter queue");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::PolicyDenyEvent;
    use super::*;
    use std::sync::atomic::Ordering;

    // A mock formatter that always succeeds
    struct MockFormatter;
    impl SIEMFormatter for MockFormatter {
        fn format(&self, _trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
            Ok(SIEMPayload {
                body: b"test".to_vec(),
                headers: vec![],
            })
        }
        fn content_type(&self) -> &str {
            "text/plain"
        }
    }

    fn test_trigger() -> NotificationTrigger {
        NotificationTrigger::PolicyDeny(PolicyDenyEvent {
            tenant_id: "t-1".into(),
            agent_id: "a-1".into(),
            session_id: "s-1".into(),
            action: "http.post".into(),
            resource: "api.openai.com".into(),
            cedar_policy_id: None,
            request_host: "api.openai.com".into(),
            timestamp: Utc::now(),
            request_summary: "POST /v1/completions".into(),
        })
    }

    #[test]
    fn disabled_config_skips_delivery() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let config = SIEMConfig {
            enabled: false,
            ..Default::default()
        };
        let engine = SIEMDeliveryEngine::new(Box::new(MockFormatter), config, None);
        let result = rt.block_on(engine.deliver(&test_trigger()));
        assert!(result.is_ok());
        assert_eq!(engine.metrics.events_sent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn disabled_trigger_type_skips_delivery() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let config = SIEMConfig {
            enabled: true,
            endpoint_url: "http://localhost:9999".into(),
            enabled_triggers: vec![super::super::config::TriggerType::Lifecycle], // Only lifecycle
            ..Default::default()
        };
        let engine = SIEMDeliveryEngine::new(Box::new(MockFormatter), config, None);
        // PolicyDeny trigger should be skipped
        let result = rt.block_on(engine.deliver(&test_trigger()));
        assert!(result.is_ok());
        assert_eq!(engine.metrics.events_sent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn metrics_snapshot_returns_json() {
        let metrics = SIEMMetrics::new();
        metrics.events_sent.store(42, Ordering::Relaxed);
        metrics.events_failed.store(3, Ordering::Relaxed);
        let snap = metrics.snapshot();
        assert_eq!(snap["events_sent"], 42);
        assert_eq!(snap["events_failed"], 3);
    }

    // Webhook signature tests
    #[test]
    fn compute_hmac_signature_is_deterministic() {
        let secret = "test-secret-32-bytes-long-for-hmac";
        let nonce = "abc123";
        let timestamp = "1234567890";
        let body = b"test payload";

        let sig1 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, nonce, timestamp, body).unwrap();
        let sig2 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, nonce, timestamp, body).unwrap();

        assert_eq!(sig1, sig2);
        assert_eq!(sig1.len(), 64); // HMAC-SHA256 → 32 bytes → 64 hex chars
    }

    #[test]
    fn compute_hmac_signature_differs_on_body_change() {
        let secret = "test-secret-32-bytes-long-for-hmac";
        let nonce = "abc123";
        let timestamp = "1234567890";

        let sig1 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, nonce, timestamp, b"payload1")
                .unwrap();
        let sig2 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, nonce, timestamp, b"payload2")
                .unwrap();

        assert_ne!(sig1, sig2);
    }

    #[test]
    fn compute_hmac_signature_differs_on_nonce_change() {
        let secret = "test-secret-32-bytes-long-for-hmac";
        let body = b"test payload";
        let timestamp = "1234567890";

        let sig1 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, "nonce1", timestamp, body).unwrap();
        let sig2 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, "nonce2", timestamp, body).unwrap();

        assert_ne!(sig1, sig2);
    }

    #[test]
    fn compute_hmac_signature_differs_on_timestamp_change() {
        let secret = "test-secret-32-bytes-long-for-hmac";
        let nonce = "abc123";
        let body = b"test payload";

        let sig1 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, nonce, "1234567890", body).unwrap();
        let sig2 =
            SIEMDeliveryEngine::compute_hmac_signature(secret, nonce, "9876543210", body).unwrap();

        assert_ne!(sig1, sig2);
    }

    #[test]
    fn compute_hmac_signature_verifiable_by_same_secret() {
        let secret = "test-secret-32-bytes-long-for-hmac";
        let nonce = "abc123";
        let timestamp = "1234567890";
        let body = b"test payload";

        let signature =
            SIEMDeliveryEngine::compute_hmac_signature(secret, nonce, timestamp, body).unwrap();

        // Verify — recompute with same inputs, compare
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(nonce.as_bytes());
        mac.update(b".");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        let expected = hex::encode(mac.finalize().into_bytes());

        assert_eq!(signature, expected);
    }
}
