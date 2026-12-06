//! Embedded local Cedar PDP for offline-capable policy enforcement.
//!
//! The launcher embeds the `agentum-pdp` `LocalEngine` directly (no HTTP server).
//! This provides ~50ns cached Cedar decisions for local tool/action governance
//! without requiring network access to the central gateway.
//!
//! Policy sync runs as an independent background loop that polls the gateway
//! using `X-Api-Key` authentication (matching the launcher's other API calls).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use agentum_pdp::engine::LocalEngine;
use anyhow::Result;

use agentum_shield::bundle_fetch::ShieldBundleResponse;
use agentum_shield::policy_puller::SharedSignedCedar;

/// Handle to the embedded PDP engine.
pub struct EmbeddedPdp {
    pub engine: Arc<LocalEngine>,
}

impl EmbeddedPdp {
    /// Create a new embedded PDP with no policy loaded (deny-all until first sync).
    pub fn new() -> Self {
        Self {
            engine: Arc::new(LocalEngine::new()),
        }
    }

    /// Get the current policy hash (for comparison with server-reported version).
    pub fn current_policy_hash(&self) -> Option<String> {
        self.engine.policy_hash()
    }

    /// Authorize a local action via the embedded Cedar engine.
    /// Returns true if the action is allowed.
    pub fn authorize(&self, agent_id: &str, action: &str, resource: &str) -> bool {
        let result = self.engine.authorize(agent_id, action, resource);
        result.decision == "allow"
    }
}

/// Start a background policy sync loop using `X-Api-Key` authentication.
///
/// Polls `GET /api/v1/policies/{agent_id}` at the given interval. When the
/// gateway returns a policy whose SHA-256 hash differs from the locally loaded
/// one, the new policy is parsed and atomically installed — all concurrent
/// `authorize()` calls immediately see the update.
///
/// When `sync_trigger` is provided, a notification from the heartbeat loop
/// (indicating server-side policy version change) wakes the sync immediately
/// instead of waiting for the next interval tick.
///
/// Returns a `JoinHandle` for the spawned task. The task runs until the tokio
/// runtime shuts down or the handle is aborted.
///
/// How the daemon's PDP policy pull authenticates (R06 precedence: device key
/// → shared service HMAC → legacy operator `X-Api-Key`).
#[derive(Clone, PartialEq, Eq)]
enum PullAuth {
    /// Per-device key on the service route.
    DeviceKey(String),
    /// Service-principal HMAC on the service route (shared secret, legacy).
    Service { secret: Vec<u8>, tenant: String },
    /// Operator `X-Api-Key` on the operator `?bundle=true` route (legacy).
    ApiKey(String),
}

impl PullAuth {
    fn choose(
        api_key: String,
        api_key_is_device_key: bool,
        tenant_id: Option<String>,
        service_secret: Option<Vec<u8>>,
    ) -> Self {
        if api_key_is_device_key && !api_key.trim().is_empty() {
            return PullAuth::DeviceKey(api_key);
        }
        // The service HMAC binds the tenant cryptographically; central rejects
        // an empty tenant. Only take the service path with BOTH a valid secret
        // AND a non-empty tenant.
        match (service_secret, tenant_id) {
            (Some(secret), Some(tenant)) if !tenant.is_empty() => {
                PullAuth::Service { secret, tenant }
            }
            _ => PullAuth::ApiKey(api_key),
        }
    }

    /// R07 — for the device-key path, the live key in `path` (falling back to
    /// the one held); other paths unchanged.
    fn refreshed(&self, path: &std::path::Path) -> Self {
        match self {
            PullAuth::DeviceKey(held) => PullAuth::DeviceKey(
                agentum_core::device_credential::read_device_api_key(path)
                    .unwrap_or_else(|| held.clone()),
            ),
            other => other.clone(),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            PullAuth::DeviceKey(_) => "device_key",
            PullAuth::Service { .. } => "service_hmac",
            PullAuth::ApiKey(_) => "api_key",
        }
    }
}

// Never print secrets.
impl std::fmt::Debug for PullAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// PDPC-B3: when `service_secret` is `Some` and a non-empty `tenant_id` is
/// available, the loop signs with the service-principal HMAC against central's
/// service-pull route; otherwise it stays on the legacy `X-Api-Key` operator
/// path (central dual-accept covers both during the rollout window).
///
/// R06 (issue #5 WS1): when `api_key_is_device_key` is true, `api_key` is the
/// durable per-device credential and the loop pulls from the SERVICE route
/// with `X-Api-Key` — no shared `AGENTUM_SERVICE_SECRET_HEX` needed, and it
/// keeps working when central runs `AGENTUM_SERVICE_AUTH_STRICT`.
#[allow(clippy::too_many_arguments)]
pub fn start_policy_sync_loop(
    engine: Arc<LocalEngine>,
    gateway_url: String,
    api_key: String,
    api_key_is_device_key: bool,
    agent_id: String,
    tenant_id: Option<String>,
    service_secret: Option<Vec<u8>>,
    sync_interval_secs: u64,
    signed_cedar: SharedSignedCedar,
) -> (tokio::task::JoinHandle<()>, Arc<tokio::sync::Notify>) {
    let sync_trigger = Arc::new(tokio::sync::Notify::new());
    let trigger_clone = Arc::clone(&sync_trigger);
    let auth = PullAuth::choose(api_key, api_key_is_device_key, tenant_id, service_secret);
    tracing::info!(
        credential = auth.label(),
        "daemon PDP policy-sync credential"
    );

    let handle = tokio::spawn(async move {
        // N12: bounded connect + total timeouts on the policy pull.
        let client = match crate::register::central_client() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "could not build the policy-sync HTTP client; daemon policy sync disabled");
                return;
            }
        };
        let mut interval = tokio::time::interval(Duration::from_secs(sync_interval_secs));
        // GR-06c: debounce the "unsigned Cedar ignored" log so a steady
        // signed-Cedar state doesn't spam on every poll.
        let signed_log_done = AtomicBool::new(false);

        // The first tick completes immediately — trigger an initial sync.
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = trigger_clone.notified() => {
                    tracing::info!("Policy sync triggered by heartbeat version mismatch");
                    // Reset the interval so we don't double-sync.
                    interval.reset();
                }
            }

            // R07 (issue #7): a device key renewed by the daemon is picked up
            // on the next poll (the old key keeps working through its grace).
            let auth_now = auth.refreshed(std::path::Path::new(
                agentum_core::device_credential::DEFAULT_DEVICE_KEY_PATH,
            ));
            match fetch_and_load_policy(
                &client,
                &engine,
                &gateway_url,
                &auth_now,
                &agent_id,
                &signed_cedar,
                &signed_log_done,
            )
            .await
            {
                Ok(true) => tracing::info!("PDP policy updated from gateway"),
                Ok(false) => {} // unchanged or not yet available
                Err(e) => tracing::warn!(error = %e, "PDP policy sync failed (will retry)"),
            }
        }
    });

    (handle, sync_trigger)
}

/// Fetch the current Cedar policy for `agent_id` from the gateway and load it
/// into the engine if the content has changed.
///
/// Returns `Ok(true)` when a new policy was loaded, `Ok(false)` when unchanged
/// or not yet available.
#[allow(clippy::too_many_arguments)]
async fn fetch_and_load_policy(
    client: &reqwest::Client,
    engine: &LocalEngine,
    gateway: &str,
    auth: &PullAuth,
    agent_id: &str,
    signed_cedar: &SharedSignedCedar,
    signed_log_done: &AtomicBool,
) -> Result<bool> {
    // `?bundle=true` round-trips the full EnforcementBundle (capabilities,
    // declared_tools, MCP inventory, suspend state, per-scope effective sets)
    // so endpoint Cedar can evaluate capability-gated rules. An older central
    // that ignores the query param returns the legacy `{ agent_id, policy }`
    // shape, which deserialises into an empty bundle (GR-06a).
    //
    // PDPC-B3: when a service credential is present, sign with the
    // service-principal HMAC against central's dedicated service-pull route.
    // Sending the `service`-role header on the operator `?bundle=true` route
    // would 401, so the URL and the credential switch together. Without it,
    // stay on the legacy `X-Api-Key` operator path (central dual-accept covers
    // both during rollout).
    let base = gateway.trim_end_matches('/');
    let service_url = format!("{}/api/v1/service/policies/{}/bundle", base, agent_id);
    let req = match auth {
        PullAuth::DeviceKey(key) => client.get(service_url).header("X-Api-Key", key),
        PullAuth::Service { secret, tenant } => {
            let header = agentum_core::operator_hmac::build_service_header(secret, tenant);
            client.get(service_url).header("X-Agentum-Operator", header)
        }
        PullAuth::ApiKey(api_key) => client
            .get(format!("{}/api/v1/policies/{}?bundle=true", base, agent_id))
            .header("X-Api-Key", api_key),
    };
    let resp = req.send().await?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        // No policy for this agent yet — keep current state (deny-all if
        // never loaded). Never reset to an empty bundle.
        return Ok(false);
    }

    if !resp.status().is_success() {
        anyhow::bail!("policy fetch: {}", resp.status());
    }

    // Deny-with-stale-bundle: a parse failure returns Err and leaves the
    // last successfully loaded (policy, bundle) enforcing — the caller logs
    // and retains state, never resets to `EnforcementBundle::default()`.
    let body: ShieldBundleResponse = resp.json().await?;
    // R23: a descriptor or overlay that does not parse is a parse failure
    // too (Err, last loaded state retained).
    let (policy_text, bundle) = body.into_bundle()?;

    // GR-06c: signed Cedar wins. The unsigned poll still carries the
    // per-agent EnforcementBundle metadata (capabilities / declared_tools /
    // suspend), which the signed manifest does not — so we always load the
    // fetched bundle, but choose the signed Cedar text when present. The
    // engine's combined policy+bundle hash dedup makes the two writers
    // (signed puller + this loop) safe.
    let cedar_text = chosen_cedar_text(signed_cedar, policy_text.as_deref(), signed_log_done);
    match cedar_text {
        Some(text) => {
            let changed = engine.load(&text, bundle)?;
            Ok(changed)
        }
        // No signed Cedar and `policy: null` / empty — keep current state.
        None => Ok(false),
    }
}

/// GR-06c chooser: prefer the signature-verified Cedar text from the signed
/// puller over the unsigned poll text. Logs the precedence ONCE (debounced).
/// Returns `None` when neither source has Cedar (caller keeps current state).
fn chosen_cedar_text(
    signed_cedar: &SharedSignedCedar,
    unsigned: Option<&str>,
    signed_log_done: &AtomicBool,
) -> Option<String> {
    let guard = signed_cedar.load();
    if let Some(signed) = guard.as_ref().as_ref() {
        if !signed_log_done.swap(true, Ordering::Relaxed) {
            tracing::info!("unsigned Cedar text ignored — signed bundle active (GR-06c)");
        }
        return Some(signed.as_str().to_string());
    }
    unsigned.map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_pdp::state::EnforcementBundle;

    const PERMIT_ALL: &str = r#"permit(principal, action, resource);"#;
    const CAP_GATED: &str =
        r#"permit(principal, action, resource) when { principal.capabilities.contains("cap.x") };"#;

    fn bundle_with_capability(cap: &str) -> EnforcementBundle {
        let mut b = EnforcementBundle::default();
        b.capabilities
            .insert(cap.to_string(), serde_json::Value::Bool(true));
        b
    }

    #[test]
    fn new_pdp_denies_all() {
        let pdp = EmbeddedPdp::new();
        assert!(!pdp.authorize("agent", "action", "resource"));
        assert!(pdp.current_policy_hash().is_none());
    }

    #[test]
    fn load_policy_enables_authorization() {
        let pdp = EmbeddedPdp::new();
        let changed = pdp
            .engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .unwrap();
        assert!(changed);
        assert!(pdp.authorize("agent", "action", "resource"));
        assert!(pdp.current_policy_hash().is_some());
    }

    #[test]
    fn load_same_policy_returns_false() {
        let pdp = EmbeddedPdp::new();
        pdp.engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .unwrap();
        let changed = pdp
            .engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .unwrap();
        assert!(!changed);
    }

    /// GR-06a load-bearing proof: a capability-gated policy allows only when
    /// the bundle carries the capability. With an empty bundle it denies.
    #[test]
    fn capability_gated_policy_honors_bundle() {
        // Empty bundle → capability absent → deny.
        let pdp = EmbeddedPdp::new();
        pdp.engine
            .load(CAP_GATED, EnforcementBundle::default())
            .unwrap();
        assert!(!pdp.authorize("agent", "action", "resource"));

        // Bundle carries cap.x → allow.
        let pdp2 = EmbeddedPdp::new();
        pdp2.engine
            .load(CAP_GATED, bundle_with_capability("cap.x"))
            .unwrap();
        assert!(pdp2.authorize("agent", "action", "resource"));
    }

    /// Deny-with-stale-bundle: a failed fetch must leave the previously
    /// loaded policy/bundle enforcing. We simulate the failure by NOT calling
    /// load again and asserting the hash + authorize are unchanged.
    #[tokio::test]
    async fn failed_fetch_leaves_engine_unchanged() {
        let engine = LocalEngine::new();
        engine
            .load(CAP_GATED, bundle_with_capability("cap.x"))
            .unwrap();
        let before = engine.policy_hash();
        assert!(engine.authorize("agent", "action", "resource").decision == "allow");

        // Point at a closed port so the fetch errors at the transport layer.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let signed = agentum_shield::policy_puller::new_shared_signed_cedar();
        let log_done = AtomicBool::new(false);
        let res = fetch_and_load_policy(
            &client,
            &engine,
            "http://127.0.0.1:1",
            &PullAuth::ApiKey("key".into()),
            "agent",
            &signed,
            &log_done,
        )
        .await;
        assert!(res.is_err(), "fetch against a closed port must error");

        // Engine state preserved.
        assert_eq!(engine.policy_hash(), before);
        assert!(engine.authorize("agent", "action", "resource").decision == "allow");
    }

    // ─── PDPC-B3: service-vs-legacy route + header selection ───────────────

    /// Spin a one-shot HTTP server on loopback that captures the raw request
    /// head (request line + headers) of the first connection and replies 200
    /// with the given JSON body. Returns the base URL and a oneshot receiver
    /// for the captured head.
    async fn oneshot_capture_server(
        body: &'static str,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = tx.send(head);
            }
        });
        (format!("http://{addr}"), rx)
    }

    const BUNDLE_BODY: &str = r#"{"agent_id":"agent-1","policy":"permit(principal, action, resource);","policy_hash":"deadbeef"}"#;

    #[tokio::test]
    async fn fetch_uses_service_route_and_header_when_creds_present() {
        let (base, rx) = oneshot_capture_server(BUNDLE_BODY).await;
        let engine = LocalEngine::new();
        let signed = agentum_shield::policy_puller::new_shared_signed_cedar();
        let log_done = AtomicBool::new(false);
        let creds = PullAuth::Service {
            secret: vec![0x22u8; 32],
            tenant: "tenant-xyz".to_string(),
        };

        let res = fetch_and_load_policy(
            &reqwest::Client::new(),
            &engine,
            &base,
            &creds,
            "agent-1",
            &signed,
            &log_done,
        )
        .await;
        assert!(res.is_ok(), "service-path fetch should succeed: {res:?}");

        let head = rx.await.expect("captured request head");
        assert!(
            head.contains("GET /api/v1/service/policies/agent-1/bundle "),
            "service route not used: {head}"
        );
        assert!(
            head.to_lowercase()
                .contains("x-agentum-operator: service|service|tenant-xyz|"),
            "service-role HMAC header missing/wrong: {head}"
        );
        // Legacy key must NOT be sent on the service path.
        assert!(
            !head.to_lowercase().contains("x-api-key"),
            "legacy X-Api-Key leaked on the service path: {head}"
        );
    }

    /// R06 (issue #5 WS1): a device key pulls from the SERVICE route with
    /// `X-Api-Key`, and never sends the shared-secret HMAC.
    #[tokio::test]
    async fn r06_fetch_uses_service_route_with_device_key() {
        let (base, rx) = oneshot_capture_server(BUNDLE_BODY).await;
        let engine = LocalEngine::new();
        let signed = agentum_shield::policy_puller::new_shared_signed_cedar();
        let log_done = AtomicBool::new(false);
        let res = fetch_and_load_policy(
            &reqwest::Client::new(),
            &engine,
            &base,
            &PullAuth::DeviceKey("agk_device".into()),
            "agent-1",
            &signed,
            &log_done,
        )
        .await;
        assert!(res.is_ok(), "device-key fetch should succeed: {res:?}");
        let head = rx.await.expect("captured request head");
        assert!(
            head.contains("GET /api/v1/service/policies/agent-1/bundle "),
            "service route not used: {head}"
        );
        assert!(
            head.to_lowercase().contains("x-api-key: agk_device"),
            "device key header missing: {head}"
        );
        assert!(
            !head.to_lowercase().contains("x-agentum-operator"),
            "shared-secret HMAC must not be sent with a device key: {head}"
        );
    }

    #[test]
    fn r06_pull_auth_precedence() {
        let secret = Some(vec![1u8; 32]);
        let t = Some("tenant".to_string());
        assert_eq!(
            PullAuth::choose("agk".into(), true, t.clone(), secret.clone()),
            PullAuth::DeviceKey("agk".into())
        );
        assert!(matches!(
            PullAuth::choose("op".into(), false, t.clone(), secret.clone()),
            PullAuth::Service { .. }
        ));
        assert_eq!(
            PullAuth::choose("op".into(), false, None, secret),
            PullAuth::ApiKey("op".into())
        );
        // An empty "device key" never wins.
        assert_eq!(
            PullAuth::choose(String::new(), true, t, None),
            PullAuth::ApiKey(String::new())
        );
        assert_eq!(
            format!("{:?}", PullAuth::DeviceKey("secret".into())),
            "device_key"
        );
    }

    #[tokio::test]
    async fn fetch_uses_legacy_route_and_api_key_when_creds_absent() {
        let (base, rx) = oneshot_capture_server(BUNDLE_BODY).await;
        let engine = LocalEngine::new();
        let signed = agentum_shield::policy_puller::new_shared_signed_cedar();
        let log_done = AtomicBool::new(false);

        let res = fetch_and_load_policy(
            &reqwest::Client::new(),
            &engine,
            &base,
            &PullAuth::ApiKey("legacy-api-key".into()),
            "agent-1",
            &signed,
            &log_done,
        )
        .await;
        assert!(res.is_ok(), "legacy-path fetch should succeed: {res:?}");

        let head = rx.await.expect("captured request head");
        assert!(
            head.contains("GET /api/v1/policies/agent-1?bundle=true "),
            "legacy operator route not used: {head}"
        );
        assert!(
            head.to_lowercase().contains("x-api-key: legacy-api-key"),
            "legacy X-Api-Key header missing: {head}"
        );
        assert!(
            !head.contains("X-Agentum-Operator"),
            "service header leaked on the legacy path: {head}"
        );
    }

    /// GR-06c: the chooser prefers signed Cedar; falls back to the unsigned
    /// poll text when no signed Cedar is present.
    #[test]
    fn chooser_prefers_signed_cedar() {
        let signed = agentum_shield::policy_puller::new_shared_signed_cedar();
        let log_done = AtomicBool::new(false);

        // No signed Cedar → unsigned text used.
        assert_eq!(
            chosen_cedar_text(&signed, Some(PERMIT_ALL), &log_done).as_deref(),
            Some(PERMIT_ALL)
        );

        // Signed Cedar present → it wins regardless of the unsigned text.
        signed.store(Arc::new(Some(Arc::new(CAP_GATED.to_string()))));
        assert_eq!(
            chosen_cedar_text(&signed, Some(PERMIT_ALL), &log_done).as_deref(),
            Some(CAP_GATED)
        );

        // Neither source → None (caller keeps current state).
        let signed2 = agentum_shield::policy_puller::new_shared_signed_cedar();
        let log_done2 = AtomicBool::new(false);
        assert!(chosen_cedar_text(&signed2, None, &log_done2).is_none());
    }
}
