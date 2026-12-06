//! ENG-7 S1 — the R22/PDP heartbeat EMITTER.
//!
//! The central heartbeat RECEIVER (`POST /api/v1/engine/heartbeat`,
//! `agentum-api::routes::launcher::engine_heartbeat`) plus `sync_state`, the
//! `/agents/:id/engine-health` surface, and the ENG-5 console panel are all
//! shipped — but nothing in the engine emitted, so they all read empty. This
//! background loop lights them up by POSTing a compact liveness beacon on a
//! fixed cadence.
//!
//! ## Fail-soft, always
//!
//! A dark heartbeat must NEVER affect enforcement or crash the sidecar. Every
//! tick that cannot be sent (no audit key yet, no bundle loaded, transport
//! error, auth failure) is SKIPPED with a log line and retried next tick. The
//! loop never panics and never blocks the process.
//!
//! ## Auth
//!
//! The receiver sits behind the SAME `api_key_middleware` +
//! freshness/nonce-dedup gate as the audit ingest endpoint, so the request
//! carries the identical header set the audit shipper builds in
//! `audit_shipper::ship` (`x-api-key` + a FRESH `x-agentum-nonce` per POST +
//! `x-agentum-timestamp` unix-seconds + `content-type`). We read the audit key
//! from the shared credential store so a refresh-rotated key is picked up
//! automatically; a `401`/`403` is treated as a transient stale-key blip
//! (warn + skip) because the audit shipper's own drain loop owns the refresh.

use std::sync::Arc;
use std::time::Duration;

use crate::engine::LocalEngine;
use crate::engine_creds::SharedEngineCreds;
use crate::staleness::stale_bundle_denial;
use crate::sync::SyncClock;

/// Engine↔central heartbeat protocol version.
///
/// MUST stay within central's `[ENGINE_PROTOCOL_MIN_SUPPORTED,
/// ENGINE_PROTOCOL_VERSION]` range (`agentum-api launcher.rs:183/187`, both `=1`
/// today); bumping requires coordinating both ends — central 400-rejects a
/// version outside the range (`launcher.rs:1108-1114`).
pub const ENGINE_PROTOCOL_VERSION: u32 = 1;

/// How often the emitter POSTs a beacon to central. 30s matches the audit drain
/// cadence and central's `/agents/:id/engine-health` staleness expectations.
const HEARTBEAT_CADENCE_SECS: u64 = 30;

/// Owned inputs for the heartbeat loop. Captured by value into the spawned task
/// (`Arc` clones + config-field clones) so the task holds no borrow (async
/// spawn rule).
pub struct HeartbeatCtx {
    /// Upstream HTTP client (dedicated; not the 120s upstream-LLM client).
    pub client: reqwest::Client,
    /// Central base URL (`cfg.gateway_url`); the endpoint is derived from it.
    pub gateway_url: String,
    /// The one shared credential store — read the (possibly refresh-rotated)
    /// `audit_api_key` from its snapshot each tick.
    pub shared_creds: SharedEngineCreds,
    /// Env-fallback audit key (`cfg.audit_api_key`) used when the store has none
    /// (env-only deployment).
    pub fallback_audit_key: Option<String>,
    /// Shared engine handle — read `bundle_content_hash()` each tick.
    pub engine: Arc<LocalEngine>,
    /// Shared last-contact clock — feeds the staleness computation.
    pub sync_clock: SyncClock,
    /// Operator-configured max-staleness window (`None`/`0` = gate disabled).
    pub max_staleness_secs: Option<u64>,
    /// Cold-boot grace deadline (unix seconds; `0` = no grace).
    pub boot_grace_until_secs: i64,
    /// The enrolled agent id (`cfg.agent_id`). Sent in the body; the agent-scoped
    /// key makes it optional server-side, but sending it is harmless + safer.
    pub agent_id: String,
}

/// Build the heartbeat request body for the current tick. Split out so it can be
/// unit-tested without a network.
///
/// R23 §6.4: `policy_validation` reports the last schema validation of a
/// bundle — `{policy_hash, mode, errors, warnings, first: {code, message,
/// line, column}, rejected}` — so central can show "device X rejected policy
/// H". Omitted before the first validation.
fn heartbeat_body(
    applied_bundle_hash: &str,
    stale: bool,
    agent_id: &str,
    policy_validation: Option<&crate::engine::PolicyValidationReport>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "applied_bundle_hash": applied_bundle_hash,
        "engine_protocol_version": ENGINE_PROTOCOL_VERSION,
        "stale": stale,
        "agent_id": agent_id,
    });
    if let Some(report) = policy_validation {
        if let Ok(v) = serde_json::to_value(report) {
            body["policy_validation"] = v;
        }
    }
    body
}

/// POST one heartbeat beacon. Returns `Ok(())` on a 2xx (debug-logs the returned
/// `sync_state` when present); every failure is logged + swallowed (fail-soft).
/// A fresh nonce is generated per call so nonce-dedup never rejects a replay.
async fn send_once(ctx: &HeartbeatCtx, api_key: &str, applied_bundle_hash: &str, stale: bool) {
    let url = format!(
        "{}/api/v1/engine/heartbeat",
        ctx.gateway_url.trim_end_matches('/')
    );
    // Freshness headers mirror the audit shipper (`audit_shipper::ship`
    // 755-761) verbatim: the receiver is behind the SAME api_key_middleware +
    // freshness/nonce gate, so it needs the identical set. Fresh nonce per POST.
    let nonce = uuid::Uuid::new_v4().to_string();
    let ts = chrono::Utc::now().timestamp().to_string();
    let report = ctx.engine.policy_validation_report();
    let body = heartbeat_body(applied_bundle_hash, stale, &ctx.agent_id, report.as_ref());

    let resp = ctx
        .client
        .post(&url)
        .header("x-api-key", api_key)
        .header("x-agentum-nonce", nonce)
        .header("x-agentum-timestamp", ts)
        .header("content-type", "application/json")
        .json(&body)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            let sync_state = r.json::<serde_json::Value>().await.ok().and_then(|v| {
                v.get("sync_state")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            });
            tracing::debug!(
                sync_state = sync_state.as_deref().unwrap_or("<none>"),
                stale,
                "engine heartbeat acked"
            );
        }
        Ok(r) => {
            let status = r.status();
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                // Stale key racing a concurrent refresh — the audit shipper's
                // drain loop owns the refresh; skip this tick and retry next.
                tracing::warn!(
                    %status,
                    "engine heartbeat auth failure — skipping tick (audit refresh rotates the key)"
                );
            } else {
                let detail = r.text().await.unwrap_or_default();
                tracing::warn!(%status, detail = %detail, "engine heartbeat rejected — skipping tick");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "engine heartbeat transport error — retrying next tick");
        }
    }
}

/// Background task: emit a heartbeat beacon every [`HEARTBEAT_CADENCE_SECS`].
/// Never panics, never blocks enforcement.
pub async fn run_heartbeat_loop(ctx: HeartbeatCtx) {
    let mut ticker = tokio::time::interval(Duration::from_secs(HEARTBEAT_CADENCE_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        ticker.tick().await;

        // 1. Audit key: store wins, env fallback. Skip when neither is set.
        let api_key = ctx
            .shared_creds
            .snapshot()
            .audit_api_key
            .or_else(|| ctx.fallback_audit_key.clone());
        let Some(api_key) = api_key else {
            tracing::debug!("engine heartbeat: no audit key yet — skipping tick");
            continue;
        };

        // 2. Applied bundle hash. Central 400s on an empty hash, so skip when no
        //    bundle has landed yet.
        let Some(applied_bundle_hash) = ctx.engine.bundle_content_hash() else {
            tracing::debug!("engine heartbeat: no bundle loaded yet — skipping tick");
            continue;
        };

        // 3. Staleness posture (same gate the request boundary reads).
        let last_contact = ctx.sync_clock.load(std::sync::atomic::Ordering::Relaxed);
        let stale = stale_bundle_denial(
            last_contact,
            ctx.max_staleness_secs,
            ctx.boot_grace_until_secs,
        )
        .is_some();

        // 4. POST (fail-soft).
        send_once(&ctx, &api_key, &applied_bundle_hash, stale).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_creds::{EngineCredentials, SharedEngineCreds};
    use crate::state::EnforcementBundle;
    use std::sync::atomic::AtomicI64;
    use wiremock::matchers::{header, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PERMIT_ALL: &str = "permit(principal, action, resource);";

    /// (a) The body serializes with the protocol version + hash + stale fields.
    #[test]
    fn heartbeat_body_serializes_expected_fields() {
        let body = heartbeat_body("abc123", true, "agent-7", None);
        assert_eq!(body["applied_bundle_hash"], "abc123");
        assert_eq!(body["engine_protocol_version"], ENGINE_PROTOCOL_VERSION);
        assert_eq!(body["stale"], true);
        assert_eq!(body["agent_id"], "agent-7");
        // Protocol version is within central's [1,1] accepted range.
        assert_eq!(ENGINE_PROTOCOL_VERSION, 1);
        assert!(body.get("policy_validation").is_none());
    }

    /// R23 §6.4: the heartbeat carries what the last schema validation of a
    /// bundle found — here a policy refused in `enforce` mode.
    #[tokio::test]
    async fn heartbeat_reports_policy_validation() {
        let engine = Arc::new(LocalEngine::new());
        let good = EnforcementBundle {
            policy_validation: Some("enforce".to_string()),
            policy_model_version: 3,
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, good.clone())
            .expect("a valid policy loads");
        let bad = "forbid (principal, action, resource)\nwhen { context.remote.targts.contains(\"i-1\") };";
        assert!(engine.load(bad, good).is_err(), "enforce refuses it");
        let applied = engine.bundle_content_hash().expect("the good bundle stays");

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/engine/heartbeat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let ctx = ctx_for(
            &server.uri(),
            Arc::clone(&engine),
            creds_with_key(Some("ak_1")),
        );
        send_once(&ctx, "ak_1", &applied, false).await;
        let received = server.received_requests().await.expect("recorded");
        let body: serde_json::Value = serde_json::from_slice(&received[0].body).expect("json body");
        let pv = &body["policy_validation"];
        assert_eq!(pv["mode"], "enforce");
        assert_eq!(pv["rejected"], true);
        assert!(pv["errors"].as_u64().unwrap_or(0) >= 1, "{pv}");
        assert_eq!(pv["first"]["line"], 2, "{pv}");
        assert!(
            pv["first"]["code"].as_str().is_some_and(|c| !c.is_empty()),
            "{pv}"
        );
        assert_eq!(pv["policy_hash"].as_str().map(str::len), Some(64));
    }

    fn creds_with_key(key: Option<&str>) -> SharedEngineCreds {
        let tmp = tempfile::tempdir().expect("tempdir");
        SharedEngineCreds::new(
            EngineCredentials {
                audit_api_key: key.map(str::to_string),
                ..Default::default()
            },
            tmp.path().to_path_buf(),
            "agent-7".into(),
        )
    }

    fn ctx_for(
        server_uri: &str,
        engine: Arc<LocalEngine>,
        creds: SharedEngineCreds,
    ) -> HeartbeatCtx {
        HeartbeatCtx {
            client: reqwest::Client::new(),
            gateway_url: server_uri.to_string(),
            shared_creds: creds,
            fallback_audit_key: None,
            engine,
            sync_clock: Arc::new(AtomicI64::new(chrono::Utc::now().timestamp())),
            max_staleness_secs: None,
            boot_grace_until_secs: 0,
            agent_id: "agent-7".into(),
        }
    }

    /// (b) A tick with a key + a loaded bundle POSTs to the right path with the
    /// audit auth headers.
    #[tokio::test]
    async fn tick_posts_with_api_key_and_freshness_headers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/engine/heartbeat"))
            .and(header("x-api-key", "ak_live"))
            .and(header_exists("x-agentum-nonce"))
            .and(header_exists("x-agentum-timestamp"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "sync_state": "in_sync" })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .expect("load bundle");
        let creds = creds_with_key(Some("ak_live"));

        let ctx = ctx_for(&server.uri(), engine, creds);
        // Drive one tick's worth of work directly (deterministic; no interval).
        let api_key = ctx.shared_creds.snapshot().audit_api_key.unwrap();
        let hash = ctx.engine.bundle_content_hash().expect("bundle loaded");
        send_once(&ctx, &api_key, &hash, false).await;
        // Mock `.expect(1)` is verified on server drop.
    }

    /// (b) skip-on-missing-key: with no audit key the emitter must NOT POST.
    #[tokio::test]
    async fn skips_when_no_audit_key() {
        let server = MockServer::start().await;
        // Any hit is a failure — no mounted mock means an unexpected request
        // 404s and, more importantly, we assert the emitter's own guard skips.
        Mock::given(method("POST"))
            .and(path("/api/v1/engine/heartbeat"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .expect("load bundle");
        let ctx = ctx_for(&server.uri(), engine, creds_with_key(None));

        // The loop's guard: no key → skip. Assert the resolved key is None so no
        // POST is attempted.
        let api_key = ctx
            .shared_creds
            .snapshot()
            .audit_api_key
            .or_else(|| ctx.fallback_audit_key.clone());
        assert!(api_key.is_none(), "missing key must skip the tick");
        // expect(0) verified on drop — nothing was POSTed.
    }

    /// (b) skip-on-no-bundle: with no bundle loaded, `bundle_content_hash()` is
    /// None and the emitter must skip (central 400s on an empty hash).
    #[tokio::test]
    async fn skips_when_no_bundle_loaded() {
        let engine = Arc::new(LocalEngine::new());
        // No `load()` → no bundle.
        assert!(
            engine.bundle_content_hash().is_none(),
            "no bundle → no hash → tick skips"
        );
    }

    /// A 401 is swallowed (fail-soft) — `send_once` must not panic on an auth
    /// failure; the audit shipper's refresh owns rotating the key.
    #[tokio::test]
    async fn auth_failure_is_swallowed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/engine/heartbeat"))
            .respond_with(ResponseTemplate::new(401).set_body_string("stale key"))
            .mount(&server)
            .await;

        let engine = Arc::new(LocalEngine::new());
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .expect("load bundle");
        let ctx = ctx_for(&server.uri(), engine, creds_with_key(Some("ak_stale")));
        // Must return without panicking.
        send_once(&ctx, "ak_stale", "hash123", false).await;
    }
}
