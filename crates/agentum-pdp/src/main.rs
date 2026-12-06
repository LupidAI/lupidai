//! Agentum local PDP sidecar — entry point.
//!
//! Startup sequence:
//! 1. Parse and validate config (CLI args + env vars).
//! 2. Initialize the `LocalEngine` (empty — no policy yet).
//! 3. Build a `PolicySyncer` pointing at the configured gateway.
//! 4. Trigger an immediate policy sync so the engine is loaded before
//!    the HTTP server starts accepting connections.
//! 5. Spawn the background sync loop.
//! 6. Start the Axum HTTP server; block until SIGINT or SIGTERM.
//!
//! Uses mimalloc as the global allocator — the same choice as the gateway
//! binary, providing better multi-threaded allocation performance.

/// mimalloc as the global allocator — zero code changes, one attribute.
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::Arc;
use std::time::Instant;

use clap::Parser;

use agentum_pdp::config::{Config, EngineCmd, EngineInstallArgs, ListenConfig};
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::engine_creds::{enroll_with_token, EngineCredentials};
use agentum_pdp::server::{build_router_with_auth, AppState, TransportAuth};
use agentum_pdp::sync::{FetchOutcome, PolicySyncer};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Tracing must be set up before any tracing calls.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("agentum_pdp=info".parse()?)
                .add_directive("tower_http=info".parse()?),
        )
        .init();

    // P1d-i — two-phase dispatch. `agentum-pdp engine <install|run>` routes to
    // the engine CLI; ANY other invocation (bare `agentum-pdp` + today's env
    // vars / flags) falls through to the legacy sidecar path UNCHANGED, so
    // existing rig scripts + systemd units are byte-identical.
    if agentum_pdp::config::is_engine_invocation() {
        let agentum_pdp::config::EngineTop::Engine { cmd } =
            agentum_pdp::config::parse_engine_cli().top;
        return match cmd {
            EngineCmd::Install(args) => engine_install(args).await,
            EngineCmd::Run(_) => {
                // `engine run` builds the legacy Config from env, then applies
                // the persisted store (store > env for gateway/agent/tenant).
                let cfg = build_run_config()?;
                run_sidecar(cfg).await
            }
        };
    }

    let cfg = Config::parse_and_validate()?;
    run_sidecar(cfg).await
}

/// `agentum-pdp engine install` — enrol via an enrol token, pre-create the
/// data / spill / policy-cache directories `run` will use, and persist the
/// durable `config.enc` store. Prints the enrolled `agent_id` + the next step.
async fn engine_install(args: EngineInstallArgs) -> anyhow::Result<()> {
    // VG-15-S5: the operator-HMAC secret env var is NO LONGER mandatory at
    // install time. A signed `EngineConfig` (Agent-kind enroll) carries a
    // per-agent operator secret that `run` uses instead (store > env). We only
    // validate the env secret's FORMAT when it is present — the one-token
    // bootstrap runs with NO `AGENTUM_OPERATOR_SECRET` at all. When central
    // returns no signed config (Endpoint-kind / legacy), the env secret is still
    // required, and we surface that after enroll (below) with a named error.
    if let Ok(secret_hex) = std::env::var("AGENTUM_OPERATOR_SECRET") {
        if !secret_hex.trim().is_empty() {
            let _ = decode_operator_secret(&secret_hex)?;
        }
    }

    // DTO consistency mirror of central: a project scope needs its workspace.
    if args.project_id.is_some() && args.workspace_id.is_none() {
        anyhow::bail!(
            "--project-id requires --workspace-id (central rejects a project scope \
             without its owning workspace)"
        );
    }
    if args.purpose.trim().is_empty() {
        anyhow::bail!("--purpose must not be empty");
    }

    // Pre-create the directories `run` will use (G4: no silent temp-dir drift
    // at run time). The spill dir mirrors `resolve_spill_config`'s resolution
    // so install materializes exactly what run derives from `data_dir`.
    create_dir_loud(&args.data_dir, "data_dir")?;
    create_dir_loud(&args.policy_cache_dir, "policy_cache_dir")?;
    if let Some(spill) = resolved_spill_dir(&args.data_dir) {
        create_dir_loud(&spill.to_string_lossy(), "audit spill dir")?;
    }

    // Enrol. The token is the credential (X-API-Key); tenant is server-side.
    let client = reqwest::Client::new();
    let resp = enroll_with_token(
        &client,
        &args.gateway,
        &args.token,
        &args.name,
        &args.purpose,
        args.project_id.as_deref(),
        args.workspace_id.as_deref(),
    )
    .await
    .map_err(|e| anyhow::anyhow!("engine enroll failed: {e}"))?;

    let agent_id = resp.agent_id.clone();

    // VG-15-S5: if central returned a signed `EngineConfig`, VERIFY its Ed25519
    // signature over `serde_json::to_vec(&config)` with the policy-publisher
    // public key BEFORE trusting any field in it. Fail-CLOSED: a
    // missing/tampered signature aborts the install — we never persist a forged
    // config's per-agent secrets. The engine does not (yet) verify policy-bundle
    // signatures, so the publisher pubkey is distributed out-of-band via the env
    // var `AGENTUM_PUBLISHER_PUBKEY_HEX` (the central store's
    // `publisher_pubkey_hex`). When no signed config is present we fall through
    // to today's env-secret behavior (back-compat).
    let (per_agent_operator, per_agent_service, signed_audit_key, signed_tenant) =
        match (resp.engine_config.as_ref(), resp.signature.as_deref()) {
            (Some(cfg), Some(sig)) => {
                let pubkey_hex = std::env::var("AGENTUM_PUBLISHER_PUBKEY_HEX")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "central returned a signed EngineConfig but the publisher \
                             public key is not configured. Set \
                             AGENTUM_PUBLISHER_PUBKEY_HEX (central's \
                             GlobalPolicyStore::publisher_pubkey_hex) so the engine can \
                             verify the signature, then re-run install."
                        )
                    })?;
                // Fail-CLOSED: never install a forged/tampered config.
                agentum_pdp::engine_creds::verify_engine_config(cfg, sig, &pubkey_hex)
                    .map_err(|e| anyhow::anyhow!("signed EngineConfig verification failed: {e}"))?;
                tracing::info!(
                    agent_id = %cfg.agent_id,
                    "signed EngineConfig verified — persisting per-agent secrets"
                );
                (
                    Some(cfg.operator_secret_hex.clone()),
                    Some(cfg.service_secret_hex.clone()),
                    cfg.audit_api_key.clone(),
                    Some(cfg.tenant_id.clone()),
                )
            }
            (Some(_), None) | (None, Some(_)) => {
                // A config without its detached signature (or vice versa) is a
                // malformed central response — refuse rather than silently
                // ignoring the unsigned secrets (fail-closed).
                anyhow::bail!(
                    "central returned a partial signed EngineConfig (config XOR \
                     signature) — refusing to install (fail-closed)"
                );
            }
            (None, None) => {
                // Back-compat: no signed config → require the env operator secret
                // exactly as before, so a legacy install still fails loudly if it
                // was never exported.
                let env_secret = std::env::var("AGENTUM_OPERATOR_SECRET")
                    .ok()
                    .filter(|s| !s.trim().is_empty());
                if env_secret.is_none() {
                    anyhow::bail!(
                        "engine install: central returned no signed EngineConfig and no \
                         AGENTUM_OPERATOR_SECRET is set. Export the operator-HMAC secret \
                         (64 hex chars / 32 bytes) OR use an Agent-kind enrol token that \
                         yields a signed config, then re-run."
                    );
                }
                (None, None, None, None)
            }
        };

    // Persist the durable store. We keep refresh_token + audit_api_key from the
    // response (self-heal + audit shipping), stamp the gateway + agent_id so
    // `run` can prefer them (store > env), and DO NOT persist the short-lived
    // session_jwt / proxy_token. When a signed config supplied a per-agent
    // audit key / tenant, those win over the top-level response fields.
    let creds = EngineCredentials {
        refresh_token: resp.refresh_token.clone(),
        audit_api_key: signed_audit_key.or_else(|| resp.audit_api_key.clone()),
        last_event_id: None,
        gateway_url: Some(args.gateway.clone()),
        agent_id: Some(agent_id.clone()),
        tenant_id: signed_tenant,
        operator_secret_hex: per_agent_operator,
        service_secret_hex: per_agent_service,
    };
    let cache_dir = std::path::PathBuf::from(&args.policy_cache_dir);
    creds
        .persist(&cache_dir, &agent_id)
        .map_err(|e| anyhow::anyhow!("failed to persist config.enc: {e}"))?;

    println!("agentum-engine installed.");
    println!("  agent_id: {agent_id}");
    println!("  gateway:  {}", args.gateway);
    println!(
        "  store:    {}",
        EngineCredentials::path(&cache_dir, &agent_id).display()
    );
    println!("next: agentum-pdp engine run");
    Ok(())
}

/// Build the sidecar `Config` for `engine run`: parse from env (NOT the
/// `engine run` argv), then overlay the persisted store (store > env for
/// gateway_url / agent_id / operator_tenant). With no store this is exactly the
/// legacy `run` config.
///
/// The store file lives at `<policy_cache_dir>/<agent_id>.enc`, so `agent_id`
/// (and the HMAC secret that keys the store) must be present in the env to
/// LOCATE and DECRYPT it — the store then confirms/overrides the routing
/// fields. This keeps a no-store deployment byte-identical to legacy `run`.
fn build_run_config() -> anyhow::Result<Config> {
    // Parse every field from env/defaults, ignoring the `engine run` positional
    // args. `try_parse_from([bin])` makes clap read only env + defaults.
    let mut cfg = Config::try_parse_from(["agentum-pdp"])
        .map_err(|e| anyhow::anyhow!("engine run: config from env failed: {e}"))?;

    // Load the store (located by env agent_id, sealed under the machine-KEK)
    // and overlay it. An undecryptable/absent store yields None → env-only
    // config (VG-15-S4 re-enroll path).
    if let Some(store) =
        EngineCredentials::load(std::path::Path::new(&cfg.policy_cache_dir), &cfg.agent_id)
    {
        cfg.apply_store_overrides(&store);
        tracing::info!(
            agent_id = %cfg.agent_id,
            "engine run: applied config.enc store overrides (store > env)"
        );
    }

    cfg.validate()?;
    Ok(cfg)
}

/// Decode + length-check the operator HMAC secret (shared by `install`).
fn decode_operator_secret(hex_str: &str) -> anyhow::Result<Vec<u8>> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| anyhow::anyhow!("AGENTUM_OPERATOR_SECRET is not valid hex: {e}"))?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "AGENTUM_OPERATOR_SECRET must be exactly 64 hex characters (32 bytes), got {} bytes",
            bytes.len()
        );
    }
    Ok(bytes)
}

/// Create a directory (and parents), surfacing a loud, path-naming error.
fn create_dir_loud(dir: &str, label: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)
        .map_err(|e| anyhow::anyhow!("engine install: failed to create {label} {dir:?}: {e}"))
}

/// Mirror of `audit_shipper::resolve_spill_config`'s directory resolution
/// (install-time, no side effects beyond the returned path): honor
/// `PDP_AUDIT_SPILL_DIR`, else `<data_dir>/audit-spill` when `data_dir` exists,
/// else the temp fallback. Install pre-creates whichever path `run` will use so
/// there is no silent temp-dir drift at run time (G4).
fn resolved_spill_dir(data_dir: &str) -> Option<std::path::PathBuf> {
    if let Ok(d) = std::env::var("PDP_AUDIT_SPILL_DIR") {
        let d = d.trim();
        if !d.is_empty() {
            return Some(std::path::PathBuf::from(d));
        }
    }
    let dd = data_dir.trim();
    if dd.is_empty() {
        return Some(std::env::temp_dir().join("agentum-pdp-audit-spill"));
    }
    // install creates `data_dir` first, so it will exist by the time run's
    // `resolve_spill_config` checks `.is_dir()` and derives the same path.
    Some(std::path::Path::new(dd).join("audit-spill"))
}

/// The PDP sidecar run loop — the legacy `main` body, unchanged in behavior.
/// Reached by a bare `agentum-pdp` invocation OR `agentum-pdp engine run`.
async fn run_sidecar(cfg: Config) -> anyhow::Result<()> {
    // Install the Prometheus exporter before any metric site fires.
    // The exporter spawns its own HTTP server (`PrometheusBuilder::with_http_listener`)
    // independent of the policy-decision router. When `PDP_METRICS_LISTEN`
    // is empty the exporter is disabled (embedded-library deployments
    // will own their own recorder). Install failures log-and-continue
    // — metric loss is non-fatal; refusing to start the PDP because
    // Prometheus port 9100 was occupied would be worse than serving
    // decisions without metrics.
    match cfg.metrics_listen_addr() {
        Ok(Some(addr)) => match metrics_exporter_prometheus::PrometheusBuilder::new()
            .with_http_listener(addr)
            .install()
        {
            Ok(()) => tracing::info!(%addr, "PDP Prometheus exporter installed"),
            Err(e) => tracing::warn!(
                error = %e,
                %addr,
                "PDP Prometheus exporter install failed — continuing without metrics"
            ),
        },
        Ok(None) => tracing::info!("PDP Prometheus exporter disabled (PDP_METRICS_LISTEN empty)"),
        Err(e) => tracing::warn!(
            error = %e,
            "PDP_METRICS_LISTEN parse failed — continuing without metrics"
        ),
    }

    print_banner(&cfg);

    let secret_bytes = cfg.secret_bytes()?;

    let cache_path = cfg.policy_cache_path();

    // Derive the AES-256 cache key from the operator secret (domain-separated
    // from the HMAC signing key).  Only computed when a cache path is configured.
    // Delegates to `sync::derive_cache_key` so the domain separator lives in a
    // single place (OPEN-09: bumped to the `v2` bundle-cache format).
    let cache_key: Option<[u8; 32]> = cache_path
        .as_ref()
        .map(|_| agentum_pdp::sync::derive_cache_key(&secret_bytes));

    let engine = Arc::new(LocalEngine::with_cache_size(cfg.cache_size));

    // PDPC-B3: when AGENTUM_SERVICE_SECRET_HEX is set, the puller signs with the
    // service-principal HMAC against central's service-pull route; otherwise it
    // stays on the legacy operator path (central dual-accept covers both).
    let service_secret_bytes = cfg.service_secret_bytes()?;
    // VG-01b: the shared last-successful-CONTACT clock (unix seconds; `0` =
    // never contacted this session). Constructed ONCE here and shared between
    // the syncer (writer, via `with_clock`) and both request-boundary readers
    // (`AppState` + `ProxyState`). Keyed on last CONTACT, not last bundle CHANGE,
    // so a STABLE policy that keeps syncing successfully never trips the gate.
    let sync_clock: agentum_pdp::sync::SyncClock = Arc::new(std::sync::atomic::AtomicI64::new(0));
    // ENG-6 B1a: cold-boot grace deadline. Computed ONCE here and shared by both
    // request-boundary readers. `now + 2 * sync_interval` = two poll cycles,
    // which covers at least one background retry (the loop first fires at
    // t=sync_interval). While central has NOT been contacted this session and
    // `now < boot_grace_until`, the staleness gate serves off the disk-cached
    // bundle rather than denying ALL traffic from t=0. After the grace, it fails
    // CLOSED. Only relevant when the gate is enabled (the default @900s).
    let boot_grace_until_secs = chrono::Utc::now().timestamp() + 2 * cfg.sync_interval as i64;
    let syncer = Arc::new(
        PolicySyncer::new(
            cfg.gateway_url.clone(),
            cfg.agent_id.clone(),
            cfg.operator_email.clone(),
            cfg.operator_role.clone(),
            cfg.operator_tenant.clone(),
            // P1b — keep `secret_bytes` available downstream to derive the
            // `config.enc` (engine credentials) key; clone here.
            secret_bytes.clone(),
        )?
        .with_service_secret(service_secret_bytes)
        .with_clock(Arc::clone(&sync_clock)),
    );

    // Bootstrap from disk before hitting the gateway — gives offline resilience.
    // The engine will serve the last-known policy even if the gateway is unreachable.
    if let (Some(path), Some(key)) = (&cache_path, &cache_key) {
        // OPEN-09: the disk cache now persists the FULL EnforcementBundle
        // (capabilities, declared_tools, effective_capabilities_by_scope,
        // mcp_servers, hitl_grants, …), not just the Cedar policy text. Cold
        // start is therefore capability-aware: capability-gated rules match on
        // the first decision after restart, before the first live sync.
        if let Some(bundle) = agentum_pdp::sync::load_bundle_from_disk(path, key) {
            let policy_text = bundle.policy.clone();
            match engine.load(&policy_text, bundle) {
                Ok(_) => {
                    tracing::info!(path = %path.display(), "loaded full bundle from disk cache")
                }
                Err(e) => {
                    tracing::warn!(error = %e, "disk cache bundle failed to parse — ignoring")
                }
            }
        } else {
            tracing::info!(path = %path.display(), "no disk cache found — will load from gateway");
        }
    }

    // Perform an initial sync before opening the HTTP port.  A failure here is
    // logged as a warning — the server still starts so health checks work and
    // retries happen via the background loop.
    let initial_sync = syncer.fetch_policy().await;
    // VG-01b: a healthy boot must start NON-stale. Any `Ok(_)` (Changed,
    // Unchanged, Absent) means central answered the eager pre-spawn fetch, so
    // seed the shared last-contact clock. `Err(_)` leaves it at `0` (never
    // contacted) → the gate fails closed until the background loop gets through.
    // ENG-6 B1a: capture reachability before `match` consumes `initial_sync`,
    // so the boot-grace-state warn below can key on whether central answered.
    let initial_sync_reached_central = initial_sync.is_ok();
    if initial_sync_reached_central {
        sync_clock.store(
            chrono::Utc::now().timestamp(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    match initial_sync {
        Ok(FetchOutcome::Changed {
            policy_text,
            bundle,
        }) => {
            // Snapshot the bundle for the disk cache before `engine.load`
            // consumes it (only when a cache path is configured).
            let cache_snapshot = match (&cache_path, &cache_key) {
                (Some(path), Some(key)) => Some((path.clone(), *key, bundle.clone())),
                _ => None,
            };
            match engine.load(&policy_text, bundle) {
                Ok(_) => {
                    tracing::info!("initial policy sync: loaded");
                    if let Some((path, key, bundle)) = &cache_snapshot {
                        agentum_pdp::sync::persist_bundle_to_disk(path, bundle, key);
                    }
                }
                Err(e) => tracing::warn!(error = %e, "initial policy sync: parse error"),
            }
        }
        Ok(FetchOutcome::Unchanged) => {
            tracing::debug!("initial policy sync: text identical to last fetch")
        }
        Ok(FetchOutcome::Absent) => tracing::info!(
            agent_id = %cfg.agent_id,
            "no policy file on gateway — engine stays deny-all"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "initial policy sync failed — server will retry in background"
        ),
    }

    // ENG-6 B1a: single boot-grace-state signal. When the staleness gate is
    // ENABLED and the eager initial sync did NOT reach central (clock stayed
    // `0`), the engine will serve off the disk cache for a bounded window before
    // failing closed. Emit ONE warn here (no per-request grace logging).
    if cfg.max_staleness_secs.is_some_and(|n| n > 0) && !initial_sync_reached_central {
        tracing::warn!(
            boot_grace_secs = 2 * cfg.sync_interval,
            "staleness gate armed but central not reached at boot — serving off \
             disk cache during {}s boot grace, then failing closed",
            2 * cfg.sync_interval
        );
    }

    // Spawn the background sync loop.
    // Sleep for one full interval before the first background fetch because we
    // already did an eager fetch above — avoids a redundant gateway call at t=0.
    {
        let engine_clone = Arc::clone(&engine);
        let syncer_clone = Arc::clone(&syncer);
        let cache_path_clone = cache_path.clone();
        let interval = cfg.sync_interval;
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
            syncer_clone
                .run(engine_clone, interval, cache_path_clone)
                .await;
        });
    }

    // Spawn the SSE invalidation subscriber alongside the pull loop.
    // SSE is invalidation-only: every `policy` / `lagged` event wakes the
    // syncer's `Notify` so it refetches without waiting for the next tick.
    // Failure here is non-fatal — the pull loop above is the correctness
    // backstop. Disabled via `PDP_ENABLE_SSE=false` for environments where
    // a proxy chain mangles SSE.
    //
    // Publish `agentum_pdp_sse_connected = 0` *before*
    // we branch on `enable_sse`. This guarantees the gauge is exported as a
    // flat 0 (rather than absent) when SSE is disabled, and also covers the
    // race window between this point and the subscriber's first `listen_once`
    // entry when SSE is enabled. The subscriber promotes the gauge to 1.0 on
    // successful connect.
    metrics::gauge!("agentum_pdp_sse_connected").set(0.0);

    // P1c — construct the ONE shared engine-credentials store, ONCE, before
    // both writers (the SSE subscriber and the audit-shipper refresh ctx) so
    // they mutate + persist the SAME `config.enc` under one lock (no
    // lost-update). Seeded from the durable store on disk (`config.enc` beside
    // the bundle cache) or `default()` (all-None) when absent/undecryptable —
    // so env-only deployments start clean and behave exactly as before. The SSE
    // path may create a `config.enc` containing only `last_event_id`; the
    // refresh path stays inert while `refresh_token` is `None`.
    let shared_creds = agentum_pdp::engine_creds::SharedEngineCreds::new(
        agentum_pdp::engine_creds::EngineCredentials::load(
            std::path::Path::new(&cfg.policy_cache_dir),
            &cfg.agent_id,
        )
        .unwrap_or_default(),
        std::path::PathBuf::from(&cfg.policy_cache_dir),
        cfg.agent_id.clone(),
    );

    // VG-15-S5: SSE degradation for the secret-less one-token engine.
    //
    // VG-15-S3 scoped central's per-agent HMAC verify to the SERVICE plane (the
    // bundle-fetch), NOT the SSE `/policy/stream` endpoint. So an engine running
    // off a signed `EngineConfig` (per-agent operator secret only, no shared
    // `AGENTUM_OPERATOR_SECRET`) cannot authenticate SSE — central would reject
    // its per-agent-signed operator header with a 401. Rather than let it
    // crash-loop reconnecting, we DEGRADE gracefully: skip the SSE subscription
    // entirely and rely on the sync-interval poll loop (which works, because the
    // per-agent SERVICE secret authenticates the bundle fetch). Log the
    // degradation ONCE. Per-agent SSE auth is a follow-on.
    if cfg.enable_sse && !cfg.should_attempt_sse() {
        tracing::warn!(
            interval_secs = cfg.sync_interval,
            "SSE fast-invalidation unavailable without operator secret — polling \
             every {}s; per-agent SSE is a follow-on",
            cfg.sync_interval
        );
    } else if cfg.should_attempt_sse() {
        let sub_cfg = agentum_pdp::sse_subscriber::SseConfig {
            url: agentum_pdp::sse_subscriber::SseConfig::resolve_url(
                &cfg.gateway_url,
                cfg.sse_url.as_deref(),
            ),
            email: cfg.operator_email.clone(),
            role: cfg.operator_role.clone(),
            tenant_id: cfg.operator_tenant.clone(),
            secret_bytes: cfg.secret_bytes()?,
            // P1c — hand the SSE subscriber a clone of the shared store so it
            // can persist the last-seen `id:` and resume via `Last-Event-ID`.
            creds: Some(shared_creds.clone()),
        };
        tracing::info!(url = %sub_cfg.url, "starting pdp sse subscriber");
        let sub_syncer = Arc::clone(&syncer);
        let sub_engine = Arc::clone(&engine);
        tokio::spawn(agentum_pdp::sse_subscriber::run(
            sub_cfg, sub_syncer, sub_engine,
        ));
    } else {
        tracing::info!("pdp sse subscriber disabled (PDP_ENABLE_SSE=false)");
    }

    // Resolve UDS vs TCP listener (UDS is the default; TCP requires
    // PDP_ALLOW_TCP=1). Validate already ran the same resolution, but resolve
    // again here so we get the chosen `ListenConfig` value.
    let listen = cfg.resolve_listen()?;

    let (transport_auth, allowed_uids): (TransportAuth, Arc<[u32]>) = match &listen {
        ListenConfig::Tcp { .. } => (TransportAuth::ServiceToken, Arc::from([] as [u32; 0])),
        ListenConfig::Unix { allowed_uids, .. } => {
            (TransportAuth::PeerCred, Arc::from(allowed_uids.as_slice()))
        }
    };

    // R22: keep an engine handle for the proxy plane before `engine` is
    // moved into `AppState`. Both planes share one `LocalEngine` so policy /
    // bundle refreshes are observed by both.
    let proxy_engine = Arc::clone(&engine);

    // eP0a — build the audit shipper ONCE and share its handle (cheap clone:
    // `mpsc` sender + `Arc`) with BOTH the decision plane (`AppState`) and the
    // R22 proxy plane (`ProxyState`). A single background drain task then ships
    // both planes' events to central `/audit/ingest/batch`. When
    // `AGENTUM_AUDIT_API_KEY` is unset the shipper is disabled (`send` is a
    // no-op) so the decision plane stays Prometheus-only, as before.
    let audit_shipper = {
        let ingest_url = format!(
            "{}/api/v1/audit/ingest/batch",
            cfg.gateway_url.trim_end_matches('/')
        );
        // P1b/P1c — the initial audit key comes from the SHARED store (loaded
        // from `config.enc` beside the bundle cache) and falls back to
        // `cfg.audit_api_key` (env `AGENTUM_AUDIT_API_KEY`). When the store is
        // absent/undecryptable it was seeded `default()` (all-None) above, so an
        // env-only deployment is unchanged and the refresh path is inert
        // (`refresh()` returns `NoRefreshToken` pre-network). The store wins over
        // env when present (a rotated key survives a restart).
        let initial_audit_key = shared_creds
            .snapshot()
            .audit_api_key
            .or_else(|| cfg.audit_api_key.clone());
        // P1b — the refresh ctx lets the drain loop self-heal a persistent audit
        // 401/403: refresh() → persist config.enc → hot-swap the audit key. It
        // shares the SAME store as the SSE subscriber (P1c), so a rotation
        // preserves the SSE-written `last_event_id` and vice versa.
        let refresh_ctx = agentum_pdp::audit_shipper::EngineRefreshCtx {
            client: reqwest::Client::new(),
            gateway_url: cfg.gateway_url.clone(),
            creds: shared_creds.clone(),
        };
        // eP2a — pass the PDP data dir so the durable audit spill can derive a
        // writable directory (falls back to a temp dir when it's unwritable /
        // absent, e.g. the /var/lib/agentum default on macOS).
        agentum_pdp::audit_shipper::AuditShipper::with_refresh(
            ingest_url,
            initial_audit_key,
            Some(&cfg.policy_cache_dir),
            refresh_ctx,
        )
    };

    // ENG-7 S1: spawn the heartbeat emitter. It POSTs a compact liveness beacon
    // to central's already-shipped `POST /api/v1/engine/heartbeat` receiver every
    // 30s, lighting up `sync_state` + `/agents/:id/engine-health` + the ENG-5
    // console panel. Fail-soft: a dark heartbeat never affects enforcement. It
    // reuses the audit key (store > env) and the SAME auth-header shape the audit
    // shipper builds; a 401/403 is skipped (the shipper's drain loop owns the
    // refresh). Captures only owned data (Arc clones + config-field clones).
    {
        let hb_ctx = agentum_pdp::heartbeat::HeartbeatCtx {
            client: reqwest::Client::new(),
            gateway_url: cfg.gateway_url.clone(),
            shared_creds: shared_creds.clone(),
            fallback_audit_key: cfg.audit_api_key.clone(),
            engine: Arc::clone(&engine),
            sync_clock: Arc::clone(&sync_clock),
            max_staleness_secs: cfg.max_staleness_secs,
            boot_grace_until_secs,
            agent_id: cfg.agent_id.clone(),
        };
        tokio::spawn(agentum_pdp::heartbeat::run_heartbeat_loop(hb_ctx));
    }

    // ENG-7 S2: one process start instant shared by BOTH planes' `/v1/health`
    // uptime signal (decision plane `AppState` + R22 proxy `ProxyState`).
    let started_at = Instant::now();

    let state = AppState {
        engine,
        syncer,
        agent_id: cfg.agent_id.clone(),
        started_at,
        service_token: cfg.service_token.as_deref().map(Arc::from),
        allowed_uids,
        audit_shipper: Some(audit_shipper.clone()),
        // VG-01: thread the operator-configured max-staleness fail-closed gate.
        max_staleness_secs: cfg.max_staleness_secs,
        // VG-01b: the shared last-contact clock the gate reads (writer is the
        // syncer's `run()` loop above).
        sync_clock: Arc::clone(&sync_clock),
        // ENG-6 B1a: shared cold-boot grace deadline.
        boot_grace_until_secs,
    };

    let router = build_router_with_auth(state, transport_auth);

    // ── R22: spawn the LLM reverse-proxy listener when configured ────────
    // The proxy plane is opt-in (PDP_PROXY_LISTEN). It shares the same
    // `Arc<LocalEngine>` as the decision plane, so policy + bundle refreshes
    // are visible to both. Loopback-only (validated in `proxy_listen_addr`).
    match cfg.proxy_listen_addr() {
        Ok(Some(proxy_addr)) => {
            // eP0a — reuse the shared shipper handle built above (one drain
            // task serves both the decision plane and this proxy plane).
            let shipper = audit_shipper.clone();
            let client = match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "R22 proxy plane: failed to build upstream HTTP client: {e}"
                    ))
                }
            };
            // HITL-4: S2S client for runtime approval-request creation. Reuses
            // the existing operator HMAC credentials + central URL. A failure
            // to decode the operator secret here disables the hold (fail-CLOSED
            // — the proxy denies a `require_hitl` deny rather than forwarding).
            let hitl_client = match cfg.secret_bytes() {
                Ok(secret_bytes) => {
                    // HITL-GAP-04: build the HITL S2S client with an explicit
                    // match. A `.unwrap_or_default()` here silently drops the
                    // configured CREATE_REQUEST_TIMEOUT. On a build failure we
                    // fail-CLOSED — disable the HITL client (the proxy then
                    // denies a `require_hitl` deny rather than holding with a
                    // timeout-less client).
                    match reqwest::Client::builder()
                        .timeout(agentum_pdp::hitl_client::CREATE_REQUEST_TIMEOUT)
                        .build()
                    {
                        Ok(client) => Some(agentum_pdp::hitl_client::PdpHitlClient::new(
                            client,
                            agentum_pdp::hitl_client::HitlClientConfig {
                                central_url: cfg.gateway_url.clone(),
                                operator_email: cfg.operator_email.clone(),
                                operator_role: cfg.operator_role.clone(),
                                operator_tenant: cfg.operator_tenant.clone(),
                                operator_secret_bytes: secret_bytes,
                            },
                        )),
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "failed to build PDP HITL client — HITL escalation disabled"
                            );
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "R22 proxy plane: operator secret unavailable — pre-flight HITL hold disabled"
                    );
                    None
                }
            };
            // PDPC-A: S2S vault-resolution client. Reuses the same operator
            // HMAC credentials + central URL as the HITL client (the bundle
            // contract), but with a dedicated short-timeout reqwest client —
            // the 120s upstream-LLM `client` must NOT be reused for a hot-path
            // resolve. A failure to decode the operator secret here disables
            // resolution: the placeholder then passes through and upstream auth
            // fails (no plaintext leak — the agent never held the secret).
            let vault_client = match cfg.secret_bytes() {
                Ok(secret_bytes) => {
                    match reqwest::Client::builder()
                        .timeout(agentum_pdp::vault_client::RESOLVE_REQUEST_TIMEOUT)
                        .build()
                    {
                        Ok(client) => Some(agentum_pdp::vault_client::PdpVaultClient::new(
                            client,
                            agentum_pdp::vault_client::VaultClientConfig {
                                central_url: cfg.gateway_url.clone(),
                                operator_email: cfg.operator_email.clone(),
                                operator_role: cfg.operator_role.clone(),
                                operator_tenant: cfg.operator_tenant.clone(),
                                operator_secret_bytes: secret_bytes,
                            },
                        )),
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "failed to build PDP vault client — R22 vault resolution disabled"
                            );
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "R22 proxy plane: operator secret unavailable — vault placeholder resolution disabled"
                    );
                    None
                }
            };
            // SEAM-1: zero-trust identity attestation. Opt-in via
            // PDP_REQUIRE_SIGNED_IDENTITY (default OFF = loopback-trust mode). The
            // verification key is the same S2S secret used for bundle pulls /
            // vault resolution (AGENTUM_SERVICE_SECRET_HEX). When the mode is ON
            // but the secret is unavailable, the proxy fails CLOSED per request
            // (no key → no verifiable signature → deny-all); we log that clearly
            // at startup. When OFF, we emit a one-time WARN that identity is
            // unverified so operators know the loopback-trust posture is in force.
            let require_signed_identity = std::env::var("PDP_REQUIRE_SIGNED_IDENTITY")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
                .unwrap_or(false);
            let identity_hmac_key = cfg
                .service_secret_bytes()
                .ok()
                .flatten()
                .map(std::sync::Arc::new);
            if require_signed_identity {
                if identity_hmac_key.is_some() {
                    tracing::info!(
                        "R22 identity attestation ENABLED (PDP_REQUIRE_SIGNED_IDENTITY): \
                         requests must carry a valid X-Agentum-Identity-Sig HMAC"
                    );
                } else {
                    tracing::warn!(
                        "R22 identity attestation ON but AGENTUM_SERVICE_SECRET_HEX is unset — \
                         every proxied request will fail CLOSED (401) until a key is provided"
                    );
                }
            } else {
                tracing::warn!(
                    "R22 identity is UNVERIFIED (loopback-trust mode): X-Agentum-* claims are \
                     trusted as sent. Set PDP_REQUIRE_SIGNED_IDENTITY=1 to require signed identity \
                     for multi-tenant-on-one-host deployments."
                );
            }
            let proxy_state = agentum_pdp::proxy::ProxyState {
                engine: Arc::clone(&proxy_engine),
                agent_id: cfg.agent_id.clone(),
                mode: cfg.proxy_gateway_mode(),
                shipper,
                client,
                hitl_client,
                vault_client,
                require_signed_identity,
                identity_hmac_key,
                // S5-C — central base URL + audit key for best-effort MCP
                // session reports on the network-level `/proxy/mcp/...` route.
                gateway_url: cfg.gateway_url.clone(),
                audit_api_key: cfg.audit_api_key.clone(),
                // VG-01: same operator-configured fail-closed gate as the
                // decision plane, so the R22 proxy also refuses a stale bundle.
                max_staleness_secs: cfg.max_staleness_secs,
                // VG-01b: same shared last-contact clock as the decision plane.
                sync_clock: Arc::clone(&sync_clock),
                // ENG-6 B1a: same shared cold-boot grace deadline.
                boot_grace_until_secs,
                // VG-37b: unconfirmed-pattern passthrough is fail-CLOSED by
                // default (deny under Enforce); opt out via
                // PDP_PROXY_PASSTHROUGH_ALLOW (legacy PDP_PROXY_PASSTHROUGH_DENY
                // honored for back-compat).
                allow_unconfirmed_passthrough: cfg.proxy_allow_unconfirmed_passthrough(),
                // SHAPE-1 — startup-resolved internal-gateway declarations (empty = no-op).
                shape_rules: std::sync::Arc::new(cfg.proxy_shape_rules()),
                // ENG-7 S2: same process start instant as the decision plane.
                started_at,
            };
            // SHAPE-1: prove the deployed declaration set in the boot log, so an
            // operator never has to code-audit to learn why a path did or did not classify.
            {
                let rules = cfg.proxy_shape_rules();
                if !rules.is_empty() {
                    tracing::info!(
                        rules = %rules.describe(),
                        "R22 internal-gateway shape declarations ACTIVE (declared paths also accept model-less bodies; model-keyed Cedar rules will not match those turns)"
                    );
                }
            }
            let proxy_router = agentum_pdp::proxy::build_proxy_router(proxy_state);
            tracing::info!(
                %proxy_addr,
                mode = ?cfg.proxy_gateway_mode(),
                "R22 PDP LLM reverse-proxy listening (loopback-only)"
            );
            tokio::spawn(async move {
                match tokio::net::TcpListener::bind(proxy_addr).await {
                    Ok(listener) => {
                        if let Err(e) = axum::serve(listener, proxy_router).await {
                            tracing::error!(error = %e, "R22 proxy listener exited with error");
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, %proxy_addr, "R22 proxy listener bind failed");
                    }
                }
            });
        }
        Ok(None) => tracing::debug!("R22 proxy plane disabled (PDP_PROXY_LISTEN empty)"),
        Err(e) => tracing::warn!(error = %e, "R22 proxy plane misconfigured — not started"),
    }

    match listen {
        ListenConfig::Tcp { addr } => {
            tracing::info!(%addr, "PDP HTTP server listening (tcp)");
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| anyhow::anyhow!("failed to bind {addr}: {e}"))?;
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await
                .map_err(|e| anyhow::anyhow!("server error: {e}"))?;
        }
        ListenConfig::Unix { path, .. } => {
            tracing::info!(path = %path.display(), "PDP HTTP server listening (uds)");
            run_uds_server(path, router).await?;
        }
    }

    tracing::info!("PDP server shut down cleanly");
    Ok(())
}

/// Bind a Unix-domain socket at `path`, `chmod 0660` it before the accept
/// loop fires, and serve `router` per-connection. Each accepted connection's
/// `tokio::net::unix::UCred` is injected as a request extension so the
/// `peer_cred_middleware` can compare uids.
///
/// `axum::serve` in axum 0.7.9 takes a concrete `tokio::net::TcpListener`
/// (verified at `~/.cargo/registry/.../axum-0.7.9/src/serve.rs:92`), so we
/// run a manual `hyper-util` accept loop here.
async fn run_uds_server(path: std::path::PathBuf, router: axum::Router) -> anyhow::Result<()> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto;
    use hyper_util::service::TowerToHyperService;
    use std::os::unix::fs::PermissionsExt;
    use tower::ServiceExt;

    // Stale-socket recovery: a previous run may have crashed leaving a
    // dangling socket file. Best-effort `remove_file` keeps the bind
    // path forward-compatible; the result is intentionally ignored.
    let _ = std::fs::remove_file(&path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("failed to mkdir {}: {e}", parent.display()))?;
    }

    let listener = tokio::net::UnixListener::bind(&path)
        .map_err(|e| anyhow::anyhow!("failed to bind UDS {}: {e}", path.display()))?;

    // bind() created the file synchronously; chmod before any client can
    // connect. The OS umask ANDs against the requested mode during bind, so
    // explicit set_permissions is required to land on 0o660.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| anyhow::anyhow!("failed to chmod 0660 {}: {e}", path.display()))?;

    tracing::info!(
        path = %path.display(),
        "PDP UDS listener ready (mode 0660); waiting for connections"
    );

    let mut shutdown = Box::pin(shutdown_signal());

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("UDS accept loop: shutdown signal — closing listener");
                break;
            }
            accepted = listener.accept() => {
                let (stream, _addr) = match accepted {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(error = %e, "UDS accept failed — continuing");
                        continue;
                    }
                };
                let creds = match stream.peer_cred() {
                    Ok(c) => c,
                    Err(e) => {
                        // No peer_cred → cannot enforce uid check → drop the
                        // connection rather than serving an unauthenticated
                        // request.
                        tracing::warn!(error = %e, "UDS peer_cred() failed — dropping connection");
                        continue;
                    }
                };

                // Per-connection clone of the Router (cheap — `Router` is
                // backed by `Arc`s). Wrap with a `map_request` layer that
                // injects the UCred extension before the request reaches the
                // peer-cred middleware.
                let router_for_conn = router.clone();
                let svc = router_for_conn.map_request(move |mut req: hyper::Request<_>| {
                    req.extensions_mut().insert(creds);
                    req
                });

                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    if let Err(e) = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, TowerToHyperService::new(svc))
                        .await
                    {
                        tracing::debug!(error = %e, "UDS connection ended with error");
                    }
                });
            }
        }
    }

    // Clean up the socket file on shutdown so the next boot starts fresh.
    let _ = std::fs::remove_file(&path);
    Ok(())
}

/// Print a human-readable startup banner to stdout via tracing.
fn print_banner(cfg: &Config) {
    let version = env!("CARGO_PKG_VERSION");
    tracing::info!(
        version,
        agent_id = %cfg.agent_id,
        port = cfg.port,
        bind = %cfg.bind,
        gateway_url = %cfg.gateway_url,
        sync_interval_secs = cfg.sync_interval,
        "╔══════════════════════════════════════════════╗"
    );
    tracing::info!("║  Agentum PDP sidecar  v{version:<28}║");
    tracing::info!(
        agent_id = %cfg.agent_id,
        "║  agent: {:<37}║",
        cfg.agent_id
    );
    tracing::info!("║  listen: {}:{:<35}║", cfg.bind, cfg.port);
    tracing::info!("║  gateway: {:<36}║", cfg.gateway_url);
    tracing::info!("║  sync every {}s{:<33}║", cfg.sync_interval, "");
    // ENG-6 B1a: staleness-gate posture — a fail-OPEN engine must NOT boot
    // silently. When enabled (the @900s default), report the fail-closed
    // window; when disabled (`0`/unset-then-opt-out), warn that the engine
    // serves the last bundle forever if central dies.
    match cfg.max_staleness_secs {
        Some(n) if n > 0 => tracing::warn!(
            max_staleness_secs = n,
            "║  staleness gate: FAIL-CLOSED after {n}s of no central contact"
        ),
        _ => tracing::warn!(
            "║  staleness gate: DISABLED (fail-OPEN — serves last bundle forever if central dies)"
        ),
    }
    tracing::info!("╚══════════════════════════════════════════════╝");
}

/// Returns a future that resolves on SIGINT or SIGTERM.
async fn shutdown_signal() {
    use tokio::signal;

    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            tracing::info!("received SIGINT — shutting down");
        }
        () = terminate => {
            tracing::info!("received SIGTERM — shutting down");
        }
    }
}
