//! Agentum Gateway — standalone MITM proxy binary.
//! Reads config from agentum.yaml or AGENTUM__* env vars.
//! Defaults: gateway on :7070 (observe mode)
//!
//! Uses mimalloc as the global allocator (Leijen et al., ISMM 2019).
//! Free-list sharding eliminates inter-thread contention; 5-20% throughput gain
//! on proxy workloads with many concurrent short-lived allocations.

/// mimalloc as the global allocator.  One attribute, zero code changes.
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use agentum_audit::{DbAuditStore, FlightRecorder};
use agentum_authn::{JwtVerifier, RevocationBlocklist};
use agentum_authz::{
    CapabilityTokenIssuer, DataClassifier, PgPolicyStore, PgSchemaOverlayProvider, PolicyEngine,
};
use agentum_core::{config::AgentumConfig, AgentumError};
use agentum_gateway::{
    build_h2_connector, build_upstream_tls_connector, detect_agent_cgroup,
    net_enforce::{cleanup_orphaned_rules, harden_process},
    pre_warm_tls_acceptors, run_proxy, BufferPool, EbpfCache, EnforcerPipeline, GatewayMode,
    GatewayState, Http2Pool, LocalCa, NetEnforcer, ShadowProbe, UpstreamPool,
};
use agentum_identity::{
    build_kms_provider_from_spec, AgentRegistry, CredentialEncryptor, KmsProviderSpec,
    ShadowDetector,
};
use agentum_vault::{LeaseTracker, StaticFallbackProvider, VaultService};

/// How often a failed startup policy reload is retried (1, 2, 4, 8, 16 s)
/// before the gateway refuses to start.
const STARTUP_RELOAD_RETRIES: u32 = 5;

static AUDIT_PIPELINE: std::sync::OnceLock<agentum_audit::endpoint::AuditPipeline> =
    std::sync::OnceLock::new();

// Inline-duplicated DB pool env-var parser. Mirrors the contract in
// `agentum-cli/src/pool_env.rs`. Inlined deliberately: gateway is a
// separate process and we avoid a new shared workspace
// member for a 6-line parser. Defaults preserve historical hardcoded values
// (20 / 2 / 3s); parse failures warn and fall back rather than crash startup.
fn pool_env_u64(key: &'static str, default: u64) -> u64 {
    match std::env::var(key) {
        Ok(raw) => raw.parse::<u64>().unwrap_or_else(|_| {
            tracing::warn!(
                env = key,
                value = %raw,
                default = %default,
                "ignoring malformed env var; using default"
            );
            default
        }),
        Err(_) => default,
    }
}

fn pool_env_u32(key: &'static str, default: u32) -> u32 {
    match std::env::var(key) {
        Ok(raw) => raw.parse::<u32>().unwrap_or_else(|_| {
            tracing::warn!(
                env = key,
                value = %raw,
                default = %default,
                "ignoring malformed env var; using default"
            );
            default
        }),
        Err(_) => default,
    }
}

fn init_audit_pipeline_if_configured() {
    use agentum_audit::endpoint::{
        AuditPipeline, AuditPipelineConfig, DeviceContext, FlusherConfig, ShipperConfig,
    };

    let Ok(central) = std::env::var("AGENTUM_CENTRAL_URL") else {
        return;
    };
    let tenant_id =
        std::env::var("AGENTUM__DEVICE_TENANT_ID").unwrap_or_else(|_| "tenant-demo".into());
    let device_id = agentum_core::env_non_empty("AGENTUM__DEVICE_ID")
        .or_else(|| {
            std::fs::read_to_string("/etc/machine-id")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| {
            tracing::warn!(
                "AGENTUM__DEVICE_ID unset/empty and /etc/machine-id unreadable — using \
                 'unknown-device'. Endpoint audit segments may collide across hosts in central."
            );
            "unknown-device".into()
        });

    let cfg = AuditPipelineConfig {
        flusher: FlusherConfig {
            segment_dir: std::path::PathBuf::from("/var/lib/agentum/audit/segments"),
            ..FlusherConfig::default()
        },
        shipper: ShipperConfig {
            central_url: format!("{}/api/v1/logs", central.trim_end_matches('/')),
            ..ShipperConfig::default()
        },
        key_path: std::path::PathBuf::from("/var/lib/agentum/keys/device.ed25519"),
        ..AuditPipelineConfig::default()
    };

    let pipeline = match AuditPipeline::start(cfg) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "audit pipeline failed to start; gateway continues without endpoint audit");
            return;
        }
    };
    let _ = pipeline.install_global();
    let _ = pipeline.install_device_context(DeviceContext {
        tenant_id: tenant_id.clone(),
        device_id: device_id.clone(),
    });
    let _ = AUDIT_PIPELINE.set(pipeline);
    tracing::info!(
        tenant_id, device_id, central_url = %central,
        "gateway audit pipeline started — Gate-3 events will ship to central"
    );
}

fn main() -> anyhow::Result<()> {
    // Build the Tokio multi-thread runtime manually so we can pin each worker
    // thread to a dedicated physical CPU core on startup.
    //
    // Pinning eliminates cross-core L2/L3 cache invalidation for hot shared
    // data (Cedar DashMap, moka JWT claim cache) — measurable at ≥8K RPS.
    //
    // If `core_affinity` returns no cores (container sandbox, old kernel),
    // `on_thread_start` is a no-op and the gateway behaves identically to
    // the default Tokio scheduler.
    let core_ids = core_affinity::get_core_ids().unwrap_or_default();
    let core_count = core_ids.len();
    let core_ids = Arc::new(core_ids);
    let thread_counter = Arc::new(AtomicUsize::new(0));

    // Set worker_threads explicitly — important in containers where the default
    // heuristic may return 1.  Halve the default 2 MiB stack: proxy tasks are
    // shallow async chains that don't need deep stacks (~1 MiB RSS saved per worker).
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_stack_size(1024 * 1024) // 1 MiB — half of tokio's 2 MiB default
        .enable_all()
        .on_thread_start({
            let core_ids = Arc::clone(&core_ids);
            let counter = Arc::clone(&thread_counter);
            move || {
                if core_count == 0 {
                    return;
                }
                let idx = counter.fetch_add(1, Ordering::Relaxed) % core_count;
                let pinned = core_affinity::set_for_current(core_ids[idx]);
                if pinned {
                    tracing::debug!(core = idx, "worker thread pinned to CPU core");
                }
            }
        })
        .build()?;

    runtime.block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    // ── Self-protection: harden before loading any secrets ────────────────
    harden_process();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("agentum=info".parse()?)
                .add_directive("agentum_gateway=info".parse()?),
        )
        .init();

    // Start the endpoint audit pipeline so Gate-3 / decision events reach
    // central. Silent no-op when AGENTUM_CENTRAL_URL is unset, keeping
    // the cloud-gateway deployment unchanged. Pipeline handle is leaked
    // into a OnceLock (drop would deadlock the flusher).
    init_audit_pipeline_if_configured();

    let cfg = AgentumConfig::load_and_validate()?;

    agentum_core::install_db_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(pool_env_u32("AGENTUM_DB_MAX_CONNECTIONS", 20))
        .min_connections(pool_env_u32("AGENTUM_DB_MIN_CONNECTIONS", 2))
        .acquire_timeout(std::time::Duration::from_secs(pool_env_u64(
            "AGENTUM_DB_ACQUIRE_TIMEOUT_SECS",
            3,
        )))
        .idle_timeout(std::time::Duration::from_secs(600))
        .max_lifetime(std::time::Duration::from_secs(1800))
        // Disabled: test_before_acquire adds a SELECT 1 round trip (~50-100µs) on every
        // pool.acquire(). idle_timeout + max_lifetime already recycle connections before
        // the server closes them, so a ping is redundant and adds measurable latency.
        .test_before_acquire(false)
        .connect(&cfg.database_url)
        .await?;

    // Identity and auth — resolve via configured KMS provider so
    // the root key can come from AWS KMS / env-hex with no code changes.
    let encryptor = resolve_root_encryptor(&cfg).await?;
    let encryptor_arc = Arc::new(encryptor.clone());
    let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
    // Pre-warm: load all active agents into the in-process moka cache so the
    // first JWT verification on each agent hits ~200ns instead of ~1–2ms.
    match registry.warm_all_active().await {
        Ok(n) => tracing::info!(count = n, "agent cache pre-warmed at startup"),
        Err(e) => tracing::warn!(error = %e, "agent cache pre-warm failed (non-fatal)"),
    }
    let blocklist = Arc::new(RevocationBlocklist::load_from_db(pool.clone()).await?);
    Arc::clone(&blocklist).spawn_pruning_task();
    let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist.clone()));

    // Cross-replica revocation propagation — two-layer strategy:
    //   1. PG LISTEN/NOTIFY delivers sub-millisecond fanout in the common case.
    //   2. The 100ms DB poller is the correctness backstop (catches anything
    //      NOTIFY dropped due to connection churn, and handles SQLite which
    //      has no NOTIFY support).
    let verifier_for_poller = Arc::clone(&verifier);
    let _revocation_poller = Arc::clone(&blocklist).spawn_revocation_poller(
        std::time::Duration::from_millis(100),
        Arc::new(move |jti: &str| {
            verifier_for_poller.invalidate_cached_jti(jti);
        }),
    );
    let verifier_for_listener = Arc::clone(&verifier);
    let db_url_for_listener = cfg.database_url.clone();
    match Arc::clone(&blocklist)
        .spawn_notify_listener(
            &db_url_for_listener,
            Arc::new(move |jti: &str| {
                verifier_for_listener.invalidate_cached_jti(jti);
            }),
        )
        .await
    {
        Ok(_handle) => {
            tracing::info!("revocation LISTEN/NOTIFY listener spawned");
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "revocation LISTEN/NOTIFY listener failed to start — relying on 100ms poller"
            );
        }
    }

    // Redis pubsub fallback — only enabled when `redis_url` is configured.
    // This is the non-PG-LISTEN deployment path (SQLite, PG via a pooler that
    // strips NOTIFY, or a belt-and-braces second channel).
    if let Some(ref redis_url) = cfg.redis_url {
        let verifier_for_redis = Arc::clone(&verifier);
        match blocklist
            .enable_redis_fanout(
                redis_url,
                Arc::new(move |jti: &str| {
                    verifier_for_redis.invalidate_cached_jti(jti);
                }),
            )
            .await
        {
            Ok(_handle) => {
                tracing::info!("revocation Redis pubsub fanout spawned");
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "revocation Redis pubsub fanout failed to start — relying on PG NOTIFY + poller"
                );
            }
        }
    }

    // Authz — the engine reads policies from Postgres
    // via `PgPolicyStore`. The store wraps the shared `AnyPool`, so no new
    // pool / connection is opened.
    //
    // `usage_events` emission is API-plane-only at v1. The
    // gateway's `PolicyEngine::evaluate` calls run inside the MITM
    // request path with no API-layer Postgres pool ambient, so we wire a disabled
    // emitter so the engine has the field populated (silent no-op)
    // without adding a second Postgres pool to the gateway just for
    // billing. When endpoint-plane billing lands, this becomes the
    // hook for a real emitter.
    let policy_store = PgPolicyStore::new(pool.clone());
    // R23 §6.4: stored rows are schema-checked when a tenant reloads, with
    // each agent's overlay (identity dimensions, tool descriptors) and the
    // tenant's validation mode. The rows `PolicyEngine::new` read came before
    // the provider was installed, so reload once: a tenant in `enforce` mode
    // must not serve an unvalidated set until its first NOTIFY.
    let policy = Arc::new(
        PolicyEngine::new(policy_store)
            .await?
            .with_usage_emitter(Arc::new(agentum_core::UsageEmitter::disabled()))
            .with_schema_overlay_provider(PgSchemaOverlayProvider::new(pool.clone())),
    );
    // A failed reload (the system tenant or the tenant list could not be
    // read) reloads no tenant at all, so the gateway would serve the
    // unvalidated sets. Retry with backoff, then refuse to start (fail
    // closed). A single tenant that fails its own reload is reported by the
    // engine and keeps its previous set; that is not an error here.
    let mut attempt: u32 = 0;
    loop {
        match policy.reload().await {
            Ok(_) => break,
            Err(e) if attempt < STARTUP_RELOAD_RETRIES => {
                attempt += 1;
                let wait = std::time::Duration::from_secs(1u64 << (attempt - 1).min(5));
                tracing::warn!(
                    error = %e,
                    attempt,
                    retry_in_secs = wait.as_secs(),
                    "schema-checked policy reload failed at startup; retrying"
                );
                tokio::time::sleep(wait).await;
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "schema-checked policy reload failed at startup; refusing to serve \
                     unvalidated policy sets"
                );
                return Err(anyhow::anyhow!(
                    "startup policy reload failed after {attempt} retries: {e}"
                ));
            }
        }
    }
    let capability = Arc::new(CapabilityTokenIssuer::from_hex(&cfg.capability_secret_hex)?);
    let classifier = Arc::new(DataClassifier::new());

    // Audit — wire the masking pipeline with a
    // DB-backed per-tenant key provider so gateway-emitted events get the
    // same tag/mask/store treatment as the API process.
    let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
    let tenant_audit_keys = Arc::new(agentum_audit::DbTenantKeyProvider::new(
        pool.clone(),
        encryptor_arc.clone(),
    ));
    let bootstrap_salt = {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(cfg.encryption_key_hex.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(b"agentum-audit-bootstrap-salt-v1");
        let digest = mac.finalize().into_bytes();
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&digest);
        salt
    };
    let audit_pipeline = Arc::new(agentum_audit::AuditPipeline::new(
        bootstrap_salt,
        Arc::new(agentum_audit::DefaultPolicyProvider::new()),
        tenant_audit_keys,
    ));
    let recorder = Arc::new(FlightRecorder::with_pipeline(audit_store, audit_pipeline));

    // Gateway components
    let local_ca = Arc::new(LocalCa::load_or_generate(&cfg.certs_dir)?);
    let tls_connector = Arc::new(build_upstream_tls_connector()?);
    // H2-capable connector: ALPN ["h2", "http/1.1"] — separate instance so
    // session tickets for H2 and H1.1 upstreams don't cross-contaminate.
    let h2_connector = Arc::new(build_h2_connector()?);
    // 32 idle connections per upstream host — handles parallel agent bursts to the
    // same LLM API without waiting for a cold TLS handshake (was 5).
    let upstream_pool = Arc::new(UpstreamPool::new(32));
    let http2_pool = Arc::new(Http2Pool::new());
    let protocol_cache = Arc::new(dashmap::DashMap::with_hasher(ahash::RandomState::new()));
    // 256 reusable buffer slots — covers 256 concurrent CONNECT tunnels before
    // falling back to per-tunnel heap allocation (was 64).
    let buffer_pool = BufferPool::new(256);
    // Attempt to load eBPF TC hook (no-op on macOS/Windows or if BPF ELF not compiled).
    // Interface defaults to "eth0"; override via AGENTUM__GATEWAY_IFACE env var if needed.
    let gw_iface = std::env::var("AGENTUM__GATEWAY_IFACE").unwrap_or_else(|_| "eth0".into());
    // Clean up orphaned iptables rules from a previous crash (SIGKILL).
    cleanup_orphaned_rules(cfg.agent_uid, cfg.transparent_proxy_port);

    // Auto-detect cgroup path: explicit env > process detection > root cgroup
    let gw_cgroup = std::env::var("AGENTUM__CGROUP_PATH")
        .ok()
        .or_else(|| detect_agent_cgroup(None));
    let ebpf_cache = Arc::new(EbpfCache::load(
        &gw_iface,
        cfg.gateway_port,
        gw_cgroup.as_deref(),
    ));

    // Tier 2 fallback: install iptables REDIRECT rules when eBPF is unavailable
    // and an agent UID is configured.  Scoped to the agent user — other users
    // are unaffected.  Rules are automatically removed on shutdown (Drop impl).
    let _net_enforcer = if !ebpf_cache.is_active() {
        let enforcer = NetEnforcer::setup(cfg.agent_uid, cfg.transparent_proxy_port);
        if enforcer.is_active() {
            tracing::info!("iptables REDIRECT active (Tier 2 fallback — eBPF unavailable)");
        } else if cfg.agent_uid.is_some() {
            tracing::warn!(
                "neither eBPF nor iptables enforcement is active — \
                 agents may bypass the proxy. Check permissions (CAP_NET_ADMIN / CAP_BPF)"
            );
        }
        enforcer
    } else {
        tracing::info!("eBPF enforcement active (Tier 1)");
        NetEnforcer::setup(None, cfg.transparent_proxy_port)
    };
    let detector = Arc::new(ShadowDetector::new(pool.clone()));
    let shadow = Arc::new(ShadowProbe::new(
        registry.clone(),
        detector,
        recorder.clone(),
    ));

    let mode = match cfg.gateway_mode.as_str() {
        "enforce" => GatewayMode::Enforce,
        _ => GatewayMode::Observe,
    };

    // Build vault service — same pattern as agentum-api/src/state.rs.
    // The VaultService resolves `agentum://SECRET/<lease_id>` placeholders in
    // proxied request headers (Authorization, X-Api-Key) to real secret values.
    let lease_tracker = Arc::new(LeaseTracker::new(pool.clone()));
    Arc::clone(&lease_tracker).spawn_eviction_task();
    let vault_provider: Arc<dyn agentum_vault::CredentialProvider> =
        match cfg.vault_backend.as_str() {
            "hashicorp" => {
                let addr = cfg
                    .vault_hashicorp_addr
                    .clone()
                    .unwrap_or_else(|| "http://localhost:8200".into());
                let token = cfg.vault_hashicorp_token.clone().unwrap_or_default();
                let mount = cfg.vault_hashicorp_mount.clone();
                Arc::new(agentum_vault::HashiCorpVaultProvider::new(
                    addr,
                    token,
                    mount,
                    lease_tracker.clone(),
                    cfg.vault_credential_ttl_seconds,
                ))
            }
            "aws" => {
                let region = cfg
                    .vault_aws_region
                    .clone()
                    .unwrap_or_else(|| "us-east-1".into());
                let access_key = cfg.vault_aws_access_key_id.clone().unwrap_or_default();
                let secret_key = cfg.vault_aws_secret_access_key.clone().unwrap_or_default();
                let session_token = cfg.vault_aws_session_token.clone();
                Arc::new(agentum_vault::AwsSecretsManagerProvider::new(
                    region,
                    access_key,
                    secret_key,
                    session_token,
                    lease_tracker.clone(),
                    cfg.vault_credential_ttl_seconds,
                ))
            }
            "azure" => {
                let url = cfg
                    .vault_azure_url
                    .clone()
                    .unwrap_or_else(|| "https://vault.vault.azure.net".into());
                let tenant_id = cfg.vault_azure_tenant_id.clone().unwrap_or_default();
                let client_id = cfg.vault_azure_client_id.clone().unwrap_or_default();
                let client_secret = cfg.vault_azure_client_secret.clone().unwrap_or_default();
                Arc::new(agentum_vault::AzureKeyVaultProvider::new(
                    url,
                    tenant_id,
                    client_id,
                    client_secret,
                    lease_tracker.clone(),
                    cfg.vault_credential_ttl_seconds,
                ))
            }
            _ => {
                // "static" or any other value — fall back to static provider
                Arc::new(StaticFallbackProvider::new(
                    registry.clone(),
                    encryptor_arc.clone(),
                    lease_tracker.clone(),
                    cfg.vault_credential_ttl_seconds,
                ))
            }
        };
    let vault = Arc::new(VaultService::new(vault_provider, lease_tracker));
    tracing::info!(backend = %cfg.vault_backend, "vault service initialized");

    // Load gateway-wide device tool policy from DB, or use default allow-all.
    // Per-device policies are pushed via heartbeat to individual launchers;
    // this is the gateway-level default applied to all proxied traffic.
    let device_tool_policy =
        agentum_gateway::device_policy_loader::load_gateway_tool_policy(&pool).await;

    // Build enforcer once, shared across all request dispatches.
    // Respect AGENTUM__ENFORCER_IDENTITY_MODE so Shield-on-
    // endpoint deployments can run the same binary in "local PDP"
    // mode — synthesising a device identity when agents don't carry
    // credentials. Cloud-gateway deployments keep the default
    // RequireAuth behaviour (set nothing → RequireAuth → 401 on
    // missing creds like before). Operators opt in explicitly by
    // setting AGENTUM__ENFORCER_IDENTITY_MODE=local_device.
    let identity_mode = match std::env::var("AGENTUM__ENFORCER_IDENTITY_MODE")
        .unwrap_or_default()
        .as_str()
    {
        "local_device" => {
            let device_id = agentum_core::env_non_empty("AGENTUM__DEVICE_ID")
                .or_else(|| {
                    std::fs::read_to_string("/etc/machine-id")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| {
                    tracing::warn!(
                        "AGENTUM__DEVICE_ID unset/empty and /etc/machine-id unreadable — \
                         using 'unknown-device' for local_device identity"
                    );
                    "unknown-device".into()
                });
            let tenant_id = std::env::var("AGENTUM__DEVICE_TENANT_ID")
                .unwrap_or_else(|_| agentum_core::SYSTEM_TENANT_ID_STR.to_string());
            let trust_level =
                std::env::var("AGENTUM__DEVICE_TRUST_LEVEL").unwrap_or_else(|_| "medium".into());
            tracing::info!(
                %device_id,
                %tenant_id,
                %trust_level,
                "enforcer identity mode: local_device — \
                 unauthenticated LLM traffic will be treated as \
                 device-originated and enforced against local policy"
            );
            agentum_gateway::enforcer::EnforcerIdentityMode::LocalDevice {
                device_id,
                tenant_id,
                trust_level,
            }
        }
        _ => agentum_gateway::enforcer::EnforcerIdentityMode::RequireAuth,
    };
    // HITL-5: build the advisory-escalation client. The cloud gateway is
    // advisory-only by design (no PgPool / HumanApprovalGate on GatewayState),
    // so on a `require_hitl` deny it creates a central approval request via
    // `POST /api/v1/hitl/service/requests` and returns the same 403 with
    // `X-Agentum-Hitl-Request-Id`. Reuses the already-loaded
    // `operator_secret_hex` and the same X-Agentum-Operator HMAC scheme the
    // central API verifies. Disabled (None) when no central URL is configured —
    // the gateway then enforces require_hitl denies without escalation.
    //
    // Central URL precedence: AGENTUM_HITL_CENTRAL_URL > AGENTUM_CENTRAL_URL >
    // AGENTUM__GATEWAY_API_URL. The operator credential is bound to one tenant
    // (the HMAC signs it), so escalation only fires for agents in that tenant —
    // matching the single-tenant deployment the cloud gateway runs in.
    let hitl_client = build_hitl_client(&cfg);
    let enforcer = Arc::new(EnforcerPipeline::new_with_identity_and_hitl(
        verifier.clone(),
        policy.clone(),
        classifier.clone(),
        recorder.clone(),
        encryptor_arc.clone(),
        registry.clone(),
        identity_mode,
        hitl_client,
    ));

    // Build TLS acceptor cache and pre-warm known upstream hosts so the first
    // real CONNECT pays ~200 ns (DashMap hit) instead of 2–8 ms (cert build).
    let tls_acceptor_cache = Arc::new(dashmap::DashMap::with_hasher(ahash::RandomState::new()));
    if !cfg.pre_warm_hosts.is_empty() {
        pre_warm_tls_acceptors(&tls_acceptor_cache, &local_ca, &cfg.pre_warm_hosts);
    }

    // Resolve upstream corporate proxy URL (config > env).
    let upstream_proxy = cfg.upstream_proxy.clone().or_else(|| {
        std::env::var("AGENTUM__UPSTREAM_PROXY")
            .ok()
            .or_else(|| std::env::var("HTTPS_PROXY").ok())
            .or_else(|| std::env::var("https_proxy").ok())
    });
    if let Some(ref p) = upstream_proxy {
        tracing::info!(proxy = p, "upstream corporate proxy configured");
    }

    let state = GatewayState {
        verifier,
        policy,
        capability,
        classifier,
        recorder,
        shadow,
        local_ca,
        tls_connector,
        upstream_pool,
        buffer_pool,
        ebpf_cache,
        mode,
        enforcer,
        tls_acceptor_cache,
        h2_connector,
        protocol_cache,
        http2_pool,
        upstream_proxy,
        device_tool_policy: Some(device_tool_policy),
        vault: Some(vault),
        proxy_listen_port: cfg.gateway_port,
        // Load operator-supplied LLM domains once at startup. Extras are
        // strictly additive: the canonical seed always wins. See
        // crates/agentum-gateway/src/llm_domains.rs for syntax.
        llm_domain_extras: agentum_gateway::llm_domains::LlmDomainExtras::from_env_and_file(),
        // Operator escape hatch: pin specific hosts to the H1.1
        // bytes-passthrough path (skip ALPN H2 promotion). See
        // crates/agentum-gateway/src/force_h1.rs.
        force_h1_hosts: agentum_gateway::force_h1::ForceH1Hosts::from_env(),
        // LLM pricing book loaded from config
        pricing: std::sync::Arc::new(agentum_audit::PricingBook::from_models(
            cfg.pricing_models.clone(),
        )),
        // Debounced interception-health writer. One background
        // task drains the channel; flushes coalesce per agent every 5 s.
        interception_health: agentum_gateway::interception_health::InterceptionHealthWriter::spawn(
            pool.clone(),
        ),
    };

    // Pre-warm: ALPN-aware pool fill — detects H2 vs H1.1 per host at startup
    // so the first real agent request is always warm and protocol-correct.
    if !cfg.pre_warm_hosts.is_empty() {
        Arc::clone(&state.upstream_pool)
            .pre_warm(
                Arc::clone(&state.h2_connector),
                &cfg.pre_warm_hosts,
                Arc::clone(&state.protocol_cache),
                Arc::clone(&state.http2_pool),
            )
            .await;
    }

    let addr: SocketAddr = format!("0.0.0.0:{}", cfg.gateway_port).parse()?;
    tracing::info!("Agentum gateway starting on {addr} (mode={:?})", state.mode);

    let state = std::sync::Arc::new(state);

    // ── Cross-process Cedar policy reload (LISTEN/NOTIFY) ────────────────
    // API replicas emit `pg_notify('agentum_policy_reload', '<payload>')`
    // after every successful in-process reload. We LISTEN on the same channel
    // and apply the matching reload locally. Sub-second fanout in the common
    // case. The agent-mode 30s poll loop below (when AGENTUM__GATEWAY_API_URL
    // is set) is the safety net; in pure cloud-gateway deployments LISTEN is
    // the only cross-process fanout, but the in-process Cedar engine also
    // re-reads on every `/sdk/register`, so eventual convergence is still
    // guaranteed if NOTIFY transiently drops.
    let policy_for_listen = Arc::clone(&state.policy);
    let db_url_for_listen = cfg.database_url.clone();
    tokio::spawn(async move {
        agentum_gateway::policy_sync::run_policy_listen(db_url_for_listen, policy_for_listen).await;
    });

    // ── Policy sync + audit shipping ─────────────────────────────────────
    // If AGENTUM__GATEWAY_API_URL is set, the local agent syncs policies
    // from the central gateway and ships audit events to it.
    // Without it, the agent runs standalone with local policies only.
    let gateway_api_url = std::env::var("AGENTUM__GATEWAY_API_URL").ok();
    let agent_jwt_for_sync = std::env::var("AGENTUM__AGENT_JWT").ok();

    if let (Some(api_url), Some(jwt)) = (gateway_api_url, agent_jwt_for_sync) {
        let sync_config = agentum_gateway::policy_sync::SyncConfig {
            gateway_url: api_url,
            agent_jwt: jwt,
            policy_poll_interval: std::time::Duration::from_secs(30),
            audit_flush_interval: std::time::Duration::from_secs(5),
            agent_id: std::env::var("AGENTUM__AGENT_ID").unwrap_or_default(),
        };

        // Start policy sync (background task)
        let policy_for_sync = Arc::clone(&state.policy);
        let sync_cfg_clone = sync_config.clone();
        tokio::spawn(async move {
            agentum_gateway::policy_sync::run_policy_sync(sync_cfg_clone, policy_for_sync).await;
        });

        // Start audit shipper (background task)
        let _audit_sender = agentum_gateway::policy_sync::start_audit_shipper(sync_config);

        tracing::info!("policy sync + audit shipping enabled (gateway connected)");
    } else {
        tracing::info!("standalone mode (no gateway sync — using local policies)");
    }

    run_proxy(
        addr,
        Arc::try_unwrap(state).unwrap_or_else(|arc| (*arc).clone()),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    Ok(())
}

/// Build the HITL-5 advisory-escalation client from config + env, or `None`
/// when no central URL is configured (escalation disabled). The operator HMAC
/// reuses `operator_secret_hex` (already validated to 32 bytes at config load).
fn build_hitl_client(cfg: &AgentumConfig) -> Option<Arc<agentum_gateway::GatewayHitlClient>> {
    let central_url = agentum_core::env_non_empty("AGENTUM_HITL_CENTRAL_URL")
        .or_else(|| agentum_core::env_non_empty("AGENTUM_CENTRAL_URL"))
        .or_else(|| agentum_core::env_non_empty("AGENTUM__GATEWAY_API_URL"));
    let Some(central_url) = central_url else {
        tracing::info!(
            "HITL advisory escalation disabled — no central URL configured \
             (set AGENTUM_HITL_CENTRAL_URL / AGENTUM_CENTRAL_URL); require_hitl \
             denies will be enforced without creating central approval requests"
        );
        return None;
    };

    let operator_secret_bytes = match hex::decode(&cfg.operator_secret_hex) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "operator_secret_hex is not valid hex — HITL escalation disabled");
            return None;
        }
    };

    let operator_email = std::env::var("AGENTUM_OPERATOR_EMAIL")
        .unwrap_or_else(|_| "gateway@lupid.local".to_string());
    // Central requires OperatorRole::Operator to create an approval request.
    let operator_role =
        std::env::var("AGENTUM_OPERATOR_ROLE").unwrap_or_else(|_| "operator".to_string());
    let operator_tenant = std::env::var("AGENTUM_OPERATOR_TENANT")
        .unwrap_or_else(|_| agentum_core::SYSTEM_TENANT_ID_STR.to_string());

    let config = agentum_gateway::GatewayHitlConfig {
        central_url: central_url.clone(),
        operator_email,
        operator_role,
        operator_tenant: operator_tenant.clone(),
        operator_secret_bytes,
    };
    let client = agentum_gateway::GatewayHitlClient::from_config(config)?;
    tracing::info!(
        central_url = %central_url,
        operator_tenant = %operator_tenant,
        "HITL advisory escalation enabled — require_hitl denies create central approval requests (gateway advisory-only, no resume loop)"
    );
    Some(Arc::new(client))
}

/// Resolve the gateway's root encryption key via the configured KMS provider.
/// Mirrors `agentum_api::state::build_root_encryptor` but lives here to avoid
/// a reverse dep from gateway → api.
async fn resolve_root_encryptor(cfg: &AgentumConfig) -> Result<CredentialEncryptor, AgentumError> {
    let spec = KmsProviderSpec {
        backend: cfg.kms_provider.clone(),
        local_hex_key: Some(cfg.encryption_key_hex.clone()),
        aws_region: cfg.kms_aws_region.clone(),
        aws_access_key_id: cfg.kms_aws_access_key_id.clone(),
        aws_secret_access_key: cfg.kms_aws_secret_access_key.clone(),
        aws_session_token: cfg.kms_aws_session_token.clone(),
        aws_encrypted_data_key_b64: cfg.kms_encrypted_data_key_b64.clone(),
        azure_vault_url: cfg.kms_azure_vault_url.clone(),
        azure_key_name: cfg.kms_azure_key_name.clone(),
        azure_client_id: cfg.kms_azure_client_id.clone(),
        azure_client_secret: cfg.kms_azure_client_secret.clone(),
        azure_aad_tenant_id: cfg.kms_azure_aad_tenant_id.clone(),
        azure_wrapped_key_b64: cfg.kms_azure_wrapped_key_b64.clone(),
        gcp_key_name: cfg.kms_gcp_key_name.clone(),
        gcp_project: cfg.kms_gcp_project.clone(),
        gcp_location: cfg.kms_gcp_location.clone(),
        gcp_key_ring: cfg.kms_gcp_key_ring.clone(),
        gcp_crypto_key: cfg.kms_gcp_crypto_key.clone(),
        gcp_service_account_json: cfg.kms_gcp_service_account_json.clone(),
        gcp_wrapped_key_b64: cfg.kms_gcp_wrapped_key_b64.clone(),
    };
    let provider = build_kms_provider_from_spec(spec)?;
    tracing::info!(
        backend = provider.backend_name(),
        "gateway: resolving root encryption key"
    );
    let bytes = provider.resolve_root_key().await?;
    CredentialEncryptor::from_bytes(&bytes)
}
