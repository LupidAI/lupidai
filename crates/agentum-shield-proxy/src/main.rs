//! Shield endpoint data plane — binary entry point.
//!
//! Listens on loopback (one socket per address family — `127.0.0.1` and
//! `[::1]`, see `listen.rs`) where Shield's eBPF / netfilter layer
//! redirects outbound :443 connections to. For each connection:
//!   1. Resolve original destination from SO_ORIGINAL_DST.
//!   2. Peek TLS ClientHello for SNI.
//!   3. Resolve inspection policy (`InspectionPolicy::resolve`).
//!   4. Passthrough → raw splice.
//!   5. Mitm → TLS accept with local CA, run Gate 1/2/3, forward upstream.
//!   6. OptinMitm → attempt MITM; on TLS handshake rejection, fall back
//!      to passthrough (not yet implemented — falls through to passthrough).
//!
//! Audit events ship through the existing `agentum-audit::endpoint`
//! pipeline. A per-process `AuditPipeline` is wired here at startup —
//! the shield-proxy is a separate process from the shield daemon, so it
//! must own its own `install_global` sink (process-local `OnceLock`) or
//! every `try_emit` from MITM / DLP / endpoint context paths silently
//! no-ops.
//!
//! Pipeline isolation from the daemon:
//! - `segment_dir = /var/lib/agentum/audit/segments/proxy` (vs daemon's
//!   sibling `.../segments`) so the two processes don't race on
//!   `recover_state` / segment seq numbers.
//! - `key_path = /var/lib/agentum/keys/proxy.ed25519` (vs daemon's
//!   `device.ed25519`) so each process signs its own merkle chain.
//! - Same KEK (`/var/lib/agentum/keys/kek.age`) when
//!   `AGENTUM_KEK_PASSPHRASE` is set; same central URL; same
//!   `DeviceContext { tenant_id, device_id }` so events from both
//!   processes index under the same device at central.
//!
//! When `AGENTUM_CENTRAL_URL` is unset, init_audit_pipeline returns None
//! and the proxy runs without endpoint audit (matches daemon behavior).

use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use agentum_audit_endpoint::endpoint::{AuditEvent, EventKind};
use agentum_llm_domains::LlmDomainExtras;
use agentum_local_ca::LocalCa;
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::state::EnforcementBundle;
use agentum_shield_proxy::bundle_fetch::ShieldBundleResponse;
use agentum_shield_proxy::last_good::{self, HeldBundle, LastGoodWriter, RecordAge, RecordScope};
use agentum_shield_proxy::listen::{bind_all, listen_addrs_from_env};
use agentum_shield_proxy::posture::{EndpointPosture, PostureMode};
use agentum_shield_proxy::{
    handle_mitm_connection, peek_tls_sni, relay_plain_http_once, transparent_passthrough,
    ConnTuple, ConnectionOwnerResolver, EndpointMitmContext, InspectionMode, InspectionPolicy,
    ProcNetTcpResolver,
};
use anyhow::Context;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

/// Shared state constructed once at startup and shared across all
/// connections via `Arc`.
struct SharedState {
    policy: InspectionPolicy,
    mitm_ctx: EndpointMitmContext,
    /// h1-only upstream connector. Used by the legacy h1 MITM path.
    upstream_connector: TlsConnector,
    /// h2+h1 upstream connector. Used by the h2 MITM path; allows
    /// upstream to pick h2 so streaming SSE / multiplexed requests
    /// work at native speed.
    // Held on the shared context so the H2 path can reach for it; not
    // currently consumed at this top-level Drop point but the field is part of
    // the published API and load-bearing for h2 connections.
    #[allow(dead_code)]
    upstream_connector_h2: TlsConnector,
    /// R42c — connection→PID resolver. Constructed once at startup
    /// and shared via `Arc` so each `handle_connection` task can
    /// look up the originating PID without re-opening /proc/net/tcp.
    /// `ProcNetTcpResolver` is stateless; the trait object lets a
    /// future eBPF resolver drop in without touching this struct.
    conn_resolver: Arc<dyn ConnectionOwnerResolver>,
}

/// Process-wide audit pipeline. Held in a `OnceLock` so the `Sender`
/// clone inside `AuditSink` stays alive for the proxy's lifetime; dropping
/// it would close the channel and the flusher would shut down.
///
/// Intentionally leaked (never dropped) — on shutdown the kernel reclaims,
/// and any segments still in the ring re-ship after restart since they
/// persist on disk. Mirrors the daemon's pattern in
/// `crates/agentum-shield/src/shield/audit.rs`.
static AUDIT_PIPELINE: OnceLock<agentum_audit_endpoint::endpoint::AuditPipeline> = OnceLock::new();

/// Identity-on-disk schema, mirrored from
/// `agentum-shield::identity::Identity`. Kept inline (rather than
/// crossing the crate boundary) because the inter-process contract is
/// the JSON file on `/var/lib/agentum/.agentum/identity.json`, not the
/// Rust type — both processes can evolve independently as long as the
/// fields stay compatible.
#[derive(Debug, serde::Deserialize)]
struct Identity {
    device_id: String,
    tenant_id: String,
    #[allow(dead_code)]
    enrolled_at: String,
}

const IDENTITY_PATH: &str = "/var/lib/agentum/.agentum/identity.json";

/// PDPC-B3: decode the optional service-principal HMAC secret from
/// `AGENTUM_SERVICE_SECRET_HEX`.
///
/// Returns `None` when the env var is unset/empty (the puller stays on the
/// legacy `X-Api-Key` operator path under central's dual-accept window) or when
/// the value is malformed (not 64 hex chars / 32 bytes) — in which case we WARN
/// and fall back rather than ship an unverifiable header.
/// R06 (issue #5 WS1) — the per-device credential file the shield daemon
/// points us at (`AGENTUM__DEVICE_KEY_FILE`). A path, never the secret: the
/// key itself lives only in the root-owned 0600 file and is re-read on use.
fn device_key_file_from_env() -> Option<std::path::PathBuf> {
    agentum_core::env_non_empty(agentum_core::device_credential::DEVICE_KEY_FILE_ENV)
        .map(std::path::PathBuf::from)
}

fn resolve_service_secret() -> Option<Vec<u8>> {
    let raw = agentum_core::env_non_empty("AGENTUM_SERVICE_SECRET_HEX")?;
    match hex::decode(raw.trim()) {
        Ok(bytes) if bytes.len() == 32 => Some(bytes),
        Ok(bytes) => {
            tracing::warn!(
                got_bytes = bytes.len(),
                "AGENTUM_SERVICE_SECRET_HEX must be 64 hex chars (32 bytes) — \
                 falling back to legacy operator credential"
            );
            None
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "AGENTUM_SERVICE_SECRET_HEX is not valid hex — falling back to \
                 legacy operator credential"
            );
            None
        }
    }
}

/// Load the daemon-written identity, falling back to the
/// `AGENTUM__DEVICE_ID` env var when the file is missing. Returns
/// `None` when neither source yields a non-empty device_id.
fn load_identity() -> Option<Identity> {
    match std::fs::read_to_string(IDENTITY_PATH) {
        Ok(raw) => match serde_json::from_str::<Identity>(&raw) {
            // GR-04: require BOTH a non-empty device_id AND a non-empty
            // tenant_id. A torn / pre-GR-04 identity.json with an empty
            // tenant must not slip a ghost tenant into the pipeline — fall
            // through to env (which itself refuses to fabricate).
            Ok(id) if !id.device_id.is_empty() && !id.tenant_id.is_empty() => return Some(id),
            Ok(id) if id.device_id.is_empty() => tracing::warn!(
                path = IDENTITY_PATH,
                "identity.json has empty device_id — falling back to env"
            ),
            Ok(_) => tracing::warn!(
                path = IDENTITY_PATH,
                "identity.json has empty tenant_id — falling back to env"
            ),
            Err(e) => tracing::warn!(
                path = IDENTITY_PATH,
                error = %e,
                "identity.json parse failed — falling back to env"
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(path = IDENTITY_PATH, "identity.json absent — trying env");
        }
        Err(e) => tracing::warn!(
            path = IDENTITY_PATH,
            error = %e,
            "identity.json read failed — falling back to env"
        ),
    }

    let device_id = agentum_core::env_non_empty("AGENTUM__DEVICE_ID")?;
    // GR-04: no ghost-tenant fallback. Require an explicit tenant from
    // AGENTUM_TENANT_ID (or the legacy AGENTUM__DEVICE_TENANT_ID). Absent →
    // None so init_audit_pipeline refuses to start rather than fabricate
    // `tenant-demo`.
    let tenant_id = match agentum_core::env_non_empty("AGENTUM_TENANT_ID")
        .or_else(|| agentum_core::env_non_empty("AGENTUM__DEVICE_TENANT_ID"))
    {
        Some(t) => t,
        None => {
            tracing::warn!(
                "AGENTUM__DEVICE_ID set but no tenant (set AGENTUM_TENANT_ID or \
                 AGENTUM__DEVICE_TENANT_ID) — refusing to fabricate a tenant"
            );
            return None;
        }
    };
    Some(Identity {
        device_id,
        tenant_id,
        enrolled_at: String::new(),
    })
}

/// Build the per-process audit pipeline. Returns `Some(())` when the
/// pipeline is installed as the process-wide sink; returns `None` when
/// `AGENTUM_CENTRAL_URL` is unset (dev workflows that don't want central
/// traffic) or when the pipeline failed to start (logged warn).
///
/// See module-level docs for why the proxy needs its own pipeline (it's
/// a separate process from the shield daemon).
fn init_audit_pipeline() -> Option<()> {
    use agentum_audit_endpoint::endpoint::{
        AesGcmCipher, AuditPipeline, AuditPipelineConfig, DeviceContext, FlusherConfig,
        SegmentCipher, ShipperConfig,
    };
    use agentum_audit_endpoint::key_sealing;

    let central = std::env::var("AGENTUM_CENTRAL_URL").ok()?;
    // Identity is owned by the daemon. shield-proxy reads the file the
    // daemon writes (`/var/lib/agentum/.agentum/identity.json`). The file
    // format is the inter-process contract — not a shared Rust type — so
    // shield-proxy intentionally has no compile-time coupling to
    // agentum-shield. AGENTUM__DEVICE_ID env (still propagated by the
    // supervisor) is a fallback for the dev workflow where the file is
    // absent. If neither yields a non-empty device_id we refuse to start
    // the pipeline rather than fabricate a wrong identity under
    // /etc/machine-id (which broke heartbeat reflection + prompt
    // visibility).
    let identity = match load_identity() {
        Some(id) => id,
        None => {
            tracing::warn!(
                "shield-proxy: no device identity (identity.json missing AND \
                 AGENTUM__DEVICE_ID unset) — audit pipeline disabled. Run the \
                 daemon first so it can write identity.json."
            );
            return None;
        }
    };
    let tenant_id = identity.tenant_id;
    let device_id = identity.device_id;

    // Mirror the daemon's KEK behavior with the plaintext fallback.
    let cipher: Option<Arc<dyn SegmentCipher>> = match key_sealing::passphrase_from_env() {
        Ok(passphrase) => {
            let keys_dir = std::path::PathBuf::from("/var/lib/agentum/keys");
            match key_sealing::load_or_create(&keys_dir, &passphrase) {
                Ok(kek) => Some(Arc::new(AesGcmCipher::new(kek)) as Arc<dyn SegmentCipher>),
                Err(e) => {
                    tracing::error!(error = %e, "R07A: KEK unseal failed in shield-proxy — refusing to start encrypted audit pipeline");
                    return None;
                }
            }
        }
        Err(_) => {
            tracing::warn!(
                "R10: AGENTUM_KEK_PASSPHRASE is unset in shield-proxy — starting audit pipeline \
                 with plaintext (v1) segments. Set the env var for R07A AES-256-GCM \
                 encryption-at-rest."
            );
            None
        }
    };

    let cfg = AuditPipelineConfig {
        flusher: FlusherConfig {
            // Separate dir from the daemon's so the two processes don't
            // race on segment seq numbers. Central indexes by device_id, so
            // events from both dirs surface under the same device at query.
            segment_dir: std::path::PathBuf::from("/var/lib/agentum/audit/segments/proxy"),
            cipher: cipher.clone(),
            ..FlusherConfig::default()
        },
        shipper: ShipperConfig {
            // POST /api/v1/logs — canonical endpoint-plane audit ingest
            // (crates/agentum-api/src/routes/endpoint_logs.rs, ingest_router).
            // Matches the daemon's AuditPipeline target (shield/audit.rs); both
            // ship zstd+ed25519 signed segments here, NOT to the SDK-plane
            // /api/v1/audit/ingest JSON route (OPEN-20).
            central_url: format!("{}/api/v1/logs", central.trim_end_matches('/')),
            // The /api/v1/logs ingest route is gated by service_auth_middleware;
            // stamp the X-Agentum-Operator service credential so segments are
            // accepted (the ed25519 segment signature is not an auth boundary).
            // R06 (issue #5 WS1): the per-device key file handed down by the
            // daemon (`AGENTUM__DEVICE_KEY_FILE`, a path — never the secret)
            // is the credential; the shared service secret is only a fallback.
            device_key_file: device_key_file_from_env(),
            service_secret: resolve_service_secret(),
            service_tenant: Some(tenant_id.clone()),
            // R07A: ship decrypted — central verifies plaintext merkle leaves.
            cipher,
            ..ShipperConfig::default()
        },
        // Separate signing key from the daemon — each process signs
        // its own merkle chain. Central treats them as independent chains
        // attributed to the same device_id.
        key_path: std::path::PathBuf::from("/var/lib/agentum/keys/proxy.ed25519"),
        ..AuditPipelineConfig::default()
    };

    let pipeline = match AuditPipeline::start(cfg) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "shield-proxy audit pipeline failed to start — proceeding without endpoint audit"
            );
            return None;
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
        "shield-proxy audit pipeline started — endpoint events will ship to central"
    );
    Some(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // Default filter must include the audit-endpoint target.
                // Its `target: "agentum::audit::endpoint"` namespace is not
                // covered by the crate-name filter, so chain pauses + ship
                // attempts are silenced unless this is explicit.
                "agentum_shield_proxy=info,agentum::audit::endpoint=info"
                    .parse()
                    .unwrap()
            }),
        )
        .init();

    // The CA comes first: it is cheap, and the shield daemon blocks on this
    // file before publishing trust. The audit pipeline below may be slow on
    // first boot (at-rest KEK sealing) and must not delay it. LocalCa is
    // loaded from disk if available, otherwise generated fresh.
    let certs_dir = std::env::var("AGENTUM__CERTS_DIR")
        .unwrap_or_else(|_| "/var/lib/agentum/certs".to_string());
    let local_ca = Arc::new(
        LocalCa::load_or_generate(std::path::Path::new(&certs_dir))
            .context("load or generate local CA")?,
    );
    info!("local CA ready; initialising the audit pipeline");

    // Install the process-wide audit pipeline before any connection
    // handler can fire `try_emit`. Under central posture (AGENTUM_CENTRAL_URL
    // set) a `None` means identity/tenant could not be resolved — GR-04 makes
    // that a HARD startup error rather than silently proxying unattributed
    // traffic. Dev mode (no AGENTUM_CENTRAL_URL) keeps working untouched.
    let central_posture = agentum_core::env_non_empty("AGENTUM_CENTRAL_URL").is_some();
    if init_audit_pipeline().is_none() && central_posture {
        anyhow::bail!(
            "no device/tenant identity — run the shield daemon first or set \
             AGENTUM_TENANT_ID (+ AGENTUM__DEVICE_ID). Refusing to proxy \
             unattributed traffic under central posture (GR-04)."
        );
    }

    // N10: loopback-only, one socket per address family. REDIRECT only ever
    // delivers locally-originated traffic (rewritten to the loopback of the
    // arriving interface), so a wildcard `[::]` listener is pure LAN
    // exposure. Comma-separated list; unset → `127.0.0.1:7073,[::1]:7073`.
    let listen_addrs = listen_addrs_from_env()?;

    let policy = InspectionPolicy::from_env();

    // R23 §4.3: shell tools are described by the bundle's tool descriptors.
    // The deprecated AGENTUM_SHELL_TOOLS fallback is read (and its WARN
    // logged) once, here at start rather than on the first tool call.
    let deprecated_env = agentum_shield_proxy::tool_describe::deprecated_env();
    if !deprecated_env.is_empty() {
        info!(deprecated_env = ?deprecated_env, "deprecated environment variables in use");
    }

    // Gate 2: Cedar policy engine. VG-17-S1 — the engine is now ALWAYS built,
    // whether the proxy is bound by `AGENTUM__AGENT_ID` (legacy) or only
    // `AGENTUM__DEVICE_ID` (the supervisor propagates only the device id). The
    // bind key selects the central bundle route; the engine loads that bundle
    // identically on both paths. If no bind key resolves at all (neither env
    // set, no identity.json), the engine still exists in its no-policy default
    // (deny-all per engine.rs) so the S4 fail-OPEN→deny flip never black-holes.
    let agent_id_env = std::env::var("AGENTUM__AGENT_ID")
        .ok()
        .filter(|s| !s.is_empty());
    // Prefer the agent-keyed bind; otherwise fall back to the device id from
    // identity.json / AGENTUM__DEVICE_ID. The resolved principal id is also
    // surfaced into the MITM context as the Cedar principal (the device's
    // synthetic agent, resolved server-side by the VG-17-S2 device route).
    let device_id_bind = load_identity()
        .map(|id| id.device_id)
        .or_else(|| agentum_core::env_non_empty("AGENTUM__DEVICE_ID"));
    let bundle_key = resolve_bundle_key(agent_id_env.as_deref(), device_id_bind.as_deref());
    // The Cedar principal id carried into `EndpointMitmContext`: the agent id
    // when agent-bound, else the device id (its synthetic agent). `None` only
    // when neither bind resolves.
    let principal_id = match &bundle_key {
        Some(BundleKey::Agent(id)) | Some(BundleKey::Device(id)) => Some(id.clone()),
        None => None,
    };

    let engine = Arc::new(LocalEngine::new());
    // Task G: live governance posture of the bound agent. Starts Enforce
    // (fail-closed) and is refreshed from every successfully parsed bundle by
    // `policy_sync_loop`; the Gate-2 closures read it per decision.
    // Fix round 1 (R4): an Observe posture expires to Enforce when no
    // successful bundle poll refreshed it within the TTL.
    let posture_ttl = agentum_shield_proxy::posture::ttl_from_env_value(
        std::env::var(agentum_shield_proxy::posture::POSTURE_TTL_ENV)
            .ok()
            .as_deref(),
    );
    let live_posture = agentum_shield_proxy::posture::EndpointPosture::with_ttl(posture_ttl);
    // Load static policy if provided (operator/test escape only). This is
    // the ONLY surviving `EnforcementBundle::default()` site after GR-06a:
    // the first `policy_sync_loop` tick overwrites it with the real
    // bundle fetched from central. Keep it for offline/static-config
    // workflows where no gateway is reachable.
    if let Ok(policy_text) = std::env::var("AGENTUM__CEDAR_POLICY") {
        if let Err(e) = engine.load(&policy_text, EnforcementBundle::default()) {
            warn!(error = %e, "failed to load AGENTUM__CEDAR_POLICY");
        } else {
            info!("loaded Cedar policy from AGENTUM__CEDAR_POLICY env var");
        }
    }
    // H11: start the background policy sync loop. The config resolution is
    // factored into `resolve_policy_sync_config` (pure, unit-tested):
    //   * gateway base URL: `AGENTUM__GATEWAY_URL`, else `AGENTUM_CENTRAL_URL`
    //     (the shield daemon supervisor always passes the latter);
    //   * credential: the PDPC-B3 service HMAC (`AGENTUM_SERVICE_SECRET_HEX` +
    //     tenant from identity.json / `AGENTUM_TENANT_ID`) — no API key needed —
    //     else the legacy `AGENTUM__API_KEY` operator path.
    // When no config resolves the engine stays in its fail-CLOSED no-policy
    // default (deny-all) and we log exactly why.
    let tenant_for_sync = load_identity()
        .map(|id| id.tenant_id)
        .or_else(|| agentum_core::env_non_empty("AGENTUM_TENANT_ID"))
        .unwrap_or_default();
    // The service HMAC binds the tenant cryptographically; central rejects an
    // empty tenant, so only decode the secret when a tenant is known.
    let service_secret_for_sync = if tenant_for_sync.is_empty() {
        None
    } else {
        resolve_service_secret()
    };
    match resolve_policy_sync_config(
        agentum_core::env_non_empty,
        bundle_key.clone(),
        &tenant_for_sync,
        service_secret_for_sync,
    ) {
        Ok(cfg) => {
            // R05: restore the last-known-good policy + posture NOW —
            // synchronously, before the sync loop spawns and before any
            // accept loop serves — so a restart while central is unreachable
            // enforces what the proxy enforced before it (not deny-all).
            let last_good_path = last_good::resolve_path(agentum_core::env_non_empty);
            let last_good_scope = cfg.last_good_scope();
            let restored = restore_last_good(
                &last_good_path,
                &last_good_scope,
                &engine,
                &live_posture,
                read_signed_cedar_from_bundle_file(),
                chrono::Utc::now(),
            );
            info!(
                gateway = %cfg.gateway_url,
                gateway_source = cfg.gateway_source,
                bind = ?cfg.bundle_key,
                credential = cfg.credential.label(),
                "Cedar policy sync ACTIVE — loop started (30s interval)"
            );
            let engine_for_sync = Arc::clone(&engine);
            let live_posture_for_sync = live_posture.clone();
            let last_good_writer = LastGoodWriter::new(last_good_path, last_good_scope, restored);
            tokio::spawn(async move {
                policy_sync_loop(
                    engine_for_sync,
                    cfg,
                    live_posture_for_sync,
                    last_good_writer,
                    30,
                )
                .await;
            });
        }
        Err(reason) => {
            warn!(
                reason = %reason,
                "Cedar policy sync INACTIVE — Gate 2 engine built but unsynced; tool \
                 calls are denied (fail-closed) until a policy loads"
            );
        }
    }
    let pdp_engine = Some(engine);

    let mitm_ctx = EndpointMitmContext {
        local_ca,
        llm_domain_extras: LlmDomainExtras::default(),
        pdp_engine: pdp_engine.clone(),
        agent_id: principal_id.clone(),
        // R42c — the long-lived shared instance has no PID; each
        // accept clones this ctx and fills in `local_pid` from the
        // `ConnectionOwnerResolver` against the accepted socket's
        // 4-tuple. See `handle_connection` below.
        local_pid: None,
        // Endpoint always enforces (VG-17-S4 relies on the S1 always-built
        // engine + S3 permit-baseline to make fail-closed deny safe).
        // Task G / R01 §4: observe mode does NOT flip this. Observe is expressed
        // through `posture` below (`MitmContext::enforcement_posture`): it
        // softens Gate-2 verdicts and downgrades request-side DLP blocks to
        // audit-only; the MCP request gate and WebSocket fail-closed
        // paths stay keyed on this mode and keep enforcing.
        gateway_mode: agentum_mitm_core::GatewayMode::Enforce,
        posture: live_posture,
    };

    // R02 — corporate egress proxy. A malformed AGENTUM__UPSTREAM_PROXY is a
    // startup error: dialing direct would fail or skirt egress controls.
    match agentum_shield_proxy::upstream::init_from_env().context("upstream proxy configuration")? {
        Some(p) => info!(
            proxy = %p.addr(),
            "upstream proxy configured — upstream connections tunnel via HTTP CONNECT"
        ),
        None => info!("no upstream proxy configured — dialing upstreams directly"),
    }

    let upstream_connector = agentum_shield_proxy::mitm::build_upstream_tls_connector()
        .context("build upstream TLS connector (h1)")?;
    let upstream_connector_h2 = agentum_shield_proxy::mitm::build_upstream_tls_connector_h2()
        .context("build upstream TLS connector (h2)")?;

    // R42c — userspace connection→PID resolver. The Tier-1 eBPF
    // socket_cookie fast path lives behind a follow-up ticket; until it
    // ships, the userspace `/proc/net/tcp` + `/proc/<pid>/fd/*` walk
    // covers every Linux kernel. On non-Linux endpoints the resolver
    // compiles to a no-op that always returns `None`; the MITM body
    // path tolerates `None` by emitting events with empty identity.
    //
    // TODO(R42c-bpf): wire `BpfSocketCookieResolver` here behind a
    // feature flag once the shield daemon pins the
    // `(socket_cookie → pid_tgid)` map under
    // `/sys/fs/bpf/agentum/conn_owner/`. The resolver should fall
    // through to the userspace path on map-open failure so a daemon
    // restart never blacks-out identity resolution.
    let conn_resolver: Arc<dyn ConnectionOwnerResolver> = Arc::new(ProcNetTcpResolver::new());

    let shared = Arc::new(SharedState {
        policy,
        mitm_ctx,
        upstream_connector,
        upstream_connector_h2,
        conn_resolver,
    });

    info!(
        requested = ?listen_addrs,
        default_mode = ?shared.policy.default_mode(),
        "agentum-shield-proxy starting"
    );

    // Partial bind failure (typically `[::1]` on an IPv6-disabled host) is
    // WARN + continue inside `bind_all`; zero listeners is a hard error.
    let listeners = bind_all(&listen_addrs).await?;
    let bound: Vec<SocketAddr> = listeners
        .iter()
        .filter_map(|l| l.local_addr().ok())
        .collect();
    info!(listen = ?bound, "agentum-shield-proxy listening");

    // One accept loop per bound socket, all sharing the same handler +
    // state. The explicit-proxy CONNECT path rides the same sockets.
    let mut accept_tasks = tokio::task::JoinSet::new();
    for listener in listeners {
        let shared = Arc::clone(&shared);
        accept_tasks.spawn(accept_loop(listener, shared));
    }
    // Accept loops never return; if one does (task panic / runtime shutdown)
    // surface it instead of silently serving fewer families than logged.
    while let Some(res) = accept_tasks.join_next().await {
        if let Err(e) = res {
            anyhow::bail!("accept loop terminated unexpectedly: {e}");
        }
    }
    anyhow::bail!("all accept loops exited");
}

/// Accept connections on one bound listener forever, spawning
/// `handle_connection` per accepted socket.
async fn accept_loop(listener: TcpListener, shared: Arc<SharedState>) {
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".to_string());
    loop {
        let (socket, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!(listen = %local, error = %e, "accept failed");
                // Avoid a hot spin on persistent accept errors (EMFILE etc.).
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let conn = handle_connection(socket, peer, shared);
            // R02: per-connection slot for the client's CONNECT credentials.
            let res = agentum_shield_proxy::upstream::CLIENT_PROXY_AUTH
                .scope(std::cell::RefCell::new(None), conn)
                .await;
            if let Err(e) = res {
                warn!(peer = %peer, error = %e, "connection handler failed");
            }
        });
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    shared: Arc<SharedState>,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);

    // Support both transparent (iptables REDIRECT w/ SO_ORIGINAL_DST)
    // AND explicit HTTP CONNECT (clients with HTTPS_PROXY env set).
    // Peek the first bytes to detect CONNECT before touching SO_ORIGINAL_DST.
    // A TLS ClientHello starts with 0x16 (handshake) or 0x80 (SSLv2-compat);
    // HTTP CONNECT starts with ASCII 'C'.
    let mut peek_buf = [0u8; 8];
    let n = stream.peek(&mut peek_buf).await.unwrap_or(0);
    let is_connect = n >= 8 && &peek_buf[..8] == b"CONNECT ";
    // N2: set when the original destination came from the Tier 1 eBPF map.
    let mut via_ebpf = false;
    let (orig_ip, orig_port) = if is_connect {
        match parse_connect_and_reply(&mut stream).await {
            Ok(target) => target,
            Err(e) => {
                warn!(peer = %peer, error = %e, "CONNECT parse failed");
                return Err(e);
            }
        }
    } else {
        // Original destination: resolve via SO_ORIGINAL_DST (iptables
        // REDIRECT path). When eBPF is the redirect source, the original
        // destination is stashed in a BPF map indexed by socket cookie —
        // that resolver stays in Shield's crate and will be wired here
        // later. For now we support iptables-redirect deployments only.
        // With conntrack active, SO_ORIGINAL_DST also "succeeds" for a flow
        // that was never NATed and returns the address it dialled — for an
        // eBPF-redirected connect that is OUR OWN listener. Treat that as
        // "no NAT" (seen live: the proxy dialled itself and looped).
        let own = stream.local_addr().ok();
        let nat_dst = get_original_dst(&stream).filter(|(ip, port)| {
            !matches!(own, Some(l) if *port == l.port()
                && ip.parse::<IpAddr>().map(|i| i == l.ip() || i.is_loopback()).unwrap_or(false))
        });
        match nat_dst {
            Some(dst) => dst,
            None => {
                // N2: Tier 1 — the eBPF connect hook rewrote the destination
                // (no netfilter NAT); recover it from the pinned map via the
                // client socket's cookie.
                let local = stream.local_addr()?;
                let Some((ip, port)) =
                    agentum_shield_proxy::orig_dst_ebpf::original_dst(peer, local)
                else {
                    // No NAT record and no eBPF record. Normal around a
                    // daemon stop/start: connects the hook rewrote are still
                    // arriving while the hooks are already detached (and the
                    // client retries directly once they are). Nothing can be
                    // governed without a destination, so close — never guess
                    // an upstream.
                    if agentum_shield_proxy::orig_dst_ebpf::tier1_maps_present() {
                        debug!(
                            peer = %peer,
                            "no original destination (Tier 1 record already consumed or evicted) — closing"
                        );
                    } else {
                        warn!(
                            peer = %peer,
                            "no SO_ORIGINAL_DST, no Tier 1 maps, and not a CONNECT — closing"
                        );
                    }
                    return Ok(());
                };
                via_ebpf = true;
                (ip.to_string(), port)
            }
        }
    };
    let upstream_addr = format_hostport(&orig_ip, orig_port);

    // Never dial our own listener: that is a redirect loop, not an upstream.
    if let Ok(l) = stream.local_addr() {
        let to_self = orig_port == l.port()
            && orig_ip
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .map(|i| i.is_loopback() || i == l.ip())
                .unwrap_or(false);
        if to_self {
            anyhow::bail!(
                "refusing a connection whose destination is the proxy itself (loop): {peer}"
            );
        }
    }

    // R02: a non-CONNECT connection that was on its way to the corporate
    // proxy is plain-HTTP proxying (`GET http://…`). Relay exactly one
    // validated request with `Connection: close`; anything that could open a
    // tunnel (a mis-spelled / prefixed CONNECT, a pipelined second request)
    // is refused, because that tunnel would bypass inspection.
    if !is_connect {
        if let Some(p) = agentum_shield_proxy::upstream::configured() {
            let first = stream.peek(&mut peek_buf[..1]).await.unwrap_or(0);
            if first == 1 && peek_buf[0] != 0x16 && p.is_endpoint(&orig_ip, orig_port).await {
                match relay_plain_http_once(stream, &upstream_addr, Duration::from_secs(10)).await?
                {
                    Ok(_) => {
                        tracing::debug!(peer = %peer, upstream = %upstream_addr, "plain HTTP request relayed to corporate proxy")
                    }
                    Err(why) => {
                        warn!(peer = %peer, upstream = %upstream_addr, reason = ?why, "refused non-CONNECT request to corporate proxy (would bypass inspection)")
                    }
                }
                return Ok(());
            }
        }
    }

    // EP-ATTRIBUTION Fault-5 / W4-S2: the PID lookup needs the ORIGINAL
    // destination (SO_ORIGINAL_DST for the REDIRECT path, or the CONNECT
    // target for the explicit-proxy path), NOT `stream.local_addr()`
    // (= the REDIRECT listener), so it runs AFTER orig-dst resolution.
    // The originating socket stays open for the life of the connection,
    // so its /proc/net/tcp row persists — no new accept→resolve race.
    // An eBPF-redirected client socket's remote is the proxy listener (the
    // hook rewrote connect()), exactly like an explicit CONNECT.
    let local_pid = resolve_local_pid_for_accept(
        &stream,
        (&orig_ip, orig_port),
        is_connect || via_ebpf,
        &*shared.conn_resolver,
    );

    let sni = peek_tls_sni(&stream)
        .await
        .unwrap_or_else(|| orig_ip.clone());

    let mode = shared.policy.resolve(&sni);

    match mode {
        InspectionMode::Passthrough => {
            emit_passthrough_audit(&sni, &orig_ip, orig_port, "default_passthrough");
            info!(
                peer = %peer,
                sni = %sni,
                upstream = %upstream_addr,
                mode = ?mode,
                "splicing raw TCP"
            );
            let (c2u, u2c) = transparent_passthrough(
                stream,
                &upstream_addr,
                Some(sni.as_str()),
                Duration::from_secs(10),
            )
            .await?;
            info!(
                peer = %peer,
                sni = %sni,
                upstream = %upstream_addr,
                bytes_up = c2u,
                bytes_down = u2c,
                "passthrough finished"
            );
        }
        InspectionMode::Mitm => {
            // W4-S1 — attribution diagnostic (diagnostics only, ZERO enforcement
            // change). Disambiguate the parked EP-ATTRIBUTION Fault-5 "agent_id=nil
            // at runtime": is `local_pid` None (nftables-REDIRECT 4-tuple mismatch
            // in `resolve_local_pid_for_accept`), or does `resolve_proc_identity`
            // return None for a resolved PID (hash-read fail)? Emitted at `warn!`
            // so it is visible in the default EC2 proxy log without a filter bump.
            // Best-effort: `local_addr()`/`peer_addr()` errors surface as "?"; the
            // extra `resolve_proc_identity` call is inode/mtime-cached. Never fails
            // the connection.
            let diag_local_addr = stream
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "?".to_string());
            let diag_peer_addr = stream
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "?".to_string());
            let diag_proc_identity = match local_pid {
                Some(pid) => {
                    match agentum_shield_proxy::proc_identity::resolve_proc_identity(pid) {
                        Some(id) => format!(
                            "resolved(exec_path={}, exec_hash_len={}, parent_launcher={:?})",
                            id.exec_path,
                            id.exec_hash.len(),
                            id.parent_launcher
                        ),
                        None => "proc_identity=None".to_string(),
                    }
                }
                None => "local_pid=None".to_string(),
            };
            warn!(
                target: "agentum::attribution",
                sni = %sni,
                orig_dst = %format!("{orig_ip}:{orig_port}"),
                peer_addr = %diag_peer_addr,
                local_addr = %diag_local_addr,
                local_pid = ?local_pid,
                proc_identity = %diag_proc_identity,
                "W4-S1 attribution diagnostic (MITM connection)"
            );
            info!(
                peer = %peer,
                sni = %sni,
                upstream = %upstream_addr,
                "MITM interception"
            );
            // Wrap mitm_ctx in Arc for the handler (it borrows shared).
            // R42c — thread the resolved local PID through so the body
            // parser can populate the four-field identity tuple on emitted
            // events (`scan_request_tool_call_arguments` etc. read it via
            // `MitmContext::local_pid()`).
            let mitm_ctx_arc = Arc::new(EndpointMitmContext {
                local_ca: Arc::clone(&shared.mitm_ctx.local_ca),
                llm_domain_extras: shared.mitm_ctx.llm_domain_extras.clone(),
                pdp_engine: shared.mitm_ctx.pdp_engine.clone(),
                agent_id: shared.mitm_ctx.agent_id.clone(),
                local_pid,
                gateway_mode: shared.mitm_ctx.gateway_mode,
                // Shares the live cell: bundle refreshes reach this
                // connection's in-flight decisions too.
                posture: shared.mitm_ctx.posture.clone(),
            });
            match handle_mitm_connection(
                stream,
                &sni,
                &upstream_addr,
                &mitm_ctx_arc,
                &shared.upstream_connector,
            )
            .await
            {
                Ok((c2u, u2c)) => {
                    info!(
                        peer = %peer,
                        sni = %sni,
                        upstream = %upstream_addr,
                        bytes_up = c2u,
                        bytes_down = u2c,
                        "MITM finished"
                    );
                }
                Err(e) => {
                    warn!(
                        peer = %peer,
                        sni = %sni,
                        error = %e,
                        "MITM failed — connection dropped"
                    );
                }
            }
        }
        InspectionMode::OptinMitm => {
            // OptinMitm: attempt MITM, fall back to passthrough on
            // TLS handshake rejection. For now, fall through to
            // passthrough.
            emit_passthrough_audit(
                &sni,
                &orig_ip,
                orig_port,
                "optin_mitm_fallthrough_to_passthrough",
            );
            info!(
                peer = %peer,
                sni = %sni,
                upstream = %upstream_addr,
                mode = ?mode,
                "OptinMitm not yet fully implemented — splicing raw TCP"
            );
            let (c2u, u2c) = transparent_passthrough(
                stream,
                &upstream_addr,
                Some(sni.as_str()),
                Duration::from_secs(10),
            )
            .await?;
            info!(
                peer = %peer,
                sni = %sni,
                upstream = %upstream_addr,
                bytes_up = c2u,
                bytes_down = u2c,
                "passthrough finished"
            );
        }
    }
    Ok(())
}

/// Bundle-fetch key for [`policy_sync_loop`].
///
/// VG-17-S1 — the shield-proxy can be supervised with EITHER
/// `AGENTUM__AGENT_ID` (legacy agent-keyed pull) OR only `AGENTUM__DEVICE_ID`
/// (the supervisor propagates only the device id). The two bind to different
/// central routes, so the key selects the URL:
///
/// - [`BundleKey::Agent`] → `GET /api/v1/service/policies/{agent_id}/bundle`
///   (or the legacy `?bundle=true` operator route on the fallback path).
/// - [`BundleKey::Device`] → `GET /api/v1/service/devices/{device_id}/bundle`
///   (VG-17-S2), which resolves `device_id → the device's synthetic agent →
///   the identical EnforcementBundle`.
///
/// Both carry the same service-HMAC credential (PDPC-B3); only the path differs.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BundleKey {
    Agent(String),
    Device(String),
}

impl BundleKey {
    /// Stable label of the configured binding (`agent:<id>` / `device:<id>`)
    /// keying the posture-epoch ordering (Task M fix round 1).
    fn binding_label(&self) -> String {
        match self {
            BundleKey::Agent(id) => format!("agent:{id}"),
            BundleKey::Device(id) => format!("device:{id}"),
        }
    }

    /// Service-pull URL for this bind key (PDPC-B3 service-HMAC path).
    /// Device-bound proxies hit the VG-17-S2 device route; agent-bound
    /// proxies hit the agent route. Only the path differs — both carry
    /// the same service credential.
    fn service_bundle_url(&self, base: &str) -> String {
        let base = base.trim_end_matches('/');
        match self {
            BundleKey::Agent(agent_id) => {
                format!("{}/api/v1/service/policies/{}/bundle", base, agent_id)
            }
            BundleKey::Device(device_id) => {
                format!("{}/api/v1/service/devices/{}/bundle", base, device_id)
            }
        }
    }

    /// Legacy operator fallback URL (`X-Api-Key`, `?bundle=true`). There is
    /// no device-keyed operator route; the fallback only ever applied to the
    /// agent-keyed path, so a device bind reuses its id on the same legacy
    /// route (a device-bound proxy with no service secret cannot pull —
    /// central rejects an empty tenant — so this path is effectively agent-only).
    fn legacy_bundle_url(&self, base: &str) -> String {
        let base = base.trim_end_matches('/');
        let id = match self {
            BundleKey::Agent(agent_id) => agent_id,
            BundleKey::Device(device_id) => device_id,
        };
        format!("{}/api/v1/policies/{}?bundle=true", base, id)
    }
}

/// VG-17-S1 — resolve the bundle-fetch bind key from the two identity
/// sources, preferring the agent id (legacy agent-keyed pull) and falling
/// back to the device id (device-keyed pull via the VG-17-S2 route).
///
/// Empty strings are treated as absent. `None` only when neither a non-empty
/// agent id nor a non-empty device id is available — the engine is still
/// built, but the sync loop does not start.
fn resolve_bundle_key(agent_id: Option<&str>, device_id: Option<&str>) -> Option<BundleKey> {
    match agent_id.filter(|s| !s.is_empty()) {
        Some(agent_id) => Some(BundleKey::Agent(agent_id.to_string())),
        None => device_id
            .filter(|s| !s.is_empty())
            .map(|d| BundleKey::Device(d.to_string())),
    }
}

/// Credential the policy sync loop signs its bundle pull with.
#[derive(Clone, PartialEq, Eq)]
enum SyncCredential {
    /// R06 (issue #5 WS1) — the per-device key (`X-API-Key`) read from the
    /// daemon-owned credential file on every poll, against the service-pull
    /// route. Preferred over the shared secret; `tenant_id` only scopes the
    /// R05 last-known-good record (central takes the tenant from the key).
    DeviceKey {
        path: std::path::PathBuf,
        tenant_id: String,
    },
    /// PDPC-B3 service-principal HMAC (`X-Agentum-Operator`), keyed by the
    /// 32-byte `AGENTUM_SERVICE_SECRET_HEX` and bound to the device tenant.
    Service { secret: Vec<u8>, tenant_id: String },
    /// Legacy operator `X-Api-Key` (`AGENTUM__API_KEY`).
    ApiKey(String),
}

impl SyncCredential {
    fn label(&self) -> &'static str {
        match self {
            SyncCredential::DeviceKey { .. } => "device_key",
            SyncCredential::Service { .. } => "service_hmac",
            SyncCredential::ApiKey(_) => "api_key",
        }
    }
}

// Never print secrets.
impl std::fmt::Debug for SyncCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncCredential::DeviceKey { path, tenant_id } => f
                .debug_struct("DeviceKey")
                .field("path", path)
                .field("tenant_id", tenant_id)
                .finish(),
            SyncCredential::Service { tenant_id, .. } => f
                .debug_struct("Service")
                .field("tenant_id", tenant_id)
                .finish_non_exhaustive(),
            SyncCredential::ApiKey(_) => f.write_str("ApiKey([REDACTED])"),
        }
    }
}

/// Resolved policy-sync configuration (H11).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicySyncConfig {
    gateway_url: String,
    /// Which env var supplied `gateway_url` (for the startup log).
    gateway_source: &'static str,
    bundle_key: BundleKey,
    credential: SyncCredential,
}

impl PolicySyncConfig {
    /// R05: the identity a last-known-good record is saved under and must
    /// match to be restored — the configured binding, the gateway and the
    /// service-HMAC tenant (`""` on the legacy api-key path).
    fn last_good_scope(&self) -> RecordScope {
        RecordScope {
            binding: self.bundle_key.binding_label(),
            gateway_url: self.gateway_url.clone(),
            tenant_id: match &self.credential {
                SyncCredential::DeviceKey { tenant_id, .. }
                | SyncCredential::Service { tenant_id, .. } => tenant_id.clone(),
                SyncCredential::ApiKey(_) => String::new(),
            },
        }
    }
}

/// H11 — decide whether (and how) the policy sync loop runs.
///
/// Under the shield daemon supervisor the proxy historically received only
/// `AGENTUM_CENTRAL_URL`, `AGENTUM__DEVICE_ID` and `AGENTUM_SERVICE_SECRET_HEX`
/// — so the old `AGENTUM__GATEWAY_URL && AGENTUM__API_KEY` gate never opened
/// and the endpoint ran with no policy at all. Now:
///
/// - gateway: `AGENTUM__GATEWAY_URL`, falling back to `AGENTUM_CENTRAL_URL`;
/// - credential: service HMAC when a valid secret AND non-empty tenant are
///   present (no API key required), else `AGENTUM__API_KEY`;
/// - `Err(reason)` when any of bind key / gateway / credential is missing —
///   the caller logs it and the engine stays fail-closed (deny-all).
///
/// `env` is injected so tests don't touch the process environment; it must
/// treat empty values as absent (`agentum_core::env_non_empty`).
fn resolve_policy_sync_config(
    env: impl Fn(&str) -> Option<String>,
    bundle_key: Option<BundleKey>,
    tenant_id: &str,
    service_secret: Option<Vec<u8>>,
) -> Result<PolicySyncConfig, String> {
    let non_empty = |k: &str| env(k).filter(|v| !v.trim().is_empty());
    let bundle_key = bundle_key.ok_or_else(|| {
        "no agent/device bind (AGENTUM__AGENT_ID and AGENTUM__DEVICE_ID unset, no identity.json)"
            .to_string()
    })?;
    let (gateway_url, gateway_source) = match non_empty("AGENTUM__GATEWAY_URL") {
        Some(u) => (u, "AGENTUM__GATEWAY_URL"),
        None => match non_empty("AGENTUM_CENTRAL_URL") {
            Some(u) => (u, "AGENTUM_CENTRAL_URL"),
            None => {
                return Err(
                    "no gateway URL (AGENTUM__GATEWAY_URL and AGENTUM_CENTRAL_URL unset)"
                        .to_string(),
                )
            }
        },
    };
    // R06: a live per-device key (file path from the daemon) wins; the shared
    // service secret and the legacy api key remain fallbacks.
    let device_key_path = non_empty(agentum_core::device_credential::DEVICE_KEY_FILE_ENV)
        .map(std::path::PathBuf::from)
        .filter(|p| agentum_core::device_credential::read_device_api_key(p).is_some());
    let credential = match (device_key_path, service_secret) {
        (Some(path), _) => SyncCredential::DeviceKey {
            path,
            tenant_id: tenant_id.to_string(),
        },
        (None, Some(secret)) if !tenant_id.is_empty() => SyncCredential::Service {
            secret,
            tenant_id: tenant_id.to_string(),
        },
        (None, _) => match non_empty("AGENTUM__API_KEY") {
            Some(k) => SyncCredential::ApiKey(k),
            None => {
                return Err(
                    "no credential (need AGENTUM_SERVICE_SECRET_HEX + device tenant, or \
                     AGENTUM__API_KEY)"
                        .to_string(),
                )
            }
        },
    };
    Ok(PolicySyncConfig {
        gateway_url,
        gateway_source,
        bundle_key,
        credential,
    })
}

/// Poll the gateway for the latest Cedar policy + bundle and hot-swap them
/// into the live engine (R23: the bundle's tool descriptors and MCP servers
/// swap with it).
///
/// Runs forever in a background task. Errors are logged but never fatal —
/// the engine and rules continue serving whatever was last successfully loaded.
/// R05: after every parsed poll the last-known-good record is brought in
/// line with what the proxy now enforces (off the runtime's worker threads).
async fn policy_sync_loop(
    engine: Arc<LocalEngine>,
    cfg: PolicySyncConfig,
    live_posture: EndpointPosture,
    last_good: LastGoodWriter,
    interval_secs: u64,
) {
    // The writer does blocking file I/O (write + fsync + rename): it runs on
    // the blocking pool, one save at a time (the loop awaits each).
    let last_good = Arc::new(std::sync::Mutex::new(last_good));
    let PolicySyncConfig {
        gateway_url: gateway,
        bundle_key,
        credential,
        ..
    } = cfg;
    // Task M fix round 1: the posture-epoch high-water mark is keyed on the
    // CONFIGURED binding (fixed for the process), never on the body's agent_id.
    let bound = bundle_key.binding_label();
    let client = reqwest::Client::new();
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
    loop {
        interval.tick().await;
        // GR-06c: prefer the daemon-verified signed Cedar. The shield daemon's
        // puller atomic-writes the signature-verified bundle bytes to
        // `{AGENTUM_POLICY_DIR}/bundle.current`; we best-effort read + decode
        // its `cedar_bundle_b64` and prefer that text over the unsigned
        // fetched `policy`. This extends the daemon→proxy on-disk trust
        // contract (identity.json precedent) — the proxy can't verify the
        // signature (no pinned key), so it trusts the root-owned file.
        let signed_cedar = read_signed_cedar_from_bundle_file();
        // `?bundle=true` round-trips the full EnforcementBundle (capabilities,
        // declared_tools, MCP inventory, suspend state, per-scope effective
        // sets) so endpoint Cedar can evaluate capability-gated rules (GR-06a).
        // An older central ignores the param and returns the legacy
        // `{ agent_id, policy }` shape → empty bundle, today's behaviour.
        // PDPC-B3: when AGENTUM_SERVICE_SECRET_HEX is set, sign with the
        // service-principal HMAC against central's service-pull route. Sending
        // the `service`-role header on the operator `?bundle=true` route would
        // 401, so the URL and the credential switch together. When unset, stay
        // on the legacy `X-Api-Key` operator path (central dual-accept covers
        // both during the rollout window).
        // VG-17-S1: the URL follows the bind key. A device-bound proxy
        // (only `AGENTUM__DEVICE_ID`) hits the VG-17-S2 device route, which
        // resolves the device's synthetic agent and returns the identical
        // bundle; an agent-bound proxy hits the agent route.
        let req = match &credential {
            SyncCredential::DeviceKey { path, .. } => {
                // Re-read per poll so a rotated key is picked up live. A
                // missing / expired key skips this poll: the engine keeps
                // enforcing what it has (fail-closed, R05 LKG intact).
                let Some(key) = agentum_core::device_credential::read_device_api_key(path) else {
                    tracing::warn!(
                        path = %path.display(),
                        "policy sync: device key unavailable (missing / expired) — skipping poll"
                    );
                    continue;
                };
                let url = bundle_key.service_bundle_url(&gateway);
                client.get(&url).header("X-Api-Key", key)
            }
            SyncCredential::Service { secret, tenant_id } => {
                let header = agentum_core::operator_hmac::build_service_header(secret, tenant_id);
                let url = bundle_key.service_bundle_url(&gateway);
                client.get(&url).header("X-Agentum-Operator", header)
            }
            SyncCredential::ApiKey(api_key) => {
                let url = bundle_key.legacy_bundle_url(&gateway);
                client.get(&url).header("X-Api-Key", api_key)
            }
        };
        match req.send().await {
            // R05: read the raw body — the last-known-good record stores it
            // verbatim, so fields this build does not know round-trip.
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(raw) => match serde_json::from_slice::<ShieldBundleResponse>(&raw) {
                    Ok(body) => {
                        let policy_loaded =
                            apply_polled_bundle(body, &engine, signed_cedar, &live_posture, &bound);
                        // R05: bring the last-known-good record in line with
                        // what the proxy now enforces (on a change, or every
                        // 5 min to refresh `fetched_at`).
                        let writer = Arc::clone(&last_good);
                        let ordering = live_posture.ordering_snapshot();
                        let saved = tokio::task::spawn_blocking(move || {
                            writer
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .after_apply(
                                    policy_loaded,
                                    &raw,
                                    ordering,
                                    std::time::Instant::now(),
                                    chrono::Utc::now(),
                                )
                        })
                        .await;
                        if let Err(e) = saved {
                            warn!(error = %e, "last-known-good save task did not complete");
                        }
                    }
                    Err(e) => warn!(error = %e, "failed to parse policy sync response"),
                },
                Err(e) => warn!(error = %e, "failed to read policy sync response"),
            },
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                // No policy configured yet — normal during onboarding. Keep
                // current state (never reset to an empty bundle).
            }
            Ok(resp) => warn!(status = %resp.status(), "policy fetch returned unexpected status"),
            Err(e) => warn!(error = %e, "policy sync request failed"),
        }
        // Fix round 1 (R4): report (log + audit) an Observe posture that has
        // gone stale even when no tool call happens to read it.
        live_posture.expire_if_stale();
    }
}

/// One parsed poll's apply step. Gate 2 Cedar policy + enrichment bundle,
/// then (fix round 1, R5) the posture — installed ONLY when the policy
/// loaded; a load failure keeps/reverts Enforce. Signed Cedar
/// (bundle.current) wins over the fetched text; the fetched bundle still
/// carries the per-agent enrichment metadata the signed manifest lacks
/// (R23: and the tool descriptors, schema overlay and validation mode). A
/// policy the engine refuses at schema validation (`policy_validation =
/// enforce`) does not load: the engine keeps its last good policy, the
/// posture is forced to Enforce, exactly as for any other load failure.
/// Returns whether the policy loaded (R05: what to persist).
fn apply_polled_bundle(
    body: ShieldBundleResponse,
    engine: &LocalEngine,
    signed_cedar: Option<String>,
    live_posture: &EndpointPosture,
    bound: &str,
) -> bool {
    body.load_into(engine, signed_cedar, live_posture, bound)
        .policy_loaded
}

/// R05: restore the last-known-good bundle (policy, posture) at start — through the same rules as a live poll (signed `bundle.current`
/// Cedar wins; the posture only if the policy loaded; Observe only while its
/// age is under the posture TTL). A record whose latest poll did not load
/// restores what the running proxy then enforced: the policy under a forced
/// Enforce. Runs BEFORE the policy-sync loop
/// spawns and before any accept loop serves. Returns the restored bundle
/// (for the writer to hold); `None` = nothing restored, the proxy stays
/// fail-closed until the first sync.
fn restore_last_good(
    path: &std::path::Path,
    scope: &RecordScope,
    engine: &LocalEngine,
    live_posture: &EndpointPosture,
    signed_cedar: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<HeldBundle> {
    let last_good::Restorable {
        bundle,
        raw_bundle,
        fetched_at: fetched_at_utc,
        ordering,
        latest_poll_unloaded,
    } = match last_good::load(path, scope) {
        Ok(Some(record)) => record,
        Ok(None) => {
            info!(
                path = %path.display(),
                "no last-known-good bundle — fail-closed until the first sync"
            );
            return None;
        }
        Err(reason) => {
            warn!(
                path = %path.display(),
                reason = %reason,
                "last-known-good bundle refused (file left in place) — fail-closed until the \
                 first sync"
            );
            return None;
        }
    };
    let age = last_good::record_age(fetched_at_utc, now);
    let fetched_at = fetched_at_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    // The latest poll before the restart did not load: the running proxy
    // kept this policy under a forced Enforce.
    let forced_enforce = latest_poll_unloaded;
    let age = match age {
        RecordAge::Age(age) => Some(age),
        RecordAge::Future(ahead) => {
            warn!(
                path = %path.display(),
                fetched_at = %fetched_at,
                ahead_secs = ahead.as_secs(),
                "last-known-good fetched_at is more than 5 min in the future (clock skew?) — \
                 posture=observe is not restored"
            );
            None
        }
    };
    let outcome = bundle.restore_into(
        engine,
        signed_cedar,
        live_posture,
        &scope.binding,
        age.filter(|_| !forced_enforce),
        ordering,
    );
    if !outcome.policy_loaded {
        warn!(
            path = %path.display(),
            "last-known-good policy did not load — fail-closed until the first sync"
        );
        return None;
    }
    let age = age.unwrap_or_default();
    let policy_hash = engine.policy_hash().unwrap_or_default();
    match outcome.posture {
        PostureMode::Observe => info!(
            path = %path.display(),
            fetched_at = %fetched_at,
            age_secs = age.as_secs(),
            policy_hash = %policy_hash,
            posture = outcome.posture.as_str(),
            reverts_to_enforce_in_secs = live_posture.ttl().saturating_sub(age).as_secs(),
            "restored the last-known-good policy + posture — in force until the first \
             successful sync"
        ),
        PostureMode::Enforce => info!(
            path = %path.display(),
            fetched_at = %fetched_at,
            age_secs = age.as_secs(),
            policy_hash = %policy_hash,
            posture = outcome.posture.as_str(),
            forced_enforce,
            "restored the last-known-good policy + posture — in force until the first \
             successful sync"
        ),
    }
    Some(HeldBundle {
        bundle: raw_bundle,
        fetched_at: fetched_at_utc,
    })
}

/// GR-06c: minimal mirror of the daemon's `policy_puller::PolicyBundleBody`.
/// Only `cedar_bundle_b64` is consumed here. Mirrored (not shared) because
/// shield-proxy has no compile-time dep on agentum-shield — the on-disk
/// bundle file is the inter-process contract (identity.json precedent).
#[derive(serde::Deserialize)]
struct ProxyBundleBody {
    #[serde(default)]
    cedar_bundle_b64: Option<String>,
}

/// GR-06c: best-effort read of the daemon-verified signed Cedar text from
/// `{AGENTUM_POLICY_DIR:-/var/lib/agentum/policy}/bundle.current`. Returns
/// `None` when the file is absent, opaque (legacy tar.zst), carries no
/// `cedar_bundle_b64`, or fails to decode — the caller then uses the
/// unsigned fetched text.
fn read_signed_cedar_from_bundle_file() -> Option<String> {
    use base64::Engine as _;

    let dir = std::env::var("AGENTUM_POLICY_DIR")
        .unwrap_or_else(|_| "/var/lib/agentum/policy".to_string());
    let path = std::path::Path::new(&dir).join("bundle.current");
    let bytes = std::fs::read(&path).ok()?;
    // Opaque legacy bundles are not JSON — that's the expected non-error path.
    let body: ProxyBundleBody = serde_json::from_slice(&bytes).ok()?;
    let b64 = body.cedar_bundle_b64?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .ok()?;
    String::from_utf8(decoded).ok()
}

fn emit_passthrough_audit(sni: &str, upstream_ip: &str, upstream_port: u16, reason: &str) {
    if let Some(ctx) = agentum_audit_endpoint::endpoint::device_context() {
        let ev = AuditEvent::new(
            ctx.tenant_id.clone(),
            ctx.device_id.clone(),
            EventKind::TlsPassthroughAllowed {
                sni: sni.to_string(),
                upstream_ip: upstream_ip.to_string(),
                upstream_port,
                cgroup_id: None,
                reason: reason.to_string(),
            },
        );
        let _ = agentum_audit_endpoint::endpoint::try_emit(ev);
    }
}

/// Parse an HTTP CONNECT request from an explicit-proxy client and
/// reply 200 OK so the caller can proceed with the TLS handshake.
/// Returns the target (host, port) extracted from the CONNECT line.
///
/// Accepts the minimal RFC 7231 CONNECT request:
///   CONNECT host:port HTTP/1.1\r\n
///   <optional headers>\r\n
///   \r\n
///
/// We consume up to ~4 KiB (enough for any real-world CONNECT) and
/// give up beyond that to avoid slowloris starvation.
async fn parse_connect_and_reply(stream: &mut TcpStream) -> anyhow::Result<(String, u16)> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .context("read CONNECT request")?;
        if n == 0 {
            anyhow::bail!("client closed before CONNECT terminator");
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 4096 {
            anyhow::bail!("CONNECT header exceeds 4 KiB");
        }
    }
    if header_end < buf.len() {
        // RFC 7231 allows body after CONNECT, but real clients don't send
        // one before the 200 OK. If extra bytes arrived, they're part of
        // the subsequent TLS handshake — we MUST keep them. However, our
        // current flow relies on re-reading from `stream` after reply, and
        // peeking further doesn't round-trip reliably once we read() past
        // the header. Reject with a clear error; curl / Python requests /
        // Node all wait for 200 before sending more.
        anyhow::bail!(
            "client sent {} bytes after CONNECT header — unsupported pipelining",
            buf.len() - header_end
        );
    }
    let first_line =
        std::str::from_utf8(&buf[..buf.iter().position(|&b| b == b'\r').unwrap_or(buf.len())])
            .context("CONNECT line not UTF-8")?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "CONNECT" {
        anyhow::bail!("not a CONNECT (got {method})");
    }
    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("CONNECT target missing :port: {target}"))?;
    let port: u16 = port_str.parse().context("CONNECT port not a u16")?;
    // R02: a client talking to the corporate proxy (redirected to us) may
    // carry per-user proxy credentials; relay them on our own CONNECT.
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let proxy_auth = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty());
    agentum_shield_proxy::upstream::set_client_proxy_auth(proxy_auth);
    stream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
        .await
        .context("write CONNECT 200 OK")?;
    Ok((host.to_string(), port))
}

/// R42c — resolve the originating local PID for an accepted MITM
/// socket. Wraps the `ConnectionOwnerResolver` trait with the
/// accept-time 4-tuple capture.
///
/// The owning process's row in `/proc/net/tcp` records its socket as:
///   - `local_addr` = the ephemeral side (== this proxy's peer_addr)
///   - `remote_addr` = the destination the originating process dialed
///
/// `orig_dst` is that destination:
///   - REDIRECT path (`is_connect == false`): the `SO_ORIGINAL_DST`
///     recovered by `get_original_dst`. Under an iptables REDIRECT the
///     packet's destination is rewritten to the proxy's listener before
///     accept, so `stream.local_addr()` is the listener (e.g.
///     127.0.0.1:7073) and NEVER matches the owner's row — the owner's
///     row keeps the ORIGINAL dest as `rem_address` because the REDIRECT
///     is transparent to the originating socket (EP-ATTRIBUTION Fault-5
///     / W4-S2).
///   - CONNECT path (`is_connect == true`): the explicit-proxy client
///     genuinely dialed the proxy listener, so its `rem_address` IS the
///     listener — `stream.local_addr()` is the correct remote there and
///     `orig_dst` (the CONNECT target) is NOT. We branch to keep that
///     path correct.
///
/// Returns `None` on any failure — the body filter tolerates `None` by
/// emitting events with empty identity.
fn resolve_local_pid_for_accept(
    stream: &TcpStream,
    orig_dst: (&str, u16),
    is_connect: bool,
    resolver: &dyn ConnectionOwnerResolver,
) -> Option<u32> {
    let proxy_peer = stream.peer_addr().ok()?;
    // The owning process's remote depends on how the flow reached us:
    //   REDIRECT → the ORIGINAL destination it dialed (SO_ORIGINAL_DST).
    //   CONNECT  → the proxy listener it explicitly dialed
    //              (stream.local_addr()).
    let (remote_ip, remote_port) = if is_connect {
        let proxy_local = stream.local_addr().ok()?;
        (proxy_local.ip(), proxy_local.port())
    } else {
        let (orig_ip_s, orig_port) = orig_dst;
        let orig_ip: IpAddr = orig_ip_s.parse().ok()?;
        (orig_ip, orig_port)
    };
    let conn = ConnTuple {
        // The originating process's ephemeral src == the proxy's peer.
        local_ip: proxy_peer.ip(),
        local_port: proxy_peer.port(),
        remote_ip,
        remote_port,
        ip_proto: 6, // IPPROTO_TCP
    };
    resolver.resolve(&conn)
}

/// SO_ORIGINAL_DST resolver for iptables REDIRECT. IPv4 first; IPv6
/// via SOL_IPV6 / IP6T_SO_ORIGINAL_DST.
fn get_original_dst(stream: &TcpStream) -> Option<(String, u16)> {
    let fd = stream.as_raw_fd();
    // IPv4: SOL_IP(0) / SO_ORIGINAL_DST(80)
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        let mut len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as u32;
        let rc = libc::getsockopt(
            fd,
            0, // SOL_IP = 0
            80,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if rc == 0 {
            let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            return Some((ip.to_string(), u16::from_be(addr.sin_port)));
        }
    }
    // IPv6: SOL_IPV6(41) / IP6T_SO_ORIGINAL_DST(80)
    unsafe {
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in6>() as u32;
        let rc = libc::getsockopt(
            fd,
            41, // SOL_IPV6 = 41
            80,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if rc == 0 {
            let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
            return Some((ip.to_string(), u16::from_be(addr.sin6_port)));
        }
    }
    None
}

fn format_hostport(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default EnvFilter string used when `RUST_LOG` is unset must
    /// parse successfully. EnvFilter's "would-enable" API is not stable enough
    /// to assert against directly; the load-bearing check is the integration
    /// smoke test. This test just guards against typos in the literal so the
    /// daemon doesn't panic on startup.
    #[test]
    fn default_env_filter_includes_audit_endpoint_target() {
        use tracing_subscriber::EnvFilter;
        let f: Result<EnvFilter, _> =
            "agentum_shield_proxy=info,agentum::audit::endpoint=info".parse();
        assert!(f.is_ok(), "default RUST_LOG filter must parse: {f:?}");
    }

    /// VG-17-S1 (a) — with only a device id (no agent id), the bind key
    /// resolves to `Device` and an engine is built, so the constructed
    /// `EndpointMitmContext.pdp_engine` is `Some` (not `None`). This is the
    /// core VG-17 invariant: an engine EXISTS on the device-only bind so the
    /// S4 fail-OPEN→deny flip never black-holes.
    #[test]
    fn engine_built_when_only_device_id_set() {
        let key = resolve_bundle_key(None, Some("dev-1234"));
        assert_eq!(key, Some(BundleKey::Device("dev-1234".to_string())));

        // Mirror the main() construction: an engine is built for any resolved
        // bind key, and the principal id is the device id (its synthetic agent).
        let principal_id = match &key {
            Some(BundleKey::Agent(id)) | Some(BundleKey::Device(id)) => Some(id.clone()),
            None => None,
        };
        let ca = Arc::new(LocalCa::generate().expect("generate test CA"));
        let ctx = EndpointMitmContext {
            local_ca: ca,
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: Some(Arc::new(LocalEngine::new())),
            agent_id: principal_id.clone(),
            local_pid: None,
            gateway_mode: agentum_mitm_core::GatewayMode::Enforce,
            posture: agentum_shield_proxy::posture::EndpointPosture::enforce(),
        };
        assert!(
            ctx.pdp_engine.is_some(),
            "device-only bind must still build the LocalEngine"
        );
        assert_eq!(ctx.agent_id.as_deref(), Some("dev-1234"));
    }

    /// VG-17-S1 (b) — when device-bound, the sync loop targets the VG-17-S2
    /// device-bundle route (service + legacy fallback both device-keyed).
    #[test]
    fn sync_targets_device_bundle_url_when_device_bound() {
        let key = BundleKey::Device("dev-1234".to_string());
        assert_eq!(
            key.service_bundle_url("https://central.example/"),
            "https://central.example/api/v1/service/devices/dev-1234/bundle"
        );
        assert_eq!(
            key.legacy_bundle_url("https://central.example"),
            "https://central.example/api/v1/policies/dev-1234?bundle=true"
        );
    }

    /// VG-17-S1 (c) — the legacy agent-keyed path is unchanged: an agent id
    /// wins over any device id, and the URLs are the pre-existing agent routes.
    #[test]
    fn agent_id_path_unchanged() {
        // Agent id present → Agent bind even when a device id is also present.
        let key = resolve_bundle_key(Some("agent-abc"), Some("dev-1234"));
        assert_eq!(key, Some(BundleKey::Agent("agent-abc".to_string())));

        let key = BundleKey::Agent("agent-abc".to_string());
        assert_eq!(
            key.service_bundle_url("https://central.example"),
            "https://central.example/api/v1/service/policies/agent-abc/bundle"
        );
        assert_eq!(
            key.legacy_bundle_url("https://central.example"),
            "https://central.example/api/v1/policies/agent-abc?bundle=true"
        );

        // No bind at all → None (engine still built by main(), loop not started).
        assert_eq!(resolve_bundle_key(None, None), None);
        assert_eq!(resolve_bundle_key(Some(""), Some("")), None);
    }

    // ── H11: policy-sync env resolution ──────────────────────────────────

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    fn dev() -> Option<BundleKey> {
        Some(BundleKey::Device("dev-1".into()))
    }

    /// Exactly what the shield daemon supervisor passes: CENTRAL_URL +
    /// DEVICE_ID + SERVICE_SECRET, no GATEWAY_URL, no API key. Must sync.
    #[test]
    fn supervisor_env_starts_sync_on_service_path() {
        let env = env_of(&[("AGENTUM_CENTRAL_URL", "https://central.example")]);
        let cfg = resolve_policy_sync_config(env, dev(), "tenant-1", Some(vec![7u8; 32]))
            .expect("supervisor env must activate policy sync");
        assert_eq!(cfg.gateway_url, "https://central.example");
        assert_eq!(cfg.gateway_source, "AGENTUM_CENTRAL_URL");
        assert_eq!(
            cfg.credential,
            SyncCredential::Service {
                secret: vec![7u8; 32],
                tenant_id: "tenant-1".into()
            }
        );
        assert_eq!(cfg.bundle_key, BundleKey::Device("dev-1".into()));
    }

    #[test]
    fn gateway_url_wins_over_central_url() {
        let env = env_of(&[
            ("AGENTUM__GATEWAY_URL", "https://gw.example"),
            ("AGENTUM_CENTRAL_URL", "https://central.example"),
            ("AGENTUM__API_KEY", "k"),
        ]);
        let cfg = resolve_policy_sync_config(env, dev(), "", None).expect("active");
        assert_eq!(cfg.gateway_url, "https://gw.example");
        assert_eq!(cfg.credential, SyncCredential::ApiKey("k".into()));
    }

    #[test]
    fn empty_gateway_url_falls_back_to_central() {
        let env = env_of(&[
            ("AGENTUM__GATEWAY_URL", ""),
            ("AGENTUM_CENTRAL_URL", "https://central.example"),
            ("AGENTUM__API_KEY", "k"),
        ]);
        let cfg = resolve_policy_sync_config(env, dev(), "", None).expect("active");
        assert_eq!(cfg.gateway_url, "https://central.example");
    }

    /// Service secret without a tenant can't sign (central rejects an empty
    /// tenant) → falls back to the API key when present, else inactive.
    #[test]
    fn service_secret_without_tenant_needs_api_key() {
        let env = env_of(&[("AGENTUM_CENTRAL_URL", "https://c")]);
        let err = resolve_policy_sync_config(env, dev(), "", Some(vec![1u8; 32]))
            .expect_err("no usable credential");
        assert!(err.contains("no credential"), "{err}");
    }

    #[test]
    fn inactive_reasons_are_explicit() {
        let err = resolve_policy_sync_config(env_of(&[]), None, "t", Some(vec![1; 32]))
            .expect_err("no bind");
        assert!(err.contains("no agent/device bind"), "{err}");
        let err = resolve_policy_sync_config(env_of(&[]), dev(), "t", Some(vec![1; 32]))
            .expect_err("no url");
        assert!(err.contains("no gateway URL"), "{err}");
    }

    // ── R05: last-known-good restore at start ────────────────────────────

    const PERMIT: &str = "permit(principal, action, resource);";

    fn lkg_scope() -> RecordScope {
        RecordScope {
            binding: "device:dev-1".into(),
            gateway_url: "https://central.example".into(),
            tenant_id: "tenant-1".into(),
        }
    }

    fn lkg_body(policy: &str, posture: &str) -> serde_json::Value {
        serde_json::json!({
            "agent_id": "dev-1", "policy": policy,
            "governance_posture": posture, "posture_epoch_ms": 100
        })
    }

    /// Persist `body` the way the sync loop does, as polled at `fetched_at`.
    fn persist_lkg(
        dir: &std::path::Path,
        body: &serde_json::Value,
        fetched_at: chrono::DateTime<chrono::Utc>,
    ) -> std::path::PathBuf {
        let path = dir.join(last_good::LAST_GOOD_FILE_NAME);
        let mut writer = LastGoodWriter::new(path.clone(), lkg_scope(), None);
        let ordering = agentum_shield_proxy::posture::OrderingSnapshot {
            high_water: Some(100),
            epoch_seen: true,
        };
        let raw = serde_json::to_vec(body).unwrap();
        let saved = writer.after_apply(true, &raw, ordering, std::time::Instant::now(), fetched_at);
        assert_eq!(saved, last_good::SaveOutcome::Saved);
        path
    }

    /// What `main` holds once the restore step ran.
    struct Started {
        restored: bool,
        held: Option<HeldBundle>,
        engine: LocalEngine,
        posture: EndpointPosture,
    }

    fn start(
        path: &std::path::Path,
        scope: &RecordScope,
        signed_cedar: Option<String>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Started {
        let engine = LocalEngine::new();
        let posture = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        let held = restore_last_good(path, scope, &engine, &posture, signed_cedar, now);
        Started {
            restored: held.is_some(),
            held,
            engine,
            posture,
        }
    }

    /// The writer `main` hands the sync loop after the restore step.
    fn writer_for(path: &std::path::Path, s: &Started) -> LastGoodWriter {
        LastGoodWriter::new(path.to_path_buf(), lkg_scope(), s.held.clone())
    }

    /// One poll through the sync loop's steps: parse, apply, persist.
    fn sync_once(
        s: &Started,
        writer: &mut LastGoodWriter,
        body: &serde_json::Value,
        wall: chrono::DateTime<chrono::Utc>,
    ) -> last_good::SaveOutcome {
        let raw = serde_json::to_vec(body).unwrap();
        let parsed: ShieldBundleResponse = serde_json::from_slice(&raw).unwrap();
        let loaded = apply_polled_bundle(parsed, &s.engine, None, &s.posture, "device:dev-1");
        writer.after_apply(
            loaded,
            &raw,
            s.posture.ordering_snapshot(),
            std::time::Instant::now(),
            wall,
        )
    }

    /// A poll body: `policy` (JSON), `posture` at `epoch`.
    fn polled(policy: serde_json::Value, posture: &str, epoch: i64) -> serde_json::Value {
        serde_json::json!({
            "agent_id": "dev-1", "policy": policy,
            "governance_posture": posture, "posture_epoch_ms": epoch
        })
    }

    fn allows_bash(engine: &LocalEngine) -> bool {
        engine
            .authorize("dev-1", "tool:bash", "api.example")
            .decision
            == "allow"
    }

    /// Cold: nothing restored. `ordering`: the posture-epoch ordering the
    /// proxy starts with (seeded from a record whose scope matched even when
    /// its policy did not load).
    fn assert_cold(
        s: &Started,
        why: &str,
        ordering: agentum_shield_proxy::posture::OrderingSnapshot,
    ) {
        assert!(!s.restored, "{why}");
        assert!(s.held.is_none(), "{why}");
        assert!(
            !allows_bash(&s.engine),
            "{why}: deny-all until the first sync"
        );
        assert!(s.engine.policy_hash().is_none(), "{why}");
        assert_eq!(s.posture.mode(), PostureMode::Enforce, "{why}");
        assert_eq!(s.posture.ordering_snapshot(), ordering, "{why}");
    }

    /// R05: a restart while central is unreachable restores the last policy
    /// and Observe — the tool call a cold start denies is allowed, and
    /// Observe reverts `ttl − age` (here 50 min) from now.
    #[test]
    fn restart_restores_the_last_policy_and_observe() {
        let dir = tempfile::tempdir().unwrap();
        let now = chrono::Utc::now();
        let ten_min_ago = now - chrono::TimeDelta::minutes(10);
        let path = persist_lkg(dir.path(), &lkg_body(PERMIT, "observe"), ten_min_ago);
        assert!(!allows_bash(&LocalEngine::new()), "today: deny-all");

        let s = start(&path, &lkg_scope(), None, now);
        assert!(s.restored);
        assert!(allows_bash(&s.engine));
        let t = std::time::Instant::now();
        assert_eq!(s.posture.mode_at(t), PostureMode::Observe);
        assert_eq!(
            s.posture.mode_at(t + Duration::from_secs(49 * 60)),
            PostureMode::Observe
        );
        assert_eq!(
            s.posture.mode_at(t + Duration::from_secs(51 * 60)),
            PostureMode::Enforce
        );
    }

    /// R05: the first live poll replaces the restored state exactly as it
    /// replaces any older state — and the seeded ordering still rejects a
    /// replayed older Observe.
    #[test]
    fn first_live_poll_replaces_the_restored_state() {
        let dir = tempfile::tempdir().unwrap();
        let now = chrono::Utc::now();
        let path = persist_lkg(dir.path(), &lkg_body(PERMIT, "observe"), now);
        let s = start(&path, &lkg_scope(), None, now);
        assert_eq!(s.posture.mode(), PostureMode::Observe);

        let poll = |posture: &str, epoch: i64| -> ShieldBundleResponse {
            serde_json::from_value(serde_json::json!({
                "agent_id": "dev-1", "policy": PERMIT,
                "governance_posture": posture, "posture_epoch_ms": epoch
            }))
            .unwrap()
        };
        let out = poll("observe", 50).load_into(&s.engine, None, &s.posture, "device:dev-1");
        assert!(out.policy_loaded);
        assert_eq!(
            s.posture.mode(),
            PostureMode::Observe,
            "older replay ignored"
        );
        let out = poll("enforce", 200).load_into(&s.engine, None, &s.posture, "device:dev-1");
        assert_eq!(out.posture, PostureMode::Enforce);
        assert_eq!(s.posture.mode(), PostureMode::Enforce);
    }

    /// R05: an Observe older than the TTL, or one whose `fetched_at` is more
    /// than 5 min in the future, restores the policy under Enforce; a smaller
    /// skew counts as age 0.
    #[test]
    fn restart_after_the_ttl_or_with_a_future_fetched_at_enforces() {
        let now = chrono::Utc::now();
        for fetched_at in [
            now - chrono::TimeDelta::hours(2),
            now + chrono::TimeDelta::minutes(10),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = persist_lkg(dir.path(), &lkg_body(PERMIT, "observe"), fetched_at);
            let s = start(&path, &lkg_scope(), None, now);
            assert!(s.restored, "{fetched_at}");
            assert!(allows_bash(&s.engine), "{fetched_at}");
            assert_eq!(s.posture.mode(), PostureMode::Enforce, "{fetched_at}");
        }
        let dir = tempfile::tempdir().unwrap();
        let two_min_ahead = now + chrono::TimeDelta::minutes(2);
        let path = persist_lkg(dir.path(), &lkg_body(PERMIT, "observe"), two_min_ahead);
        let s = start(&path, &lkg_scope(), None, now);
        assert_eq!(s.posture.mode(), PostureMode::Observe);
    }

    /// R05: the kill switch is restored as-is — a suspended agent stays
    /// denied even under a permit-all Observe policy.
    #[test]
    fn restart_keeps_the_kill_switch() {
        let dir = tempfile::tempdir().unwrap();
        let now = chrono::Utc::now();
        let mut body = lkg_body(PERMIT, "observe");
        body["agent_status"] = serde_json::json!("suspended");
        let path = persist_lkg(dir.path(), &body, now);
        let s = start(&path, &lkg_scope(), None, now);
        assert!(s.restored);
        assert!(!allows_bash(&s.engine));
    }

    /// R05: the signed `bundle.current` Cedar wins over the persisted text.
    #[test]
    fn restart_prefers_the_signed_bundle_current_cedar() {
        let dir = tempfile::tempdir().unwrap();
        let now = chrono::Utc::now();
        let path = persist_lkg(dir.path(), &lkg_body(PERMIT, "enforce"), now);
        let signed = Some("forbid(principal, action, resource);".to_string());
        let s = start(&path, &lkg_scope(), signed, now);
        assert!(s.restored);
        assert!(!allows_bash(&s.engine), "the signed forbid-all wins");
    }

    /// R05: no record, a refused record or one whose policy does not load
    /// changes nothing — the proxy starts cold exactly as before, and a
    /// refused file is left in place. A record of this binding whose policy
    /// does not load still seeds the posture-epoch ordering (it can only
    /// reject more Observes).
    #[test]
    fn refused_or_unloadable_record_is_a_cold_start() {
        use agentum_shield_proxy::posture::OrderingSnapshot;
        let unseeded = OrderingSnapshot::default();
        let seeded = OrderingSnapshot {
            high_water: Some(100),
            epoch_seen: true,
        };
        let now = chrono::Utc::now();
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join(last_good::LAST_GOOD_FILE_NAME);
        assert_cold(
            &start(&missing, &lkg_scope(), None, now),
            "no record",
            unseeded,
        );

        let dir = tempfile::tempdir().unwrap();
        let path = persist_lkg(dir.path(), &lkg_body(PERMIT, "observe"), now);
        let other = RecordScope {
            binding: "device:other".into(),
            ..lkg_scope()
        };
        assert_cold(
            &start(&path, &other, None, now),
            "another binding",
            unseeded,
        );
        assert!(path.exists(), "a refused record is left in place");

        let dir = tempfile::tempdir().unwrap();
        let path = persist_lkg(dir.path(), &lkg_body("forbid(((", "observe"), now);
        assert_cold(
            &start(&path, &lkg_scope(), None, now),
            "unloadable policy",
            seeded,
        );

        let dir = tempfile::tempdir().unwrap();
        let path = persist_lkg(dir.path(), &lkg_body(PERMIT, "observe"), now);
        let broken_signed = Some("nope(((".to_string());
        assert_cold(
            &start(&path, &lkg_scope(), broken_signed, now),
            "broken signed bundle.current",
            seeded,
        );
    }

    /// R05 fix round: a 2xx poll whose policy does not load (central serves
    /// no policy, or text this engine rejects) makes the RUNNING proxy keep
    /// its policy under a forced Enforce and a raised ordering. A restart
    /// while central is unreachable must restore exactly that — not the
    /// older Observe and the older high-water mark.
    #[test]
    fn restart_after_an_unloaded_poll_restores_what_the_running_proxy_enforces() {
        for unloadable in [serde_json::Value::Null, serde_json::json!("forbid(((")] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(last_good::LAST_GOOD_FILE_NAME);
            let now = chrono::Utc::now();
            let running = start(&path, &lkg_scope(), None, now);
            let mut writer = writer_for(&path, &running);

            let good = polled(serde_json::json!(PERMIT), "observe", 100);
            assert_eq!(
                sync_once(&running, &mut writer, &good, now),
                last_good::SaveOutcome::Saved
            );
            assert_eq!(running.posture.mode(), PostureMode::Observe);

            // Even a requested Observe: the policy did not load, so Enforce.
            let unloaded = polled(unloadable.clone(), "observe", 200);
            assert_eq!(
                sync_once(&running, &mut writer, &unloaded, now),
                last_good::SaveOutcome::Saved,
                "{unloadable}"
            );
            assert_eq!(running.posture.mode(), PostureMode::Enforce);
            assert!(allows_bash(&running.engine), "the held permit stays");

            let later = now + chrono::TimeDelta::minutes(1);
            let restarted = start(&path, &lkg_scope(), None, later);
            assert!(restarted.restored, "{unloadable}");
            assert_eq!(
                restarted.posture.mode(),
                PostureMode::Enforce,
                "{unloadable}"
            );
            assert_eq!(
                allows_bash(&restarted.engine),
                allows_bash(&running.engine),
                "{unloadable}"
            );
            assert_eq!(
                restarted.engine.policy_hash(),
                running.engine.policy_hash(),
                "{unloadable}"
            );
            assert_eq!(
                restarted.posture.ordering_snapshot(),
                running.posture.ordering_snapshot(),
                "{unloadable}"
            );
            // A replayed Observe between the two epochs: rejected by both.
            for s in [&running, &restarted] {
                assert!(!s
                    .posture
                    .set_ordered(PostureMode::Observe, Some(150), "device:dev-1"));
                assert_eq!(s.posture.mode(), PostureMode::Enforce);
            }

            // The restarted proxy holds the restored bundle: a further
            // unloaded poll is still persisted on top of it.
            let mut writer = writer_for(&path, &restarted);
            let again = polled(unloadable.clone(), "enforce", 300);
            assert_eq!(
                sync_once(&restarted, &mut writer, &again, later),
                last_good::SaveOutcome::Saved
            );
            let third = start(&path, &lkg_scope(), None, later);
            assert!(third.restored);
            assert_eq!(third.posture.mode(), PostureMode::Enforce);
        }
    }

    /// R23 §6.4 + R05: a bundle whose policy fails schema validation under
    /// `policy_validation = enforce` does not load. The running proxy keeps
    /// the last good policy (and, as for any load failure, a forced
    /// Enforce), and a restart restores exactly that — the same policy and
    /// the same posture. (Before WP-E the endpoint wire dropped
    /// `policy_validation`, the engine validated in `warn` mode and loaded
    /// the invalid policy.)
    #[test]
    fn r23_schema_invalid_bundle_keeps_last_good_policy_and_posture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(last_good::LAST_GOOD_FILE_NAME);
        let now = chrono::Utc::now();
        let running = start(&path, &lkg_scope(), None, now);
        let mut writer = writer_for(&path, &running);
        let r23 = |policy: &str, epoch: i64| {
            let mut body = polled(serde_json::json!(policy), "observe", epoch);
            body["policy_model_version"] = serde_json::json!(3);
            body["policy_validation"] = serde_json::json!("enforce");
            body
        };
        const TYPO: &str = r#"permit(principal, action, resource);
forbid(principal, action, resource) when { context.remote.targts == ["x"] };"#;

        assert_eq!(
            sync_once(&running, &mut writer, &r23(PERMIT, 100), now),
            last_good::SaveOutcome::Saved
        );
        assert_eq!(running.posture.mode(), PostureMode::Observe);
        let good_hash = running.engine.policy_hash();
        assert!(good_hash.is_some());

        assert_eq!(
            sync_once(&running, &mut writer, &r23(TYPO, 200), now),
            last_good::SaveOutcome::Saved
        );
        assert_eq!(
            running.engine.policy_hash(),
            good_hash,
            "the schema-invalid policy is refused; the last good one stays"
        );
        assert!(allows_bash(&running.engine));
        assert_eq!(running.posture.mode(), PostureMode::Enforce);
        let report = running
            .engine
            .policy_validation_report()
            .expect("validation reported");
        assert!(report.rejected && report.errors > 0, "{report:?}");

        let restarted = start(
            &path,
            &lkg_scope(),
            None,
            now + chrono::TimeDelta::minutes(1),
        );
        assert!(restarted.restored);
        assert_eq!(restarted.engine.policy_hash(), good_hash);
        assert!(allows_bash(&restarted.engine));
        assert_eq!(restarted.posture.mode(), running.posture.mode());
    }

    /// R05 fix round: a save that fails (disk full, I/O error) after a state
    /// change — here the kill switch — removes the outdated record, so a
    /// restart is never MORE permissive than the running proxy.
    #[test]
    fn restart_after_a_failed_save_is_not_more_permissive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(last_good::LAST_GOOD_FILE_NAME);
        let now = chrono::Utc::now();
        let running = start(&path, &lkg_scope(), None, now);
        let mut writer = writer_for(&path, &running);
        let good = polled(serde_json::json!(PERMIT), "observe", 100);
        assert_eq!(
            sync_once(&running, &mut writer, &good, now),
            last_good::SaveOutcome::Saved
        );

        // The next write fails: a directory squats on the temp-file name.
        let squat = dir.path().join(format!(
            ".{}.tmp.{}",
            last_good::LAST_GOOD_FILE_NAME,
            std::process::id()
        ));
        std::fs::create_dir(&squat).unwrap();
        let mut suspended = good.clone();
        suspended["agent_status"] = serde_json::json!("suspended");
        suspended["posture_epoch_ms"] = serde_json::json!(200);
        let got = sync_once(&running, &mut writer, &suspended, now);
        assert!(
            matches!(
                got,
                last_good::SaveOutcome::Failed {
                    left: last_good::LeftOnDisk::Nothing,
                    ..
                }
            ),
            "{got:?}"
        );
        assert!(!allows_bash(&running.engine), "the kill switch is in force");

        let restarted = start(&path, &lkg_scope(), None, now);
        assert!(!restarted.restored, "the outdated record is gone");
        assert!(
            !allows_bash(&restarted.engine),
            "the restart is not more permissive than the running proxy"
        );
    }

    /// R05: the record is keyed on the configured binding, the gateway and
    /// the service-HMAC tenant (empty on the legacy api-key path).
    #[test]
    fn last_good_scope_follows_the_sync_config() {
        let env = env_of(&[("AGENTUM_CENTRAL_URL", "https://central.example")]);
        let cfg = resolve_policy_sync_config(env, dev(), "tenant-1", Some(vec![7u8; 32])).unwrap();
        assert_eq!(
            cfg.last_good_scope(),
            RecordScope {
                binding: "device:dev-1".into(),
                gateway_url: "https://central.example".into(),
                tenant_id: "tenant-1".into(),
            }
        );
        let env = env_of(&[
            ("AGENTUM__GATEWAY_URL", "https://gw.example"),
            ("AGENTUM__API_KEY", "k"),
        ]);
        let agent = Some(BundleKey::Agent("agent-abc".into()));
        let cfg = resolve_policy_sync_config(env, agent, "", None).unwrap();
        assert_eq!(
            cfg.last_good_scope(),
            RecordScope {
                binding: "agent:agent-abc".into(),
                gateway_url: "https://gw.example".into(),
                tenant_id: String::new(),
            }
        );
    }

    /// R06 — a live device-key file (path from the daemon) wins over the
    /// shared service secret and the legacy api key; a missing / expired one
    /// falls back.
    #[test]
    fn r06_device_key_file_wins_over_service_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device_key.json");
        std::fs::write(
            &path,
            r#"{"device_api_key":"agk_dev","expires_at":"2999-01-01T00:00:00Z","issued_at":"x"}"#,
        )
        .unwrap();
        let p = path.to_string_lossy().to_string();
        let env_with = |extra_api_key: bool| {
            let p = p.clone();
            move |k: &str| match k {
                "AGENTUM_CENTRAL_URL" => Some("https://central.example".to_string()),
                "AGENTUM__DEVICE_KEY_FILE" => Some(p.clone()),
                "AGENTUM__API_KEY" if extra_api_key => Some("legacy".to_string()),
                _ => None,
            }
        };
        let env = env_with(true);
        let cfg = resolve_policy_sync_config(env, dev(), "tenant-1", Some(vec![7u8; 32]))
            .expect("active");
        assert_eq!(
            cfg.credential,
            SyncCredential::DeviceKey {
                path: path.clone(),
                tenant_id: "tenant-1".into()
            }
        );
        assert_eq!(cfg.credential.label(), "device_key");
        // LKG scope keeps the tenant, so a Service→DeviceKey switch restores.
        assert_eq!(cfg.last_good_scope().tenant_id, "tenant-1");

        // Expired key → falls back to the service secret.
        std::fs::write(
            &path,
            r#"{"device_api_key":"agk_dev","expires_at":"2000-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        let env = env_with(false);
        let cfg = resolve_policy_sync_config(env, dev(), "tenant-1", Some(vec![7u8; 32]))
            .expect("active");
        assert!(matches!(cfg.credential, SyncCredential::Service { .. }));
    }

    #[test]
    fn credential_debug_never_prints_secrets() {
        let s = format!(
            "{:?} {:?}",
            SyncCredential::ApiKey("sk-secret".into()),
            SyncCredential::Service {
                secret: b"supersecretsupersecretsupersecre".to_vec(),
                tenant_id: "t".into()
            }
        );
        assert!(
            !s.contains("sk-secret") && !s.contains("supersecret"),
            "{s}"
        );
    }
}
