//! `run_shield` — the daemon main loop.
//!
//! Phase-by-phase bootstrap (numbered inline): preflight + honest tier
//! selection, coexistence check, uprobe pipeline, enrollment (with the H3
//! restart fallback), endpoint MITM supervisor, CA wait + install,
//! system-proxy decision, MCP auto-config, embedded PDP, heartbeat,
//! shutdown + LIFO rollback.
//!
//! Ordering note (H2): the supervisor (intercept.sh → shield-proxy) starts
//! BEFORE the CA wait, because shield-proxy is what writes
//! `/var/lib/agentum/certs/ca.crt`. Waiting for the CA first deadlocked
//! every fresh host into a 30 s timeout.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use tokio::signal;

use crate::{
    ca, ca_install, gateway_supervisor, heartbeat, mcp_autoconfig, pdp, register,
    shield_state::{Action, ShieldState, DEFAULT_STATE_PATH},
    system_proxy,
};

use super::audit::init_audit_pipeline;
use super::config::ShieldConfig;
use super::device_key::{
    merge_device_credential, resolve_runtime_credential, CredentialClass, DeviceCredential,
};
use super::enrollment::{
    resolve_launcher_enrollment, resolve_resume, EnrollmentCache, LauncherEnrollment,
};
use super::info::{remove_shield_info, write_shield_info};
use super::plane::{self, MitmState, SystemProxyAction, TierChoice, DATA_PLANE_PORT};

/// Record a reversible action in the shared journal.
///
/// The journal file is ALSO written by `agentum-shield netfilter install`
/// (spawned by intercept.sh from another process). Re-load before every
/// record so the daemon never flushes a stale in-memory copy over the
/// netfilter records — losing them would leave REDIRECT rules that
/// `netfilter uninstall` can no longer find.
fn record_action(state_arc: &Mutex<ShieldState>, action: Action) {
    let Ok(mut state) = state_arc.lock() else {
        tracing::warn!("shield state lock poisoned; action not journaled");
        return;
    };
    match ShieldState::load(state.path()) {
        Ok(fresh) => *state = fresh,
        Err(e) => {
            tracing::warn!(error = %e, "could not re-read shield state; recording onto in-memory copy")
        }
    }
    if let Err(e) = state.record(action) {
        tracing::warn!(error = %e, "could not journal shield action");
    }
}

/// Is anything accepting TCP connections on 127.0.0.1:`port`?
async fn listener_up(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    matches!(
        tokio::time::timeout(
            Duration::from_millis(500),
            tokio::net::TcpStream::connect(addr)
        )
        .await,
        Ok(Ok(_))
    )
}

/// Run the Shield daemon. This blocks until SIGTERM/SIGINT.
pub async fn run_shield(config: ShieldConfig) -> Result<()> {
    // N29: pin the process start time before anything slow (enrol retries
    // can take minutes) so `daemon_started_at` reflects the real start.
    let daemon_started_at = heartbeat::pin_daemon_started_at();
    tracing::info!(
        pid = std::process::id(),
        %daemon_started_at,
        "Agentum Shield starting..."
    );

    // Transactional install state — every reversible side-effect below
    // records a token so SIGTERM or crash recovery can LIFO-undo in
    // reverse order. Load (not `new`) so persistent enrollment records
    // from a previous run survive.
    let state_arc = Arc::new(Mutex::new(
        ShieldState::load(DEFAULT_STATE_PATH).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "shield state journal unreadable; starting a fresh one");
            ShieldState::new()
        }),
    ));

    // 0. Preflight — the HOST capability ceiling. Shield refuses to start
    //    only if even Tier 2 (netfilter) is unreachable.
    use crate::platform::preflight::{self, EnforcementTier};
    let report = preflight::run_preflight();
    report.log_summary();

    if !report.can_attach() {
        let reasons: Vec<String> = report
            .tier2_blockers
            .iter()
            .filter_map(|c| match c {
                preflight::CheckResult::Fail {
                    name,
                    reason,
                    remedy,
                    ..
                } => Some(format!("  • {name}: {reason}\n    → {remedy}")),
                _ => None,
            })
            .collect();
        anyhow::bail!(
            "Shield preflight failed — no enforcement tier available ({} blocking issue(s)):\n{}\n\
             If kernel-level enforcement is impossible on this host, consider `agentum-shield run` \
             (per-process, bypassable — NOT a Shield-equivalent).",
            reasons.len(),
            reasons.join("\n")
        );
    }
    let host_best = report.best_tier();

    // 0a. H1 — honest tier selection. The effective tier depends on the data
    //     plane intercept.sh will run: agentum-shield-proxy only supports
    //     Tier 2 (SO_ORIGINAL_DST / netfilter REDIRECT), only
    //     agentum-gateway --features ebpf can service Tier 1. The chosen
    //     tier is passed to intercept.sh explicitly so the two never disagree.
    //     A forced `ebpf` with shield-proxy fails HERE, before anything is
    //     attached, instead of half-starting.
    let tier_choice: TierChoice = if config.supervise_intercept {
        let script =
            gateway_supervisor::resolve_intercept_script(config.intercept_script.as_deref()).ok();
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        let candidates = plane::data_plane_candidates(script.as_deref(), exe_dir.as_deref());
        let data_plane = plane::detect_data_plane(&candidates);
        let choice = plane::select_tier(&config.intercept_tier, host_best, data_plane)
            .map_err(|e| anyhow::anyhow!("Shield enforcement-tier selection failed: {e}"))?;
        tracing::info!(
            data_plane = data_plane.label(),
            requested = %config.intercept_tier,
            host_max_tier = %host_best.label(),
            tier = %choice.tier.label(),
            "effective enforcement tier"
        );
        if choice.ebpf_overlay {
            tracing::info!(
                "Tier 1 eBPF overlay will attach once {} is up; Tier 2 netfilter rules \
                 are installed underneath as the fallback",
                data_plane.label()
            );
        } else if host_best == EnforcementTier::Ebpf && choice.tier == EnforcementTier::Iptables {
            tracing::info!(
                "host meets Tier 1 prerequisites, but the {} data plane only supports Tier 2 \
                 (netfilter REDIRECT); running Tier 2",
                data_plane.label()
            );
        } else if choice.tier == EnforcementTier::Iptables {
            for c in &report.tier1_blockers {
                if let preflight::CheckResult::Fail {
                    name,
                    reason,
                    remedy,
                    ..
                } = c
                {
                    tracing::warn!(tier1_blocker = %name, %reason, %remedy);
                }
            }
        }
        choice
    } else {
        tracing::info!(
            host_max_tier = %host_best.label(),
            "--no-intercept: the data plane is run externally; Shield attaches no tier itself"
        );
        TierChoice {
            tier: EnforcementTier::Unsupported,
            intercept_arg: "auto",
            ebpf_overlay: false,
        }
    };

    // 0b. Coexistence preflight.
    use crate::platform::coexistence;
    let coex = coexistence::run_coexistence_preflight();
    coex.log_summary();
    if let Err(e) = coex.proceed(config.coexistence) {
        anyhow::bail!("Shield coexistence preflight refused to proceed: {e}");
    }

    // 0b'. R90 — fail-CLOSED across restarts. Verify (and install if
    //      missing) the Tier-2 REDIRECT / QUIC-DROP ruleset NOW, before the
    //      uprobe bootstrap, enrollment retries and the data-plane start
    //      (previously the rules only appeared ~11 s in, after shield-proxy
    //      was listening — a fail-OPEN window on every restart, upgrade,
    //      crash-restart and boot). Until shield-proxy listens, redirected
    //      :443 is refused. Routine shutdown keeps the rules (see the
    //      shutdown path below); only an explicit operator uninstall
    //      removes them.
    if config.supervise_intercept && tier_choice.tier == EnforcementTier::Iptables {
        super::enforcement::ensure_tier2_rules_early(&state_arc, DATA_PLANE_PORT);
    }

    // 0c. Universal-interception uprobe pipeline.
    //
    //     Intentionally BEFORE enrollment + CA install + intercept.sh
    //     + central heartbeat — the uprobe pipeline is fully endpoint-
    //     local. It hooks libssl SSL_{write,read}{,_ex} + rustls
    //     CommonState::buffer_plaintext in-process and feeds plaintext
    //     through a userspace reassembler + inspection wire into the
    //     same scan_request_* path the CA-MITM uses.
    //
    //     GR-06b: the embedded PDP and the agent-id cell are created HERE,
    //     before bootstrap, so the uprobe Gate-2 evaluates against the SAME
    //     engine the policy-sync loop drives below. The agent_id is filled
    //     after enrollment (the uprobe pipeline boots first, hence the
    //     OnceLock).
    let embedded_pdp = pdp::EmbeddedPdp::new();
    tracing::info!("Embedded PDP initialized (deny-all until first policy sync)");
    let agent_id_cell: Arc<std::sync::OnceLock<String>> = Arc::new(std::sync::OnceLock::new());
    // GR-06c: the shared signed-Cedar slot.
    let signed_cedar = agentum_shield::policy_puller::new_shared_signed_cedar();
    // Filled once enrolment resolves the tenant; the puller (started below)
    // re-reads it and switches to the service credential then.
    let service_tenant = agentum_shield::policy_puller::new_shared_service_tenant();
    let _uprobe_guard = agentum_shield::uprobe::bootstrap::bootstrap_uprobe_pipeline(
        Some(Arc::clone(&embedded_pdp.engine)),
        Arc::clone(&agent_id_cell),
        Arc::clone(&signed_cedar),
        Some(config.gateway.as_str()),
        Arc::clone(&service_tenant),
    )
    .await;
    if let Some(path) = _uprobe_guard.bpf_elf_path.as_ref() {
        tracing::info!(
            bpf_elf = %path.display(),
            "uprobe pipeline active — universal interception live"
        );
    }

    // 1. Launcher enroll, with the H3 restart fallback.
    //
    //    The dashboard's single-device enrollment token is revoked after the
    //    first successful `/device/enroll`, so every later start gets 401.
    //    With persisted state (enrollment.json and/or identity.json) we log
    //    loudly and keep running on it instead of crash-looping; with no
    //    persisted state the error stays fatal.
    let persisted_identity = agentum_shield::identity::Identity::load_default().ok();
    let cache_path = EnrollmentCache::default_path();
    let cached = match EnrollmentCache::load(&cache_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(path = %cache_path.display(), error = %e, "enrollment cache unreadable; ignoring");
            None
        }
    };
    let cached_device_agent_id = cached.as_ref().and_then(|c| c.device_agent_id.clone());

    // N1: durable device API key from a previous `/device/enroll`.
    let device_key_path = DeviceCredential::default_path();
    let stored_device_key = match DeviceCredential::load(&device_key_path) {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(path = %device_key_path.display(), error = %e, "device key file unreadable; ignoring");
            None
        }
    };

    // N12: bounded connect/request timeouts on every call, and a bounded
    // retry loop (WARN per attempt) so a half-open path to central shows up
    // in the journal instead of an indefinite "Enrolling device..." hang.
    // N1: tell central whether we still hold a usable device key, so a
    // reinstalled endpoint (key file purged) gets a fresh one.
    let device_key_held = stored_device_key
        .as_ref()
        .is_some_and(|k| !k.device_api_key.is_empty() && !k.is_expired(chrono::Utc::now()));
    // R05: with persisted state to fall back on, a start never waits minutes
    // on an unreachable central (the 300 s + 60 s retry budgets kept HTTPS
    // refused for 334 s after a restart): one attempt per call, bounded by
    // FALLBACK_ENROLL_DEADLINE. A first install keeps the N12 budgets.
    let has_fallback = cached.is_some() || persisted_identity.is_some();
    let enroll_plan = register::EnrollPlan::for_start(has_fallback);
    tracing::info!(
        gateway = %config.gateway,
        connect_timeout_secs = register::CENTRAL_CONNECT_TIMEOUT.as_secs(),
        request_timeout_secs = register::CENTRAL_REQUEST_TIMEOUT.as_secs(),
        persisted_fallback = has_fallback,
        enroll_budget = enroll_plan.launcher.label(),
        budget_secs = enroll_plan.launcher.max_wait().as_secs(),
        "Enrolling device with gateway"
    );
    // R07 (issue #7 / WS2): once the device holds a live device key and a
    // persisted identity, a start NEVER calls enrol again — it asks central
    // for a fresh session with the device key. Only a REJECTED key (device
    // terminated / agent stopped) falls back to the enrol-token path below.
    let resume_key = stored_device_key
        .as_ref()
        .filter(|k| !k.device_api_key.is_empty() && !k.is_expired(chrono::Utc::now()))
        .map(|k| k.device_api_key.clone())
        .filter(|_| persisted_identity.is_some());
    let resumed: Option<LauncherEnrollment> = match resume_key.as_deref() {
        Some(key) => {
            let report = register::enroll_within("device session", enroll_plan.launcher, || {
                register::device_session(&config.gateway, key)
            })
            .await;
            if let Err(e) = &report.result {
                if e.is_auth_rejection() {
                    tracing::warn!(
                        error = %e,
                        "device key rejected by central (device terminated or agent stopped) — \
                         falling back to the configured enrolment token"
                    );
                } else {
                    tracing::warn!(
                        error = %e,
                        "central unreachable at start — resuming on the persisted session / \
                         identity (no re-enrol needed)"
                    );
                }
            }
            resolve_resume(report.result, cached.clone(), persisted_identity.is_some())
        }
        None => None,
    };
    let resumed_from_device_key = resumed.is_some();
    let (launcher, skip_device_enroll) = match resumed {
        // The device row + identity already exist; device enrol is not needed.
        Some(l) => (l, true),
        None => {
            let enroll_report =
                register::enroll_within("launcher enroll", enroll_plan.launcher, || {
                    // R98: typed device-engine enrol → central binds this daemon to
                    // the device's own `device:<hostname>` identity (one per device).
                    register::enroll_device_engine(
                        &config.gateway,
                        &config.api_key,
                        "agentum-shield",
                        "Device-level governance daemon",
                        register::EnrollProject {
                            project_id: config.project_id.as_deref(),
                            workspace_id: config.workspace_id.as_deref(),
                        },
                    )
                })
                .await;
            let (enroll_attempts, enroll_elapsed) = (enroll_report.attempts, enroll_report.elapsed);
            // R05: decided before the result moves into the H3 resolution.
            let skip = enroll_plan.skip_device_enroll(enroll_report.result.as_ref().err());
            let launcher = resolve_launcher_enrollment(
                enroll_report.result,
                cached,
                persisted_identity.is_some(),
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "ENROLLMENT FAILED after {enroll_attempts} attempt(s) over {}s and no \
                     persisted identity or enrollment cache exists to fall back on — exiting. \
                     Check that {} is reachable from this host and that the enrolment token \
                     (--token / AGENTUM_API_KEY) is valid. Last error: {e}",
                    enroll_elapsed.as_secs(),
                    config.gateway
                )
            })?;
            if enroll_attempts > 1 {
                tracing::warn!(
                    attempts = enroll_attempts,
                    elapsed_secs = enroll_elapsed.as_secs(),
                    "launcher enroll needed retries"
                );
            }
            (launcher, skip)
        }
    };
    match &launcher {
        LauncherEnrollment::Fresh(r) if resumed_from_device_key => {
            tracing::info!(
                agent_id = %r.agent_id,
                session_id = %r.session_id,
                pid = std::process::id(),
                daemon_started_at = %heartbeat::daemon_started_at(),
                "Device session resumed from the device key (no re-enrol)"
            );
        }
        LauncherEnrollment::Cached { cache, error } if resumed_from_device_key => {
            tracing::warn!(
                error = %error,
                agent_id = %cache.launcher.agent_id,
                cached_at = %cache.cached_at,
                "running on the persisted session until central is reachable (device-key resume)"
            );
        }
        LauncherEnrollment::IdentityOnly { error } if resumed_from_device_key => {
            tracing::warn!(
                error = %error,
                "running on the persisted device identity until central is reachable \
                 (device-key resume)"
            );
        }
        LauncherEnrollment::Fresh(r) => {
            // N13: exactly one enrol call and one emission per daemon
            // process (`retry_enroll` returns on the first Ok — see
            // `register::tests::retry_driver_first_try_success_calls_attempt_exactly_once`).
            // `pid` + `daemon_started_at` make a repeated line in the
            // journal attributable to a second process start rather than
            // to this code path.
            tracing::info!(
                agent_id = %r.agent_id,
                session_id = %r.session_id,
                pid = std::process::id(),
                daemon_started_at = %heartbeat::daemon_started_at(),
                "Device enrolled (launcher)"
            );
        }
        LauncherEnrollment::Cached { cache, error } => {
            tracing::error!(
                error = %error,
                auth_rejected = error.is_auth_rejection(),
                agent_id = %cache.launcher.agent_id,
                cached_at = %cache.cached_at,
                proxy_token_expired = cache.proxy_token_expired(chrono::Utc::now()),
                "ENROLLMENT FAILED — continuing with the PERSISTED enrollment from {}. \
                 This is expected after a single-use enrollment token was consumed; \
                 to re-enroll with a fresh session, supply a new AGENTUM_API_KEY.",
                cache_path.display()
            );
        }
        LauncherEnrollment::IdentityOnly { error } => {
            tracing::error!(
                error = %error,
                auth_rejected = error.is_auth_rejection(),
                "ENROLLMENT FAILED and no cached enrollment credential exists — continuing \
                 with the persisted device identity only (identity.json). Heartbeat, MCP \
                 auto-config and launcher-agent policy sync are disabled until the daemon \
                 enrolls again with a valid AGENTUM_API_KEY."
            );
        }
    }
    let launcher_resp = launcher.response().cloned();

    // 1b. Register device row with central (separate from launcher enroll;
    //     the device-management UI reads the `devices` table). Best-effort.
    //
    //     Persist the central-assigned device_id to identity.json so both
    //     the daemon's audit pipeline and the spawned shield-proxy read the
    //     same UUID. On failure (e.g. the single-use token is already
    //     consumed) fall back to the persisted identity.
    //
    //     H6: the tenant resolved here (device enroll → env → identity.json)
    //     is THE tenant for the PDP service-HMAC pull and the SSE subscriber
    //     — `/launcher/enroll` does not carry one.
    let launcher_tenant = launcher_resp.as_ref().and_then(|r| r.tenant_id.clone());
    let mut fresh_device_agent_id: Option<String> = None;
    let mut fresh_device_key: Option<DeviceCredential> = None;
    // R05: `Err(None)` = skipped — central was unreachable for the launcher
    // enrol and persisted state exists, so the data plane starts now on it.
    let device_enroll = if resumed_from_device_key {
        // R07: the device row and identity already exist — nothing to enrol.
        Err(None)
    } else if skip_device_enroll {
        tracing::warn!(
            "central unreachable at start — continuing with the persisted enrollment/identity \
             (device enrol skipped; a NEW AGENTUM_API_KEY supplied for this start is not used — \
             restart the daemon once central is reachable)"
        );
        Err(None)
    } else {
        let report = register::enroll_within("device enroll", enroll_plan.device, || {
            register::device_enroll(
                &config.gateway,
                &config.api_key,
                config.project_id.as_deref(),
                config.workspace_id.as_deref(),
                device_key_held,
            )
        })
        .await;
        match report.result {
            Ok(dev) => {
                tracing::info!(
                    device_id = %dev.device_id,
                    attempts = report.attempts,
                    "Device row registered with central"
                );
                Ok(dev)
            }
            Err(e) => {
                tracing::warn!(
                    attempts = report.attempts,
                    elapsed_secs = report.elapsed.as_secs(),
                    auth_rejected = e.is_auth_rejection(),
                    "device enroll gave up"
                );
                Err(Some(e))
            }
        }
    };
    let (enrolled_device_id, resolved_tenant): (Option<String>, String) = match device_enroll {
        Ok(dev) => {
            // N1: a returned key is persisted (0600) before anything
            // else uses it; absent → keep whatever is stored.
            fresh_device_key = DeviceCredential::from_enroll(
                dev.device_api_key.clone(),
                dev.device_api_key_expires_at.clone(),
                chrono::Utc::now(),
            );
            match &fresh_device_key {
                Some(k) => match k.persist(&device_key_path) {
                    Ok(()) => tracing::info!(
                        path = %device_key_path.display(),
                        expires_at = k.expires_at.as_deref().unwrap_or("never"),
                        "durable device API key received and persisted (0600)"
                    ),
                    Err(e) => tracing::warn!(
                        path = %device_key_path.display(),
                        error = %e,
                        "could not persist the device API key — it is used for this run only"
                    ),
                },
                None => tracing::debug!(
                    "no device_api_key in the enroll response (older central, or an active \
                         key already exists)"
                ),
            }
            // GR-04: resolve tenant from enroll → env → identity.json. No
            // ghost-tenant fallback; a missing tenant is a HARD startup error.
            let tenant_id = agentum_shield::identity::resolve_tenant_id(
                dev.tenant_id.as_deref().or(launcher_tenant.as_deref()),
            )?;
            let identity = agentum_shield::identity::Identity {
                device_id: dev.device_id.clone(),
                tenant_id: tenant_id.clone(),
                enrolled_at: chrono::Utc::now().to_rfc3339(),
            };
            if let Err(e) = identity.persist_default() {
                tracing::warn!(error = %e, "could not persist identity.json — audit pipelines will fall back to env");
            } else {
                record_action(
                    &state_arc,
                    Action::DeviceIdentity {
                        device_id: dev.device_id.clone(),
                        tenant_id: tenant_id.clone(),
                        identity_path: agentum_shield::identity::default_identity_path(),
                    },
                );
            }
            fresh_device_agent_id = dev.agent_id.clone();
            (Some(dev.device_id), tenant_id)
        }
        Err(error) => {
            // GR-04: even when device-row registration fails (or, R05, is
            // skipped), audit must be attributable to a real tenant.
            // Resolve-or-fail.
            let tenant_id =
                agentum_shield::identity::resolve_tenant_id(launcher_tenant.as_deref())?;
            let device_id = persisted_identity
                .as_ref()
                .map(|i| i.device_id.clone())
                .filter(|d| !d.is_empty());
            match (&device_id, &error) {
                (Some(d), Some(e)) => tracing::warn!(
                    error = %e,
                    device_id = %d,
                    "Device-row registration failed — continuing with the persisted device identity"
                ),
                (None, Some(e)) => tracing::warn!(
                    error = %e,
                    "Device-row registration failed and no persisted identity (management view \
                     will not show this device; enforcement unaffected)"
                ),
                (Some(d), None) => tracing::info!(
                    device_id = %d,
                    "using the persisted device identity"
                ),
                (None, None) => tracing::warn!(
                    "no persisted device identity (management view will not show this device; \
                     enforcement unaffected)"
                ),
            }
            (device_id, tenant_id)
        }
    };
    tracing::info!(tenant_id = %resolved_tenant, "resolved tenant for policy sync + SSE");
    // Hand the tenant to the already-running V.2c puller.
    service_tenant.store(Arc::new(Some(resolved_tenant.clone())));

    // N1: credential for everything AFTER enrol. Persisted/fresh device key
    // wins; else the configured --api-key. The class is logged, never the
    // value.
    let device_key = merge_device_credential(stored_device_key, fresh_device_key);
    let runtime_cred =
        resolve_runtime_credential(device_key.as_ref(), &config.api_key, chrono::Utc::now());
    tracing::info!(
        credential = runtime_cred.class.label(),
        device_key_present = device_key.is_some(),
        device_key_expires_at = device_key
            .as_ref()
            .and_then(|k| k.expires_at.as_deref())
            .unwrap_or("n/a"),
        "post-enrol credential class for heartbeat / SSE / policy pull / shield-proxy"
    );
    if let Some(k) = device_key
        .as_ref()
        .filter(|k| k.is_expired(chrono::Utc::now()))
    {
        tracing::warn!(
            expires_at = k.expires_at.as_deref().unwrap_or("?"),
            "persisted device API key is expired — falling back to the operator API key; \
             re-enrol with a fresh token to obtain a new device key"
        );
    }
    let runtime_api_key = runtime_cred.value;
    // R06 (issue #5 WS1): when the post-enrol credential is the durable device
    // key, it is the device's ONLY credential to central — the shared
    // `AGENTUM_SERVICE_SECRET_HEX` is neither used nor forwarded.
    let runtime_is_device_key = runtime_cred.class == CredentialClass::DeviceKey;
    // R07 (issue #7 / WS2): renew the device key with itself before it expires
    // (central rotates only inside its 30-day window; the old key keeps working
    // for 24 h). Never re-enrols.
    // R09 (issue #9): what this engine is — read by `agentum-shield upgrade`
    // (central URL + the health check that the restarted engine is the new
    // version) — and the auto-upgrade loop (acts only when central's policy
    // enables auto_upgrade).
    let engine_state_path = super::upgrade::Layout::system().engine_state();
    if let Err(e) =
        super::upgrade::EngineState::current(&config.gateway).persist(&engine_state_path)
    {
        tracing::warn!(path = %engine_state_path.display(), error = %e, "could not write engine_state.json");
    }
    tracing::info!(
        version = agentum_shield::ENGINE_VERSION,
        build_id = agentum_shield::ENGINE_BUILD_ID,
        platform = %agentum_shield::engine_platform(),
        "engine version"
    );
    let _auto_upgrade = runtime_is_device_key
        .then(|| super::upgrade::spawn_auto_upgrade_loop(config.gateway.clone()));
    let _device_key_renewal = runtime_is_device_key.then(|| {
        super::device_key::spawn_renewal_loop(config.gateway.clone(), device_key_path.clone())
    });

    // 1c. H5 — THE agent id. Prefer the project-owned device agent
    //     (`device:<hostname>`, from `/device/enroll`), which carries the
    //     project policy and is editable via Revisions; fall back to the
    //     launcher agent ("agentum-shield", no project).
    let effective_agent = plane::resolve_agent_id(
        fresh_device_agent_id.as_deref(),
        cached_device_agent_id.as_deref(),
        launcher_resp.as_ref().map(|r| r.agent_id.as_str()),
    );
    match &effective_agent {
        Some((id, source)) => tracing::info!(
            agent_id = %id,
            source = source.label(),
            "effective agent id for policy sync"
        ),
        None => tracing::warn!("no agent id available — daemon policy sync disabled this run"),
    }
    if let Some((id, _)) = &effective_agent {
        // GR-06b: publish to the uprobe Gate-2 cell. No-op if already set.
        let _ = agent_id_cell.set(id.clone());
    }
    // Only the project-bound device agent is handed to shield-proxy as
    // AGENTUM__AGENT_ID; otherwise the proxy keeps its device-keyed bundle
    // route, which resolves that same device agent server-side.
    let proxy_agent_id = effective_agent
        .as_ref()
        .filter(|(_, s)| s.is_device_agent())
        .map(|(id, _)| id.clone());

    // 1d. H3 — persist the fresh enrollment so the next start can survive a
    //     consumed single-use token.
    if let LauncherEnrollment::Fresh(r) = &launcher {
        let cache = EnrollmentCache {
            launcher: r.clone(),
            device_agent_id: fresh_device_agent_id
                .clone()
                .or(cached_device_agent_id.clone()),
            cached_at: chrono::Utc::now().to_rfc3339(),
        };
        match cache.persist(&cache_path) {
            Ok(()) => {
                tracing::info!(path = %cache_path.display(), "enrollment credential persisted (0600)")
            }
            Err(e) => tracing::warn!(
                path = %cache_path.display(),
                error = %e,
                "could not persist enrollment credential — a restart with a consumed \
                 single-use token will run identity-only"
            ),
        }
    }

    // ── Audit pipeline startup (AFTER device_enroll) ────────────
    // Reads the just-persisted identity.json so events never carry the
    // wrong device_id. The returned handle is leaked (process lifetime).
    let _audit_guard = init_audit_pipeline(Some(config.gateway.as_str()));

    // 2. Spawn the endpoint MITM (intercept.sh on Linux). H2: this MUST
    //    precede the CA wait — shield-proxy is what writes the CA.
    let supervisor = if config.supervise_intercept {
        // C3-EP-4: forward the daemon's service-principal secret (validated
        // 64-hex / 32-byte) to the child; malformed/absent → None.
        // R06: with a device key the child authenticates with the key FILE
        // (path only); the supervisor then forwards no shared secret.
        let service_secret_hex = agentum_shield::resolve_service_secret_hex().map(hex::encode);
        let device_key_file = runtime_is_device_key.then(|| device_key_path.clone());
        let sup_cfg = gateway_supervisor::SupervisorConfig {
            intercept_script: config.intercept_script.clone(),
            // H1: the concrete tier chosen above, never "auto".
            tier: tier_choice.intercept_arg.to_string(),
            central_url: config.gateway.clone(),
            device_id: enrolled_device_id.clone().unwrap_or_default(),
            service_secret_hex,
            // H11: proxy policy-sync configuration. N1: device key when present.
            api_key: Some(runtime_api_key.clone()),
            agent_id: proxy_agent_id.clone(),
            device_key_file,
            data_plane_port: DATA_PLANE_PORT,
            ..Default::default()
        };
        match gateway_supervisor::GatewaySupervisor::start(sup_cfg).await {
            Ok(s) => {
                tracing::info!(
                    script = %s.script_path().display(),
                    tier = %tier_choice.tier.label(),
                    "endpoint MITM supervisor started"
                );
                Some(s)
            }
            Err(gateway_supervisor::SupervisorError::Unsupported) => {
                tracing::warn!(
                    "Endpoint MITM supervision is not yet supported on this OS. \
                    Shield will continue to handle enrollment, CA install, MCP \
                    auto-config, embedded PDP and audit shipping — but TLS \
                    interception requires Phase 7.3 (NETransparentProxy on macOS, \
                    WinDivert/WFP on Windows; see REVIEW.md ISS-039)."
                );
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "endpoint MITM supervisor failed to start; continuing without it");
                None
            }
        }
    } else {
        tracing::info!("endpoint MITM supervisor disabled (--no-intercept); Shield will not start a local proxy");
        None
    };

    // 3. Wait for the proxy-owned CA, then install it.
    //    * supervisor running  → shield-proxy writes it within seconds; a
    //      timeout means the data plane is broken → fatal (after stopping
    //      the supervisor). R90: the REDIRECT rules deliberately outlive
    //      the daemon — a broken data plane fails CLOSED, not open.
    //    * --no-intercept      → an external proxy may own it; wait, but a
    //      timeout is non-fatal (no CA to publish).
    //    * supervisor failed   → nothing will write it; short non-fatal probe
    //      picks up a CA left by an earlier run.
    // 120 s, not 30: on a burstable VM out of CPU credits the proxy's
    // first-boot start (CA keygen, at-rest KEK sealing) can take well over
    // 30 s, and a fatal timeout there crash-loops a healthy install.
    let ca_timeout = if supervisor.is_some() || !config.supervise_intercept {
        Duration::from_secs(120)
    } else {
        Duration::from_secs(2)
    };
    let ca_paths = match ca::wait_for_proxy_ca(ca_timeout).await {
        Ok(p) => {
            tracing::info!(ca = %p.ca_only.display(), bundle = %p.bundle.display(), "proxy CA published");
            Some(p)
        }
        Err(e) => {
            if let Some(sup) = supervisor.as_ref() {
                tracing::error!(error = %e, "shield-proxy never published its CA; stopping the data plane");
                sup.stop().await;
                return Err(e.into());
            }
            tracing::warn!(error = %e, "no proxy CA to publish; continuing without CA install");
            None
        }
    };

    if let (true, Some(ca_paths)) = (config.auto_proxy, ca_paths.as_ref()) {
        match ca_install::install_ca_cert(&ca_paths.ca_only, &ca_paths.bundle) {
            Ok(receipts) => {
                if receipts.is_empty() {
                    tracing::info!(
                        "No OS trust-anchor dir found; /etc/environment env-var path \
                         remains the universal trust mechanism for Node/OpenSSL/Python/\
                         requests/httpx/libcurl clients"
                    );
                }
                for receipt in receipts {
                    tracing::info!(
                        path = %receipt.path.display(),
                        tool = %receipt.distro_tool,
                        "CA cert installed in system trust store"
                    );
                    record_action(
                        &state_arc,
                        Action::CaInstall {
                            path: receipt.path,
                            distro_tool: receipt.distro_tool,
                        },
                    );
                }
            }
            Err(e) => tracing::warn!(error = %e, "CA cert installation failed (may need sudo)"),
        }
    }

    // 3b. N2 — Tier 1 eBPF overlay for the shield-proxy data plane. Attached
    //     only once shield-proxy is up (its CA is published), so the
    //     connect() rewrite never points at a dead listener. Failure keeps
    //     Tier 2 running and is logged; AGENTUM_SHIELD_TIER1=disabled opts out.
    let tier1_disabled = std::env::var("AGENTUM_SHIELD_TIER1")
        .map(|v| v.trim().eq_ignore_ascii_case("disabled"))
        .unwrap_or(false);
    let mut tier1_guard = if tier_choice.ebpf_overlay
        && supervisor.is_some()
        && ca_paths.is_some()
        && !tier1_disabled
    {
        match super::tier1::attach() {
            Ok(g) => {
                tracing::info!(
                    object = %g.object.display(),
                    excluded_cgroup = %g.excluded_cgroup,
                    pin_dir = super::tier1::PIN_DIR,
                    "Tier 1 active: eBPF cgroup/connect4+6 redirect attached at the cgroup root \
                     (root processes governed); Tier 2 netfilter rules remain as fallback"
                );
                Some(g)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Tier 1 eBPF attach failed — running Tier 2 only (root processes are not governed)"
                );
                None
            }
        }
    } else {
        if tier_choice.ebpf_overlay && tier1_disabled {
            tracing::info!("Tier 1 eBPF overlay disabled by AGENTUM_SHIELD_TIER1=disabled");
        }
        None
    };

    // 4. C2 — system-wide HTTPS_PROXY. Never configured when a transparent
    //    kernel tier is active (redundant) or when nothing listens; entries a
    //    previous run wrote (e.g. the dead 127.0.0.1:7070) are stripped.
    let mitm_state = if !config.supervise_intercept {
        MitmState::External {
            listener_up: listener_up(DATA_PLANE_PORT).await,
        }
    } else if supervisor.is_some() {
        MitmState::Supervised {
            tier: tier_choice.tier,
        }
    } else {
        MitmState::SupervisorFailed
    };
    let stale_ports = [plane::LEGACY_PROXY_PORT, DATA_PLANE_PORT, config.proxy_port];
    let mut system_proxy_configured = false;
    match plane::decide_system_proxy(config.auto_proxy, mitm_state) {
        SystemProxyAction::Configure { port } => {
            // Drop any stale entry first (e.g. the old :7070) so the rewrite
            // below starts from a clean file.
            let _ = system_proxy::remove_stale_system_proxy(&stale_ports);
            match system_proxy::configure_system_proxy_with_bypass(
                port,
                Some(config.gateway.as_str()),
            ) {
                Ok(()) => {
                    system_proxy_configured = true;
                    tracing::info!(
                        "System-wide HTTPS_PROXY configured → 127.0.0.1:{port} (explicit-proxy \
                         fallback; NO_PROXY += central)"
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, "System proxy configuration failed (may need sudo/admin)")
                }
            }
        }
        SystemProxyAction::RemoveStale { reason } => {
            tracing::info!(%reason, "not configuring a system-wide HTTPS_PROXY");
            match system_proxy::remove_stale_system_proxy(&stale_ports) {
                Ok(0) => {}
                Ok(n) => tracing::warn!(
                    removed = n,
                    "removed stale Agentum HTTPS_PROXY entries from /etc/environment \
                     (written by a previous run; nothing served them)"
                ),
                Err(e) => {
                    tracing::warn!(error = %e, "could not clean stale /etc/environment proxy entries")
                }
            }
        }
        SystemProxyAction::Leave => {
            tracing::info!("--auto-proxy=false: leaving system proxy settings untouched");
        }
    }

    // 5. Auto-configure MCP for detected agents (needs a launcher session).
    if let Some(r) = launcher_resp.as_ref() {
        let configurator = mcp_autoconfig::McpAutoConfigurator {
            gateway_mcp_url: format!("http://127.0.0.1:{}/mcp", config.mcp_port),
            session_jwt: r.session_jwt.clone(),
        };
        for (agent_name, result) in configurator.configure_all_detected() {
            match result {
                Ok(path) => {
                    tracing::info!(agent = %agent_name, path = %path.display(), "MCP auto-configured")
                }
                Err(e) => tracing::warn!(agent = %agent_name, error = %e, "MCP auto-config failed"),
            }
        }
    } else {
        tracing::warn!("no launcher session — skipping MCP auto-config");
    }

    // 6. Policy-sync loop on the embedded PDP (shares the engine the uprobe
    //    Gate-2 reads). H5: THE agent id; H6: the resolved tenant, so the
    //    service-HMAC pull path is taken when a service secret is set.
    let (_policy_sync, policy_trigger) = match &effective_agent {
        Some((agent_id, _)) => {
            let (h, t) = pdp::start_policy_sync_loop(
                Arc::clone(&embedded_pdp.engine),
                config.gateway.clone(),
                runtime_api_key.clone(),
                // R06: the device key pulls from the service route; the shared
                // secret is then never used on this device.
                runtime_is_device_key,
                agent_id.clone(),
                Some(resolved_tenant.clone()),
                agentum_shield::resolve_service_secret_hex(),
                30,
                Arc::clone(&signed_cedar),
            );
            (Some(h), t)
        }
        None => (None, Arc::new(tokio::sync::Notify::new())),
    };

    // 6b. B1: live SSE subscriber to central's `/api/v1/policy/stream`.
    //     Fire-and-forget latency optimisation; the poll loops are the
    //     correctness backstop. H6: tenant = the resolved device tenant.
    let sse_cfg = agentum_shield::sse_client::SseClientConfig {
        central_url: config.gateway.clone(),
        api_key: runtime_api_key.clone(),
        // R07: a renewed device key is picked up on the next (re)connect.
        api_key_file: runtime_is_device_key.then(|| device_key_path.clone()),
        tenant_id: resolved_tenant.clone(),
    };
    let _sse_subscriber = tokio::spawn(agentum_shield::sse_client::run(
        sse_cfg,
        Arc::clone(&embedded_pdp.engine),
        Arc::clone(&policy_trigger),
    ));

    // 7. Heartbeat (needs the launcher session id).
    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
    let _heartbeat = match launcher_resp.as_ref() {
        Some(r) => {
            let heartbeat_config = heartbeat::HeartbeatConfig {
                gateway: config.gateway.clone(),
                session_id: r.session_id.clone(),
                api_key: runtime_api_key.clone(),
                // R07: a renewed device key is picked up on the next beat.
                api_key_file: runtime_is_device_key.then(|| device_key_path.clone()),
                interval: Duration::from_secs(30),
                launcher_pid: std::process::id(),
                policy_sync_trigger: Some(Arc::clone(&policy_trigger)),
                // N29: resume the seq across restarts on a cached session.
                seq_store: Some(heartbeat::HeartbeatSeqStore::default_path()),
            };
            Some(tokio::spawn(heartbeat::heartbeat_loop(
                heartbeat_config,
                shutdown_rx,
            )))
        }
        None => {
            tracing::warn!("no launcher session — heartbeat disabled this run");
            None
        }
    };

    // 8. Coordination file so the launcher can detect us. The proxy port
    //    advertised is the one that actually listens (DATA_PLANE_PORT).
    let shield_agent_id = effective_agent
        .as_ref()
        .map(|(id, _)| id.as_str())
        .unwrap_or("");
    if let Err(e) = write_shield_info(DATA_PLANE_PORT, config.mcp_port, shield_agent_id) {
        tracing::warn!(error = %e, "could not write shield coordination file");
    }

    tracing::info!(
        data_plane_port = DATA_PLANE_PORT,
        mcp_port = config.mcp_port,
        "Agentum Shield running. Press Ctrl+C to stop."
    );

    // Block until shutdown signal
    #[cfg(unix)]
    {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = signal::ctrl_c() => {},
                    _ = sigterm.recv() => {},
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "SIGTERM handler unavailable; waiting for Ctrl+C only");
                let _ = signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = signal::ctrl_c().await;
    }

    tracing::info!("Shutting down Shield...");
    let _ = shutdown_tx.send(());

    // N2: detach the Tier 1 redirect first — once shield-proxy stops, a
    // live connect() rewrite would point every HTTPS connect at nothing.
    if tier1_guard.take().is_some() {
        tracing::info!("Tier 1 eBPF redirect detached");
    }

    // Cleanup ordering: tear down the MITM supervisor BEFORE touching the
    // system proxy so in-flight requests still flow through interception
    // until the last moment.
    if let Some(sup) = supervisor.as_ref() {
        sup.stop().await;
    }
    // N2: pins outlive the detach until the proxy has drained its queue.
    super::tier1::remove_pins();

    // Revert the system proxy only if THIS run configured it — and only our
    // own loopback entries (operator-owned proxy lines are preserved).
    if system_proxy_configured {
        if let Err(e) = system_proxy::remove_stale_system_proxy(&[DATA_PLANE_PORT]) {
            tracing::warn!(error = %e, "Failed to remove system proxy config");
        }
    }

    remove_shield_info();

    // LIFO-rollback the install-time (Ephemeral) actions. Persistent
    // enrollment records (identity.json) survive a restart — they are only
    // removed by `uninstall --purge`. R90: the netfilter records (and the
    // live REDIRECT / QUIC-DROP rules) are KEPT too, so a restart / upgrade
    // / crash fails CLOSED instead of letting non-root HTTPS go direct.
    // Operators remove them explicitly: `agentum-shield netfilter
    // uninstall` or `install-shield.sh --uninstall`. Re-load first: the
    // journal is also written by `agentum-shield netfilter install` from
    // another process.
    if let Ok(mut state) = state_arc.lock() {
        if let Ok(fresh) = ShieldState::load(state.path()) {
            *state = fresh;
        }
        let outcomes = state.rollback_ephemeral_keep_netfilter();
        let failed = outcomes.iter().filter(|o| !o.ok).count();
        let ok = outcomes.iter().filter(|o| o.ok).count();
        for o in &outcomes {
            if o.ok {
                tracing::info!(token = %o.token, kind = %o.kind_label, "rollback ✓");
            } else {
                tracing::warn!(
                    token = %o.token,
                    kind = %o.kind_label,
                    error = %o.error.as_deref().unwrap_or("unknown"),
                    "rollback ✗ — left in state file for retry"
                );
            }
        }
        tracing::info!(
            rolled_back = ok,
            failed,
            remaining = state.actions.len(),
            "shield state rollback complete"
        );
        if failed == 0 && state.actions.is_empty() {
            if let Err(e) = state.clear() {
                tracing::warn!(error = %e, "could not remove empty state file");
            }
        }
    }

    tracing::info!("Shield stopped");
    Ok(())
}
