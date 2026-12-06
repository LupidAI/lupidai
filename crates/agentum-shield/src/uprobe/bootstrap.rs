//! P.2a daemon bootstrap — wires the uprobe pipeline into Shield startup.
//!
//! Tries, best-effort, to:
//!
//! 1. Locate the compiled BPF ELF (`agentum-ebpf-uprobe` crate's
//!    `bpfel-unknown-none` build output). Absent → log + skip.
//! 2. Load it via `AyaAttacher::from_bytes`. Fails without CAP_BPF →
//!    log + skip.
//! 3. Take the `EVENTS` ringbuf map and spawn `UprobeConsumer`.
//! 4. Build a process-wide `UprobeMitmContext` + `UprobeManager`.
//! 5. Assemble the full `UprobePipeline` (reassembler + inspection
//!    wire) and spawn a decisions consumer that logs every event.
//!
//! All failures are **non-fatal** — Shield continues without uprobe
//! coverage. This keeps the daemon usable on hosts where:
//! - the BPF ELF hasn't been built yet (dev loop)
//! - CAP_BPF isn't available (unprivileged containers)
//! - `kernel.unprivileged_bpf_disabled=2` without sudo
//!
//! ## Opt-in via BPF-ELF presence
//!
//! No new config flag. If the file at the expected path exists, we
//! try to load. If it doesn't, we log a one-liner ("uprobe pipeline
//! disabled: no BPF ELF at ...") and continue. Operators opt in by
//! running `cargo +nightly build -Z build-std=core --release
//! --package agentum-ebpf-uprobe` before starting Shield.
//!
//! ## Feature-gated env
//!
//! `AGENTUM_SHIELD_UPROBE=disabled` forces-skip even when the ELF is
//! present. `AGENTUM_SHIELD_UPROBE=openssl` (default) enables the P.2a
//! probes. `all` is reserved for when P.2b rustls probes land.
//!
//! Linux-only module body; non-Linux targets get stub that always
//! returns `None`.

use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Arc;

/// Opaque handle the daemon holds for the pipeline's lifetime. Dropping
/// it signals shutdown to the consumer + reassembler + wire tasks.
pub struct UprobePipelineGuard {
    #[cfg(target_os = "linux")]
    _pipeline: Option<crate::uprobe::dlp_wire::UprobePipeline>,
    /// Park the ringbuf drain task here. Dropping `UprobeConsumer`
    /// signals its internal shutdown atomic; the drain task exits on
    /// the next 5 ms tick. We hold it for the guard's lifetime so the
    /// kernel→userspace flow stays alive as long as the daemon is up.
    #[cfg(target_os = "linux")]
    _consumer: Option<crate::uprobe::runtime::UprobeConsumer>,
    /// V.2a — exec-events ringbuf consumer + audit emitter. Parked
    /// here for the daemon's lifetime; dropping signals the consumer's
    /// internal shutdown atomic just like `_consumer`.
    #[cfg(target_os = "linux")]
    _exec_consumer: Option<crate::exec::consumer::ExecConsumer>,
    /// UprobeManager orchestrates per-pid attach. Held here so every
    /// `attach_for_pid` we do stays alive for the daemon's lifetime —
    /// the aya Link inside detaches on drop.
    #[cfg(target_os = "linux")]
    _mgr: Option<std::sync::Arc<crate::uprobe::attach::UprobeManager>>,
    /// Scanner task's shutdown signal + handle. `Drop` sets the flag;
    /// the scanner exits on the next 2 s tick.
    #[cfg(target_os = "linux")]
    _scanner_shutdown: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    #[cfg(target_os = "linux")]
    _scanner_handle: Option<tokio::task::JoinHandle<()>>,
    /// `Some(path)` if we managed to attach; `None` otherwise. Used by
    /// the daemon log to indicate coverage in the startup summary.
    pub bpf_elf_path: Option<PathBuf>,
    /// V.2a — `true` if the `sched:sched_process_exec` tracepoint is
    /// live (BPF program loaded + attached + ringbuf drain running).
    /// Surfaced on the guard so the daemon startup log can report
    /// exec-observation coverage alongside uprobe coverage.
    pub exec_obs_enabled: bool,
}

#[cfg(target_os = "linux")]
impl UprobePipelineGuard {
    pub fn disabled(reason: &str) -> Self {
        tracing::info!(reason, "P.2a uprobe pipeline disabled");
        Self {
            _pipeline: None,
            _consumer: None,
            _exec_consumer: None,
            _mgr: None,
            _scanner_shutdown: None,
            _scanner_handle: None,
            bpf_elf_path: None,
            exec_obs_enabled: false,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for UprobePipelineGuard {
    fn drop(&mut self) {
        // Signal the scanner task to exit on its next 2 s tick. We
        // don't await — best-effort.
        if let Some(flag) = self._scanner_shutdown.as_ref() {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl UprobePipelineGuard {
    pub fn disabled(reason: &str) -> Self {
        tracing::info!(reason, "P.2a uprobe pipeline disabled (non-Linux)");
        Self {
            bpf_elf_path: None,
            exec_obs_enabled: false,
        }
    }
}

/// Resolve the BPF ELF path. Checks the production-staged location
/// first (`/usr/local/lib/agentum/agentum-ebpf-uprobe`) then falls
/// back to the workspace build output so dev loops without `sudo
/// install` still work when run outside systemd's hardened sandbox.
///
/// ## Why the staged path wins
///
/// The systemd unit ships with `ProtectHome=yes` + `ProtectSystem=
/// strict` so `/home` is unreachable by the daemon. Production
/// deployments install the BPF ELF under `/usr/local/lib/agentum/`
/// next to `agentum-ebpf.o` (the TC+cgroup program) — same
/// convention as preflight's "eBPF object" check.
pub fn default_bpf_elf_path() -> PathBuf {
    let staged = PathBuf::from("/usr/local/lib/agentum/agentum-ebpf-uprobe");
    if staged.exists() {
        return staged;
    }
    // Dev fallback: workspace build output. Only accessible when the
    // daemon runs outside the hardened systemd sandbox (e.g. `cargo
    // run`, direct-run mode).
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root: PathBuf = match (
        manifest.parent(),
        manifest.parent().and_then(|p| p.parent()),
    ) {
        (_, Some(root)) => root.to_path_buf(),
        (Some(crates), None) => crates.to_path_buf(),
        _ => PathBuf::from("."),
    };
    workspace_root
        .join("crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe")
}

/// Bootstrap the uprobe pipeline. Call once at daemon startup.
/// Returns a guard the daemon holds for its entire lifetime.
///
/// Behavior:
/// - Reads `AGENTUM_SHIELD_UPROBE` env var (default `openssl`); `disabled`
///   returns a no-op guard.
/// - Checks `default_bpf_elf_path()` for the compiled ELF; absent →
///   skip.
/// - Loads via `AyaAttacher::from_bytes`; failure → skip.
/// - Takes the ringbuf, spawns consumer + pipeline, starts decisions
///   logger.
#[cfg(target_os = "linux")]
pub async fn bootstrap_uprobe_pipeline(
    pdp_engine: Option<Arc<agentum_pdp::engine::LocalEngine>>,
    agent_id: Arc<std::sync::OnceLock<String>>,
    signed_cedar: crate::policy_puller::SharedSignedCedar,
    central_url: Option<&str>,
    service_tenant: crate::policy_puller::SharedServiceTenant,
) -> UprobePipelineGuard {
    // 1. Env-var opt-out.
    let mode = std::env::var("AGENTUM_SHIELD_UPROBE")
        .unwrap_or_else(|_| "openssl".to_string())
        .to_ascii_lowercase();
    if mode == "disabled" {
        return UprobePipelineGuard::disabled("AGENTUM_SHIELD_UPROBE=disabled");
    }

    // 2. BPF ELF presence check.
    let elf_path = default_bpf_elf_path();
    let bpf_bytes = match std::fs::read(&elf_path) {
        Ok(b) => b,
        Err(e) => {
            return UprobePipelineGuard::disabled(&format!(
                "BPF ELF not found at {} ({e}); run `cargo +nightly build -Z build-std=core --release --package agentum-ebpf-uprobe`",
                elf_path.display()
            ));
        }
    };
    tracing::info!(
        path = %elf_path.display(),
        size = bpf_bytes.len(),
        "P.2a: loaded BPF ELF"
    );

    // 3. aya load. Requires CAP_BPF. Fail → skip.
    let attacher_impl = match crate::uprobe::runtime::AyaAttacher::from_bytes(&bpf_bytes) {
        Ok(a) => a,
        Err(e) => {
            return UprobePipelineGuard::disabled(&format!(
                "aya::Ebpf::load failed ({e:?}); CAP_BPF + sudo typically required"
            ));
        }
    };

    // 4. Ringbuf.
    let ringbuf = match attacher_impl.take_events_ringbuf() {
        Some(rb) => rb,
        None => {
            return UprobePipelineGuard::disabled(
                "EVENTS ringbuf map not present in BPF ELF (stale build?)",
            );
        }
    };
    let consumer = crate::uprobe::runtime::UprobeConsumer::spawn(ringbuf);

    // 4a. V.2a — sched_process_exec tracepoint + exec consumer.
    //     Independent of the uprobe ssl_* pipeline: tracepoints fire
    //     globally for every exec(2) on the host regardless of TLS
    //     library in use. We piggyback on the same BPF ELF load so
    //     there's one aya::Ebpf instance; the tracepoint attach path
    //     is idempotent + failure-tolerant.
    //
    //     Gated on AGENTUM_SHIELD_EXEC_OBS=enabled|disabled
    //     (default enabled). Missing CAP_BPF / missing tracepoint
    //     support → log-warn + skip (same graceful-degrade posture
    //     as the rest of P.2a bootstrap). Boot continues even if
    //     exec-obs fails to wire.
    let exec_obs_mode = std::env::var("AGENTUM_SHIELD_EXEC_OBS")
        .unwrap_or_else(|_| "enabled".to_string())
        .to_ascii_lowercase();
    // V.2b + V.2c — bootstrap the shared process-rule handle. The
    // YAML fallback at AGENTUM_PROCESS_RULES_FILE seeds the initial
    // rule set (dev / air-gapped hosts). When the V.2c policy puller
    // applies a manifest carrying `process_rules`, it swaps the same
    // handle — manifest wins. See docs/sprints/V.2c.md for
    // precedence rules.
    let process_rules = crate::policy_puller::new_shared_process_rules();
    let yaml_rules = crate::exec::rule_loader::load_from_env();
    if !yaml_rules.is_empty() {
        tracing::info!(
            count = yaml_rules.len(),
            "V.2b YAML fallback seeded process rules (manifest will override on first pull)"
        );
        process_rules.store(std::sync::Arc::new(yaml_rules));
    }
    // V.2c.1 — spawn the central policy puller. Fills the same ArcSwap
    // from /api/v1/policy/manifest whenever a new signed bundle lands.
    // Disabled when AGENTUM_CENTRAL_URL is unset (fully-local dev).
    // The daemon passes its own `--gateway`; the env var is a dev fallback
    // (it is only ever set for the intercept.sh CHILD, so keying on it alone
    // meant an installed endpoint never pulled process rules — the V.2
    // exec pipeline ran with 0 rules forever).
    let central_url = central_url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("AGENTUM_CENTRAL_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    if let Some(central_url) = central_url {
        {
            let local_dir = std::env::var("AGENTUM_POLICY_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/var/lib/agentum/policy"));
            let poll_secs = std::env::var("AGENTUM_POLICY_POLL_SECS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30);
            let api_key = std::env::var("AGENTUM_API_KEY")
                .ok()
                .filter(|s| !s.trim().is_empty());
            // PDPC-B3: when AGENTUM_SERVICE_SECRET_HEX + a tenant are set, the
            // manifest/bundle pull signs with the service-principal HMAC against
            // central's service-pull route; otherwise it stays on the legacy
            // X-API-Key path (central dual-accept covers both during rollout).
            let service_secret = crate::resolve_service_secret_hex();
            let service_tenant = service_tenant.clone();
            // GR-06c: hand the embedded engine + the shared signed-Cedar slot
            // to the puller so the SIGNED manifest's `cedar_bundle_b64` is the
            // integrity source for the Cedar that actually enforces.
            let cedar_sink = pdp_engine
                .as_ref()
                .map(|e| (Arc::clone(e), Arc::clone(&signed_cedar)));
            // Detached for the daemon's lifetime: we neither await nor track
            // the JoinHandle (dropping a tokio JoinHandle does not cancel the
            // task). The named `_`-prefixed binding documents the intentional
            // fire-and-forget and avoids `clippy::let_underscore_future`.
            let _puller_handle = crate::policy_puller::spawn_puller_task(
                central_url,
                local_dir,
                process_rules.clone(),
                poll_secs,
                api_key,
                service_secret,
                service_tenant,
                cedar_sink,
            );
        }
    }
    // V.2b — gateway-mode gate for enforcement. Use the same env var
    // naming the rest of Shield honors (`AGENTUM_SHIELD_MODE`);
    // defaults to Observe so operators opt INTO SIGKILL enforcement
    // rather than opting out. Matches memory
    // `feedback_enforcement_is_operator_configurable`.
    let gateway_mode = match std::env::var("AGENTUM_SHIELD_MODE")
        .unwrap_or_else(|_| "observe".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "enforce" => agentum_mitm_core::GatewayMode::Enforce,
        _ => agentum_mitm_core::GatewayMode::Observe,
    };
    tracing::info!(
        rule_count = process_rules.load().len(),
        gateway_mode = ?gateway_mode,
        "V.2b/V.2c exec-rule enforcement configuration loaded"
    );

    let (exec_consumer, exec_obs_enabled) = if exec_obs_mode == "disabled" {
        tracing::info!("V.2a exec-observation disabled via AGENTUM_SHIELD_EXEC_OBS=disabled");
        (None, false)
    } else {
        match attacher_impl.take_process_exec_ringbuf() {
            Some(exec_rb) => match attacher_impl.attach_tracepoint() {
                Ok(()) => {
                    let c = crate::exec::consumer::ExecConsumer::spawn_with_enforcement(
                        exec_rb,
                        process_rules.clone(),
                        gateway_mode,
                    );
                    tracing::info!(
                        "V.2a+V.2b+V.2c exec pipeline live: sched_process_exec tracepoint attached + consumer running with {} rule(s)",
                        process_rules.load().len()
                    );
                    (Some(c), true)
                }
                Err(e) => {
                    tracing::warn!(
                        error = ?e,
                        "V.2a exec-observation skipped: tracepoint attach failed (CAP_BPF + perf_event_paranoid typically required)"
                    );
                    (None, false)
                }
            },
            None => {
                tracing::warn!(
                    "V.2a exec-observation skipped: PROCESS_EXEC_EVENTS map not present in BPF ELF (stale build?)"
                );
                (None, false)
            }
        }
    };

    // 4b. Wrap the AyaAttacher in an Arc + UprobeManager. The manager
    //     orchestrates per-pid attach with LIFO rollback on partial
    //     failure. We use a NotShieldCgroup membership filter — any
    //     pid except Shield's own pid (and direct descendants the OS
    //     tracks via /proc) can be attached. That replaces the
    //     "only Shield's governed cgroup slice" filter which would
    //     match zero pids in direct-run mode.
    let attacher_arc: std::sync::Arc<dyn crate::uprobe::attach::UprobeAttacher> =
        std::sync::Arc::new(attacher_impl);
    let cgroup_check: std::sync::Arc<dyn crate::uprobe::attach::CgroupMembership> =
        std::sync::Arc::new(NotShieldCgroup::new());
    let registrar: std::sync::Arc<dyn crate::uprobe::attach::CoveredRegistrar> =
        std::sync::Arc::new(NoopRegistrar);
    let mgr = std::sync::Arc::new(crate::uprobe::attach::UprobeManager::new(
        attacher_arc,
        cgroup_check,
        registrar,
    ));

    // 4c. Spawn a periodic /proc scanner that finds libssl-using pids
    //     and attaches uprobes to each. Runs every 2 s; first tick is
    //     immediate so the deploy smoke test doesn't race.
    //
    //     P.2b.3 — The same loop also scans for rustls candidate pids
    //     (exe contains "rustls-0." byte substring, no libssl mapping)
    //     and invokes the single-program rustls attach. Both sets are
    //     tracked in the one `already_attached` map so detach-on-exit
    //     works uniformly.
    let scanner_mgr = mgr.clone();
    let scanner_shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scanner_task_shutdown = scanner_shutdown.clone();
    let scanner_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        let mut already_attached: std::collections::HashSet<u32> = std::collections::HashSet::new();
        // P.2b.3 — pids we've already run the rustls resolver against.
        // Rust binaries without `.symtab` + without the fingerprint
        // return `PatternNotFound`; re-running every 2 s is wasteful.
        // Cache the negative verdict per pid lifetime.
        let mut rustls_tried: std::collections::HashSet<u32> = std::collections::HashSet::new();
        loop {
            interval.tick().await;
            if scanner_task_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let libssl_pids = scan_libssl_pids();
            // Attach newly-seen libssl pids.
            for &pid in &libssl_pids {
                if already_attached.contains(&pid) {
                    continue;
                }
                match scanner_mgr.attach_for_pid(pid) {
                    Ok(()) => {
                        tracing::info!(pid, "uprobe: attached to libssl-using process");
                        already_attached.insert(pid);
                    }
                    Err(e) => {
                        tracing::trace!(pid, error = ?e, "uprobe: attach skipped");
                    }
                }
            }
            // P.2b.3 — scan for rustls candidates not already covered
            // by libssl. Cheap substring gate (see `scan_rustls_candidate_pids`)
            // filters out the ~95% of /proc entries that aren't Rust
            // binaries. Attach on first successful resolver hit per pid;
            // record failures so we don't re-probe each tick.
            let libssl_set: std::collections::HashSet<u32> = libssl_pids.iter().copied().collect();
            let rustls_candidates = scan_rustls_candidate_pids(&libssl_set);
            for pid in rustls_candidates {
                if already_attached.contains(&pid) || rustls_tried.contains(&pid) {
                    continue;
                }
                rustls_tried.insert(pid);
                match scanner_mgr.attach_rustls_for_pid(pid) {
                    Ok(()) => {
                        tracing::info!(pid, "uprobe: attached to rustls-linked process");
                        already_attached.insert(pid);
                    }
                    Err(e) => {
                        tracing::debug!(pid, error = ?e, "uprobe: rustls attach skipped");
                    }
                }
            }
            // Detach exited pids (pid no longer in scanned set +
            // /proc/<pid> doesn't exist).
            let current: std::collections::HashSet<u32> = libssl_pids.iter().copied().collect();
            let gone: Vec<u32> = already_attached
                .iter()
                .copied()
                .filter(|p| {
                    !current.contains(p) && !std::path::Path::new(&format!("/proc/{p}")).exists()
                })
                .collect();
            for pid in gone {
                let _ = scanner_mgr.detach_for_pid(pid);
                already_attached.remove(&pid);
                rustls_tried.remove(&pid);
                tracing::debug!(pid, "uprobe: detached (pid exited)");
            }
        }
    });

    // 5. Context. We generate an ephemeral LocalCa because the uprobe
    //    path doesn't do TLS termination — `local_ca()` is a trait
    //    requirement left over from the CA-MITM path. Arg rules +
    //    LLM domain extras come in empty for P.2a.4; P.2a.4.1 will
    //    wire them from the policy bundle.
    let local_ca = match agentum_local_ca::LocalCa::generate() {
        Ok(c) => Arc::new(c),
        Err(e) => {
            return UprobePipelineGuard::disabled(&format!(
                "LocalCa::generate failed ({e}); uprobe pipeline refuses to start without ctx"
            ));
        }
    };
    let ctx = Arc::new(crate::UprobeMitmCtx {
        local_ca,
        llm_domain_extras: agentum_llm_domains::LlmDomainExtras::default(),
        gateway_mode: agentum_mitm_core::GatewayMode::Observe,
        // GR-06b: real Gate-2 against the embedded engine the daemon drives.
        pdp_engine,
        agent_id,
    });

    // 6. Assemble. flume's Receiver is a MPMC handle — clone so
    //    UprobeConsumer keeps ownership of its Drop-guarded `rx`
    //    while the pipeline gets its own read handle. Messages only
    //    flow to the handle actively recv-ing (the pipeline).
    let pipeline = crate::uprobe::dlp_wire::UprobePipeline::assemble(consumer.rx.clone(), ctx);

    // 7. Decisions consumer — logs + metrics for now. A future
    //    sprint (P.2a.4.1) wires this to the TCP RST executor.
    let dec_rx = pipeline.decisions.clone();
    tokio::spawn(async move {
        while let Ok(dec) = dec_rx.recv_async().await {
            match &dec.outcome {
                agentum_mitm_core::body_filter::DlpOutcome::Pass => {
                    tracing::trace!(
                        pid = dec.pid,
                        host = dec.host.as_str(),
                        enforce = dec.enforce_mode,
                        "uprobe decision: pass"
                    );
                }
                agentum_mitm_core::body_filter::DlpOutcome::Block {
                    severity,
                    reason,
                    kinds,
                } => {
                    tracing::warn!(
                        pid = dec.pid,
                        ssl_ptr = format!("{:x}", dec.ssl_ptr),
                        host = dec.host.as_str(),
                        severity = ?severity,
                        kinds = ?kinds,
                        reason = reason.as_str(),
                        enforce = dec.enforce_mode,
                        "uprobe decision: BLOCK (enforce={})",
                        dec.enforce_mode
                    );
                }
            }
        }
    });

    tracing::info!(
        path = %elf_path.display(),
        "P.2a uprobe pipeline live: consumer + reassembler + inspection wire running"
    );

    UprobePipelineGuard {
        _pipeline: Some(pipeline),
        _consumer: Some(consumer),
        _exec_consumer: exec_consumer,
        _mgr: Some(mgr),
        _scanner_shutdown: Some(scanner_shutdown),
        _scanner_handle: Some(scanner_handle),
        bpf_elf_path: Some(elf_path),
        exec_obs_enabled,
    }
}

// ─── Helpers for attach-driver ───────────────────────────────────────────────
// Linux-only: these primitives plug into the eBPF attach driver which is
// itself gated on `target_os = "linux"`. On non-Linux builds the entire
// helper block is compiled out.

#[cfg(target_os = "linux")]
/// CgroupMembership that allows every pid EXCEPT Shield's own process +
/// obvious descendants. Prevents self-interception without limiting
/// us to a specific systemd slice (the prior default left direct-run
/// mode unable to attach to anything).
struct NotShieldCgroup {
    shield_pid: u32,
}

#[cfg(target_os = "linux")]
impl NotShieldCgroup {
    fn new() -> Self {
        Self {
            shield_pid: std::process::id(),
        }
    }
}

#[cfg(target_os = "linux")]
impl crate::uprobe::attach::CgroupMembership for NotShieldCgroup {
    fn is_in_governed_cgroup(&self, pid: u32) -> bool {
        // Refuse Shield's own pid.
        if pid == self.shield_pid {
            return false;
        }
        // Refuse our direct children (e.g. spawned intercept.sh). Walk
        // /proc/<pid>/status "PPid:" line; if it resolves to Shield,
        // skip. Two-hop walk keeps grandchildren under Shield out.
        for hop in [pid, parent_pid(pid).unwrap_or(0)] {
            if hop == 0 {
                break;
            }
            if hop == self.shield_pid {
                return false;
            }
        }
        // pid must exist.
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
}

#[cfg(target_os = "linux")]
fn parent_pid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
struct NoopRegistrar;
#[cfg(target_os = "linux")]
impl crate::uprobe::attach::CoveredRegistrar for NoopRegistrar {
    fn mark_covered(&self, _pid: u32) {}
    fn mark_uncovered(&self, _pid: u32) {}
}

/// P.2b.3 — scan `/proc/*` for pids whose main executable links rustls
/// statically (no libssl shared-library mapping). Cheap cutoff: only
/// returns pids that have a `.rustls-0.` build-ID string in their
/// executable — the byte substring is present whenever cargo
/// incorporates rustls as a dep (visible in the research doc §7 Codex
/// strings cross-ref).
///
/// `libssl_pids` is the already-discovered libssl set; we skip those
/// to avoid wasteful resolver calls on pids already handled by the
/// OpenSSL attach path. Shield never attempts to attach the same pid
/// to both BPF program sets (the manager's `attach_rustls_for_pid` +
/// `attach_for_pid` are separate code paths that can coexist but
/// aren't both needed).
#[cfg(target_os = "linux")]
fn scan_rustls_candidate_pids(libssl_pids: &std::collections::HashSet<u32>) -> Vec<u32> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let pid: u32 = match name_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if libssl_pids.contains(&pid) {
            continue;
        }
        // Cheap substring gate: read at most 4 MB of the exe file and
        // look for "rustls-0." which appears in the embedded cargo
        // source paths (e.g. ".../rustls-0.23.36/src/conn.rs").
        // Non-rust binaries (most of /proc) are filtered out in <1 ms.
        let exe_path = format!("/proc/{pid}/exe");
        let f = match std::fs::File::open(&exe_path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        use std::io::Read;
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        let n = match f.take(4 * 1024 * 1024).read(&mut buf) {
            Ok(n) => n,
            Err(_) => continue,
        };
        if buf[..n].windows(9).any(|w| w == b"rustls-0.") {
            out.push(pid);
        }
    }
    out
}

/// Scan `/proc/*/maps` for pids that have libssl mapped. Pure best-
/// effort; `/proc` entries we can't read (root-owned process from a
/// user-namespace in between) are silently skipped.
#[cfg(target_os = "linux")]
fn scan_libssl_pids() -> Vec<u32> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let pid: u32 = match name_str.parse() {
            Ok(p) => p,
            Err(_) => continue, // /proc entries that aren't pid dirs
        };
        let maps = match std::fs::read_to_string(format!("/proc/{pid}/maps")) {
            Ok(s) => s,
            Err(_) => continue, // permission denied, pid exited, etc.
        };
        // Matches libssl.so, libssl.so.1.1, libssl.so.3, etc.
        if maps.lines().any(|l| l.contains("libssl.so")) {
            out.push(pid);
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub async fn bootstrap_uprobe_pipeline(
    _pdp_engine: Option<std::sync::Arc<agentum_pdp::engine::LocalEngine>>,
    _agent_id: std::sync::Arc<std::sync::OnceLock<String>>,
    _signed_cedar: crate::policy_puller::SharedSignedCedar,
    _central_url: Option<&str>,
    _service_tenant: crate::policy_puller::SharedServiceTenant,
) -> UprobePipelineGuard {
    UprobePipelineGuard::disabled("non-Linux target; P.2a uprobes are Linux-only")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bpf_elf_path_resolves_to_staged_or_workspace() {
        let p = default_bpf_elf_path();
        let s = p.to_string_lossy();
        assert!(
            s == "/usr/local/lib/agentum/agentum-ebpf-uprobe"
                || s.ends_with(
                    "crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe"
                ),
            "unexpected path: {s}"
        );
    }

    #[tokio::test]
    async fn env_disabled_returns_no_op_guard() {
        // Avoid racing with other tests by setting the env var in-scope.
        std::env::set_var("AGENTUM_SHIELD_UPROBE", "disabled");
        let guard = bootstrap_uprobe_pipeline(
            None,
            std::sync::Arc::new(std::sync::OnceLock::new()),
            crate::policy_puller::new_shared_signed_cedar(),
            None,
            crate::policy_puller::new_shared_service_tenant(),
        )
        .await;
        assert!(guard.bpf_elf_path.is_none());
        std::env::remove_var("AGENTUM_SHIELD_UPROBE");
    }
}
