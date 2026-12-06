//! Endpoint data-plane supervisor.
//!
//! On Linux the Agentum Shield daemon needs SOMETHING listening on
//! `127.0.0.1:proxy_port` so the system-wide HTTPS_PROXY redirect actually
//! intercepts traffic. The proven path for this is `scripts/intercept.sh`,
//! which sets up iptables/eBPF + spawns an endpoint data-plane binary.
//!
//! P.1a changed the binary intercept.sh prefers: it now picks
//! `agentum-shield-proxy` (the endpoint-dedicated, SNI-first
//! validate-then-passthrough binary) when available, and falls back to
//! `agentum-gateway` (the cloud gateway, used here for its MITM path
//! with CA install + Node/Python/OpenSSL body visibility). Either way
//! this supervisor is identical — it runs `intercept.sh start <tier>`
//! and respawns on unexpected exit.
//!
//! On macOS and Windows there is currently no equivalent path — real
//! cross-OS endpoint TLS MITM requires Phase 7.3 (Desktop Background Agent
//! using `NETransparentProxy` on macOS / `WinDivert` or `WFP` on Windows,
//! see REVIEW.md ISS-039). On those platforms `start()` returns
//! `Err(SupervisorError::Unsupported)` and the caller logs an actionable
//! instruction instead of pretending interception is active.
//!
//! The script the supervisor runs is `scripts/intercept.sh` from the
//! Agentum repo. The path is resolved in order:
//!   1. The `intercept_script` field on `SupervisorConfig` (explicit override).
//!   2. `AGENTUM__INTERCEPT_SCRIPT` env var.
//!   3. Sibling-of-launcher discovery: `<launcher_binary_dir>/../scripts/intercept.sh`.
//!   4. Repo-relative discovery (debug builds): `<launcher_binary_dir>/../../scripts/intercept.sh`.
//!   5. Standard install locations: `/usr/local/share/agentum/intercept.sh`,
//!      `/usr/share/agentum/intercept.sh` (release tarball / install-shield.sh).
//!
//! The first existing path wins. If none exist, `start()` fails clearly.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// Error returned when the supervisor cannot start.
#[derive(Debug)]
pub enum SupervisorError {
    /// Current OS has no supervised path. macOS/Windows users should look at
    /// REVIEW.md ISS-039 (Phase 7.3 Desktop Agent for NETransparentProxy /
    /// WinDivert / WFP). Shield logs a clear instruction and continues
    /// without traffic interception.
    Unsupported,
    /// Could not locate `intercept.sh`. Holds the comma-joined list of paths
    /// tried, for actionable diagnostics.
    ScriptNotFound(String),
    /// `intercept.sh start` exited non-zero (typically: not running as root,
    /// missing certs, or DB unreachable). Contains a short reason.
    StartFailed(String),
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => write!(
                f,
                "endpoint MITM supervision is not yet supported on this OS — \
                 see REVIEW.md ISS-039 (Phase 7.3 Desktop Agent for \
                 NETransparentProxy/WinDivert/WFP)"
            ),
            Self::ScriptNotFound(tried) => write!(f, "intercept.sh not found; tried: {tried}"),
            Self::StartFailed(reason) => write!(f, "intercept.sh exited immediately: {reason}"),
        }
    }
}

impl std::error::Error for SupervisorError {}

/// Configuration for `GatewaySupervisor`.
///
/// R23: `central_url` and `device_id` are required (not `Option`) because the
/// daemon already owns these truths — `central_url` from the `--gateway` CLI
/// flag, `device_id` from the `/api/v1/device/enroll` response. Routing them
/// through this struct eliminates the silent `localhost:7071` fallback in
/// `intercept.sh` and the `/etc/machine-id` fallback in the child proxy that
/// previously produced divergent identities.
#[derive(Clone, Debug)]
pub struct SupervisorConfig {
    /// Explicit path to `intercept.sh`. If `None`, the supervisor auto-detects.
    pub intercept_script: Option<PathBuf>,
    /// Enforcement tier to request from intercept.sh: "auto" | "ebpf" | "iptables".
    /// Defaults to "auto" — eBPF preferred when available, iptables fallback.
    pub tier: String,
    /// Central gateway URL the child `agentum-shield-proxy` should ship audit
    /// segments to. R23: propagated via `AGENTUM_CENTRAL_URL` env so the child
    /// inherits the daemon's `--gateway` value instead of `intercept.sh`'s
    /// `localhost:7071` shell fallback.
    pub central_url: String,
    /// Enrolled device UUID (from `/device/enroll`). R23: propagated via
    /// `AGENTUM__DEVICE_ID` env so the child proxy stops falling back to
    /// `/etc/machine-id`. Pair with R24's `identity.json` source of truth.
    pub device_id: String,
    /// C3-EP-4: optional service-principal HMAC secret hex
    /// (`AGENTUM_SERVICE_SECRET_HEX`). When present it is forwarded into the
    /// child env so the embedded `agentum-shield-proxy`'s segment shipper can
    /// authenticate to central's `service_auth_middleware`-gated `/api/v1/logs`.
    /// `None` leaves the child on the legacy operator credential path.
    pub service_secret_hex: Option<String>,
    /// H11: the daemon's API key, forwarded as `AGENTUM__API_KEY` so the
    /// child `agentum-shield-proxy` can start its own Cedar policy-sync loop
    /// (it only starts when `AGENTUM__GATEWAY_URL` + `AGENTUM__API_KEY` are
    /// both set). `AGENTUM__GATEWAY_URL` is always set from `central_url`.
    /// `None` omits the var.
    pub api_key: Option<String>,
    /// H5/H11: the project-bound device agent id (from `/device/enroll`),
    /// forwarded as `AGENTUM__AGENT_ID`. `None` omits the var so the proxy
    /// keeps its device-keyed bundle route (VG-17-S1), which resolves the
    /// same device agent server-side.
    pub agent_id: Option<String>,
    /// R06 (issue #5 WS1): path to the daemon's per-device credential file,
    /// forwarded as `AGENTUM__DEVICE_KEY_FILE` (a PATH — the key itself never
    /// rides in the child environment or on a command line). When set, the
    /// child proxy authenticates its bundle pull + audit shipping with the
    /// device key, so neither `AGENTUM_SERVICE_SECRET_HEX` nor
    /// `AGENTUM__API_KEY` is forwarded.
    pub device_key_file: Option<PathBuf>,
    /// Port the data plane listens on, forwarded as
    /// `AGENTUM__SHIELD_PROXY_PORT` (intercept.sh `PROXY_PORT`). Keeps the
    /// daemon's idea of the listener port and the script's in lock-step.
    pub data_plane_port: u16,
    /// Initial backoff between restart attempts; doubled on each consecutive
    /// failure up to `max_backoff`. Reset to this value after a child stays
    /// up at least 30 s.
    pub initial_backoff: Duration,
    /// Cap on backoff duration.
    pub max_backoff: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            intercept_script: None,
            tier: "auto".into(),
            central_url: String::new(),
            device_id: String::new(),
            service_secret_hex: None,
            api_key: None,
            agent_id: None,
            device_key_file: None,
            data_plane_port: 7073,
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(60),
        }
    }
}

/// Handle to a running supervisor task. Holding a `GatewaySupervisor` keeps
/// the supervised intercept.sh child alive; calling [`stop`] terminates it
/// and runs `intercept.sh stop` for cleanup.
pub struct GatewaySupervisor {
    script_path: PathBuf,
    // reason: held to keep the supervisor task alive for the supervisor's
    // lifetime; not read directly because shutdown is signalled via the
    // `shutdown` channel below.
    #[allow(dead_code)]
    join: JoinHandle<()>,
    shutdown: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
}

impl std::fmt::Debug for GatewaySupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewaySupervisor")
            .field("script_path", &self.script_path)
            .finish_non_exhaustive()
    }
}

impl GatewaySupervisor {
    /// Spawn the intercept.sh supervisor. On non-Linux this returns
    /// `SupervisorError::Unsupported` immediately — the caller should log a
    /// clear instruction (see `shield.rs`) but continue running the rest
    /// of Shield (enrollment, CA install, MCP autoconfig, PDP, heartbeat
    /// all still work without a local MITM proxy).
    pub async fn start(config: SupervisorConfig) -> Result<Self, SupervisorError> {
        if !cfg!(target_os = "linux") {
            return Err(SupervisorError::Unsupported);
        }

        let script_path = resolve_intercept_script(config.intercept_script.as_deref())
            .map_err(SupervisorError::ScriptNotFound)?;

        // Trial-start: invoke `intercept.sh start <tier>` once, capture the
        // exit code. intercept.sh itself spawns the gateway as a daemon and
        // returns quickly — a non-zero exit means setup failed (no sudo,
        // no certs, etc.) and we should fail loudly rather than enter a
        // restart loop on a misconfigured host.
        //
        // R23: env vars come from `build_intercept_command` — single source of
        // truth so the supervisor_loop respawn path and the unit test exercise
        // the same env-propagation logic the daemon's first start uses.
        let trial_env = ChildEnv::from_config(&config);
        let start_status = build_intercept_command(&script_path, &trial_env)
            .status()
            .await
            .map_err(|e| SupervisorError::StartFailed(format!("spawn: {e}")))?;

        if !start_status.success() {
            return Err(SupervisorError::StartFailed(format!(
                "intercept.sh start exited with {}",
                start_status
            )));
        }

        tracing::info!(
            script = %script_path.display(),
            tier = config.tier,
            "endpoint MITM supervisor started (intercept.sh)"
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let shutdown = Arc::new(Mutex::new(Some(shutdown_tx)));
        let supervised_script = script_path.clone();
        let supervised_env = trial_env;
        let initial_backoff = config.initial_backoff;
        let max_backoff = config.max_backoff;

        let join = tokio::spawn(async move {
            supervisor_loop(
                supervised_script,
                supervised_env,
                initial_backoff,
                max_backoff,
                shutdown_rx,
            )
            .await;
        });

        Ok(Self {
            script_path,
            join,
            shutdown,
        })
    }

    /// Stop the supervised intercept.sh child and run its cleanup
    /// (`intercept.sh stop`). Idempotent: safe to call multiple times.
    ///
    /// R90: the netfilter REDIRECT / QUIC-DROP rules are deliberately KEPT
    /// (`AGENTUM_INTERCEPT_KEEP_NETFILTER=1`). A daemon stop is almost
    /// always a restart / upgrade / crash-recovery; tearing the rules down
    /// here let non-root HTTPS go direct (fail-OPEN) until the next start
    /// re-installed them ~11 s later. With them kept, :443 hits a closed
    /// :7073 and is refused (fail-CLOSED). Removing governance is an
    /// explicit operator action: `agentum-shield netfilter uninstall` or
    /// `install-shield.sh --uninstall`.
    pub async fn stop(&self) {
        // Signal the supervisor loop to exit (so it stops respawning).
        if let Some(tx) = self.shutdown.lock().await.take() {
            let _ = tx.send(());
        }

        // Run intercept.sh stop to kill the data-plane child, remove the CA
        // cert from the system trust store, etc. (netfilter rules stay —
        // see above). We best-effort log on failure rather than
        // propagating.
        match build_stop_command(&self.script_path).status().await {
            Ok(s) if s.success() => {
                tracing::info!(
                    "endpoint MITM supervisor stopped (intercept.sh stop; netfilter rules kept — fail-closed until restart)"
                );
            }
            Ok(s) => {
                tracing::warn!(status = ?s, "intercept.sh stop exited non-zero (rules may persist)");
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to invoke intercept.sh stop");
            }
        }
    }

    /// The path the supervisor resolved for `intercept.sh`. For tests + logging.
    pub fn script_path(&self) -> &Path {
        &self.script_path
    }

    /// Test/observability helper. Aborts the supervisor task without running
    /// `intercept.sh stop` — use [`stop`] in production.
    // reason: kept as a test/observability helper even when no current call
    // site exercises it.
    #[doc(hidden)]
    #[allow(dead_code)]
    pub fn abort(&self) {
        self.join.abort();
    }
}

/// Background loop. intercept.sh on first start spawns the gateway as a
/// daemon and returns; the daemon's PID is stored in `/tmp/agentum-intercept.pid`.
/// The loop polls that file every 5 s — if the PID is no longer alive it
/// re-runs `intercept.sh start <tier>` after a backoff. Backoff doubles on
/// consecutive failures, resets after a child stays up ≥ 30 s.
async fn supervisor_loop(
    script_path: PathBuf,
    child_env: ChildEnv,
    initial_backoff: Duration,
    max_backoff: Duration,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    // Honor the same override intercept.sh reads so the supervisor watches
    // the PID file the script actually wrote — under the systemd unit,
    // /etc/default/agentum-shield sets AGENTUM_INTERCEPT_PID to a path under
    // /var/lib/agentum (PrivateTmp=yes isolates /tmp per-service anyway).
    // Before this fix the supervisor hardcoded /tmp/agentum-intercept.pid
    // and saw a perpetual "dead child", spinning the restart loop every 10 s.
    let pid_file_buf = std::env::var("AGENTUM_INTERCEPT_PID")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/tmp/agentum-intercept.pid"));
    let pid_file = pid_file_buf.as_path();
    let mut backoff = initial_backoff;
    let mut last_alive_at = std::time::Instant::now();

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::debug!("supervisor loop received shutdown");
                return;
            }
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }

        if intercept_pid_alive(pid_file) {
            // Healthy child has been up for ≥ 30 s — reset backoff so a one-off
            // startup hiccup doesn't permanently inflate the restart delay.
            if last_alive_at.elapsed() >= Duration::from_secs(30) {
                backoff = initial_backoff;
            }
            continue;
        }

        tracing::warn!(
            backoff_ms = backoff.as_millis(),
            "intercept.sh child not alive — restarting after backoff"
        );

        // Sleep with cancellation: if shutdown fires during backoff, exit.
        tokio::select! {
            _ = &mut shutdown => return,
            _ = tokio::time::sleep(backoff) => {}
        }

        match build_intercept_command(&script_path, &child_env)
            .status()
            .await
        {
            Ok(s) if s.success() => {
                tracing::info!("intercept.sh restarted successfully");
                last_alive_at = std::time::Instant::now();
                // Backoff stays at current value until the new child has been
                // up ≥ 30 s — protects against thrash if start succeeds but
                // gateway crashes immediately.
            }
            Ok(s) => {
                tracing::warn!(status = ?s, backoff_ms = backoff.as_millis(), "intercept.sh restart failed");
                backoff = (backoff * 2).min(max_backoff);
            }
            Err(e) => {
                tracing::warn!(error = %e, backoff_ms = backoff.as_millis(), "intercept.sh restart errored");
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

fn intercept_pid_alive(pid_file: &Path) -> bool {
    let Ok(pid_str) = std::fs::read_to_string(pid_file) else {
        return false;
    };
    let Ok(pid) = pid_str.trim().parse::<i32>() else {
        return false;
    };
    if pid <= 0 {
        return false;
    }

    // signal 0 is the standard "is this PID alive?" probe — no signal is
    // delivered, the syscall just returns success/EPERM/ESRCH. Linux only
    // (the supervisor itself only runs on Linux per `start()`'s gate).
    #[cfg(unix)]
    {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Build the `Command` used to invoke `intercept.sh start <tier>`, with the
/// R23 env vars set. Extracted as a standalone helper so the trial-start path
/// (`GatewaySupervisor::start`), the respawn path (`supervisor_loop`), and the
/// unit test all share the same env-propagation logic. The child inherits
/// `AGENTUM_CENTRAL_URL` and `AGENTUM__DEVICE_ID` from the daemon's truth —
/// `intercept.sh`'s top-of-script guard now refuses to start without the
/// former, and the embedded `agentum-shield-proxy` reads the latter rather
/// than falling back to `/etc/machine-id`.
///
/// C3-EP-4: when the daemon was given `AGENTUM_SERVICE_SECRET_HEX`, forward it
/// explicitly so the child `agentum-shield-proxy`'s endpoint segment shipper can
/// authenticate to central's `service_auth_middleware`-gated `/api/v1/logs`.
/// `intercept.sh` enumerates a clean env for the child, so the inherited daemon
/// var would otherwise be dropped and the shipper would 401 → quarantine. The
/// belt-and-suspenders `.env()` here makes the credential explicit even when the
/// shell pass-through is in place. `None` leaves the var unset so the proxy's
/// `resolve_service_secret()` cleanly falls back to the legacy operator path.
///
/// H11: also forwards the proxy's policy-sync configuration —
/// `AGENTUM__GATEWAY_URL` (= central URL), `AGENTUM__API_KEY` and
/// `AGENTUM__AGENT_ID` (each only when present / non-empty) — plus
/// `AGENTUM__SHIELD_PROXY_PORT` so intercept.sh listens where the daemon
/// expects.
/// R90: env var that tells `intercept.sh stop` to leave the netfilter
/// rules (and the cgroup they may match on) in place. Only the daemon's
/// routine shutdown sets it; an operator running `intercept.sh stop` by
/// hand still gets the full teardown.
pub const KEEP_NETFILTER_ENV: &str = "AGENTUM_INTERCEPT_KEEP_NETFILTER";

/// `intercept.sh stop` as run by the daemon on shutdown (R90: keeps rules).
fn build_stop_command(script_path: &Path) -> Command {
    let mut cmd = Command::new("bash");
    cmd.arg(script_path)
        .arg("stop")
        .env(KEEP_NETFILTER_ENV, "1");
    cmd
}

fn build_intercept_command(script_path: &Path, child_env: &ChildEnv) -> Command {
    let mut cmd = Command::new("bash");
    cmd.arg(script_path)
        .arg("start")
        .arg(&child_env.tier)
        .env("AGENTUM_CENTRAL_URL", &child_env.central_url)
        .env("AGENTUM__DEVICE_ID", &child_env.device_id)
        .env(
            "AGENTUM__SHIELD_PROXY_PORT",
            child_env.data_plane_port.to_string(),
        );
    if !child_env.central_url.is_empty() {
        cmd.env("AGENTUM__GATEWAY_URL", &child_env.central_url);
    }
    if let Some(secret) = child_env.service_secret_hex.as_deref() {
        cmd.env("AGENTUM_SERVICE_SECRET_HEX", secret);
    }
    if let Some(key) = child_env.api_key.as_deref().filter(|k| !k.is_empty()) {
        cmd.env("AGENTUM__API_KEY", key);
    }
    if let Some(agent) = child_env.agent_id.as_deref().filter(|a| !a.is_empty()) {
        cmd.env("AGENTUM__AGENT_ID", agent);
    }
    if let Some(path) = child_env.device_key_file.as_deref() {
        cmd.env(agentum_core::device_credential::DEVICE_KEY_FILE_ENV, path);
    }
    cmd
}

/// Env-propagation bundle handed to the child `intercept.sh`. Groups the
/// daemon-owned truths forwarded into the child env so the trial-start path
/// (`GatewaySupervisor::start`) and the respawn path (`supervisor_loop`) plumb
/// the same set without exceeding the argument-count lint.
#[derive(Clone, Debug)]
struct ChildEnv {
    /// Enforcement tier passed as the `start <tier>` argument.
    tier: String,
    /// `AGENTUM_CENTRAL_URL` — the daemon's `--gateway` value.
    central_url: String,
    /// `AGENTUM__DEVICE_ID` — the enrolled device UUID.
    device_id: String,
    /// `AGENTUM_SERVICE_SECRET_HEX` — service-principal secret (C3-EP-4).
    /// `None` omits the var so the child falls back to the legacy path.
    service_secret_hex: Option<String>,
    /// `AGENTUM__API_KEY` (H11). `None` omits the var.
    api_key: Option<String>,
    /// `AGENTUM__AGENT_ID` (H5/H11). `None` omits the var.
    agent_id: Option<String>,
    /// `AGENTUM__DEVICE_KEY_FILE` (R06). `None` omits the var.
    device_key_file: Option<PathBuf>,
    /// `AGENTUM__SHIELD_PROXY_PORT`.
    data_plane_port: u16,
}

impl ChildEnv {
    fn from_config(config: &SupervisorConfig) -> Self {
        Self {
            tier: config.tier.clone(),
            central_url: config.central_url.clone(),
            device_id: config.device_id.clone(),
            // R06: with a device key the child needs neither shared secret
            // nor a copy of the key in its environment.
            service_secret_hex: config
                .service_secret_hex
                .clone()
                .filter(|_| config.device_key_file.is_none()),
            api_key: config
                .api_key
                .clone()
                .filter(|_| config.device_key_file.is_none()),
            agent_id: config.agent_id.clone(),
            device_key_file: config.device_key_file.clone(),
            data_plane_port: config.data_plane_port,
        }
    }
}

/// Resolve the path to `scripts/intercept.sh` from (in order): an explicit
/// override; the `AGENTUM__INTERCEPT_SCRIPT` env var; sibling-of-launcher
/// discovery; repo-relative discovery (debug builds run from `target/`).
/// Returns the joined "tried paths" string on failure for clear diagnostics.
pub(crate) fn resolve_intercept_script(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let mut tried: Vec<PathBuf> = Vec::new();

    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        tried.push(p.to_path_buf());
    }

    if let Ok(env_path) = std::env::var("AGENTUM__INTERCEPT_SCRIPT") {
        let p = PathBuf::from(env_path);
        if p.exists() {
            return Ok(p);
        }
        tried.push(p);
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // Production layout: <prefix>/bin/agentum-shield → <prefix>/share/agentum/intercept.sh
            let prod = dir
                .join("..")
                .join("share")
                .join("agentum")
                .join("intercept.sh");
            if prod.exists() {
                return Ok(prod);
            }
            tried.push(prod);

            // Sibling layout: <prefix>/agentum-shield + <prefix>/scripts/intercept.sh
            let sib = dir.join("..").join("scripts").join("intercept.sh");
            if sib.exists() {
                return Ok(sib);
            }
            tried.push(sib);

            // Debug-build layout: target/debug/agentum-shield → ../../scripts/intercept.sh
            let dev = dir
                .join("..")
                .join("..")
                .join("scripts")
                .join("intercept.sh");
            if dev.exists() {
                return Ok(dev);
            }
            tried.push(dev);
        }
    }

    // M6: standard install locations, independent of where the daemon
    // binary lives (e.g. /usr/bin/agentum-shield + tarball-installed
    // /usr/local/share/agentum/intercept.sh).
    for p in [
        "/usr/local/share/agentum/intercept.sh",
        "/usr/share/agentum/intercept.sh",
    ] {
        let p = PathBuf::from(p);
        if p.exists() {
            return Ok(p);
        }
        tried.push(p);
    }

    let summary = tried
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Err(if summary.is_empty() {
        "<no candidate paths>".into()
    } else {
        summary
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_override_returns_existing_path() {
        // Create a real temp file so the test does not depend on cwd or the
        // resolution of file!() under the test harness's working directory.
        let mut tmp = std::env::temp_dir();
        tmp.push(format!("agentum-supervisor-test-{}.sh", std::process::id()));
        std::fs::write(&tmp, "#!/usr/bin/env bash\nexit 0\n").expect("write temp script");
        let resolved = resolve_intercept_script(Some(&tmp)).expect("explicit path should resolve");
        assert_eq!(resolved, tmp);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn missing_explicit_falls_back_through_env() {
        let _env_lock = crate::test_env::lock();
        let nope = PathBuf::from("/definitely/does/not/exist/intercept.sh");
        // Env var also non-existent; expect Err with both paths in the message.
        std::env::remove_var("AGENTUM__INTERCEPT_SCRIPT");
        let result = resolve_intercept_script(Some(&nope));
        // May succeed via auto-detection of the actual scripts/intercept.sh
        // when the test runs from a checkout; assert: either Ok with a path
        // ending in scripts/intercept.sh, or Err mentioning the bogus path.
        match result {
            Ok(p) => assert!(
                p.ends_with("scripts/intercept.sh"),
                "auto-detected: {}",
                p.display()
            ),
            Err(msg) => assert!(msg.contains("definitely/does/not/exist"), "msg: {msg}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn start_returns_unsupported_off_linux() {
        let cfg = SupervisorConfig::default();
        let err = GatewaySupervisor::start(cfg)
            .await
            .expect_err("must error off-Linux");
        assert!(matches!(err, SupervisorError::Unsupported), "got: {err:?}");
    }

    /// R23: Verify `build_intercept_command` plumbs both env vars into the
    /// child `Command` so the spawned `intercept.sh` (and its descendant
    /// `agentum-shield-proxy`) inherit the daemon's truth instead of falling
    /// back to `localhost:7071` / `/etc/machine-id`. Asserting on
    /// `Command::get_envs()` directly is the highest-fidelity check available
    /// at unit-test scope — a real exec+printenv round-trip is covered by
    /// VM-level integration on the agentum-vm host.
    #[test]
    fn build_intercept_command_sets_central_url_and_device_id_envs() {
        use std::ffi::OsStr;

        let script = PathBuf::from("/opt/agentum/share/agentum/intercept.sh");
        let central_url = "http://10.0.2.2:7071";
        let device_id = "dc3853e0-599c-4b9d-815b-6f7114353ccb";
        let secret_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let cmd = build_intercept_command(
            &script,
            &ChildEnv {
                tier: "auto".into(),
                central_url: central_url.into(),
                device_id: device_id.into(),
                service_secret_hex: Some(secret_hex.into()),
                api_key: None,
                agent_id: None,
                device_key_file: None,
                data_plane_port: 7073,
            },
        );
        let envs: std::collections::HashMap<&OsStr, Option<&OsStr>> =
            cmd.as_std().get_envs().collect();

        assert_eq!(
            envs.get(OsStr::new("AGENTUM_CENTRAL_URL"))
                .copied()
                .flatten(),
            Some(OsStr::new(central_url)),
            "AGENTUM_CENTRAL_URL must be plumbed into the child Command"
        );
        assert_eq!(
            envs.get(OsStr::new("AGENTUM__DEVICE_ID"))
                .copied()
                .flatten(),
            Some(OsStr::new(device_id)),
            "AGENTUM__DEVICE_ID must be plumbed into the child Command"
        );
        // C3-EP-4: the service secret must reach the child when present so the
        // segment shipper can authenticate to /api/v1/logs.
        assert_eq!(
            envs.get(OsStr::new("AGENTUM_SERVICE_SECRET_HEX"))
                .copied()
                .flatten(),
            Some(OsStr::new(secret_hex)),
            "AGENTUM_SERVICE_SECRET_HEX must be plumbed into the child Command when present"
        );
    }

    /// C3-EP-4: when the daemon has no service secret, the var must NOT be set
    /// on the child `Command` — leaving the child's `resolve_service_secret()`
    /// to fall back cleanly to the legacy operator credential path rather than
    /// seeing an empty/garbage value.
    #[test]
    fn build_intercept_command_omits_service_secret_when_absent() {
        use std::ffi::OsStr;

        let script = PathBuf::from("/opt/agentum/share/agentum/intercept.sh");
        let cmd = build_intercept_command(
            &script,
            &ChildEnv {
                tier: "auto".into(),
                central_url: "http://10.0.2.2:7071".into(),
                device_id: "dc3853e0-599c-4b9d-815b-6f7114353ccb".into(),
                service_secret_hex: None,
                api_key: None,
                agent_id: None,
                device_key_file: None,
                data_plane_port: 7073,
            },
        );
        let envs: std::collections::HashMap<&OsStr, Option<&OsStr>> =
            cmd.as_std().get_envs().collect();

        assert!(
            !envs.contains_key(OsStr::new("AGENTUM_SERVICE_SECRET_HEX")),
            "AGENTUM_SERVICE_SECRET_HEX must be absent from the child Command when None"
        );
    }

    /// R06 (issue #5 WS1): with a device-key file the child gets only the
    /// file PATH — never the shared service secret, never a copy of the key.
    #[test]
    fn r06_device_key_file_replaces_secrets_in_child_env() {
        use std::ffi::OsStr;

        let cfg = SupervisorConfig {
            central_url: "https://central.example".into(),
            device_id: "dev-1".into(),
            service_secret_hex: Some("ab".repeat(32)),
            api_key: Some("agk_device_key_plaintext".into()),
            device_key_file: Some(PathBuf::from("/var/lib/agentum/.agentum/device_key.json")),
            ..Default::default()
        };
        let cmd = build_intercept_command(
            Path::new("/opt/agentum/intercept.sh"),
            &ChildEnv::from_config(&cfg),
        );
        let envs: std::collections::HashMap<&OsStr, Option<&OsStr>> =
            cmd.as_std().get_envs().collect();
        assert_eq!(
            envs.get(OsStr::new("AGENTUM__DEVICE_KEY_FILE"))
                .copied()
                .flatten(),
            Some(OsStr::new("/var/lib/agentum/.agentum/device_key.json"))
        );
        assert!(!envs.contains_key(OsStr::new("AGENTUM_SERVICE_SECRET_HEX")));
        assert!(!envs.contains_key(OsStr::new("AGENTUM__API_KEY")));

        // Without a device key the legacy forwarding is unchanged.
        let legacy = SupervisorConfig {
            device_key_file: None,
            ..cfg
        };
        let cmd = build_intercept_command(
            Path::new("/opt/agentum/intercept.sh"),
            &ChildEnv::from_config(&legacy),
        );
        let envs: std::collections::HashMap<&OsStr, Option<&OsStr>> =
            cmd.as_std().get_envs().collect();
        assert!(envs.contains_key(OsStr::new("AGENTUM_SERVICE_SECRET_HEX")));
        assert!(envs.contains_key(OsStr::new("AGENTUM__API_KEY")));
        assert!(!envs.contains_key(OsStr::new("AGENTUM__DEVICE_KEY_FILE")));
    }

    /// R23: Sanity-check that `SupervisorConfig::default()` leaves both
    /// env-bound fields empty — production callers always populate them from
    /// `--gateway` + the `/device/enroll` response (see `shield/run.rs`); an
    /// empty value here would surface as a clear failure rather than silently
    /// fabricating a wrong identity.
    #[test]
    fn supervisor_config_default_leaves_env_fields_empty() {
        let def = SupervisorConfig::default();
        assert!(def.central_url.is_empty());
        assert!(def.device_id.is_empty());
        assert!(def.service_secret_hex.is_none());
        assert!(def.api_key.is_none());
        assert!(def.agent_id.is_none());
        assert_eq!(def.data_plane_port, 7073);
    }

    fn env_map(cmd: &Command) -> std::collections::HashMap<String, Option<String>> {
        cmd.as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    /// H11: the proxy's policy-sync configuration reaches the child env —
    /// shield-proxy only starts its Cedar sync loop when GATEWAY_URL +
    /// API_KEY are both present, and binds to AGENTUM__AGENT_ID when set.
    #[test]
    fn build_intercept_command_forwards_policy_sync_config() {
        let cfg = SupervisorConfig {
            central_url: "https://central.example:7071".into(),
            device_id: "dev-1".into(),
            api_key: Some("sk-operator".into()),
            agent_id: Some("agent-device-b".into()),
            data_plane_port: 7073,
            ..Default::default()
        };
        let cmd = build_intercept_command(
            Path::new("/usr/local/share/agentum/intercept.sh"),
            &ChildEnv::from_config(&cfg),
        );
        let envs = env_map(&cmd);
        let get = |k: &str| envs.get(k).cloned().flatten();
        assert_eq!(
            get("AGENTUM__GATEWAY_URL").as_deref(),
            Some("https://central.example:7071")
        );
        assert_eq!(get("AGENTUM__API_KEY").as_deref(), Some("sk-operator"));
        assert_eq!(get("AGENTUM__AGENT_ID").as_deref(), Some("agent-device-b"));
        assert_eq!(get("AGENTUM__SHIELD_PROXY_PORT").as_deref(), Some("7073"));
        // Existing R23 vars are untouched.
        assert_eq!(
            get("AGENTUM_CENTRAL_URL").as_deref(),
            Some("https://central.example:7071")
        );
        assert_eq!(get("AGENTUM__DEVICE_ID").as_deref(), Some("dev-1"));
    }

    /// H5: without a device-agent id the child must NOT get
    /// AGENTUM__AGENT_ID (it keeps the device-keyed bundle route), and an
    /// absent/empty API key is omitted rather than passed as "".
    #[test]
    fn build_intercept_command_omits_absent_agent_and_key() {
        let cfg = SupervisorConfig {
            central_url: "https://central.example:7071".into(),
            device_id: "dev-1".into(),
            api_key: Some(String::new()),
            agent_id: None,
            ..Default::default()
        };
        let cmd = build_intercept_command(
            Path::new("/usr/local/share/agentum/intercept.sh"),
            &ChildEnv::from_config(&cfg),
        );
        let envs = env_map(&cmd);
        assert!(!envs.contains_key("AGENTUM__AGENT_ID"));
        assert!(!envs.contains_key("AGENTUM__API_KEY"));
        assert!(envs.contains_key("AGENTUM__GATEWAY_URL"));
    }

    /// The trial-start args carry the concrete tier the daemon chose (H1:
    /// "iptables" with shield-proxy), so intercept.sh cannot re-decide.
    #[test]
    fn build_intercept_command_passes_tier_argument() {
        let cfg = SupervisorConfig {
            tier: "iptables".into(),
            ..Default::default()
        };
        let cmd =
            build_intercept_command(Path::new("/x/intercept.sh"), &ChildEnv::from_config(&cfg));
        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["/x/intercept.sh", "start", "iptables"]);
    }

    #[test]
    fn daemon_stop_keeps_netfilter_rules() {
        // R90: the daemon's shutdown path must ask intercept.sh to keep the
        // REDIRECT rules — a restart must fail CLOSED, never open.
        use std::ffi::OsStr;
        let script = PathBuf::from("/usr/local/share/agentum/intercept.sh");
        let cmd = build_stop_command(&script);
        let std_cmd = cmd.as_std();
        let args: Vec<&OsStr> = std_cmd.get_args().collect();
        assert_eq!(args, vec![script.as_os_str(), OsStr::new("stop")]);
        let keep = std_cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new(KEEP_NETFILTER_ENV))
            .and_then(|(_, v)| v);
        assert_eq!(keep, Some(OsStr::new("1")));
    }
}
