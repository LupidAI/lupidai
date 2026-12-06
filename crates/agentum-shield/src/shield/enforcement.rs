//! R90 — fail-CLOSED Tier-2 rules across daemon restarts.
//!
//! The daemon used to tear the `inet agentum_shield` table down on every
//! stop and only re-install it ~11 s into the next start (after
//! enrollment, PDP init and shield-proxy start), so `systemctl restart`,
//! upgrades, crash-restarts and boot all opened a window where non-root
//! HTTPS went DIRECT to the LLM, ungoverned.
//!
//! Now:
//!   * routine shutdown keeps the rules (`rollback_ephemeral_keep_netfilter`
//!     + `intercept.sh stop` with `AGENTUM_INTERCEPT_KEEP_NETFILTER=1`);
//!   * [`ensure_tier2_rules_early`] runs right after tier selection —
//!     BEFORE the uprobe bootstrap, enrollment and the data-plane start — and
//!     installs the ruleset only if it is missing (boot / first install /
//!     operator removed it). Until shield-proxy listens, redirected :443
//!     connections are refused: fail-closed.
//!   * `intercept.sh start` later re-installs the full ruleset (incl. R02
//!     corporate-proxy redirects) as an atomic replace.
//!
//! Permanently disabling governance is an explicit operator action:
//! `sudo agentum-shield netfilter uninstall` (after stopping the service)
//! or `install-shield.sh --uninstall`.

use std::sync::Mutex;

use crate::netfilter::InstallConfig;
use crate::shield_state::ShieldState;

/// The scope `intercept.sh start` will pick, resolved from the same env
/// it reads (the script inherits the daemon's env). `None` = cannot be
/// determined without the script's own logic (legacy `agent` mode with no
/// explicit `AGENTUM_AGENT_UID`) — skip the early install and let
/// intercept.sh do it.
///
/// Mirrors scripts/intercept.sh "F4 scope selection":
///   mode = $AGENTUM_SHIELD_INTERCEPT_MODE, else `exclude` when
///   $INVOCATION_ID (systemd) or $AGENTUM_INTERCEPT_FOREGROUND is set, else
///   `agent`. `exclude` → `--exclude-uid <proxy uid>`; the proxy runs in the
///   script's (= the daemon's) uid context on Tier 2.
pub(crate) fn early_scope(
    intercept_mode: Option<&str>,
    under_supervisor: bool,
    agent_uid_env: Option<&str>,
    proxy_uid: u32,
) -> Option<(Option<u32>, Option<u32>)> {
    let mode = match intercept_mode.map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => m,
        None if under_supervisor => "exclude",
        None => "agent",
    };
    if mode == "exclude" {
        return Some((Some(proxy_uid), None));
    }
    let uid = agent_uid_env.and_then(|v| v.trim().parse::<u32>().ok())?;
    Some((None, Some(uid)))
}

fn env_nonempty(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

/// Build the early-boot `InstallConfig` from the process environment, or
/// `None` when the scope can't be resolved here.
fn early_install_config(proxy_port: u16) -> Option<InstallConfig> {
    let under_supervisor = env_nonempty("INVOCATION_ID").is_some()
        || env_nonempty("AGENTUM_INTERCEPT_FOREGROUND").is_some();
    let mode = env_nonempty("AGENTUM_SHIELD_INTERCEPT_MODE");
    let agent_uid = env_nonempty("AGENTUM_AGENT_UID");
    let proxy_uid = current_euid();
    let (exclude_uid, agent_uid) = early_scope(
        mode.as_deref(),
        under_supervisor,
        agent_uid.as_deref(),
        proxy_uid,
    )?;
    Some(InstallConfig {
        proxy_port,
        agent_uid,
        exclude_uid,
        cgroup_path: None,
        // R02 corporate-proxy redirects need intercept.sh's resolution of
        // the upstream proxy host; it adds them when it re-installs.
        redirect_dests: Vec::new(),
    })
}

#[cfg(unix)]
fn current_euid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[cfg(not(unix))]
fn current_euid() -> u32 {
    0
}

/// Verify the Tier-2 ruleset is present; install it (atomically) if not.
/// Never removes anything. Failures are logged, not fatal — intercept.sh
/// re-attempts the install moments later and fails the data-plane start
/// loudly if netfilter is genuinely unusable.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_tier2_rules_early(state_arc: &Mutex<ShieldState>, proxy_port: u16) {
    use crate::netfilter::{Backend, IptablesLegacyBackend, NftBackend};
    use crate::platform::netfilter::{probe, NetfilterBackend};

    let backend: Box<dyn Backend> = match probe().recommended {
        NetfilterBackend::NftNative => Box::new(NftBackend),
        NetfilterBackend::IptablesLegacy => Box::new(IptablesLegacyBackend),
        NetfilterBackend::None => {
            tracing::warn!("R90: no netfilter backend; cannot pre-install Tier 2 rules");
            return;
        }
    };
    if backend.is_installed() {
        tracing::info!(
            backend = backend.name(),
            "Tier 2 ruleset already present from the previous run — kept (fail-closed across restart)"
        );
        return;
    }
    let Some(cfg) = early_install_config(proxy_port) else {
        tracing::warn!(
            "Tier 2 ruleset absent and the intercept scope (agent mode without \
             AGENTUM_AGENT_UID) can only be resolved by intercept.sh — rules will be \
             installed when the data plane starts"
        );
        return;
    };
    let Ok(mut state) = state_arc.lock() else {
        tracing::warn!("shield state lock poisoned; skipping early Tier 2 install");
        return;
    };
    // Re-load: `agentum-shield netfilter install` (another process) also
    // writes this journal.
    if let Ok(fresh) = ShieldState::load(state.path()) {
        *state = fresh;
    }
    match backend.install(&cfg, &mut state) {
        Ok(()) => tracing::info!(
            backend = backend.name(),
            exclude_uid = ?cfg.exclude_uid,
            agent_uid = ?cfg.agent_uid,
            proxy_port,
            "Tier 2 ruleset installed EARLY (before enrollment / data-plane start) — \
             redirected :443 is refused until shield-proxy listens (fail-closed)"
        ),
        Err(e) => tracing::warn!(
            backend = backend.name(),
            error = %e,
            "early Tier 2 install failed; intercept.sh will retry at data-plane start"
        ),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn ensure_tier2_rules_early(_state_arc: &Mutex<ShieldState>, _proxy_port: u16) {}

#[cfg(test)]
mod tests {
    use super::early_scope;

    #[test]
    fn systemd_default_is_exclude_proxy_uid() {
        assert_eq!(early_scope(None, true, None, 0), Some((Some(0), None)));
    }

    #[test]
    fn explicit_exclude_mode_wins_even_interactive() {
        assert_eq!(
            early_scope(Some("exclude"), false, None, 0),
            Some((Some(0), None))
        );
    }

    #[test]
    fn agent_mode_uses_explicit_agent_uid() {
        assert_eq!(
            early_scope(Some("agent"), true, Some("1000"), 0),
            Some((None, Some(1000)))
        );
        // Interactive (no supervisor) defaults to agent mode, like the script.
        assert_eq!(
            early_scope(None, false, Some(" 1001 "), 0),
            Some((None, Some(1001)))
        );
    }

    #[test]
    fn agent_mode_without_uid_defers_to_intercept_sh() {
        assert_eq!(early_scope(None, false, None, 0), None);
        assert_eq!(early_scope(Some("agent"), true, Some("nope"), 0), None);
    }

    #[test]
    fn blank_mode_falls_back_to_detection() {
        assert_eq!(
            early_scope(Some("  "), true, None, 7),
            Some((Some(7), None))
        );
    }
}
