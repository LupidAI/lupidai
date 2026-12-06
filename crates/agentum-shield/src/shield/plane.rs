//! Pure decision logic for the daemon's data-plane wiring.
//!
//! Everything here is side-effect free (filesystem probes are injected) so
//! the startup decisions that went wrong in the live Ubuntu 26.04 E2E are
//! unit-testable:
//!
//! * **H1**: honest tier selection. `agentum-shield-proxy` has no BPF
//!   code and only recovers the original destination via `SO_ORIGINAL_DST`
//!   (netfilter REDIRECT), so Tier 1 (eBPF cgroup/connect4+6) can never work
//!   with it. Only `agentum-gateway --features ebpf` embeds the connect4
//!   program. [`select_tier`] encodes that, and `scripts/intercept.sh`'s
//!   `detect_tier` mirrors it.
//! * **C2**: whether to write a system-wide `HTTPS_PROXY`
//!   ([`decide_system_proxy`]). A transparent kernel tier makes it redundant,
//!   and the old code pointed it at `--proxy-port` (7070) where nothing
//!   listens.
//! * **H5**: which agent id the daemon syncs policy for
//!   ([`resolve_agent_id`]).

use std::path::{Path, PathBuf};

use crate::platform::preflight::EnforcementTier;

/// Port the endpoint data plane (`agentum-shield-proxy`, or the gateway's
/// transparent listener) listens on. Single source of truth shared with
/// `scripts/intercept.sh` (`PROXY_PORT`, overridable there via
/// `AGENTUM__SHIELD_PROXY_PORT`, which the supervisor sets from this value).
pub const DATA_PLANE_PORT: u16 = 7073;

/// Legacy `--proxy-port` default. Older daemons wrote
/// `HTTPS_PROXY=http://127.0.0.1:7070` into `/etc/environment`; the stale
/// cleanup must recognise it.
pub const LEGACY_PROXY_PORT: u16 = 7070;

/// Which binary `intercept.sh` will run as the endpoint data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPlaneKind {
    /// `agentum-shield-proxy` — SO_ORIGINAL_DST only, Tier 2 only.
    ShieldProxy,
    /// `agentum-gateway` — Tier 1 capable when built with `--features ebpf`.
    Gateway,
    /// Neither binary found (intercept.sh would try a dev build).
    Unknown,
}

impl DataPlaneKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::ShieldProxy => "agentum-shield-proxy",
            Self::Gateway => "agentum-gateway",
            Self::Unknown => "unknown (no data-plane binary found)",
        }
    }
}

/// Candidate paths for the two data-plane binaries, in the same order
/// `scripts/intercept.sh` searches them.
#[derive(Debug, Default, Clone)]
pub struct DataPlaneCandidates {
    pub shield_proxy: Vec<PathBuf>,
    pub gateway: Vec<PathBuf>,
    /// `AGENTUM_DATA_PLANE` override: `shield-proxy` | `gateway` | unset/auto.
    pub force: Option<String>,
}

/// Build the candidate list. `script_path` is the resolved `intercept.sh`
/// (its repo root, when it lives in a checkout, contributes `target/`
/// paths); `exe_dir` is the daemon's own directory (release installs put
/// every binary side by side in `/usr/local/bin`).
pub fn data_plane_candidates(
    script_path: Option<&Path>,
    exe_dir: Option<&Path>,
) -> DataPlaneCandidates {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let repo_root = script_path
        .and_then(Path::parent)
        .and_then(Path::parent)
        .filter(|root| root.join("Cargo.toml").is_file())
        .map(Path::to_path_buf);

    let build = |name: &str, env_key: &str| -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(p) = env(env_key) {
            v.push(PathBuf::from(p));
        }
        if let Some(root) = &repo_root {
            v.push(root.join("target").join("debug").join(name));
            v.push(root.join("target").join("release").join(name));
        }
        if let Some(dir) = exe_dir {
            v.push(dir.join(name));
        }
        v.push(PathBuf::from("/usr/local/bin").join(name));
        v.push(PathBuf::from("/usr/bin").join(name));
        v
    };

    DataPlaneCandidates {
        shield_proxy: build("agentum-shield-proxy", "AGENTUM_SHIELD_PROXY_BIN"),
        gateway: build("agentum-gateway", "AGENTUM_GATEWAY_BIN"),
        force: env("AGENTUM_DATA_PLANE"),
    }
}

/// Resolve which data plane intercept.sh will pick. Mirrors the script:
/// `AGENTUM_DATA_PLANE` wins, else shield-proxy is preferred over gateway.
pub fn detect_data_plane_with(
    c: &DataPlaneCandidates,
    is_exec: impl Fn(&Path) -> bool,
) -> DataPlaneKind {
    let has_sp = c.shield_proxy.iter().any(|p| is_exec(p));
    let has_gw = c.gateway.iter().any(|p| is_exec(p));
    match c.force.as_deref() {
        Some("gateway") if has_gw => DataPlaneKind::Gateway,
        Some("shield-proxy") if has_sp => DataPlaneKind::ShieldProxy,
        Some("gateway") | Some("shield-proxy") => DataPlaneKind::Unknown,
        _ if has_sp => DataPlaneKind::ShieldProxy,
        _ if has_gw => DataPlaneKind::Gateway,
        _ => DataPlaneKind::Unknown,
    }
}

/// Filesystem-backed [`detect_data_plane_with`].
pub fn detect_data_plane(c: &DataPlaneCandidates) -> DataPlaneKind {
    detect_data_plane_with(c, is_executable)
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

/// The tier the daemon will actually run, plus the concrete argument it
/// hands to `intercept.sh start <arg>` so the script cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierChoice {
    pub tier: EnforcementTier,
    pub intercept_arg: &'static str,
    /// N2: shield-proxy data plane on a Tier 1 host — the daemon attaches
    /// the eBPF cgroup/connect4+6 redirect itself (`tier1.rs`) on top of the
    /// Tier 2 netfilter rules intercept.sh installs (which stay as the
    /// fallback and keep dropping QUIC).
    pub ebpf_overlay: bool,
}

const IPTABLES: TierChoice = TierChoice {
    tier: EnforcementTier::Iptables,
    intercept_arg: "iptables",
    ebpf_overlay: false,
};
const IPTABLES_EBPF_OVERLAY: TierChoice = TierChoice {
    tier: EnforcementTier::Iptables,
    intercept_arg: "iptables",
    ebpf_overlay: true,
};
const EBPF: TierChoice = TierChoice {
    tier: EnforcementTier::Ebpf,
    intercept_arg: "ebpf",
    ebpf_overlay: false,
};

/// H1: pick the effective enforcement tier.
///
/// * `auto` + shield-proxy → Tier 2 netfilter rules, plus the daemon-attached
///   eBPF overlay when the host passes the Tier 1 preflight (N2).
/// * `auto` + no binary → Tier 2.
/// * `auto` + gateway → the host's best tier.
/// * `ebpf` + shield-proxy → Tier 2 rules + eBPF overlay (host must be Tier 1).
/// * `ebpf` on a host without Tier 1 prerequisites → hard error.
/// * `iptables` → Tier 2.
pub fn select_tier(
    requested: &str,
    host_best: EnforcementTier,
    plane: DataPlaneKind,
) -> Result<TierChoice, String> {
    if host_best == EnforcementTier::Unsupported {
        return Err("no kernel-level enforcement tier is available on this host".into());
    }
    match requested {
        "iptables" => Ok(IPTABLES),
        "auto" => match plane {
            DataPlaneKind::Gateway if host_best == EnforcementTier::Ebpf => Ok(EBPF),
            DataPlaneKind::ShieldProxy if host_best == EnforcementTier::Ebpf => {
                Ok(IPTABLES_EBPF_OVERLAY)
            }
            _ => Ok(IPTABLES),
        },
        "ebpf" => {
            if host_best != EnforcementTier::Ebpf {
                return Err(
                    "--intercept-tier ebpf requested but this host fails the Tier 1 preflight \
                     (see the tier1 blockers above); use --intercept-tier auto|iptables"
                        .into(),
                );
            }
            if plane == DataPlaneKind::ShieldProxy {
                return Ok(IPTABLES_EBPF_OVERLAY);
            }
            Ok(EBPF)
        }
        other => Err(format!(
            "--intercept-tier must be one of auto, ebpf, iptables (got '{other}')"
        )),
    }
}

/// State of the endpoint MITM listener after the supervisor step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmState {
    /// Daemon supervises intercept.sh and it started with a transparent
    /// kernel tier (Tier 1 or Tier 2).
    Supervised { tier: EnforcementTier },
    /// Supervision was requested but intercept.sh failed / is unsupported.
    SupervisorFailed,
    /// `--no-intercept`: someone else runs the data plane. `listener_up`
    /// is whether anything accepts on [`DATA_PLANE_PORT`].
    External { listener_up: bool },
}

/// What to do with the system-wide `HTTPS_PROXY` in `/etc/environment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemProxyAction {
    /// Write `HTTPS_PROXY=http://127.0.0.1:<port>` (explicit-proxy fallback).
    Configure { port: u16 },
    /// Do not configure; strip any entries a previous daemon run wrote.
    RemoveStale { reason: &'static str },
    /// Operator opted out (`--auto-proxy=false`): touch nothing.
    Leave,
}

/// C2: decide the system-proxy action.
///
/// A transparent kernel tier already redirects every TCP:443 connect, so an
/// env proxy is redundant — and pointing it anywhere that isn't listening
/// breaks every login shell (sudo curl, apt, pip). The only case that still
/// configures one is the explicit-proxy fallback: an externally run data
/// plane verified to be listening on [`DATA_PLANE_PORT`].
pub fn decide_system_proxy(auto_proxy: bool, mitm: MitmState) -> SystemProxyAction {
    if !auto_proxy {
        return SystemProxyAction::Leave;
    }
    match mitm {
        MitmState::Supervised {
            tier: EnforcementTier::Ebpf | EnforcementTier::Iptables,
        } => SystemProxyAction::RemoveStale {
            reason: "transparent kernel-level redirect is active; an env proxy is redundant",
        },
        MitmState::Supervised {
            tier: EnforcementTier::Unsupported,
        } => SystemProxyAction::RemoveStale {
            reason: "no transparent tier and no verified explicit-proxy listener",
        },
        MitmState::SupervisorFailed => SystemProxyAction::RemoveStale {
            reason: "the endpoint data plane did not start; nothing would serve the proxy",
        },
        MitmState::External { listener_up: true } => SystemProxyAction::Configure {
            port: DATA_PLANE_PORT,
        },
        MitmState::External { listener_up: false } => SystemProxyAction::RemoveStale {
            reason: "--no-intercept and nothing listens on the data-plane port",
        },
    }
}

/// Where the effective agent id came from (logged at startup).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentIdSource {
    /// `/device/enroll` response `agent_id` (project-owned `device:<host>`).
    Device,
    /// Device agent id cached from an earlier successful `/device/enroll`.
    CachedDevice,
    /// `/launcher/enroll` agent (`agentum-shield`, no project) — fallback.
    Launcher,
}

impl AgentIdSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Device => "device-enroll agent (project-bound)",
            Self::CachedDevice => "cached device-enroll agent (project-bound)",
            Self::Launcher => "launcher-enroll agent (fallback; not project-bound)",
        }
    }

    /// True when the id is the project-owned device agent — the only one
    /// safe to hand to shield-proxy as `AGENTUM__AGENT_ID` (otherwise the
    /// proxy keeps its device-keyed bundle route, which resolves the same
    /// device agent server-side).
    pub fn is_device_agent(self) -> bool {
        matches!(self, Self::Device | Self::CachedDevice)
    }
}

/// H5: choose THE agent id. Empty strings count as absent.
pub fn resolve_agent_id(
    device_agent_id: Option<&str>,
    cached_device_agent_id: Option<&str>,
    launcher_agent_id: Option<&str>,
) -> Option<(String, AgentIdSource)> {
    let non_empty = |v: Option<&str>| v.filter(|s| !s.trim().is_empty()).map(str::to_string);
    non_empty(device_agent_id)
        .map(|id| (id, AgentIdSource::Device))
        .or_else(|| non_empty(cached_device_agent_id).map(|id| (id, AgentIdSource::CachedDevice)))
        .or_else(|| non_empty(launcher_agent_id).map(|id| (id, AgentIdSource::Launcher)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cands(sp: &[&str], gw: &[&str], force: Option<&str>) -> DataPlaneCandidates {
        DataPlaneCandidates {
            shield_proxy: sp.iter().map(PathBuf::from).collect(),
            gateway: gw.iter().map(PathBuf::from).collect(),
            force: force.map(str::to_string),
        }
    }

    // ── data plane detection ────────────────────────────────────────────

    #[test]
    fn shield_proxy_preferred_over_gateway() {
        let c = cands(
            &["/usr/local/bin/agentum-shield-proxy"],
            &["/usr/local/bin/agentum-gateway"],
            None,
        );
        assert_eq!(
            detect_data_plane_with(&c, |_| true),
            DataPlaneKind::ShieldProxy
        );
    }

    #[test]
    fn gateway_when_only_gateway_present() {
        let c = cands(
            &["/nope/agentum-shield-proxy"],
            &["/usr/local/bin/agentum-gateway"],
            None,
        );
        let got = detect_data_plane_with(&c, |p| p.ends_with("agentum-gateway"));
        assert_eq!(got, DataPlaneKind::Gateway);
    }

    #[test]
    fn force_gateway_override_wins() {
        let c = cands(
            &["/a/agentum-shield-proxy"],
            &["/a/agentum-gateway"],
            Some("gateway"),
        );
        assert_eq!(detect_data_plane_with(&c, |_| true), DataPlaneKind::Gateway);
    }

    #[test]
    fn nothing_found_is_unknown() {
        let c = cands(&["/a/agentum-shield-proxy"], &["/a/agentum-gateway"], None);
        assert_eq!(
            detect_data_plane_with(&c, |_| false),
            DataPlaneKind::Unknown
        );
    }

    #[test]
    fn candidates_include_standard_install_locations() {
        let c = data_plane_candidates(None, Some(Path::new("/opt/x/bin")));
        assert!(c
            .shield_proxy
            .contains(&PathBuf::from("/usr/local/bin/agentum-shield-proxy")));
        assert!(c
            .shield_proxy
            .contains(&PathBuf::from("/opt/x/bin/agentum-shield-proxy")));
        assert!(c
            .gateway
            .contains(&PathBuf::from("/usr/bin/agentum-gateway")));
    }

    // ── H1 tier selection ───────────────────────────────────────────────

    #[test]
    fn auto_with_shield_proxy_on_tier1_host_adds_ebpf_overlay() {
        let got = select_tier("auto", EnforcementTier::Ebpf, DataPlaneKind::ShieldProxy)
            .expect("auto must succeed");
        // Tier 2 rules stay (fallback + QUIC drop); the daemon adds eBPF.
        assert_eq!(got.tier, EnforcementTier::Iptables);
        assert_eq!(got.intercept_arg, "iptables");
        assert!(got.ebpf_overlay);
        let t2 = select_tier(
            "auto",
            EnforcementTier::Iptables,
            DataPlaneKind::ShieldProxy,
        )
        .expect("ok");
        assert!(!t2.ebpf_overlay, "no overlay on a Tier 2-only host");
    }

    #[test]
    fn auto_with_gateway_uses_host_best() {
        let t1 = select_tier("auto", EnforcementTier::Ebpf, DataPlaneKind::Gateway).expect("ok");
        assert_eq!(t1.tier, EnforcementTier::Ebpf);
        assert_eq!(t1.intercept_arg, "ebpf");
        let t2 =
            select_tier("auto", EnforcementTier::Iptables, DataPlaneKind::Gateway).expect("ok");
        assert_eq!(t2.tier, EnforcementTier::Iptables);
    }

    #[test]
    fn auto_with_unknown_plane_is_tier2() {
        let got = select_tier("auto", EnforcementTier::Ebpf, DataPlaneKind::Unknown).expect("ok");
        assert_eq!(got.tier, EnforcementTier::Iptables);
    }

    #[test]
    fn forced_ebpf_with_shield_proxy_uses_overlay() {
        let got = select_tier("ebpf", EnforcementTier::Ebpf, DataPlaneKind::ShieldProxy)
            .expect("Tier 1 host");
        assert!(got.ebpf_overlay);
        assert_eq!(got.intercept_arg, "iptables");
        assert!(
            select_tier(
                "ebpf",
                EnforcementTier::Iptables,
                DataPlaneKind::ShieldProxy
            )
            .is_err(),
            "forced ebpf on a Tier 2-only host still fails"
        );
    }

    #[test]
    fn forced_ebpf_with_gateway_on_tier1_host_ok() {
        let got = select_tier("ebpf", EnforcementTier::Ebpf, DataPlaneKind::Gateway).expect("ok");
        assert_eq!(got.tier, EnforcementTier::Ebpf);
    }

    #[test]
    fn forced_ebpf_on_tier2_host_fails() {
        assert!(select_tier("ebpf", EnforcementTier::Iptables, DataPlaneKind::Gateway).is_err());
    }

    #[test]
    fn forced_iptables_always_tier2() {
        for plane in [
            DataPlaneKind::ShieldProxy,
            DataPlaneKind::Gateway,
            DataPlaneKind::Unknown,
        ] {
            let got = select_tier("iptables", EnforcementTier::Ebpf, plane).expect("ok");
            assert_eq!(got.tier, EnforcementTier::Iptables);
        }
    }

    #[test]
    fn invalid_tier_string_rejected() {
        assert!(select_tier("tier1", EnforcementTier::Ebpf, DataPlaneKind::Gateway).is_err());
    }

    #[test]
    fn unsupported_host_rejected() {
        assert!(select_tier(
            "auto",
            EnforcementTier::Unsupported,
            DataPlaneKind::ShieldProxy
        )
        .is_err());
    }

    // ── C2 system proxy decision ────────────────────────────────────────

    #[test]
    fn transparent_tier_never_configures_system_proxy() {
        for tier in [EnforcementTier::Ebpf, EnforcementTier::Iptables] {
            let got = decide_system_proxy(true, MitmState::Supervised { tier });
            assert!(
                matches!(got, SystemProxyAction::RemoveStale { .. }),
                "tier {tier:?} must strip, got {got:?}"
            );
        }
    }

    #[test]
    fn failed_supervisor_strips_and_does_not_configure() {
        let got = decide_system_proxy(true, MitmState::SupervisorFailed);
        assert!(matches!(got, SystemProxyAction::RemoveStale { .. }));
    }

    #[test]
    fn external_listener_configures_data_plane_port_not_legacy_7070() {
        let got = decide_system_proxy(true, MitmState::External { listener_up: true });
        assert_eq!(
            got,
            SystemProxyAction::Configure {
                port: DATA_PLANE_PORT
            }
        );
        assert_ne!(DATA_PLANE_PORT, LEGACY_PROXY_PORT);
    }

    #[test]
    fn external_without_listener_strips() {
        let got = decide_system_proxy(true, MitmState::External { listener_up: false });
        assert!(matches!(got, SystemProxyAction::RemoveStale { .. }));
    }

    #[test]
    fn auto_proxy_false_leaves_system_alone() {
        for m in [
            MitmState::Supervised {
                tier: EnforcementTier::Iptables,
            },
            MitmState::SupervisorFailed,
            MitmState::External { listener_up: true },
        ] {
            assert_eq!(decide_system_proxy(false, m), SystemProxyAction::Leave);
        }
    }

    // ── H5 agent id ─────────────────────────────────────────────────────

    #[test]
    fn device_agent_id_wins() {
        let got = resolve_agent_id(Some("agent-b"), Some("old-b"), Some("agent-a")).expect("some");
        assert_eq!(got, ("agent-b".to_string(), AgentIdSource::Device));
        assert!(got.1.is_device_agent());
    }

    #[test]
    fn cached_device_agent_used_when_fresh_absent() {
        let got = resolve_agent_id(None, Some("old-b"), Some("agent-a")).expect("some");
        assert_eq!(got, ("old-b".to_string(), AgentIdSource::CachedDevice));
    }

    #[test]
    fn launcher_agent_is_fallback_and_not_device_agent() {
        let got = resolve_agent_id(Some(""), None, Some("agent-a")).expect("some");
        assert_eq!(got, ("agent-a".to_string(), AgentIdSource::Launcher));
        assert!(!got.1.is_device_agent());
    }

    #[test]
    fn no_agent_id_at_all() {
        assert!(resolve_agent_id(None, None, None).is_none());
    }
}
