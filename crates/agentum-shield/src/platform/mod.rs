//! Platform abstraction for the Linux agent.
//!
//! Linux is the currently-supported platform. macOS and Windows modules are
//! present as compiling stubs so the workspace still builds on those targets,
//! but every function in them returns an `unsupported` error with a pointer
//! to the future-scope tracking issue. This keeps Linux code free of
//! `#[cfg(target_os = ...)]` soup in the callers while leaving anchor points
//! for when we pick Mac/Windows back up.
//!
//! Adding new platform surface:
//! 1. Add the function signature to `platform/linux.rs` with a real impl.
//! 2. Add a matching stub to `platform/macos.rs` and `platform/windows.rs`
//!    that returns `Err(unsupported("what"))` for `Result` types, or `None`
//!    for `Option`.
//! 3. Re-export via the `pub use` block below.

// reason: many items in this module are referenced only from the Linux-specific
// platform back-end; on macOS / Windows builds the workspace still compiles the
// abstraction layer to keep cross-platform CI green and dead-code analysis
// fires on every Linux-only constant / variant. The Linux build does exercise
// these paths.
#![allow(dead_code)]

/// Hosts excluded from proxying so the proxy never loops back through itself
/// or routes internal addresses. Shared across platforms.
pub const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,::1,.local";

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
#[path = "linux_preflight.rs"]
pub mod preflight;

#[cfg(target_os = "linux")]
#[path = "linux_netfilter.rs"]
pub mod netfilter;

#[cfg(target_os = "linux")]
#[path = "linux_coexistence.rs"]
pub mod coexistence;

#[cfg(not(target_os = "linux"))]
pub mod coexistence {
    //! Non-Linux stub — no coexistence analysis is possible since Shield
    //! doesn't run. Mirrors the real module's public surface so the
    //! shield caller compiles on every target.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum CoexistenceMode {
        Strict,
        #[default]
        Negotiated,
        Override,
    }
    impl CoexistenceMode {
        pub fn from_str(s: &str) -> Option<Self> {
            match s.to_ascii_lowercase().as_str() {
                "strict" => Some(Self::Strict),
                "negotiated" | "default" | "" => Some(Self::Negotiated),
                "override" | "force" => Some(Self::Override),
                _ => None,
            }
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FindingImpact {
        Compatible,
        DegradesTier,
        BlocksInstall,
    }
    #[derive(Debug, Clone)]
    pub struct CoexistenceFinding {
        pub name: String,
        pub impact: FindingImpact,
        pub detail: String,
        pub remedy: String,
    }
    #[derive(Debug, Default, Clone)]
    pub struct CoexistenceReport {
        pub findings: Vec<CoexistenceFinding>,
    }
    impl CoexistenceReport {
        pub fn has_blocks(&self) -> bool {
            false
        }
        pub fn has_non_compatible(&self) -> bool {
            false
        }
        pub fn proceed(&self, _mode: CoexistenceMode) -> Result<(), String> {
            Ok(())
        }
        pub fn log_summary(&self) {}
    }
    pub fn run_coexistence_preflight() -> CoexistenceReport {
        CoexistenceReport::default()
    }
}

/// Preflight stub for non-Linux builds. Shield only runs on Linux; any
/// attempt to call these on macOS/Windows returns `Unsupported` so the
/// caller fails loud instead of silently attaching nothing.
#[cfg(not(target_os = "linux"))]
pub mod preflight {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CheckScope {
        Tier1Only,
        Tier2Blocking,
        Advisory,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum EnforcementTier {
        Ebpf = 1,
        Iptables = 2,
        Unsupported = 3,
    }
    impl EnforcementTier {
        pub fn label(self) -> &'static str {
            "Tier 3 — unsupported (non-Linux)"
        }
    }

    #[derive(Debug, Clone)]
    pub enum CheckResult {
        Pass {
            name: String,
            detail: String,
        },
        Fail {
            name: String,
            scope: CheckScope,
            reason: String,
            remedy: String,
        },
        Warn {
            name: String,
            reason: String,
        },
    }

    impl CheckResult {
        pub fn name(&self) -> &str {
            match self {
                Self::Pass { name, .. } | Self::Fail { name, .. } | Self::Warn { name, .. } => name,
            }
        }
    }

    #[derive(Debug, Default)]
    pub struct PreflightReport {
        pub checks: Vec<CheckResult>,
        pub tier1_blockers: Vec<CheckResult>,
        pub tier2_blockers: Vec<CheckResult>,
    }

    impl PreflightReport {
        pub fn best_tier(&self) -> EnforcementTier {
            EnforcementTier::Unsupported
        }
        pub fn can_attach(&self) -> bool {
            false
        }
        pub fn log_summary(&self) {
            tracing::error!("Shield is Linux-only — non-Linux platforms are deferred");
        }
    }

    pub fn run_preflight() -> PreflightReport {
        let f = CheckResult::Fail {
            name: "platform".into(),
            scope: CheckScope::Tier2Blocking,
            reason: "Shield runs on Linux only".into(),
            remedy: "use a Linux host (cgroup v2 + BPF required)".into(),
        };
        PreflightReport {
            checks: vec![f.clone()],
            tier1_blockers: vec![],
            tier2_blockers: vec![f],
        }
    }
}

/// Non-Linux netfilter stub. Shield is Linux-only; on other targets the
/// backend is always `None` and no probes run.
#[cfg(not(target_os = "linux"))]
pub mod netfilter {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NetfilterBackend {
        NftNative,
        IptablesLegacy,
        None,
    }
    impl NetfilterBackend {
        pub fn label(self) -> &'static str {
            "none — non-Linux target"
        }
    }
    #[derive(Debug, Clone)]
    pub struct NetfilterProbe {
        pub nft_version: Option<String>,
        pub iptables_flavor: Option<String>,
        pub nf_tables_available: bool,
        pub xt_owner_available: bool,
        pub xt_cgroup_available: bool,
        pub recommended: NetfilterBackend,
    }
    pub fn probe() -> NetfilterProbe {
        NetfilterProbe {
            nft_version: None,
            iptables_flavor: None,
            nf_tables_available: false,
            xt_owner_available: false,
            xt_cgroup_available: false,
            recommended: NetfilterBackend::None,
        }
    }
}
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(target_os = "windows")]
pub use windows::*;

/// Helper for non-Linux stubs. Kept in a shared location so callers always
/// get the same message shape and pointer to the tracking issue.
#[cfg(not(target_os = "linux"))]
#[inline]
pub(crate) fn unsupported(what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{what}: non-Linux platforms are deferred (see REVIEW.md ISS-039 / \
         ROADMAP Phase F — NETransparentProxy on macOS, WinDivert/WFP on Windows)"
    )
}
