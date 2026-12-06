//! Netfilter backend detection for Shield's Tier 2 (non-eBPF) fallback.
//!
//! Shield enforces at two kernel layers. Tier 1 is eBPF cgroup/connect4+6 —
//! strongest, requires kernel ≥ 5.10. Tier 2 is netfilter — works on every
//! modern kernel with netfilter (2001+). But "netfilter" is not one thing:
//! most hosts today have both `nft` (native nftables) and `iptables`
//! (either legacy xtables or a compat shim over nftables). Getting the
//! choice right matters because:
//!
//! 1. **Correctness.** Writing iptables-legacy rules on a host where
//!    `iptables` is actually a shim over nft means our rules land in a
//!    different kernel backend than the one the network stack actually
//!    traverses. Operators see our rules in `iptables -L` but packets
//!    skip them. This is the worst kind of silent failure.
//!
//! 2. **Coexistence.** Kubernetes kube-proxy (nft mode), Docker's
//!    user-namespace firewall, EDR products, and corporate SIG agents
//!    all write netfilter rules. Writing to the wrong backend or into
//!    chains we don't own is how we cause the service disruption R4
//!    prohibits.
//!
//! 3. **Coverage.** Alpine Linux's busybox `iptables` is a stripped
//!    subset without `-m cgroup` or `-m owner` — matching primitives
//!    Shield relies on. Detecting this upfront means we refuse rather
//!    than attach crippled rules.
//!
//! The detector produces a `NetfilterBackend` recommendation plus
//! `CheckResult`s the caller (linux_preflight) feeds into its tiered
//! report. Order of preference:
//!
//!   NftNative  → kernel ≥ 4.18, `nft` binary present, nf_tables module
//!                loadable. RHEL 9 / Ubuntu 22.04+ / Debian 11+ / Fedora
//!                34+ / Arch / Alpine+nftables / Bottlerocket / Talos.
//!   IptablesLegacy → iptables `(legacy)` binary, xtables backend, xt_owner
//!                    module loadable. RHEL 7 / CentOS 7 / Ubuntu 18.04
//!                    / Amazon Linux 2 class. Pre-nft kernels or
//!                    post-nft kernels with legacy binary pinned.
//!   None       → neither available. Shield refuses Tier 2; operator
//!                must fix Tier 1 or install `nftables` / `iptables`.
//!
//! Explicitly NOT a separate tier: `iptables-nft` compat shim. Same
//! backend as native nft, so native is strictly better (no dual-writer
//! risk, inet family, socket cgroupv2 match). Parse detects it so we
//! can report the host as nft-backed even when the operator only has
//! the shim installed.

use std::process::Command;

/// Which Tier 2 writer Shield should use on this host. The ordering
/// matches the tier fallback cascade described in the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetfilterBackend {
    /// Native nftables — preferred. Write `table inet agentum_shield`;
    /// no collision with `ip filter` / `ip nat` / peer tables.
    NftNative,
    /// iptables-legacy xtables backend — last resort for pre-nft hosts.
    /// Write into our own named chain `AGENTUM_SHIELD` so uninstall
    /// never touches peer rules.
    IptablesLegacy,
    /// No viable Tier 2 backend. Operator is told what to install.
    None,
}

impl NetfilterBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::NftNative => "nft (native nftables)",
            Self::IptablesLegacy => "iptables-legacy (xtables)",
            Self::None => "none — no netfilter writer available",
        }
    }
}

/// What the probes found. Rich enough for the preflight layer to emit
/// exactly-one `Pass|Fail|Warn` per category without re-running the
/// subprocess calls.
#[derive(Debug, Clone)]
pub struct NetfilterProbe {
    /// `nft --version` output stripped to the leading version line, or
    /// `None` if the binary is missing / broken.
    pub nft_version: Option<String>,
    /// Flavor of the `iptables` binary as reported by `iptables -V`:
    ///   - `Some("legacy")` — xtables backend, writes directly to kernel
    ///   - `Some("nf_tables")` — shim over nft (functionally equivalent
    ///     to native nft for our purposes but strictly worse; see docs)
    ///   - `Some("unknown")` — binary present, version line had neither
    ///     suffix (very old iptables < 1.8)
    ///   - `None` — binary not on PATH
    pub iptables_flavor: Option<String>,
    /// Whether `nf_tables` kernel module is loaded OR loadable. We can
    /// tell from `modprobe --dry-run` which succeeds if the module is
    /// present on disk even when not yet loaded. On kernels with the
    /// module built in (`=y` in config) the module file is absent but
    /// the functionality is baked in — we check `/proc/net/nf_tables`
    /// as a second signal.
    pub nf_tables_available: bool,
    /// Same shape as above for `xt_owner`, which iptables-legacy needs
    /// for the `-m owner --uid-owner` match we use in Tier 3 (UID
    /// scope for the REDIRECT rule). Missing → iptables tier can't do
    /// per-UID scoping, only chain-wide or bare; degrades Shield's
    /// precision but does not block attach.
    pub xt_owner_available: bool,
    /// `xt_cgroup` for `-m cgroup --path` cgroup-v2 matching. Missing
    /// on Alpine's busybox iptables, some hardened kernels, older
    /// RHEL 7 point releases. We use it in Tier 1's UDP:443 DROP rule
    /// so Tier 2 doesn't strictly need it, but it's nice to know.
    pub xt_cgroup_available: bool,
    /// The computed recommendation combining all signals.
    pub recommended: NetfilterBackend,
}

/// Probe every detector. Side-effect-free — never loads modules,
/// never modifies ruleset. Safe to call from the read-only preflight.
pub fn probe() -> NetfilterProbe {
    let nft_version = probe_nft_version();
    let iptables_flavor = probe_iptables_flavor();
    let nf_tables_available = probe_nf_tables_module();
    let xt_owner_available = probe_xt_owner_module();
    let xt_cgroup_available = probe_xt_cgroup_module();

    // Decision tree: prefer nft when the kernel can actually run it.
    // A working `nft` binary AND nf_tables reachable = native nft tier.
    // Otherwise fall through to iptables-legacy. `iptables` reporting
    // `(nf_tables)` flavor but no nft binary is rare (it means
    // nftables-bin was uninstalled but iptables-nft kept); we treat
    // it as native-capable if nf_tables is reachable.
    let recommended = if nft_version.is_some() && nf_tables_available {
        NetfilterBackend::NftNative
    } else if iptables_flavor.as_deref() == Some("nf_tables") && nf_tables_available {
        // User has the shim but no native `nft`. Safe to write via shim
        // (same backend) but emit a warning separately; for recommend
        // purposes we still treat this as nft-capable.
        NetfilterBackend::NftNative
    } else if iptables_flavor.as_deref() == Some("legacy") {
        NetfilterBackend::IptablesLegacy
    } else if iptables_flavor.is_some() {
        // Unknown flavor but iptables binary works. Safer bet: assume
        // legacy (xtables). Operator sees the warning and can override.
        NetfilterBackend::IptablesLegacy
    } else {
        NetfilterBackend::None
    };

    NetfilterProbe {
        nft_version,
        iptables_flavor,
        nf_tables_available,
        xt_owner_available,
        xt_cgroup_available,
        recommended,
    }
}

// ── individual probes ──────────────────────────────────────────────────────

fn probe_nft_version() -> Option<String> {
    let out = Command::new("nft").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    // `nft --version` prints e.g. "nftables v1.0.6 (Lester Gooch #5)".
    // Keep just the first line so the report stays on one line.
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout.lines().next().map(|s| s.trim().to_string())
}

fn probe_iptables_flavor() -> Option<String> {
    let out = Command::new("iptables").arg("-V").output().ok()?;
    if !out.status.success() {
        return None;
    }
    // `iptables -V` prints e.g.:
    //   iptables v1.8.11 (legacy)        ← xtables backend
    //   iptables v1.8.9 (nf_tables)      ← shim over nft
    //   iptables v1.6.1                  ← very old, no suffix
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if stdout.contains("(legacy)") {
        Some("legacy".to_string())
    } else if stdout.contains("(nf_tables)") {
        Some("nf_tables".to_string())
    } else {
        Some("unknown".to_string())
    }
}

fn probe_nf_tables_module() -> bool {
    // Two signals: the module file is on disk (loadable) OR the
    // subsystem is already active (built in or already loaded).
    if modprobe_dry_run_ok("nf_tables") {
        return true;
    }
    // `/proc/net/nf_tables` exists whenever the subsystem is live.
    std::path::Path::new("/proc/net/nf_tables").exists()
}

fn probe_xt_owner_module() -> bool {
    modprobe_dry_run_ok("xt_owner") || has_xtables_match("owner")
}

fn probe_xt_cgroup_module() -> bool {
    modprobe_dry_run_ok("xt_cgroup") || has_xtables_match("cgroup")
}

/// `modprobe --dry-run` returns 0 when the module can be resolved
/// without actually loading it. Fails when:
///   - module name is unknown
///   - matching .ko file is not in any configured modules dir
///   - kernel.modules_disabled=1 (lockdown / hardened)
fn modprobe_dry_run_ok(module: &str) -> bool {
    let out = Command::new("modprobe")
        .args(["--dry-run", module])
        .output();
    matches!(out, Ok(o) if o.status.success())
}

/// Fallback detection: when `modprobe --dry-run` fails (hardened
/// systems that disable modprobe entirely, or static `=y` builds with
/// no module artifact), scan `/proc/net/ip_tables_matches` to see
/// whether the match is already compiled into the running kernel.
/// File format: one match name per line (e.g. `owner`, `cgroup`).
fn has_xtables_match(name: &str) -> bool {
    std::fs::read_to_string("/proc/net/ip_tables_matches")
        .map(|s| s.lines().any(|l| l.trim() == name))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_does_not_panic() {
        // The output will vary by host; we assert only that the call
        // completes and returns a plausibly-filled struct. No panic is
        // the real assertion — every detector swallows subprocess
        // errors into `None` / `false`, not into Rust panics.
        let p = probe();
        // recommended is always one of the three variants — a match
        // exhausts the enum.
        match p.recommended {
            NetfilterBackend::NftNative
            | NetfilterBackend::IptablesLegacy
            | NetfilterBackend::None => {}
        }
    }

    #[test]
    fn label_exists_for_every_variant() {
        assert!(!NetfilterBackend::NftNative.label().is_empty());
        assert!(!NetfilterBackend::IptablesLegacy.label().is_empty());
        assert!(!NetfilterBackend::None.label().is_empty());
    }

    #[test]
    fn decision_tree_prefers_nft_when_both_available() {
        // We can't mock the binary probes directly without a bigger
        // refactor, but we can assert the logic in `probe()` end-to-end
        // by running it on this host and eyeballing: if nft is present
        // AND nf_tables reachable, recommended MUST be NftNative. The
        // test simply asserts consistency of the derived field against
        // the inputs captured in the struct.
        let p = probe();
        if p.nft_version.is_some() && p.nf_tables_available {
            assert_eq!(p.recommended, NetfilterBackend::NftNative);
        }
    }
}
