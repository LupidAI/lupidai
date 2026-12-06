//! Runtime preflight checks for Shield on Linux.
//!
//! Shield's promise is "kernel-level enforcement the agent cannot bypass",
//! but **how** that promise is implemented depends on the host. Not every
//! production Linux has modern BPF — RHEL 7/8, older Ubuntu LTS, locked-
//! down enterprise hosts with `CONFIG_BPF_SYSCALL=n`, and some container
//! runtimes (k8s with restricted seccomp, AWS Lambda) all break the eBPF
//! path. Hard-failing them would effectively ban Shield from a large
//! slice of real-world deployments.
//!
//! So preflight **negotiates a tier** rather than returning pass/fail:
//!
//!   Tier 1 — eBPF (cgroup/connect4 + connect6)
//!     Best guarantee. Rewrites connect() syscalls at the kernel level,
//!     including direct-IP dials and raw sockets. Requires kernel ≥ 5.10,
//!     BTF, cgroup v2, CAP_BPF, and the compiled eBPF object.
//!
//!   Tier 2 — iptables REDIRECT + UDP:443 DROP
//!     Universal Linux fallback. Works on every kernel with netfilter
//!     (everything since 2.6). Enforces at the kernel hook level — still
//!     unbypassable from user mode — but redirects by UID rather than
//!     cgroup so container/namespace semantics differ. Requires CAP_NET_ADMIN
//!     and the `iptables` binary.
//!
//!   Tier 3 — HTTPS_PROXY env var only
//!     Per-process, trivially bypassable. This is what `agentum-shield
//!     run` uses today. Shield refuses to start at this tier because the
//!     whole point of Shield is kernel-level enforcement; operators who
//!     explicitly want env-var-only should use `run` instead.
//!
//! The preflight reports the highest tier achievable and lists, per tier,
//! what is missing so the operator knows what to fix if they want to
//! upgrade their enforcement.

use std::process::Command;

/// Which enforcement tier this check gates. A `Tier1Only` failure does NOT
/// prevent Shield from starting — it just caps the achievable tier at 2.
/// A `Tier2Blocking` failure means Shield cannot start at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckScope {
    /// Required for Tier 1 (eBPF) only. Failure → cap at Tier 2.
    Tier1Only,
    /// Required for both Tier 1 and Tier 2. Failure → Shield cannot start.
    Tier2Blocking,
    /// Informational / warn-only — never gates enforcement.
    Advisory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnforcementTier {
    /// eBPF cgroup/connect4+connect6. Kernel-level, rewrites all connect()
    /// including direct-IP dials and raw sockets. Best guarantee.
    Ebpf = 1,
    /// iptables REDIRECT + UDP:443 DROP. Universal Linux fallback. Kernel
    /// netfilter hook — still unbypassable from userspace — but coarser
    /// granularity (UID-based rather than per-cgroup).
    Iptables = 2,
    /// No kernel-level enforcement possible on this host. Shield refuses
    /// to start; the operator should either fix the host or use
    /// `agentum-shield run` (per-process env-var wrapping).
    Unsupported = 3,
}

impl EnforcementTier {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ebpf => "Tier 1 — eBPF cgroup/connect4+6 (kernel-level, unbypassable)",
            Self::Iptables => {
                "Tier 2 — iptables REDIRECT + UDP:443 DROP (kernel netfilter, UID-scoped)"
            }
            Self::Unsupported => "Tier 3 — unsupported (Shield cannot start)",
        }
    }
}

/// Outcome of a single check.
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
    /// Highest enforcement tier this host can achieve. Shield uses this to
    /// decide which attach path to take; operators read it to know what
    /// protection they are actually getting.
    pub fn best_tier(&self) -> EnforcementTier {
        if !self.tier2_blockers.is_empty() {
            EnforcementTier::Unsupported
        } else if !self.tier1_blockers.is_empty() {
            EnforcementTier::Iptables
        } else {
            EnforcementTier::Ebpf
        }
    }

    pub fn can_attach(&self) -> bool {
        self.tier2_blockers.is_empty()
    }

    pub fn log_summary(&self) {
        for c in &self.checks {
            match c {
                CheckResult::Pass { name, detail } => {
                    tracing::info!(check = %name, %detail, "preflight ✓")
                }
                CheckResult::Warn { name, reason } => {
                    tracing::warn!(check = %name, %reason, "preflight ⚠")
                }
                CheckResult::Fail {
                    name,
                    scope,
                    reason,
                    remedy,
                } => {
                    let scope_label = match scope {
                        CheckScope::Tier1Only => "tier1-only",
                        CheckScope::Tier2Blocking => "blocking",
                        CheckScope::Advisory => "advisory",
                    };
                    tracing::error!(check = %name, scope = scope_label, %reason, %remedy, "preflight ✗")
                }
            }
        }
        // This is the HOST capability ceiling only. The effective tier also
        // depends on the data plane (agentum-shield-proxy is Tier 2 only) and
        // is logged separately as "effective enforcement tier".
        tracing::info!(
            host_max_tier = %self.best_tier().label(),
            "preflight complete (host capability; effective tier depends on the data plane)"
        );
    }
}

/// Run the Shield preflight checklist.
pub fn run_preflight() -> PreflightReport {
    let mut r = PreflightReport::default();

    // Baseline — required by BOTH tiers.
    record(&mut r, check_root());
    record(&mut r, check_architecture());

    // Netfilter backend detection (Phase B.6a). Emits one Pass for the
    // selected backend + one Warn/Fail per missing match module so
    // operators see the full picture, not just "iptables found".
    let nf = super::netfilter::probe();
    for c in netfilter_checks(&nf) {
        record(&mut r, c);
    }

    // Kernel primitives — Tier 1 (eBPF) only. Failure here caps at Tier 2.
    record(&mut r, check_kernel_version());
    record(&mut r, check_kernel_btf());
    record(&mut r, check_cgroup_v2());
    record(&mut r, check_bpf_syscall());
    record(&mut r, check_bpf_fs());
    record(&mut r, check_ebpf_artifact());

    // Advisory — informational warnings that never gate enforcement.
    record(&mut r, check_ipv6_enabled());
    record(&mut r, check_mac_framework());
    record(&mut r, check_systemd());
    record(&mut r, check_distro());
    record(&mut r, check_bpftool_binary());

    r
}

fn record(report: &mut PreflightReport, c: CheckResult) {
    if let CheckResult::Fail { scope, .. } = &c {
        match scope {
            CheckScope::Tier1Only => report.tier1_blockers.push(c.clone()),
            CheckScope::Tier2Blocking => report.tier2_blockers.push(c.clone()),
            CheckScope::Advisory => {}
        }
    }
    report.checks.push(c);
}

fn pass(name: &str, detail: impl Into<String>) -> CheckResult {
    CheckResult::Pass {
        name: name.into(),
        detail: detail.into(),
    }
}

fn fail(
    name: &str,
    scope: CheckScope,
    reason: impl Into<String>,
    remedy: impl Into<String>,
) -> CheckResult {
    CheckResult::Fail {
        name: name.into(),
        scope,
        reason: reason.into(),
        remedy: remedy.into(),
    }
}

fn warn_only(name: &str, reason: impl Into<String>) -> CheckResult {
    CheckResult::Warn {
        name: name.into(),
        reason: reason.into(),
    }
}

// ── baseline (Tier 2 blocking) ──────────────────────────────────────────────

fn check_root() -> CheckResult {
    // SAFETY: geteuid is always safe — returns the calling process's euid.
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        pass("root privilege", "euid=0")
    } else {
        fail(
            "root privilege",
            CheckScope::Tier2Blocking,
            format!("euid={euid}, both eBPF attach and iptables NAT edits require CAP_SYS_ADMIN"),
            "rerun with sudo, or grant file caps: sudo setcap cap_bpf,cap_net_admin,cap_sys_admin+ep <path>",
        )
    }
}

fn check_architecture() -> CheckResult {
    let build_arch = std::env::consts::ARCH;
    let running = std::fs::read_to_string("/proc/sys/kernel/arch")
        .ok()
        .map(|s| s.trim().to_string())
        .or_else(|| {
            Command::new("uname")
                .arg("-m")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into());

    let compatible = match build_arch {
        "x86_64" => running == "x86_64",
        "aarch64" => running == "aarch64" || running == "arm64",
        _ => false,
    };

    if compatible {
        pass("architecture", format!("{running} matches build"))
    } else {
        fail(
            "architecture",
            CheckScope::Tier2Blocking,
            format!("built for {build_arch}, host is {running}"),
            format!("download the {running} binary"),
        )
    }
}

/// Translate a netfilter::probe() result into the tiered CheckResults
/// linux_preflight expects. Reports the chosen backend as a Pass, missing
/// primary tools as Fail scoped to Tier 2, and missing optional match
/// modules (xt_owner, xt_cgroup) as Warns — their absence degrades but
/// doesn't block Tier 2.
fn netfilter_checks(nf: &super::netfilter::NetfilterProbe) -> Vec<CheckResult> {
    use super::netfilter::NetfilterBackend;
    let mut out = Vec::new();

    // Primary report: which Tier 2 backend got chosen.
    match nf.recommended {
        NetfilterBackend::NftNative => {
            let detail = match (nf.nft_version.as_deref(), nf.iptables_flavor.as_deref()) {
                (Some(v), Some(flavor)) => format!("{v}, iptables flavor={flavor}"),
                (Some(v), None) => v.to_string(),
                (None, Some(flavor)) => format!("via iptables shim (flavor={flavor})"),
                (None, None) => "reachable".into(),
            };
            out.push(pass("netfilter backend: nft", detail));
        }
        NetfilterBackend::IptablesLegacy => {
            let detail = nf
                .iptables_flavor
                .clone()
                .unwrap_or_else(|| "unknown version".into());
            out.push(pass("netfilter backend: iptables-legacy", detail));
        }
        NetfilterBackend::None => {
            out.push(fail(
                "netfilter backend",
                CheckScope::Tier2Blocking,
                "neither `nft` nor `iptables` is reachable — Tier 2 enforcement impossible",
                "install one: `pacman -S nftables` (Arch), `dnf install nftables` (RHEL/Fedora), `apt install nftables` (Debian/Ubuntu)",
            ));
        }
    }

    // Secondary signals — which match modules are available. Each goes
    // into the report so the operator sees the same output shape on
    // every host; their absence is a Warn (reduced precision) rather
    // than a Fail (we can still redirect or drop chain-wide).
    if nf.nf_tables_available {
        out.push(pass("nf_tables module", "loadable or already active"));
    } else if nf.recommended == NetfilterBackend::NftNative {
        // Contradiction — recommended nft but module unreachable. Should
        // never happen given the decision tree, but paranoia catches
        // future refactors that break the invariant.
        out.push(fail(
            "nf_tables module",
            CheckScope::Tier2Blocking,
            "nft binary found but nf_tables module not loadable — kernel.modules_disabled=1 or hardened host",
            "either `modprobe nf_tables` as root, or accept the iptables-legacy fallback",
        ));
    } else {
        out.push(warn_only(
            "nf_tables module",
            "not loadable — nft path unavailable; iptables-legacy is the remaining option",
        ));
    }

    if nf.xt_owner_available {
        out.push(pass(
            "xt_owner match",
            "available — UID-scoped iptables rules possible",
        ));
    } else {
        out.push(warn_only(
            "xt_owner match",
            "`-m owner --uid-owner` unavailable — iptables fallback can only do chain-wide rules, not per-UID",
        ));
    }

    if nf.xt_cgroup_available {
        out.push(pass(
            "xt_cgroup match",
            "available — cgroup-scoped iptables rules possible",
        ));
    } else {
        out.push(warn_only(
            "xt_cgroup match",
            "`-m cgroup --path` unavailable — Tier 1's UDP:443 DROP falls back to chain-wide scope",
        ));
    }

    out
}

// ── Tier 1 gates (eBPF only) ────────────────────────────────────────────────

fn check_kernel_version() -> CheckResult {
    // cgroup_sock_addr stable since 4.17; bpf_get_socket_cookie reliable 5.10+.
    match std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(s) => {
            let ver = s.trim();
            let parts: Vec<&str> = ver.split('.').collect();
            let major: u32 = parts.first().and_then(|s| s.parse().ok()).unwrap_or(0);
            let minor: u32 = parts
                .get(1)
                .and_then(|s| s.split('-').next()?.parse().ok())
                .unwrap_or(0);
            if major > 5 || (major == 5 && minor >= 10) {
                pass("kernel version", format!("{ver} (≥ 5.10)"))
            } else {
                fail(
                    "kernel version",
                    CheckScope::Tier1Only,
                    format!("running {ver}; Tier 1 eBPF needs ≥ 5.10"),
                    "upgrade the kernel for Tier 1, or accept Tier 2 (iptables) enforcement",
                )
            }
        }
        Err(e) => fail(
            "kernel version",
            CheckScope::Tier1Only,
            format!("could not read /proc/sys/kernel/osrelease: {e}"),
            "ensure /proc is mounted",
        ),
    }
}

fn check_kernel_btf() -> CheckResult {
    if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        pass("kernel BTF", "/sys/kernel/btf/vmlinux present")
    } else {
        fail(
            "kernel BTF",
            CheckScope::Tier1Only,
            "/sys/kernel/btf/vmlinux missing (CONFIG_DEBUG_INFO_BTF off)",
            "install a BTF-enabled kernel for Tier 1, or accept Tier 2",
        )
    }
}

fn check_cgroup_v2() -> CheckResult {
    if std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        pass("cgroup v2", "unified hierarchy")
    } else {
        fail(
            "cgroup v2",
            CheckScope::Tier1Only,
            "legacy v1 or hybrid layout — cgroup_sock_addr needs unified v2",
            "boot with systemd.unified_cgroup_hierarchy=1 for Tier 1, or accept Tier 2",
        )
    }
}

fn check_bpf_syscall() -> CheckResult {
    // The bpf() syscall can be disabled by sysctl, seccomp, or SELinux.
    // We do a cheap probe by calling `bpf(BPF_PROG_GET_FD_BY_ID, …)` with
    // an obviously-invalid id; ENOSYS means "not compiled in", EPERM/EACCES
    // means "blocked by policy", ENOENT means "syscall works, id not found"
    // (the desired outcome).
    use libc::{syscall, SYS_bpf};
    const BPF_PROG_GET_FD_BY_ID: u32 = 13;

    #[repr(C)]
    struct BpfAttr {
        prog_id: u32,
        _pad: u32,
    }
    let attr = BpfAttr {
        prog_id: 0xFFFF_FFFF,
        _pad: 0,
    };

    // SAFETY: Passing a properly-sized attr for the command. The call does
    // not write to our memory on failure.
    let rc = unsafe {
        syscall(
            SYS_bpf,
            BPF_PROG_GET_FD_BY_ID,
            &attr as *const _,
            std::mem::size_of::<BpfAttr>(),
        )
    };

    if rc >= 0 {
        // Unexpected success (we passed an invalid id) — close it and move on.
        unsafe { libc::close(rc as i32) };
        return pass("bpf() syscall", "reachable");
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    match errno {
        libc::ENOENT => pass("bpf() syscall", "reachable (ENOENT for invalid id — expected)"),
        libc::ENOSYS => fail(
            "bpf() syscall",
            CheckScope::Tier1Only,
            "bpf() returns ENOSYS — kernel was built without CONFIG_BPF_SYSCALL",
            "use a kernel with CONFIG_BPF_SYSCALL=y for Tier 1, or accept Tier 2",
        ),
        libc::EPERM | libc::EACCES => fail(
            "bpf() syscall",
            CheckScope::Tier1Only,
            format!("bpf() blocked by policy (errno {errno} — SELinux/seccomp/sysctl kernel.unprivileged_bpf_disabled)"),
            "check: sysctl kernel.unprivileged_bpf_disabled; dmesg for SELinux audit denials; seccomp filter on this service",
        ),
        _ => warn_only("bpf() syscall", format!("unexpected errno {errno} — treating as Tier 2")),
    }
}

fn check_bpf_fs() -> CheckResult {
    if std::path::Path::new("/sys/fs/bpf").exists() {
        pass("bpf fs", "/sys/fs/bpf mounted")
    } else {
        warn_only(
            "bpf fs",
            "/sys/fs/bpf not mounted — program pinning will fail; attach can still proceed",
        )
    }
}

fn check_ebpf_artifact() -> CheckResult {
    let candidates = [
        "/usr/local/lib/agentum/agentum-ebpf.o",
        "/usr/lib/agentum/agentum-ebpf.o",
        "./target/bpfel-unknown-none/release/agentum-ebpf",
    ];
    for p in &candidates {
        if std::path::Path::new(p).exists() {
            return pass("eBPF object", (*p).to_string());
        }
    }
    fail(
        "eBPF object",
        CheckScope::Tier1Only,
        format!("compiled eBPF program not found at any of: {candidates:?}"),
        "cargo +nightly build -p agentum-ebpf --release --target bpfel-unknown-none — or accept Tier 2",
    )
}

// ── advisory ────────────────────────────────────────────────────────────────

fn check_ipv6_enabled() -> CheckResult {
    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6") {
        Ok(s) if s.trim() == "0" => pass("IPv6", "enabled"),
        Ok(_) => warn_only("IPv6", "disabled system-wide — connect6 hook (Tier 1) and ip6tables rules (Tier 2) will be loaded but never fire for IPv4-only hosts; AAAA-only upstreams would fail with Network Unreachable"),
        Err(_) => warn_only("IPv6", "could not read /proc/sys/net/ipv6/conf/all/disable_ipv6"),
    }
}

fn check_mac_framework() -> CheckResult {
    let selinux = std::fs::read_to_string("/sys/fs/selinux/enforce")
        .ok()
        .map(|s| s.trim().to_string());
    let apparmor = Command::new("aa-status")
        .arg("--enabled")
        .status()
        .ok()
        .map(|s| s.success())
        .unwrap_or(false);
    match (selinux.as_deref(), apparmor) {
        (Some("1"), _) => warn_only(
            "SELinux",
            "enforcing — if attach fails with EACCES, check audit.log and add a bpf allow rule for the Shield domain",
        ),
        (_, true) => warn_only(
            "AppArmor",
            "active — if attach fails, check dmesg for DENIED entries and adjust the profile",
        ),
        _ => pass("MAC framework", "no blocking LSM detected"),
    }
}

fn check_systemd() -> CheckResult {
    if std::path::Path::new("/run/systemd/system").exists() {
        // If systemd IS present, also check whether Shield is installed
        // as a service so operators see whether we'll use the delegated
        // cgroup or fall back to /sys/fs/cgroup/agentum.
        let detail = if std::path::Path::new("/sys/fs/cgroup/system.slice/agentum-shield.service")
            .exists()
        {
            "detected, agentum-shield.service is installed (delegated cgroup available)"
        } else {
            "detected, agentum-shield.service NOT installed (Shield uses legacy /sys/fs/cgroup/agentum)"
        };
        pass("systemd", detail)
    } else {
        warn_only(
            "systemd",
            "not present — agentum-shield.service install will not work; run Shield in foreground",
        )
    }
}

fn check_distro() -> CheckResult {
    match std::fs::read_to_string("/etc/os-release") {
        Ok(s) => {
            let pretty = s
                .lines()
                .find(|l| l.starts_with("PRETTY_NAME="))
                .and_then(|l| {
                    l.split_once('=')
                        .map(|(_, v)| v.trim_matches('"').to_string())
                })
                .unwrap_or_else(|| "unknown".into());
            pass("distro", pretty)
        }
        Err(_) => warn_only("distro", "/etc/os-release not readable"),
    }
}

fn check_bpftool_binary() -> CheckResult {
    match Command::new("bpftool").arg("version").output() {
        Ok(o) if o.status.success() => pass("bpftool", "available"),
        _ => warn_only(
            "bpftool",
            "not on PATH — shield-validate.sh introspection limited; core enforcement unaffected",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_covers_all_categories() {
        let report = run_preflight();
        let names: Vec<&str> = report.checks.iter().map(|c| c.name()).collect();
        for category in [
            "root",
            "architecture",
            "netfilter backend",
            "nf_tables module",
            "xt_owner",
            "xt_cgroup",
            "kernel version",
            "BTF",
            "cgroup v2",
            "bpf() syscall",
            "IPv6",
            "eBPF object",
        ] {
            assert!(
                names
                    .iter()
                    .any(|n| n.to_lowercase().contains(&category.to_lowercase())),
                "missing preflight category: {category}\nactual: {names:?}"
            );
        }
    }

    #[test]
    fn tier_negotiation_prefers_lowest_blocker() {
        // Synthetic report: Tier 1 blocker set → best tier = Tier 2.
        let mut r = PreflightReport::default();
        r.tier1_blockers
            .push(fail("fake", CheckScope::Tier1Only, "no BPF", "n/a"));
        assert_eq!(r.best_tier(), EnforcementTier::Iptables);
        assert!(r.can_attach());

        // Tier 2 blocker → unsupported.
        r.tier2_blockers.push(fail(
            "fake",
            CheckScope::Tier2Blocking,
            "no iptables",
            "n/a",
        ));
        assert_eq!(r.best_tier(), EnforcementTier::Unsupported);
        assert!(!r.can_attach());
    }
}
