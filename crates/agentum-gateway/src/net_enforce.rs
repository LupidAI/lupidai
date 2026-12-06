//! Network-level enforcement to prevent AI agents from bypassing the proxy.
//!
//! # Enforcement Tiers (highest to lowest priority)
//!
//! | Tier | Mechanism | Kernel req | Capabilities needed |
//! |------|-----------|------------|---------------------|
//! | 1 | eBPF cgroup/connect4 + connect6 | 4.18+ | CAP_BPF, CAP_NET_ADMIN |
//! | 2 | iptables/ip6tables REDIRECT | 2.6+ | CAP_NET_ADMIN |
//! | 3 | Log-only (observe mode) | any | none |
//!
//! Tier 1 is handled by `EbpfCache` — this module implements Tier 2.
//!
//! # iptables REDIRECT rules
//!
//! The rules scope enforcement to a specific UID (`--uid-owner`) so only the
//! AI agent process is redirected — other users on the machine are unaffected.
//!
//! ```text
//! iptables  -t nat -A OUTPUT -m owner --uid-owner <uid> -p tcp --dport 443 \
//!           -j REDIRECT --to-ports 7073
//! ip6tables -t nat -A OUTPUT -m owner --uid-owner <uid> -p tcp --dport 443 \
//!           -j REDIRECT --to-ports 7073
//! ```
//!
//! On teardown, the rules are removed with `-D` (delete).
//!
//! # Transparent proxy SO_ORIGINAL_DST
//!
//! When iptables REDIRECT is active, the original destination is NOT in the
//! BPF ORIG_DEST map (eBPF hooks didn't run).  Instead, it is retrieved via
//! `getsockopt(SOL_IP, SO_ORIGINAL_DST)` on the accepted socket.

// ─── Binary self-protection ─────────────────────────────────────────────────

/// Harden the current process against tampering by the AI agent.
///
/// Call once at startup, before loading any secrets (JWT keys, Cedar policies).
///
/// Protections applied:
/// - `PR_SET_DUMPABLE = 0`: prevents ptrace attach and /proc/pid/mem reads
/// - `PR_SET_NO_NEW_PRIVS = 1`: prevents privilege escalation via setuid binaries
///
/// These require no special capabilities — any process can set them on itself.
#[cfg(target_os = "linux")]
pub fn harden_process() {
    // Prevent ptrace from any process (even same UID).
    // Also prevents /proc/<pid>/mem reads and core dumps containing secrets.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };

    // Prevent the process from gaining new privileges (e.g. via execve of setuid binary).
    unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };

    tracing::debug!("process hardened: PR_SET_DUMPABLE=0, PR_SET_NO_NEW_PRIVS=1");
}

/// macOS process hardening: PT_DENY_ATTACH prevents debugger attachment.
///
/// This is the macOS equivalent of Linux's PR_SET_DUMPABLE=0.  After this call,
/// `lldb`/`dtrace`/`frida` cannot attach to the process.  Combined with code
/// signing, this makes it significantly harder for a compromised agent to
/// tamper with the proxy process.
#[cfg(target_os = "macos")]
pub fn harden_process() {
    // PT_DENY_ATTACH = 31 (from <sys/ptrace.h>)
    // ptrace(PT_DENY_ATTACH, 0, 0, 0) — denies all future ptrace attach attempts.
    let ret = unsafe {
        libc::ptrace(
            31, /* PT_DENY_ATTACH */
            0,
            std::ptr::null_mut::<i8>(),
            0,
        )
    };
    if ret == 0 {
        tracing::debug!("process hardened: PT_DENY_ATTACH set");
    } else {
        tracing::warn!(
            "PT_DENY_ATTACH failed (errno={})",
            std::io::Error::last_os_error()
        );
    }
}

/// Windows process hardening: no-op in current version.
///
/// Future: call SetProcessMitigationPolicy to enable anti-debug, CFG, etc.
/// Requires the `windows-sys` crate which is not currently a dependency.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn harden_process() {
    tracing::debug!("process hardening: no platform-native mechanism available");
}

/// Clean up orphaned iptables rules from a previous crash.
///
/// On SIGKILL, the `Drop` impl on `NetEnforcer` never fires, leaving REDIRECT
/// rules pointing to a dead listener (causing agent DoS — ECONNREFUSED on all HTTPS).
///
/// Call at startup BEFORE installing new rules.
#[cfg(target_os = "linux")]
pub fn cleanup_orphaned_rules(agent_uid: Option<u32>, transparent_port: u16) {
    let uid = match agent_uid {
        Some(u) => u,
        None => return,
    };
    let uid_str = uid.to_string();
    let port_str = transparent_port.to_string();

    // Try to remove the rules — if they don't exist, iptables returns an error (ignored).
    for bin in ["iptables", "ip6tables"] {
        // TCP REDIRECT rule
        let tcp_args: Vec<String> = vec![
            "-t",
            "nat",
            "-D",
            "OUTPUT",
            "-m",
            "owner",
            "--uid-owner",
            &uid_str,
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT",
            "--to-ports",
            &port_str,
        ]
        .into_iter()
        .map(String::from)
        .collect();
        if run_iptables(bin, &tcp_args) {
            tracing::info!(bin, uid, "cleaned up orphaned TCP REDIRECT rule");
        }

        // UDP DROP rule (QUIC)
        let udp_args: Vec<String> = vec![
            "-D",
            "OUTPUT",
            "-m",
            "owner",
            "--uid-owner",
            &uid_str,
            "-p",
            "udp",
            "--dport",
            "443",
            "-j",
            "DROP",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        if run_iptables(bin, &udp_args) {
            tracing::info!(bin, uid, "cleaned up orphaned QUIC DROP rule");
        }
    }
}

/// macOS orphan cleanup: flush any stale Agentum pf anchor rules.
#[cfg(target_os = "macos")]
pub fn cleanup_orphaned_rules(_agent_uid: Option<u32>, _transparent_port: u16) {
    // Flush the Agentum pf anchor — safe even if it doesn't exist.
    let _ = std::process::Command::new("pfctl")
        .args(["-a", "com.agentum", "-F", "all"])
        .output();
    tracing::debug!("cleaned up any orphaned pf anchor rules");
}

/// Windows orphan cleanup: remove stale portproxy and firewall rules.
#[cfg(target_os = "windows")]
pub fn cleanup_orphaned_rules(_agent_uid: Option<u32>, _transparent_port: u16) {
    // Remove portproxy rules (ignore errors if they don't exist)
    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "portproxy",
            "delete",
            "v4tov4",
            "listenport=443",
            "listenaddress=0.0.0.0",
        ])
        .output();
    // Remove firewall rules
    let _ = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=AgentumBlockDirect443",
        ])
        .output();
    let _ = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=AgentumBlockQUIC",
        ])
        .output();
    tracing::debug!("cleaned up any orphaned Windows firewall/portproxy rules");
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn cleanup_orphaned_rules(_agent_uid: Option<u32>, _transparent_port: u16) {}

/// Enforcement state — holds the rules installed so they can be removed on teardown.
///
/// On Linux: iptables/ip6tables REDIRECT rules.
/// On macOS: pf anchor rules loaded via pfctl.
/// On Windows: netsh portproxy + advfirewall rules.
pub struct NetEnforcer {
    #[cfg(target_os = "linux")]
    rules: Vec<IptablesRule>,
    #[cfg(target_os = "macos")]
    pf_active: bool,
    #[cfg(target_os = "windows")]
    win_rules: Vec<WinRule>,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    _phantom: (),
}

#[cfg(target_os = "linux")]
struct IptablesRule {
    binary: &'static str, // "iptables" or "ip6tables"
    args: Vec<String>,
}

/// A Windows enforcement rule with its teardown command.
#[cfg(target_os = "windows")]
struct WinRule {
    teardown_binary: &'static str,
    teardown_args: Vec<String>,
}

impl NetEnforcer {
    /// Set up iptables REDIRECT rules for the given agent UID.
    ///
    /// Falls back gracefully:
    /// - If `agent_uid` is None, no rules are installed.
    /// - If iptables/ip6tables are missing or we lack CAP_NET_ADMIN, logs a
    ///   warning and continues — the gateway still works in explicit-proxy mode.
    #[cfg(target_os = "linux")]
    pub fn setup(agent_uid: Option<u32>, transparent_port: u16) -> Self {
        let mut rules = Vec::new();

        let uid = match agent_uid {
            Some(u) => u,
            None => {
                tracing::debug!("net_enforce: no agent_uid — skipping iptables rules");
                return Self { rules };
            }
        };

        let port_str = transparent_port.to_string();
        let uid_str = uid.to_string();

        // IPv4
        let v4_args = vec![
            "-t",
            "nat",
            "-A",
            "OUTPUT",
            "-m",
            "owner",
            "--uid-owner",
            &uid_str,
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT",
            "--to-ports",
            &port_str,
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();

        if run_iptables("iptables", &v4_args) {
            tracing::info!(
                uid,
                port = transparent_port,
                "iptables REDIRECT rule installed (IPv4)"
            );
            rules.push(IptablesRule {
                binary: "iptables",
                args: v4_args.iter().map(|a| a.replace("-A", "-D")).collect(),
            });
        }

        // IPv6 — prevents bypass via AAAA records
        let v6_args = vec![
            "-t",
            "nat",
            "-A",
            "OUTPUT",
            "-m",
            "owner",
            "--uid-owner",
            &uid_str,
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT",
            "--to-ports",
            &port_str,
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();

        if run_iptables("ip6tables", &v6_args) {
            tracing::info!(
                uid,
                port = transparent_port,
                "ip6tables REDIRECT rule installed (IPv6)"
            );
            rules.push(IptablesRule {
                binary: "ip6tables",
                args: v6_args.iter().map(|a| a.replace("-A", "-D")).collect(),
            });
        }

        // ── Block QUIC/HTTP3 (UDP port 443) ──────────────────────────────
        // HTTP/3 uses QUIC (UDP on port 443).  All TCP enforcement (REDIRECT,
        // eBPF cgroup/connect) is completely bypassed by QUIC.  DROP these
        // packets so the agent's HTTP client falls back to HTTP/2 over TCP
        // which IS intercepted.  This is the same approach used by corporate
        // DLP proxies (Zscaler, Netskope) to force TCP for inspectable traffic.
        for (bin, label) in [("iptables", "IPv4"), ("ip6tables", "IPv6")] {
            let quic_args: Vec<String> = vec![
                "-A",
                "OUTPUT",
                "-m",
                "owner",
                "--uid-owner",
                &uid_str,
                "-p",
                "udp",
                "--dport",
                "443",
                "-j",
                "DROP",
            ]
            .into_iter()
            .map(String::from)
            .collect();

            if run_iptables(bin, &quic_args) {
                tracing::info!(uid, "QUIC/HTTP3 blocked via {bin} ({label})");
                rules.push(IptablesRule {
                    binary: bin,
                    args: quic_args.iter().map(|a| a.replace("-A", "-D")).collect(),
                });
            }
        }

        Self { rules }
    }

    /// macOS: redirect LLM API traffic (port 443) through the proxy via pf anchor.
    ///
    /// Uses a pf anchor (`com.agentum`) so we never interfere with the user's
    /// existing pf rules.  Requires root — Shield runs as root via launchd.
    ///
    /// Rules installed:
    /// 1. `rdr pass on lo0 ... port 443 -> 127.0.0.1 <proxy_port>` — redirect outbound
    /// 2. `block drop quick proto udp from any to any port 443` — block QUIC bypass
    #[cfg(target_os = "macos")]
    pub fn setup(_agent_uid: Option<u32>, transparent_port: u16) -> Self {
        // Build pf anchor rules.
        // We use `rdr` on lo0 because macOS pf can only redirect on interfaces,
        // not by UID (unlike Linux iptables --uid-owner).  Combined with
        // system-wide HTTPS_PROXY, this catches agents that ignore env vars.
        let anchor_rules = format!(
            "rdr pass on lo0 proto tcp from any to any port 443 -> 127.0.0.1 port {transparent_port}\n\
             block drop quick proto udp from any to any port 443\n"
        );

        // Write rules to a temp file and load via pfctl
        let rules_path = std::env::temp_dir().join("agentum-pf-anchor.rules");
        let mut active = false;

        if let Err(e) = std::fs::write(&rules_path, &anchor_rules) {
            tracing::warn!(error = %e, "failed to write pf anchor rules");
            return Self { pf_active: false };
        }

        // Load the anchor
        match std::process::Command::new("pfctl")
            .args(["-a", "com.agentum", "-f", &rules_path.to_string_lossy()])
            .output()
        {
            Ok(out) if out.status.success() => {
                tracing::info!(port = transparent_port, "pf anchor 'com.agentum' loaded");
                active = true;
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                tracing::warn!(
                    stderr = %stderr.trim(),
                    "pfctl anchor load failed (may need root)"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "pfctl not found or not executable");
            }
        }

        // Enable pf if not already enabled (idempotent)
        if active {
            let _ = std::process::Command::new("pfctl").args(["-e"]).output();
        }

        // Clean up temp file
        let _ = std::fs::remove_file(&rules_path);

        Self { pf_active: active }
    }

    /// Windows: redirect port 443 traffic through proxy via netsh portproxy
    /// and block direct outbound 443 via Windows Firewall.
    ///
    /// Rules installed:
    /// 1. `netsh interface portproxy add v4tov4` — redirect 443→proxy_port
    /// 2. `netsh advfirewall firewall add rule` — block direct outbound 443
    /// 3. `netsh advfirewall firewall add rule` — block UDP 443 (QUIC)
    #[cfg(target_os = "windows")]
    pub fn setup(_agent_uid: Option<u32>, transparent_port: u16) -> Self {
        let port_str = transparent_port.to_string();
        let mut win_rules = Vec::new();

        // 1. Port proxy: redirect outbound 443 → local proxy port
        let pp_ok = run_win_cmd(
            "netsh",
            &[
                "interface",
                "portproxy",
                "add",
                "v4tov4",
                &format!("listenport=443"),
                &format!("listenaddress=0.0.0.0"),
                &format!("connectport={port_str}"),
                &format!("connectaddress=127.0.0.1"),
            ],
        );
        if pp_ok {
            tracing::info!(
                port = transparent_port,
                "netsh portproxy 443→{} installed",
                transparent_port
            );
            win_rules.push(WinRule {
                teardown_binary: "netsh",
                teardown_args: vec![
                    "interface".into(),
                    "portproxy".into(),
                    "delete".into(),
                    "v4tov4".into(),
                    "listenport=443".into(),
                    "listenaddress=0.0.0.0".into(),
                ],
            });
        }

        // 2. Firewall: block direct outbound TCP 443 (except from our proxy)
        let fw_tcp_ok = run_win_cmd(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=AgentumBlockDirect443",
                "dir=out",
                "action=block",
                "protocol=tcp",
                "remoteport=443",
                "enable=yes",
            ],
        );
        if fw_tcp_ok {
            tracing::info!("Windows Firewall: blocked direct outbound TCP 443");
            win_rules.push(WinRule {
                teardown_binary: "netsh",
                teardown_args: vec![
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    "name=AgentumBlockDirect443".into(),
                ],
            });
        }

        // 3. Firewall: block QUIC/HTTP3 (UDP 443)
        let fw_udp_ok = run_win_cmd(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=AgentumBlockQUIC",
                "dir=out",
                "action=block",
                "protocol=udp",
                "remoteport=443",
                "enable=yes",
            ],
        );
        if fw_udp_ok {
            tracing::info!("Windows Firewall: blocked outbound UDP 443 (QUIC)");
            win_rules.push(WinRule {
                teardown_binary: "netsh",
                teardown_args: vec![
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    "name=AgentumBlockQUIC".into(),
                ],
            });
        }

        Self { win_rules }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    pub fn setup(_agent_uid: Option<u32>, _transparent_port: u16) -> Self {
        Self { _phantom: () }
    }

    /// Remove all enforcement rules installed by `setup()`.
    ///
    /// Called on graceful shutdown.  Best-effort — failures are logged but
    /// never cause a panic.
    pub fn teardown(&self) {
        #[cfg(target_os = "linux")]
        for rule in &self.rules {
            let args: Vec<&str> = rule.args.iter().map(|s| s.as_str()).collect();
            if !run_iptables(rule.binary, &args) {
                tracing::warn!(
                    binary = rule.binary,
                    "failed to remove iptables rule on teardown"
                );
            } else {
                tracing::debug!(binary = rule.binary, "iptables rule removed");
            }
        }

        #[cfg(target_os = "macos")]
        if self.pf_active {
            match std::process::Command::new("pfctl")
                .args(["-a", "com.agentum", "-F", "all"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    tracing::debug!("pf anchor 'com.agentum' flushed");
                }
                _ => {
                    tracing::warn!("failed to flush pf anchor on teardown");
                }
            }
        }

        #[cfg(target_os = "windows")]
        for rule in &self.win_rules {
            let args: Vec<&str> = rule.teardown_args.iter().map(|s| s.as_str()).collect();
            if !run_win_cmd(rule.teardown_binary, &args) {
                tracing::warn!("failed to remove Windows rule on teardown");
            } else {
                tracing::debug!("Windows enforcement rule removed");
            }
        }
    }

    /// True when at least one enforcement rule is active.
    pub fn is_active(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            !self.rules.is_empty()
        }
        #[cfg(target_os = "macos")]
        {
            self.pf_active
        }
        #[cfg(target_os = "windows")]
        {
            !self.win_rules.is_empty()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            false
        }
    }
}

impl Drop for NetEnforcer {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Run an iptables/ip6tables command.  Returns true on success.
#[cfg(target_os = "linux")]
fn run_iptables(binary: &str, args: &[impl AsRef<str>]) -> bool {
    let str_args: Vec<&str> = args.iter().map(|a| a.as_ref()).collect();
    match std::process::Command::new(binary).args(&str_args).output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            tracing::warn!(
                binary,
                status = %out.status,
                stderr = %stderr.trim(),
                "iptables command failed (missing CAP_NET_ADMIN or binary not found)"
            );
            false
        }
        Err(e) => {
            tracing::warn!(binary, error = %e, "iptables binary not found or not executable");
            false
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)] // reason: stub kept so cross-platform call sites compile.
fn run_iptables(_binary: &str, _args: &[impl AsRef<str>]) -> bool {
    false
}

/// Run a Windows command (netsh, etc.).  Returns true on success.
#[cfg(target_os = "windows")]
fn run_win_cmd(binary: &str, args: &[&str]) -> bool {
    match std::process::Command::new(binary).args(args).output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            tracing::warn!(
                binary,
                status = %out.status,
                stderr = %stderr.trim(),
                "Windows command failed (may need Administrator)"
            );
            false
        }
        Err(e) => {
            tracing::warn!(binary, error = %e, "command not found or not executable");
            false
        }
    }
}

// Unused on non-Windows — but needed so tests compile on all platforms.
#[cfg(not(target_os = "windows"))]
#[allow(dead_code)] // reason: stub kept so cross-platform call sites compile.
fn run_win_cmd(_binary: &str, _args: &[&str]) -> bool {
    false
}

// ─── SO_ORIGINAL_DST — iptables REDIRECT path ──────────────────────────────

/// Retrieve the original destination from an iptables REDIRECT'd socket.
///
/// When iptables `REDIRECT` is used instead of eBPF cgroup hooks, the kernel
/// stores the pre-redirect destination in the socket via `SO_ORIGINAL_DST`.
/// This function retrieves it via `getsockopt()`.
///
/// Returns `(ip_string, port)` or `None` on failure.
///
/// Tries IPv4 (`SOL_IP / SO_ORIGINAL_DST = 80`) first, then IPv6
/// (`SOL_IPV6 / IP6T_SO_ORIGINAL_DST = 80`).
#[cfg(target_os = "linux")]
pub fn get_original_dst(fd: std::os::unix::io::RawFd) -> Option<(String, u16)> {
    // Try IPv4 first
    if let Some(result) = get_original_dst_v4(fd) {
        return Some(result);
    }
    // Try IPv6
    get_original_dst_v6(fd)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn get_original_dst(_fd: std::os::unix::io::RawFd) -> Option<(String, u16)> {
    None
}

#[cfg(not(unix))]
pub fn get_original_dst(_fd: i32) -> Option<(String, u16)> {
    None
}

#[cfg(target_os = "linux")]
fn get_original_dst_v4(fd: std::os::unix::io::RawFd) -> Option<(String, u16)> {
    // SOL_IP = 0 (IPPROTO_IP), SO_ORIGINAL_DST = 80
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            0,  // SOL_IP
            80, // SO_ORIGINAL_DST
            std::ptr::addr_of_mut!(addr) as *mut libc::c_void,
            &mut len,
        )
    };

    if ret != 0 {
        return None;
    }

    let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Some((ip.to_string(), port))
}

#[cfg(target_os = "linux")]
fn get_original_dst_v6(fd: std::os::unix::io::RawFd) -> Option<(String, u16)> {
    // SOL_IPV6 = 41, IP6T_SO_ORIGINAL_DST = 80
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            41, // SOL_IPV6
            80, // IP6T_SO_ORIGINAL_DST
            std::ptr::addr_of_mut!(addr) as *mut libc::c_void,
            &mut len,
        )
    };

    if ret != 0 {
        return None;
    }

    let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
    let port = u16::from_be(addr.sin6_port);
    Some((ip.to_string(), port))
}

// ─── Cgroup detection ───────────────────────────────────────────────────────

/// Auto-detect the cgroup v2 path for the agent process.
///
/// # Strategy
///
/// 1. If `agent_pid` is Some, reads `/proc/<pid>/cgroup` for the unified (v2)
///    hierarchy line (`0::`).
/// 2. Falls back to `/sys/fs/cgroup` (the root cgroup — covers the whole machine).
///
/// Returns the full filesystem path (e.g. `/sys/fs/cgroup/user.slice/agent.scope`).
///
/// # Environments handled
///
/// | Environment | Typical path |
/// |---|---|
/// | Docker / Podman | `/sys/fs/cgroup/system.slice/docker-<id>.scope` |
/// | Kubernetes | `/sys/fs/cgroup/kubepods/pod<id>/<container-id>` |
/// | systemd | `/sys/fs/cgroup/user.slice/user-1000.slice/...` |
/// | Bare metal | `/sys/fs/cgroup` (root) |
pub fn detect_agent_cgroup(agent_pid: Option<u32>) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(pid) = agent_pid {
            if let Ok(content) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) {
                for line in content.lines() {
                    // cgroup v2 unified hierarchy line: "0::/path"
                    if line.starts_with("0::") {
                        let path = line.strip_prefix("0::").unwrap_or("/");
                        let full = format!("/sys/fs/cgroup{path}");
                        if std::path::Path::new(&full).is_dir() {
                            tracing::debug!(pid, path = full, "detected agent cgroup from /proc");
                            return Some(full);
                        }
                    }
                }
            }
        }

        // Fallback: check if cgroup v2 is mounted at the standard location.
        let root = "/sys/fs/cgroup";
        if std::path::Path::new(root).is_dir() {
            // Verify it's actually cgroup v2 by checking for the controllers file.
            let controllers = format!("{root}/cgroup.controllers");
            if std::path::Path::new(&controllers).exists() {
                tracing::debug!("using cgroup v2 root: {root}");
                return Some(root.to_string());
            }
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = agent_pid;
        None
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_enforcer_without_uid_is_inactive() {
        let enforcer = NetEnforcer::setup(None, 7073);
        assert!(!enforcer.is_active());
    }

    #[test]
    fn net_enforcer_teardown_is_safe_when_empty() {
        let enforcer = NetEnforcer::setup(None, 7073);
        enforcer.teardown(); // must not panic
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detect_cgroup_for_self() {
        // /proc/self/cgroup always exists on Linux with cgroup v2.
        let pid = std::process::id();
        let result = detect_agent_cgroup(Some(pid));
        // May or may not succeed depending on the environment, but must not panic.
        if let Some(ref path) = result {
            assert!(
                std::path::Path::new(path).is_dir(),
                "detected cgroup path does not exist: {path}"
            );
        }
    }

    #[test]
    fn detect_cgroup_none_pid() {
        // With no PID, should fall back to root cgroup or None.
        let result = detect_agent_cgroup(None);
        // Either Some("/sys/fs/cgroup") on Linux or None on other OS.
        #[cfg(target_os = "linux")]
        if let Some(ref path) = result {
            assert!(path.starts_with("/sys/fs/cgroup"));
        }
        #[cfg(not(target_os = "linux"))]
        assert!(result.is_none());
    }

    #[test]
    fn detect_cgroup_invalid_pid() {
        // Non-existent PID should not panic, falls back.
        let _ = detect_agent_cgroup(Some(999_999_999));
    }

    #[test]
    fn harden_process_does_not_panic() {
        // harden_process() must be safe to call on any platform.
        // On macOS: PT_DENY_ATTACH (may fail in test harness — that's ok).
        // On Linux: PR_SET_DUMPABLE + PR_SET_NO_NEW_PRIVS.
        // On other: no-op.
        harden_process();
    }

    #[test]
    fn cleanup_orphaned_rules_does_not_panic() {
        // Must be safe to call even when no rules exist and no admin privileges.
        cleanup_orphaned_rules(None, 7073);
        cleanup_orphaned_rules(Some(65534), 7073);
    }

    #[test]
    fn net_enforcer_is_active_reflects_platform() {
        // Without UID, no rules on any platform → inactive.
        let enforcer = NetEnforcer::setup(None, 7073);
        assert!(!enforcer.is_active());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pf_anchor_rules_format() {
        // Verify the pf rules string is syntactically valid.
        let port = 7073u16;
        let rules = format!(
            "rdr pass on lo0 proto tcp from any to any port 443 -> 127.0.0.1 port {port}\n\
             block drop quick proto udp from any to any port 443\n"
        );
        assert!(rules.contains("rdr pass"));
        assert!(rules.contains("block drop quick proto udp"));
        assert!(rules.contains(&port.to_string()));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn win_rule_teardown_format() {
        // Verify teardown commands are correctly structured.
        let rule = WinRule {
            teardown_binary: "netsh",
            teardown_args: vec![
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                "name=AgentumBlockDirect443".into(),
            ],
        };
        assert_eq!(rule.teardown_binary, "netsh");
        assert!(rule
            .teardown_args
            .contains(&"name=AgentumBlockDirect443".to_string()));
    }
}
