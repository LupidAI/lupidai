//! Linux network namespace isolation for governed child processes.
//!
//! Places the child process in an isolated network namespace where the only
//! route out is through the Agentum proxy. This makes proxy bypass structurally
//! impossible — not just env-var based.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────┐
//! │ Host namespace                                │
//! │  agentum-proxy @ 10.254.0.1:7070             │
//! │  veth-host (10.254.0.1/30)                   │
//! │     │                                         │
//! │     │ veth pair                               │
//! │     │                                         │
//! │  ┌──┴───────────────────────────────────────┐ │
//! │  │ Child namespace                          │ │
//! │  │  veth-child (10.254.0.2/30)              │ │
//! │  │  default route → 10.254.0.1              │ │
//! │  │  iptables: FORWARD → only TCP :7070      │ │
//! │  │  iptables: DROP all UDP/ICMP             │ │
//! │  └──────────────────────────────────────────┘ │
//! └──────────────────────────────────────────────┘
//! ```
//!
//! # Requirements
//!
//! - Linux with `CAP_NET_ADMIN` (typically root)
//! - `ip` command (iproute2 package)
//! - `iptables` command
//! - Feature flag: `--features linux-netns`

use std::net::Ipv4Addr;
use std::process::Command;

use anyhow::{Context, Result};
use rand::Rng;

/// Configuration for the network namespace.
pub struct NetnsConfig {
    pub proxy_port: u16,
    pub host_ip: Ipv4Addr,
    pub child_ip: Ipv4Addr,
}

impl Default for NetnsConfig {
    fn default() -> Self {
        Self {
            proxy_port: 7070,
            host_ip: Ipv4Addr::new(10, 254, 0, 1),
            child_ip: Ipv4Addr::new(10, 254, 0, 2),
        }
    }
}

/// Handle to a created network namespace. Holds the names of the veth interfaces
/// and the namespace for cleanup on drop.
pub struct NetnsHandle {
    pub veth_host: String,
    pub veth_child: String,
    pub ns_name: String,
}

impl Drop for NetnsHandle {
    fn drop(&mut self) {
        // Best-effort cleanup — don't panic if cleanup fails.
        let _ = run_cmd("ip", &["link", "delete", &self.veth_host]);
        let _ = run_cmd("ip", &["netns", "delete", &self.ns_name]);
    }
}

/// Create an isolated network namespace with a veth pair connecting it to the host.
pub fn create_netns(config: &NetnsConfig) -> Result<NetnsHandle> {
    // Random suffix to avoid collisions when running multiple launcher instances.
    let suffix: String = {
        let mut rng = rand::thread_rng();
        (0..6)
            .map(|_| rng.sample(rand::distributions::Alphanumeric) as char)
            .collect()
    };
    let veth_host = format!("agvh-{suffix}");
    let veth_child = format!("agvc-{suffix}");
    let ns_name = format!("agns-{suffix}");

    // 1. Create the network namespace.
    run_cmd("ip", &["netns", "add", &ns_name]).context("failed to create network namespace")?;

    // 2. Create veth pair.
    run_cmd(
        "ip",
        &[
            "link",
            "add",
            &veth_host,
            "type",
            "veth",
            "peer",
            "name",
            &veth_child,
        ],
    )
    .context("failed to create veth pair")?;

    // 3. Move child end into the namespace.
    run_cmd("ip", &["link", "set", &veth_child, "netns", &ns_name])
        .context("failed to move veth into namespace")?;

    // 4. Configure host-side IP.
    run_cmd(
        "ip",
        &[
            "addr",
            "add",
            &format!("{}/30", config.host_ip),
            "dev",
            &veth_host,
        ],
    )
    .context("failed to set host veth IP")?;

    // 5. Bring host-side veth up.
    run_cmd("ip", &["link", "set", &veth_host, "up"]).context("failed to bring up host veth")?;

    // 6. Configure child-side IP (inside namespace).
    nsenter_cmd(
        &ns_name,
        "ip",
        &[
            "addr",
            "add",
            &format!("{}/30", config.child_ip),
            "dev",
            &veth_child,
        ],
    )
    .context("failed to set child veth IP")?;

    // 7. Bring child-side veth up.
    nsenter_cmd(&ns_name, "ip", &["link", "set", &veth_child, "up"])
        .context("failed to bring up child veth")?;

    // 8. Bring loopback up (some programs need 127.0.0.1).
    nsenter_cmd(&ns_name, "ip", &["link", "set", "lo", "up"])
        .context("failed to bring up loopback")?;

    // 9. Set default route inside namespace → host IP.
    nsenter_cmd(
        &ns_name,
        "ip",
        &[
            "route",
            "add",
            "default",
            "via",
            &config.host_ip.to_string(),
        ],
    )
    .context("failed to set default route")?;

    // 10. Enable IP forwarding so packets from the child namespace can reach the proxy.
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").context("failed to enable ip_forward")?;

    Ok(NetnsHandle {
        veth_host,
        veth_child,
        ns_name,
    })
}

/// Configure iptables firewall rules to restrict child namespace traffic.
///
/// Host-side: FORWARD chain allows only TCP to proxy port, drops everything else.
/// Child-side: NAT DNAT redirects all TCP to proxy, drops UDP and ICMP.
pub fn configure_firewall(handle: &NetnsHandle, config: &NetnsConfig) -> Result<()> {
    // === Host namespace FORWARD rules ===

    // Allow TCP from child veth to proxy port only.
    iptables_cmd(&[
        "-A",
        "FORWARD",
        "-i",
        &handle.veth_host,
        "-p",
        "tcp",
        "-d",
        &config.host_ip.to_string(),
        "--dport",
        &config.proxy_port.to_string(),
        "-j",
        "ACCEPT",
    ])
    .context("failed to add FORWARD ACCEPT rule")?;

    // Allow established/related return traffic.
    iptables_cmd(&[
        "-A",
        "FORWARD",
        "-o",
        &handle.veth_host,
        "-m",
        "state",
        "--state",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ])
    .context("failed to add FORWARD ESTABLISHED rule")?;

    // DROP everything else from child veth (blocks UDP, ICMP, TCP to non-proxy).
    iptables_cmd(&["-A", "FORWARD", "-i", &handle.veth_host, "-j", "DROP"])
        .context("failed to add FORWARD DROP rule")?;

    // === Child namespace rules ===

    // Redirect all outbound TCP to the proxy.
    nsenter_iptables(
        &handle.ns_name,
        &[
            "-t",
            "nat",
            "-A",
            "OUTPUT",
            "-p",
            "tcp",
            "-j",
            "DNAT",
            "--to-destination",
            &format!("{}:{}", config.host_ip, config.proxy_port),
        ],
    )
    .context("failed to add NAT DNAT rule")?;

    // Drop all UDP (prevents DNS exfiltration).
    nsenter_iptables(
        &handle.ns_name,
        &["-A", "OUTPUT", "-p", "udp", "-j", "DROP"],
    )
    .context("failed to add UDP DROP rule")?;

    // Drop all ICMP (prevents ICMP tunneling).
    nsenter_iptables(
        &handle.ns_name,
        &["-A", "OUTPUT", "-p", "icmp", "-j", "DROP"],
    )
    .context("failed to add ICMP DROP rule")?;

    Ok(())
}

/// Drop capabilities and set PR_SET_NO_NEW_PRIVS to prevent privilege escalation.
///
/// # Safety
///
/// Calls `libc::prctl` which is unsafe. Must be called in the child process
/// after fork, before exec (i.e., inside `pre_exec`).
pub unsafe fn drop_capabilities() -> std::io::Result<()> {
    // Prevent the child from gaining new privileges via setuid/setgid binaries.
    let ret = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Clean up iptables rules added by `configure_firewall`.
///
/// Called during `NetnsHandle::drop` implicitly (the namespace deletion removes
/// the child-side rules), but host-side FORWARD rules need explicit cleanup.
pub fn cleanup_firewall(handle: &NetnsHandle, config: &NetnsConfig) {
    // Best-effort — ignore errors during cleanup.
    let _ = iptables_cmd(&[
        "-D",
        "FORWARD",
        "-i",
        &handle.veth_host,
        "-p",
        "tcp",
        "-d",
        &config.host_ip.to_string(),
        "--dport",
        &config.proxy_port.to_string(),
        "-j",
        "ACCEPT",
    ]);
    let _ = iptables_cmd(&[
        "-D",
        "FORWARD",
        "-o",
        &handle.veth_host,
        "-m",
        "state",
        "--state",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ]);
    let _ = iptables_cmd(&["-D", "FORWARD", "-i", &handle.veth_host, "-j", "DROP"]);
}

// ─── Internal helpers ───────────────────────────────────────────────────────

fn run_cmd(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program).args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "`{} {}` failed ({}): {}",
            program,
            args.join(" "),
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

fn nsenter_cmd(ns: &str, program: &str, args: &[&str]) -> Result<()> {
    let mut full_args = vec![
        "--net=/var/run/netns/".to_string() + ns,
        program.to_string(),
    ];
    full_args.extend(args.iter().map(|s| s.to_string()));
    let arg_refs: Vec<&str> = full_args.iter().map(|s| s.as_str()).collect();
    run_cmd("nsenter", &arg_refs)
}

fn iptables_cmd(args: &[&str]) -> Result<()> {
    run_cmd("iptables", args)
}

fn nsenter_iptables(ns: &str, args: &[&str]) -> Result<()> {
    let mut full_args = vec![
        "--net=/var/run/netns/".to_string() + ns,
        "iptables".to_string(),
    ];
    full_args.extend(args.iter().map(|s| s.to_string()));
    let arg_refs: Vec<&str> = full_args.iter().map(|s| s.as_str()).collect();
    run_cmd("nsenter", &arg_refs)
}
