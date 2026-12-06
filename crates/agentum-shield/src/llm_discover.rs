//! Network-level LLM endpoint discovery.
//!
//! Read-only visibility tool for operators: walks `/proc/net/tcp{,6}`
//! to enumerate every outbound connection on the host, reverse-resolves
//! the remote address, and reports which of those match known LLM API
//! hostnames (canonical seed + operator extras).
//!
//! This is purely diagnostic — Shield's actual enforcement happens at
//! the eBPF / netfilter layer and doesn't need this module. Use cases:
//!
//!   * Pre-deployment audit: "what LLM providers is this host already
//!     talking to before I turn Shield on?"
//!   * Post-install verification: "does my traffic now flow through
//!     the Agentum proxy (127.0.0.1:7073) or still direct?"
//!   * Coverage gap detection: operator sees traffic to a hostname not
//!     in the canonical seed or their extras, knows to add it.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::Result;

use crate::platform;

/// One discovered outbound connection.
#[derive(Debug, Clone)]
pub struct Connection {
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub uid: u32,
    /// inode — used to cross-link to `/proc/<pid>/fd/*` for process
    /// attribution. `None` if we couldn't parse the proc line.
    // reason: populated by the `/proc` parser so the field stays on the wire-
    // visible struct for downstream callers; no current consumer in this crate.
    #[allow(dead_code)]
    pub inode: Option<u64>,
    /// Hostname resolved from `remote_addr` via the system resolver.
    /// `None` when reverse resolution fails (common — many LLM
    /// providers don't publish PTR records).
    pub hostname: Option<String>,
    /// True when the remote matches the configured LLM domain set
    /// (canonical seed + operator extras).
    pub is_llm: bool,
    /// True when the connection is going through the local proxy
    /// (remote is 127.0.0.1 / ::1 on the proxy port). Useful for
    /// post-install verification.
    pub via_proxy: bool,
}

/// Run discovery and return the deduplicated per-destination report.
///
/// `proxy_port` is used to mark loopback-bound connections as
/// "via_proxy" — pass the Shield proxy port (default 7073).
pub fn discover(proxy_port: u16) -> Result<Vec<Connection>> {
    let extras = agentum_llm_domains::LlmDomainExtras::from_env_and_file();
    let mut out = Vec::new();

    for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
        let p = Path::new(path);
        if !p.exists() {
            continue;
        }
        let contents = std::fs::read_to_string(p)?;
        for line in contents.lines().skip(1) {
            if let Some(c) = parse_proc_line(line, matches!(*path, "/proc/net/tcp6")) {
                let is_llm = match &c.hostname {
                    Some(h) => agentum_llm_domains::is_llm_domain_with_extras(h, &extras),
                    None => false,
                };
                let via_proxy = (c.remote_addr == IpAddr::V4(Ipv4Addr::LOCALHOST)
                    || c.remote_addr == IpAddr::V6(Ipv6Addr::LOCALHOST))
                    && c.remote_port == proxy_port;
                out.push(Connection {
                    is_llm,
                    via_proxy,
                    ..c
                });
            }
        }
    }

    // Reverse-resolve now that we have the deduplicated list (one
    // DNS lookup per unique remote IP, not per-connection).
    let mut resolved: BTreeMap<IpAddr, Option<String>> = BTreeMap::new();
    for c in &out {
        resolved.entry(c.remote_addr).or_insert(None);
    }
    for (ip, slot) in resolved.iter_mut() {
        *slot = reverse_lookup(*ip);
    }
    for c in out.iter_mut() {
        c.hostname = resolved.get(&c.remote_addr).cloned().flatten();
        c.is_llm = match &c.hostname {
            Some(h) => {
                let extras = agentum_llm_domains::LlmDomainExtras::from_env_and_file();
                agentum_llm_domains::is_llm_domain_with_extras(h, &extras)
            }
            None => false,
        };
    }

    Ok(out)
}

/// Call `platform::shield_cgroup_path` stub-aware. `l3_discover` can
/// compile on macOS/Windows but never run there; this keeps the module
/// structure consistent with the rest of platform/.
#[allow(dead_code)]
fn ensure_linux() {
    let _ = platform::shield_cgroup_path();
}

/// Parse ONE line of `/proc/net/tcp` or `/proc/net/tcp6`.
///
/// Format (fixed columns, space-separated):
///   sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
///
/// We only keep rows whose state is ESTABLISHED (0x01) — the
/// connection must be currently live to be reportable.
fn parse_proc_line(line: &str, ipv6: bool) -> Option<Connection> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 10 {
        return None;
    }
    // Column 3 = state; 0x01 = ESTABLISHED per net/tcp_states.h.
    if fields.get(3) != Some(&"01") {
        return None;
    }

    let rem = fields[2];
    let (remote_addr, remote_port) = parse_addr_port(rem, ipv6)?;
    let uid: u32 = fields[7].parse().ok()?;
    let inode: u64 = fields[9].parse().ok()?;

    Some(Connection {
        remote_addr,
        remote_port,
        uid,
        inode: Some(inode),
        hostname: None,
        is_llm: false,
        via_proxy: false,
    })
}

fn parse_addr_port(field: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let addr = if ipv6 {
        // IPv6 in /proc is a fixed 32-char hex string of 8 little-endian
        // 16-bit words split into 4 chunks. Each 4-byte group is in
        // little-endian, but the groups themselves are in order.
        if addr_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = &addr_hex[i * 8..i * 8 + 8];
            let u = u32::from_str_radix(chunk, 16).ok()?;
            // Swap bytes to convert from little-endian to network order.
            let be = u.to_le_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&be);
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        if addr_hex.len() != 8 {
            return None;
        }
        let u = u32::from_str_radix(addr_hex, 16).ok()?;
        // /proc/net/tcp stores the IP little-endian, so read bytes in
        // reverse to get the dotted-quad.
        let b = u.to_le_bytes();
        IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    };

    Some((addr, port))
}

/// Best-effort reverse DNS. `nix` doesn't expose `getnameinfo` cleanly
/// on every platform, so we shell out to `getent hosts`. Returns
/// `None` on any error — reverse lookups commonly fail for cloud
/// provider IPs that don't publish PTRs, which is not a failure
/// worth surfacing.
fn reverse_lookup(ip: IpAddr) -> Option<String> {
    use std::process::Command;
    // Loopback → no lookup needed.
    if ip.is_loopback() {
        return Some("localhost".into());
    }
    let out = Command::new("getent")
        .args(["hosts", &ip.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Format: `IP  HOSTNAME [ALIASES...]`. Take second whitespace field.
    stdout
        .split_whitespace()
        .nth(1)
        .map(|s| s.to_ascii_lowercase())
}

/// Render a report to the operator. Rows sorted by
/// `is_llm` (LLMs first) then hostname/IP.
pub fn render_report(connections: &[Connection]) -> String {
    let mut sorted: Vec<&Connection> = connections.iter().collect();
    sorted.sort_by(|a, b| {
        b.is_llm
            .cmp(&a.is_llm)
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.remote_addr.cmp(&b.remote_addr))
    });

    let mut out = String::new();
    out.push_str("─── Outbound connections ───\n");
    out.push_str(&format!(
        "{:<6} {:<40} {:<16} {:<6} {:<8} {}\n",
        "LLM?", "hostname", "remote IP", "port", "uid", "via-proxy?"
    ));
    out.push_str(&"─".repeat(90));
    out.push('\n');
    for c in sorted {
        out.push_str(&format!(
            "{:<6} {:<40} {:<16} {:<6} {:<8} {}\n",
            if c.is_llm { "✓" } else { " " },
            c.hostname.as_deref().unwrap_or("(no PTR)"),
            c.remote_addr,
            c.remote_port,
            c.uid,
            if c.via_proxy { "yes" } else { "no" }
        ));
    }
    let llm_count = connections.iter().filter(|c| c.is_llm).count();
    let proxy_count = connections.iter().filter(|c| c.via_proxy).count();
    out.push_str(&format!(
        "\nsummary: {} connection(s) total, {} LLM, {} via local proxy\n",
        connections.len(),
        llm_count,
        proxy_count,
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_line_established() {
        // Real line from /proc/net/tcp (formatted with extra spaces).
        let line = "  0: 0100007F:1F90 0100007F:ABCD 01 00000000:00000000 02:0000002F 00000000  1000 0 12345 1 0000000000000000 100 0 0 10 0";
        let c = parse_proc_line(line, false).unwrap();
        assert_eq!(c.remote_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(c.remote_port, 0xABCD);
        assert_eq!(c.uid, 1000);
        assert_eq!(c.inode, Some(12345));
    }

    #[test]
    fn parse_skips_non_established() {
        // State 0A = LISTEN; should be skipped so the report only shows
        // actual outbound traffic.
        let line = "  0: 0100007F:1F90 0100007F:ABCD 0A 00000000:00000000 02:0000002F 00000000  1000 0 12345 1 0000000000000000 100 0 0 10 0";
        assert!(parse_proc_line(line, false).is_none());
    }

    #[test]
    fn parse_ipv4_byte_order() {
        // remote_address 0x08080808 (little-endian in /proc) → 8.8.8.8.
        let line = "  0: 0100007F:1F90 08080808:01BB 01 00000000:00000000 02:0000002F 00000000  1000 0 67890 1 0000000000000000 100 0 0 10 0";
        let c = parse_proc_line(line, false).unwrap();
        assert_eq!(c.remote_addr, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(c.remote_port, 443);
    }

    #[test]
    fn render_marks_llm_connections() {
        let conns = vec![
            Connection {
                remote_addr: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                remote_port: 443,
                uid: 1000,
                inode: None,
                hostname: Some("api.openai.com".into()),
                is_llm: true,
                via_proxy: false,
            },
            Connection {
                remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                remote_port: 443,
                uid: 1000,
                inode: None,
                hostname: Some("unrelated.example.com".into()),
                is_llm: false,
                via_proxy: false,
            },
        ];
        let r = render_report(&conns);
        // LLM row should appear before the non-LLM row after sorting.
        let llm_idx = r.find("api.openai.com").unwrap();
        let non_llm_idx = r.find("unrelated.example.com").unwrap();
        assert!(llm_idx < non_llm_idx);
        // Summary line reflects the marker counts.
        assert!(r.contains("2 connection(s) total, 1 LLM"));
    }
}
