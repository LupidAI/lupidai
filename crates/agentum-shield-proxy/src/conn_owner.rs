//! R42c — connection → originating PID resolution.
//!
//! The MITM-accept path captures the accepted TCP socket's 4-tuple and
//! needs to know "which local process owns the *other* end of this
//! connection?" so the body parser can resolve a four-field
//! process-identity tuple (R42 / R42b) and central can map the event to
//! a real `agent_id` instead of seeing empty identity columns.
//!
//! Two backends are envisioned (spec §Connection → PID lookup):
//!  - **Fast path (Tier 1, eBPF, deferred to R42c-bpf):** a
//!    `BPF_MAP_TYPE_HASH` of `(socket_cookie → pid_tgid)` populated at
//!    cgroup-`connect4/6` attach time, opened read-only from
//!    shield-proxy via a pinned-map FD. The shield daemon owns the map
//!    lifecycle.
//!  - **Slow path (Tier 2, userspace, shipped here):**
//!    `/proc/net/tcp{,6}` lookup of the inode for the 4-tuple, then a
//!    `/proc/<pid>/fd/*` scan for the matching `socket:[inode]`
//!    symlink. Used by `ss(8)`. Works on every kernel; the cost is
//!    `O(open sockets + open FDs across processes)`, which is fine at
//!    the per-MITM-accept frequency we operate at on a developer
//!    endpoint.
//!
//! Resolver impls return `None` on any lookup failure (no inode
//! recovered, no PID found, permission denied on a foreign /proc entry,
//! /proc not mounted on a non-Linux endpoint). The MITM body-parser
//! tolerates `None` by emitting events with empty identity rather than
//! dropping them — `MitmContext::local_pid` is best-effort by contract.
//!
//! **What's deliberately not here:** PID → identity resolution. That's
//! R42b's `agentum_audit_endpoint::endpoint::identity::Resolver` and runs inside
//! the body-filter when the trait surfaces a PID. This module is
//! connection → PID glue only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Four-tuple (plus IP protocol) identifying a TCP connection on the
/// local host. `local_*` is the half on the loopback shield-proxy
/// listener (R42c interrogates this side); `remote_*` is the
/// originating process's socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnTuple {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    /// IP protocol number — `IPPROTO_TCP` = 6 for the MITM path.
    pub ip_proto: u8,
}

/// Resolve the local PID that owns one side of a captured TCP 4-tuple.
///
/// Impls are best-effort. `resolve` MUST NOT panic on permission
/// errors / missing /proc / non-Linux platforms — return `None`
/// instead so the MITM path can fall through to emitting events with
/// empty identity.
pub trait ConnectionOwnerResolver: Send + Sync {
    /// Look up the PID that owns the socket described by `conn`.
    /// Returns `None` when no owner could be determined.
    fn resolve(&self, conn: &ConnTuple) -> Option<u32>;
}

/// `/proc/net/tcp{,6}` + `/proc/<pid>/fd/*` userspace resolver.
///
/// Tier-2 fallback — works on every Linux kernel that exposes /proc.
/// On non-Linux endpoints the resolver compiles but always returns
/// `None`; the MITM-core code path tolerates that by emitting events
/// with empty identity (cloud-gateway shape).
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcNetTcpResolver;

impl ProcNetTcpResolver {
    pub fn new() -> Self {
        Self
    }
}

impl ConnectionOwnerResolver for ProcNetTcpResolver {
    #[cfg(target_os = "linux")]
    fn resolve(&self, conn: &ConnTuple) -> Option<u32> {
        // W4-S1 — split the `None` outcome into two counters (diagnostics
        // only, no behavior change) so the parked EP-ATTRIBUTION Fault-5 can
        // be disambiguated on the live rig:
        //   * `inode_miss`   — no /proc/net/tcp{,6} row matched the 4-tuple
        //                      (the nftables-REDIRECT tuple-mismatch signature);
        //   * `fd_scan_miss` — the inode resolved but no /proc/<pid>/fd/*
        //                      symlink pointed at it (raced accept / EACCES).
        let Some(inode) = lookup_inode_for_tuple(conn) else {
            metrics::counter!("agentum_endpoint_conn_owner_inode_miss").increment(1);
            return None;
        };
        match scan_proc_fd_for_inode(inode) {
            Some(pid) => Some(pid),
            None => {
                metrics::counter!("agentum_endpoint_conn_owner_fd_scan_miss").increment(1);
                None
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn resolve(&self, _conn: &ConnTuple) -> Option<u32> {
        // /proc/net/tcp doesn't exist outside Linux. The MITM-core
        // path tolerates `None` by emitting events with empty
        // identity — same shape as the cloud gateway.
        None
    }
}

// ─── /proc/net/tcp{,6} parsing ──────────────────────────────────────

#[cfg(target_os = "linux")]
fn lookup_inode_for_tuple(conn: &ConnTuple) -> Option<u64> {
    use std::fs;
    // Pick the right table based on IP family. /proc/net/tcp lists
    // both IPv4 sockets and IPv4-mapped IPv6 sockets in the v4 table;
    // pure IPv6 sockets live only in /proc/net/tcp6. We try v6 first
    // when the local addr is v6 (covers v4-mapped) and fall back to
    // v4 otherwise.
    let v6_first = matches!(conn.local_ip, IpAddr::V6(_));
    let paths: [&str; 2] = if v6_first {
        ["/proc/net/tcp6", "/proc/net/tcp"]
    } else {
        ["/proc/net/tcp", "/proc/net/tcp6"]
    };
    for path in paths {
        let contents = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if let Some(inode) = parse_proc_net_tcp(&contents, conn) {
            return Some(inode);
        }
    }
    None
}

/// Parse a `/proc/net/tcp{,6}` body and return the inode of the row
/// whose `(local_addr, remote_addr)` matches `conn`. Returns `None`
/// when no row matches. Exposed at module scope so unit tests can feed
/// fixture strings without touching the system.
// Linux-only: the sole non-test caller (`lookup_inode_for_tuple`) is
// `#[cfg(target_os = "linux")]`, so on other targets this is reached only
// by the unit tests (which compile it). Allow dead_code off-Linux.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_net_tcp(contents: &str, conn: &ConnTuple) -> Option<u64> {
    // Skip header line. Each row, when split on whitespace, has these
    // 10 leading fields (the trailing columns we don't care about):
    //   sl  local_address  rem_address  st  tx:rx  tr:when  retrnsmt  uid  timeout  inode
    // The pairs `tx_queue:rx_queue` and `tr:tm->when` are emitted as a
    // single token (joined by `:`) — that's the historical /proc/net/tcp
    // format. inode is the 10th whitespace-delimited token.
    // Addresses are `<HEX_IP>:<HEX_PORT>`; HEX_IP is 8 hex chars for v4
    // and 32 hex chars for v6 (each 32-bit word little-endian on x86 /
    // aarch64 — the only architectures we ship to).
    for line in contents.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _sl = fields.next()?;
        let local_addr = fields.next()?;
        let rem_addr = fields.next()?;
        let _st = fields.next()?;
        let _tx_rx = fields.next()?; // "tx_queue:rx_queue"
        let _tr_when = fields.next()?; // "tr:tm->when"
        let _retrnsmt = fields.next()?;
        let _uid = fields.next()?;
        let _timeout = fields.next()?;
        let inode_str = fields.next()?;

        let (lip, lport) = match parse_hex_addr(local_addr) {
            Some(v) => v,
            None => continue,
        };
        let (rip, rport) = match parse_hex_addr(rem_addr) {
            Some(v) => v,
            None => continue,
        };

        if addrs_match(lip, conn.local_ip)
            && lport == conn.local_port
            && addrs_match(rip, conn.remote_ip)
            && rport == conn.remote_port
        {
            return inode_str.parse::<u64>().ok();
        }
    }
    None
}

/// Treat IPv4 and IPv4-mapped-IPv6 (`::ffff:x.x.x.x`) as the same
/// host. /proc/net/tcp6 emits accepted-from-v4 sockets in the
/// v4-mapped form; the caller may have only the v4 address.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn addrs_match(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    let canon = |ip: IpAddr| -> IpAddr {
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
        }
        ip
    };
    canon(a) == canon(b)
}

/// Parse a `/proc/net/tcp` address column. Format:
///   - IPv4: `"<8 hex>:<4 hex>"` (little-endian within the 32-bit word)
///   - IPv6: `"<32 hex>:<4 hex>"` (little-endian within each 32-bit word)
///
/// Returns `None` on malformed input.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_hex_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    match ip_hex.len() {
        8 => {
            // IPv4. Bytes are in little-endian word order on x86 — we
            // parse as u32 then re-arrange. /proc encodes the address
            // in host byte order, which is little-endian on every
            // platform we ship to (x86_64 + aarch64).
            let raw = u32::from_str_radix(ip_hex, 16).ok()?;
            // /proc/net/tcp emits the address as the raw memory of
            // the in_addr struct; on little-endian hosts the first
            // *hex pair* in the string is the *last* octet of the
            // dotted-quad. We swap to native order then build an
            // Ipv4Addr from BE bytes.
            let bytes = raw.to_le_bytes();
            Some((
                IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
                port,
            ))
        }
        32 => {
            // IPv6. /proc/net/tcp6 encodes each of the four 32-bit
            // words in little-endian. The string layout is
            // `WWWWWWWW XXXXXXXX YYYYYYYY ZZZZZZZZ` concatenated;
            // each word, byte-reversed, contributes 4 bytes of the
            // 16-byte address.
            let mut bytes = [0u8; 16];
            for word_ix in 0..4 {
                let chunk = &ip_hex[word_ix * 8..(word_ix + 1) * 8];
                let raw = u32::from_str_radix(chunk, 16).ok()?;
                let le = raw.to_le_bytes();
                bytes[word_ix * 4..word_ix * 4 + 4].copy_from_slice(&le);
            }
            Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
        }
        _ => None,
    }
}

// ─── /proc/<pid>/fd/* inode scan ────────────────────────────────────

#[cfg(target_os = "linux")]
fn scan_proc_fd_for_inode(inode: u64) -> Option<u32> {
    use std::fs;
    let needle = format!("socket:[{inode}]");
    let proc_dir = fs::read_dir("/proc").ok()?;
    for pid_entry in proc_dir.flatten() {
        let name = pid_entry.file_name();
        let name_str = match name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let fd_dir_path = pid_entry.path().join("fd");
        let fd_dir = match fs::read_dir(&fd_dir_path) {
            Ok(d) => d,
            Err(_) => continue, // EACCES on a foreign-user proc entry, etc.
        };
        for fd_entry in fd_dir.flatten() {
            let link = match fs::read_link(fd_entry.path()) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if link.as_os_str() == std::ffi::OsStr::new(&needle) {
                return Some(pid);
            }
        }
    }
    None
}

// ─── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// `/proc/net/tcp` fixture lifted from a real Linux box. The
    /// 4-tuple of interest is:
    ///   local = 127.0.0.1:7073   (shield-proxy listener)
    ///   remote = 127.0.0.1:54321 (originating curl process)
    /// inode = 123456789.
    ///
    /// /proc/net/tcp encodes the IP in little-endian within each
    /// 32-bit word — 127.0.0.1 becomes `0100007F` and port 7073
    /// becomes `1BA1`.
    const PROC_NET_TCP_V4: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1BA1 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 123456789 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parse_proc_net_tcp_v4_matches_known_4tuple() {
        let conn = ConnTuple {
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 7073,
            remote_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            remote_port: 54321,
            ip_proto: 6,
        };
        assert_eq!(parse_proc_net_tcp(PROC_NET_TCP_V4, &conn), Some(123456789));
    }

    #[test]
    fn parse_proc_net_tcp_v4_misses_other_4tuple() {
        // Wrong remote port — must not match.
        let conn = ConnTuple {
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 7073,
            remote_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            remote_port: 1,
            ip_proto: 6,
        };
        assert_eq!(parse_proc_net_tcp(PROC_NET_TCP_V4, &conn), None);
    }

    /// EP-ATTRIBUTION Fault-5 / W4-S2 regression fixture.
    ///
    /// A REDIRECT-shaped /proc/net/tcp row: the originating (codex) socket
    /// keeps the ORIGINAL destination it dialed as `rem_address`, because
    /// the iptables REDIRECT is transparent to the originating socket. Here
    /// codex talked from 127.0.0.1:50322 to the external dest 104.18.32.47:443.
    ///   local_address 0100007F:C492 -> 127.0.0.1:50322
    ///   rem_address   2F201268:01BB -> 104.18.32.47:443
    ///   inode 555000111
    const PROC_NET_TCP_REDIRECT: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:C492 2F201268:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 555000111 1 0000000000000000 100 0 0 10 0\n";

    /// The CURRENT (buggy) tuple: remote = the proxy listener 127.0.0.1:7073
    /// (what `stream.local_addr()` reports under REDIRECT). This is what the
    /// pre-W4-S2 caller built — it MUST miss the codex row.
    #[test]
    fn redirect_lookup_with_proxy_listener_remote_misses() {
        let conn = ConnTuple {
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 50322, // codex ephemeral src (correct)
            remote_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            remote_port: 7073, // proxy listener — WRONG for REDIRECT
            ip_proto: 6,
        };
        // Reproduces the live inode_miss: no row has remote == 127.0.0.1:7073.
        assert_eq!(parse_proc_net_tcp(PROC_NET_TCP_REDIRECT, &conn), None);
    }

    /// The FIXED (W4-S2) tuple: remote = the ORIGINAL destination recovered
    /// from SO_ORIGINAL_DST (104.18.32.47:443). It MUST match the codex row.
    #[test]
    fn redirect_lookup_with_original_dst_remote_matches() {
        let conn = ConnTuple {
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 50322, // codex ephemeral src
            remote_ip: IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47)),
            remote_port: 443, // SO_ORIGINAL_DST — the fix
            ip_proto: 6,
        };
        assert_eq!(
            parse_proc_net_tcp(PROC_NET_TCP_REDIRECT, &conn),
            Some(555000111)
        );
    }

    /// `/proc/net/tcp6` fixture. The local socket is bound to
    /// `::ffff:127.0.0.1` (v4-mapped) so the v6 table can hold a
    /// connection initiated from a v4 client — this is the common
    /// shape on dual-stack hosts where shield-proxy binds `[::]:7073`.
    /// Same inode 987654321.
    const PROC_NET_TCP_V6_MAPPED: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0000000000000000FFFF00000100007F:1BA1 0000000000000000FFFF00000100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 987654321 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parse_proc_net_tcp_v6_mapped_matches_v4_query() {
        // The MITM accept side may surface the local addr as plain v4
        // (e.g. via TcpStream::local_addr() if the kernel reported
        // it that way after accept on a dual-stack listener). The
        // parser must canonicalise v4-mapped-v6 ↔ v4 so the lookup
        // still hits.
        let conn = ConnTuple {
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 7073,
            remote_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            remote_port: 54321,
            ip_proto: 6,
        };
        assert_eq!(
            parse_proc_net_tcp(PROC_NET_TCP_V6_MAPPED, &conn),
            Some(987654321)
        );
    }

    #[test]
    fn parse_proc_net_tcp_v6_mapped_matches_v6_query() {
        // The same row matches when the caller already has the
        // v4-mapped form. Both directions must work.
        let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001);
        let conn = ConnTuple {
            local_ip: IpAddr::V6(mapped),
            local_port: 7073,
            remote_ip: IpAddr::V6(mapped),
            remote_port: 54321,
            ip_proto: 6,
        };
        assert_eq!(
            parse_proc_net_tcp(PROC_NET_TCP_V6_MAPPED, &conn),
            Some(987654321)
        );
    }

    #[test]
    fn parse_hex_addr_v4_endianness() {
        // 127.0.0.1:7073 — port 7073 = 0x1BA1.
        let (ip, port) = parse_hex_addr("0100007F:1BA1").expect("v4 parse");
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(port, 7073);
    }

    #[test]
    fn parse_hex_addr_v6_mapped_endianness() {
        let (ip, port) = parse_hex_addr("0000000000000000FFFF00000100007F:1BA1").expect("v6 parse");
        assert_eq!(
            ip,
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001))
        );
        assert_eq!(port, 7073);
    }

    #[test]
    fn parse_hex_addr_rejects_malformed() {
        assert!(parse_hex_addr("not_a_4tuple").is_none());
        assert!(parse_hex_addr("xyz:1BA1").is_none());
        assert!(parse_hex_addr("01000:1BA1").is_none()); // wrong length
    }

    #[test]
    fn empty_proc_net_tcp_returns_none() {
        let conn = ConnTuple {
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 1,
            remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 1,
            ip_proto: 6,
        };
        // Header-only — no rows.
        let header = "  sl  local_address rem_address ...\n";
        assert_eq!(parse_proc_net_tcp(header, &conn), None);
    }

    /// Smoke: the resolver compiles and returns *something* (likely
    /// `None`) for a fabricated 4-tuple. We don't assert on the
    /// inode→pid scan because it races every accept on the host;
    /// the parsing layer tests above pin the load-bearing behaviour.
    #[test]
    fn resolver_does_not_panic_on_fabricated_tuple() {
        let conn = ConnTuple {
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 0,
            remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 0,
            ip_proto: 6,
        };
        let _ = ProcNetTcpResolver::new().resolve(&conn);
    }
}
