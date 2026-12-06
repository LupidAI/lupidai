//! N2 — original destination of a connection redirected by the Tier 1 eBPF
//! `cgroup/connect4|6` hook (no netfilter NAT, so `SO_ORIGINAL_DST` is empty).
//!
//! The hook (`crates/agentum-ebpf`) stores the pre-rewrite destination in the
//! pinned `ORIG_DEST` / `ORIG_DEST6` hash maps keyed by the CLIENT socket's
//! cookie. The proxy only holds the ACCEPTED socket (a different cookie), so:
//!
//! 1. ask `NETLINK_SOCK_DIAG` for the client socket by its exact tuple
//!    (client = accepted socket's peer, server = accepted socket's local
//!    address) — the reply's `idiag_cookie` is the same value the hook read
//!    with `bpf_get_socket_cookie`;
//! 2. look the cookie up in the pinned map, then delete the entry.
//!
//! Map values (`agentum-ebpf-common`, `repr(C)`): `OrigDest { addr: u32 (BE),
//! port: u16 (BE), _pad: u16 }` (8 bytes) and `OrigDest6 { addr: [u32; 4]
//! (BE), port: u16 (BE), _pad: u16 }` (20 bytes). Stored in network byte
//! order, so the raw bytes ARE the octets / big-endian port.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Pinned map directory written by the shield daemon (`tier1.rs`).
pub const PIN_DIR: &str = "/sys/fs/bpf/agentum";

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 0x1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_HDRLEN: usize = 16;
const INET_DIAG_NOCOOKIE: u32 = u32::MAX;
/// Offset of `idiag_cookie` inside `struct inet_diag_msg`
/// (family, state, timer, retrans = 4 bytes; then inet_diag_sockid with
/// sport 2 + dport 2 + src 16 + dst 16 + if 4 = 40 bytes before the cookie).
const DIAG_MSG_COOKIE_OFFSET: usize = 4 + 40;

/// Build the netlink request for an exact `inet_diag_req_v2` lookup of the
/// TCP socket `src → dst` (both must be the same family).
pub fn build_sock_diag_request(src: SocketAddr, dst: SocketAddr, seq: u32) -> Option<Vec<u8>> {
    let family: u8 = match (src, dst) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => libc_af_inet(),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => libc_af_inet6(),
        _ => return None,
    };
    let addr16 = |ip: IpAddr| -> [u8; 16] {
        let mut out = [0u8; 16];
        match ip {
            IpAddr::V4(v4) => out[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out.copy_from_slice(&v6.octets()),
        }
        out
    };
    // struct inet_diag_req_v2 (56 bytes)
    let mut req = Vec::with_capacity(56);
    req.push(family); // sdiag_family
    req.push(6); // sdiag_protocol = IPPROTO_TCP
    req.push(0); // idiag_ext
    req.push(0); // pad
    req.extend_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states: all
                                                    // struct inet_diag_sockid
    req.extend_from_slice(&src.port().to_be_bytes()); // idiag_sport
    req.extend_from_slice(&dst.port().to_be_bytes()); // idiag_dport
    req.extend_from_slice(&addr16(src.ip())); // idiag_src
    req.extend_from_slice(&addr16(dst.ip())); // idiag_dst
    req.extend_from_slice(&0u32.to_ne_bytes()); // idiag_if
    req.extend_from_slice(&INET_DIAG_NOCOOKIE.to_ne_bytes()); // cookie[0]
    req.extend_from_slice(&INET_DIAG_NOCOOKIE.to_ne_bytes()); // cookie[1]

    let total = (NLMSG_HDRLEN + req.len()) as u32;
    let mut msg = Vec::with_capacity(total as usize);
    msg.extend_from_slice(&total.to_ne_bytes()); // nlmsg_len
    msg.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes()); // nlmsg_type
    msg.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes()); // nlmsg_flags
    msg.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    msg.extend_from_slice(&req);
    Some(msg)
}

/// Extract the socket cookie from a `SOCK_DIAG_BY_FAMILY` reply.
pub fn parse_sock_diag_cookie(reply: &[u8]) -> Result<u64, String> {
    let u16_at = |o: usize| -> Option<u16> {
        reply
            .get(o..o + 2)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_ne_bytes)
    };
    let u32_at = |o: usize| -> Option<u32> {
        reply
            .get(o..o + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_ne_bytes)
    };
    let msg_type = u16_at(4).ok_or("short netlink reply")?;
    if msg_type == NLMSG_ERROR {
        let errno = u32_at(NLMSG_HDRLEN).map(|e| e as i32).unwrap_or(0);
        return Err(format!("sock_diag error {}", -errno));
    }
    if msg_type != SOCK_DIAG_BY_FAMILY {
        return Err(format!("unexpected netlink message type {msg_type}"));
    }
    let base = NLMSG_HDRLEN + DIAG_MSG_COOKIE_OFFSET;
    let lo = u32_at(base).ok_or("short inet_diag_msg")?;
    let hi = u32_at(base + 4).ok_or("short inet_diag_msg")?;
    Ok((u64::from(hi) << 32) | u64::from(lo))
}

/// Decode an `OrigDest` (8 bytes) or `OrigDest6` (20 bytes) map value.
pub fn decode_orig_dest(value: &[u8]) -> Option<(IpAddr, u16)> {
    match value.len() {
        8 => {
            let ip = Ipv4Addr::new(value[0], value[1], value[2], value[3]);
            Some((IpAddr::V4(ip), u16::from_be_bytes([value[4], value[5]])))
        }
        20 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&value[..16]);
            Some((
                IpAddr::V6(Ipv6Addr::from(o)),
                u16::from_be_bytes([value[16], value[17]]),
            ))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn libc_af_inet() -> u8 {
    libc::AF_INET as u8
}
#[cfg(target_os = "linux")]
fn libc_af_inet6() -> u8 {
    libc::AF_INET6 as u8
}
#[cfg(not(target_os = "linux"))]
fn libc_af_inet() -> u8 {
    2
}
#[cfg(not(target_os = "linux"))]
fn libc_af_inet6() -> u8 {
    10
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use aya::maps::{HashMap, Map, MapData};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(1);

    /// Cookie of the TCP socket `src → dst` via NETLINK_SOCK_DIAG.
    pub fn socket_cookie(src: SocketAddr, dst: SocketAddr) -> Result<u64, String> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let req = build_sock_diag_request(src, dst, seq).ok_or("address family mismatch")?;
        // SAFETY: plain socket(2); the fd is owned by `OwnedFd` below.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::NETLINK_SOCK_DIAG,
            )
        };
        if raw < 0 {
            return Err(format!(
                "netlink socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `raw` is a fresh, valid fd we exclusively own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: zeroed sockaddr_nl is valid; nl_pid 0 = kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: buffer and sockaddr pointers/lengths are valid for the call.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(format!(
                "netlink sendto: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut buf = vec![0u8; 8192];
        // SAFETY: `buf` is valid for `buf.len()` bytes.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(format!("netlink recv: {}", std::io::Error::last_os_error()));
        }
        buf.truncate(n as usize);
        parse_sock_diag_cookie(&buf)
    }

    fn take<const N: usize>(name: &str, cookie: u64) -> Option<[u8; N]> {
        let data = MapData::from_pin(std::path::Path::new(PIN_DIR).join(name)).ok()?;
        // LRU hash (inserts in the hook can never fail for lack of space).
        let mut map: HashMap<_, u64, [u8; N]> = HashMap::try_from(Map::LruHashMap(data)).ok()?;
        let value = map.get(&cookie, 0).ok()?;
        // One-shot: free the slot (65 536 entries) now that it is consumed.
        let _ = map.remove(&cookie);
        Some(value)
    }

    /// Original destination for an eBPF-redirected accepted connection.
    pub fn original_dst(peer: SocketAddr, local: SocketAddr) -> Option<(IpAddr, u16)> {
        let cookie = socket_cookie(peer, local).ok()?;
        let raw: Vec<u8> = if peer.is_ipv4() {
            take::<8>("ORIG_DEST", cookie)?.to_vec()
        } else {
            take::<20>("ORIG_DEST6", cookie)?.to_vec()
        };
        decode_orig_dest(&raw)
    }

    /// True when the daemon has pinned the Tier 1 maps (Tier 1 active).
    pub fn tier1_maps_present() -> bool {
        std::path::Path::new(PIN_DIR).join("ORIG_DEST").exists()
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    pub fn original_dst(_peer: SocketAddr, _local: SocketAddr) -> Option<(IpAddr, u16)> {
        None
    }
    pub fn tier1_maps_present() -> bool {
        false
    }
}

pub use imp::{original_dst, tier1_maps_present};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout_matches_inet_diag_req_v2() {
        let src: SocketAddr = "127.0.0.1:51234".parse().unwrap();
        let dst: SocketAddr = "127.0.0.1:7073".parse().unwrap();
        let m = build_sock_diag_request(src, dst, 7).unwrap();
        assert_eq!(m.len(), 16 + 56);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 72);
        assert_eq!(u16::from_ne_bytes(m[4..6].try_into().unwrap()), 20);
        assert_eq!(m[16], 2, "AF_INET");
        assert_eq!(m[17], 6, "IPPROTO_TCP");
        // sockid: sport/dport big-endian, then src/dst addresses.
        assert_eq!(&m[24..26], &51234u16.to_be_bytes());
        assert_eq!(&m[26..28], &7073u16.to_be_bytes());
        assert_eq!(&m[28..32], &[127, 0, 0, 1]);
        assert_eq!(&m[44..48], &[127, 0, 0, 1]);
        // cookie = INET_DIAG_NOCOOKIE (exact-match by tuple).
        assert_eq!(&m[64..72], &[0xff; 8]);
        // Mixed families are refused.
        assert!(build_sock_diag_request(src, "[::1]:7073".parse().unwrap(), 1).is_none());
    }

    #[test]
    fn parses_cookie_and_errors() {
        let mut reply = vec![0u8; 16 + 72];
        reply[4..6].copy_from_slice(&20u16.to_ne_bytes());
        let cookie: u64 = 0x0000_0123_8000_00ff;
        reply[16 + 44..16 + 48].copy_from_slice(&(cookie as u32).to_ne_bytes());
        reply[16 + 48..16 + 52].copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
        assert_eq!(parse_sock_diag_cookie(&reply).unwrap(), cookie);

        let mut err = vec![0u8; 20];
        err[4..6].copy_from_slice(&2u16.to_ne_bytes());
        err[16..20].copy_from_slice(&(-2i32).to_ne_bytes());
        assert!(parse_sock_diag_cookie(&err)
            .unwrap_err()
            .contains("error 2"));
        assert!(parse_sock_diag_cookie(&[0u8; 3]).is_err());
    }

    #[test]
    fn decodes_map_values_in_network_order() {
        // 104.18.32.47:443 as stored by the hook (BE bytes).
        let v4 = [104, 18, 32, 47, 0x01, 0xbb, 0, 0];
        assert_eq!(
            decode_orig_dest(&v4),
            Some(("104.18.32.47".parse().unwrap(), 443))
        );
        let mut v6 = [0u8; 20];
        v6[..16].copy_from_slice(&"2606:4700::6812:202f".parse::<Ipv6Addr>().unwrap().octets());
        v6[16..18].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            decode_orig_dest(&v6),
            Some(("2606:4700::6812:202f".parse().unwrap(), 443))
        );
        assert_eq!(decode_orig_dest(&[0u8; 5]), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_sock_diag_finds_a_real_client_socket_cookie() {
        // A real loopback connection: the client socket must be found by its
        // tuple and have a non-zero cookie (CAP not required for own sockets).
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = l.local_addr().unwrap();
        let c = std::net::TcpStream::connect(server).unwrap();
        let (_accepted, peer) = l.accept().unwrap();
        assert_eq!(peer, c.local_addr().unwrap());
        let cookie = imp::socket_cookie(peer, server).expect("sock_diag lookup");
        assert_ne!(cookie, 0);
    }
}
