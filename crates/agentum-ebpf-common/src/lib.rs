//! Types shared between the eBPF TC hook program and the gateway userspace.
//!
//! Both `agentum-ebpf` (kernel-side, `no_std`) and `agentum-gateway`
//! (userspace) depend on this crate.  It must remain `no_std`-compatible.
#![no_std]

/// Key for the `WARM_CACHE` BPF LRU hash map.
///
/// Identifies an authenticated agent flow by source IP + gateway-facing
/// destination port + a 32-bit FNV-1a hash of the agent ID string.
/// The hash avoids storing variable-length strings in a BPF map.
///
/// # Memory layout
/// `repr(C)` is mandatory — the BPF verifier requires a stable, padded layout
/// with no Rust-specific optimisations.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WarmCacheKey {
    /// Source IPv4 address in network byte order (big-endian).
    pub src_ip: u32,
    /// Destination port the agent connected to (gateway listen port).
    pub dst_port: u16,
    /// FNV-1a hash of the agent ID string (first 32 bits).
    pub agent_id_hash: u32,
    /// Explicit padding to reach 12-byte alignment (BPF map key alignment).
    pub _pad: u16,
}

/// Value stored in `WARM_CACHE` for each authorised flow.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WarmCacheValue {
    /// Absolute expiry timestamp in nanoseconds from `bpf_ktime_get_ns()`
    /// (CLOCK_MONOTONIC).  The TC hook skips the fast-path once this passes.
    pub expires_at: u64,
    /// `1` = allow fast-path; `0` = force userspace re-evaluation.
    pub allowed: u8,
    pub _pad: [u8; 7],
}

/// Key for the `ORIG_DEST` BPF hash map.
///
/// The socket cookie is a 64-bit monotonically-increasing identifier assigned
/// by the kernel to every socket.  Used to correlate the cgroup/connect4 hook
/// (which saves the original destination before rewriting) with the transparent
/// proxy listener (which looks up the original destination after accept()).
pub type SocketCookie = u64;

/// Original destination address saved by the `agentum_connect4` cgroup hook
/// before rewriting the `connect()` target to the Agentum transparent proxy port.
///
/// # Memory layout
/// `repr(C)` is mandatory for BPF maps — the verifier requires a stable,
/// predictable layout with explicit padding.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrigDest {
    /// Original IPv4 destination address in network byte order (big-endian).
    pub addr: u32,
    /// Original destination port in network byte order (big-endian).
    pub port: u16,
    /// Explicit alignment padding (must be zero).
    pub _pad: u16,
}

/// Original IPv6 destination address saved by the `agentum_connect6` cgroup hook.
///
/// Mirrors `OrigDest` but for AF_INET6 sockets.  `bpf_sock_addr.user_ip6` is a
/// `[u32; 4]` array in network byte order — we store it verbatim so userspace
/// can reconstruct the address without any byte-swapping in the BPF program.
///
/// # Memory layout
/// `repr(C)` with explicit padding so the BPF verifier sees a stable layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrigDest6 {
    /// Original IPv6 destination address: four u32 words in network byte order.
    /// Stored exactly as `bpf_sock_addr.user_ip6` — no byte-swapping needed.
    pub addr: [u32; 4],
    /// Original destination port in network byte order (big-endian).
    pub port: u16,
    /// Explicit alignment padding (must be zero).
    pub _pad: u16,
}

// ─── FNV-1a hash (no_std, no alloc) ─────────────────────────────────────────

/// Compute a 32-bit FNV-1a hash of an agent ID byte slice.
///
/// Used by both sides to derive the same `agent_id_hash` field without storing
/// the full agent ID string in the BPF map.
#[inline(always)]
pub fn fnv1a_32(bytes: &[u8]) -> u32 {
    const OFFSET_BASIS: u32 = 2_166_136_261;
    const PRIME: u32 = 16_777_619;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_known_value() {
        // FNV-1a("") = 2166136261
        assert_eq!(fnv1a_32(b""), 2_166_136_261);
    }

    #[test]
    fn fnv1a_deterministic() {
        let h1 = fnv1a_32(b"agent-a");
        let h2 = fnv1a_32(b"agent-a");
        assert_eq!(h1, h2);
    }

    #[test]
    fn fnv1a_different_inputs_differ() {
        assert_ne!(fnv1a_32(b"agent-a"), fnv1a_32(b"agent-b"));
    }
}
