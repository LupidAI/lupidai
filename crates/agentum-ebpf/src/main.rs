//! Agentum eBPF TC (Traffic Control) ingress hook.
//!
//! # What this does
//!
//! After the gateway's `EnforcerPipeline` grants an `Allow` decision, the
//! userspace side writes the agent's flow into the `WARM_CACHE` BPF LRU map
//! with a TTL (default: 60 s).
//!
//! This program is attached to the `TC_INGRESS` hook on the gateway's network
//! interface.  For every incoming TCP packet it:
//!
//! 1. Parses the IPv4 + TCP headers.
//! 2. Builds a `WarmCacheKey` from `(src_ip, dst_port, agent_id_hash=0)`.
//!    (The agent ID hash is set to 0 here because the TC hook doesn't have
//!    access to JWT data; the check is purely IP + port level.)
//! 3. Looks up the key in `WARM_CACHE`.
//! 4. On **cache hit + not expired**: returns `TC_ACT_OK`, terminating the
//!    TC filter chain immediately so the packet is delivered to the socket
//!    without running any further filters.
//! 5. On **cache miss or expired**: returns `TC_ACT_PIPE` — passes to the
//!    next filter (or userspace if none) for full enforcement.
//!
//! # Safety contract
//!
//! This hook **never drops packets** — on any error or cache miss it returns
//! `TC_ACT_PIPE` so unknown flows always reach userspace for full enforcement.
//! If the BPF program fails or is not loaded, the gateway continues normally.
//!
//! # Deployment
//!
//! ```sh
//! # Attach to the loopback interface (for local development):
//! ip link set lo xdp off     # optional cleanup
//! tc qdisc add dev eth0 clsact
//! tc filter add dev eth0 ingress bpf obj agentum-ebpf.o sec classifier/agentum_tc_ingress
//! ```
//!
//! The `EbpfLoader` in `agentum-gateway/src/ebpf_cache.rs` handles this
//! automatically via the `aya` userspace library.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{TC_ACT_OK, TC_ACT_PIPE},
    helpers::{bpf_get_current_cgroup_id, bpf_get_socket_cookie},
    macros::{cgroup_sock_addr, classifier, map},
    maps::{Array, LruHashMap},
    programs::{SockAddrContext, TcContext},
    EbpfContext,
};
use aya_log_ebpf::debug;

use agentum_ebpf_common::{OrigDest, OrigDest6, SocketCookie, WarmCacheKey, WarmCacheValue};

// ─── cgroup/connect4 — transparent proxy redirect ────────────────────────────
//
// Attached to the AI agent's cgroup (v2).  Fires on every connect() for
// AF_INET sockets.  Rewrites port-443 destinations to the Agentum transparent
// proxy port (7073) and saves the original destination in ORIG_DEST keyed by
// socket cookie so the proxy can retrieve it after accept().
//
// Why socket cookie?  It is a u64 assigned by the kernel that is unique per
// socket and stable across the cgroup hook → accept() boundary.  The proxy
// retrieves it via getsockopt(fd, SOL_SOCKET, SO_COOKIE, ...).
//
// Safe default: returns 1 (SockAddrAction::Ok) on any error — never blocks
// legitimate connections.

/// Maps socket cookie → original IPv4 destination.
///
/// Written by `agentum_connect4` before rewriting; read by the transparent
/// proxy after accept() using getsockopt(SO_COOKIE).
#[map]
static ORIG_DEST: LruHashMap<SocketCookie, OrigDest> = LruHashMap::with_max_entries(65_536, 0);

/// Maps socket cookie → original IPv6 destination.
///
/// Written by `agentum_connect6` before rewriting; read by the transparent
/// proxy after accept() using getsockopt(SO_COOKIE).  Parallel to ORIG_DEST
/// but keyed the same way — the transparent proxy tries ORIG_DEST first, then
/// ORIG_DEST6, so a single lookup path works for both address families.
#[map]
static ORIG_DEST6: LruHashMap<SocketCookie, OrigDest6> =
    LruHashMap::with_max_entries(65_536, 0);

/// cgroup-v2 id whose connects are NEVER redirected (index 0). The endpoint
/// daemon writes the agentum-shield.service cgroup id here before attaching
/// at the cgroup root, so shield-proxy's own upstream connects (and the
/// daemon's) do not loop back into the proxy — while every other process,
/// root included, is governed. 0 = no exclusion (cloud-gateway attach to a
/// dedicated agent cgroup does not need one).
#[map]
static EXCLUDE_CGROUP: Array<u64> = Array::with_max_entries(1, 0);

/// True when the calling task belongs to the excluded cgroup.
#[inline(always)]
fn caller_excluded() -> bool {
    let excluded = match EXCLUDE_CGROUP.get(0) {
        Some(v) => *v,
        None => return false,
    };
    excluded != 0 && unsafe { bpf_get_current_cgroup_id() } == excluded
}

/// Agentum transparent proxy port in network byte order (7073 = 0x1BA1).
/// Must match `AgentumConfig::transparent_proxy_port` on the userspace side.
const TRANSPARENT_PORT_NE: u16 = (7073_u16).to_be();

/// Loopback IPv4 (127.0.0.1) in network byte order.
/// bpf_sock_addr.user_ip4 is always stored in big-endian (network) byte order.
const LOOPBACK_NE: u32 = (0x7f000001_u32).to_be();

/// Loopback IPv6 (::1) in network byte order, stored as four u32 words.
/// bpf_sock_addr.user_ip6 is a [u32; 4] in big-endian order.
/// ::1 = 0000:0000:0000:0000:0000:0000:0000:0001
const LOOPBACK6_NE: [u32; 4] = [0u32, 0u32, 0u32, (1u32).to_be()];

/// HTTPS port in network byte order (443 = 0x01BB).
const HTTPS_PORT_NE: u16 = (443_u16).to_be();

/// cgroup/connect4 hook — redirects outbound HTTPS to the Agentum transparent proxy.
///
/// Returns 1 (allow, possibly with modified dest) or 1 on error (never 0 = deny).
#[cgroup_sock_addr(connect4)]
pub fn agentum_connect4(ctx: SockAddrContext) -> i32 {
    match handle_connect4(&ctx) {
        Ok(_) => 1,  // SockAddrAction::Ok
        Err(_) => 1, // safe default — allow unchanged on any error
    }
}

fn handle_connect4(ctx: &SockAddrContext) -> Result<(), ()> {
    // bpf_sock_addr.user_ip4 and user_port are in network byte order.
    let orig_ip4: u32 = unsafe { (*ctx.sock_addr).user_ip4 };
    // user_port is stored as u32; the port is in the lower 16 bits in network
    // byte order.  Upper 16 bits are always zero for AF_INET.
    let orig_port: u16 = (unsafe { (*ctx.sock_addr).user_port } & 0xFFFF) as u16;

    // Only redirect HTTPS (port 443).
    if orig_port != HTTPS_PORT_NE {
        return Ok(());
    }

    // Never redirect the Agentum service itself (shield-proxy upstream).
    if caller_excluded() {
        return Ok(());
    }

    // Skip connections already heading to loopback — they're either the proxy
    // itself forwarding upstream, or local services.
    if orig_ip4 == LOOPBACK_NE {
        return Ok(());
    }

    // Obtain the socket cookie — unique per-socket identifier.
    let cookie: SocketCookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };

    // Save the original destination before we overwrite it.
    let orig = OrigDest {
        addr: orig_ip4,
        port: orig_port,
        _pad: 0,
    };
    // LRU: an insert never fails for lack of space (entries for connections
    // that never reached the proxy are evicted). If it fails anyway, still
    // redirect below — the proxy then drops the connection (fail closed)
    // instead of the connection bypassing governance.
    let _ = ORIG_DEST.insert(&cookie, &orig, 0);

    // Rewrite destination → 127.0.0.1:7073 (Agentum transparent proxy).
    unsafe {
        (*ctx.sock_addr).user_ip4 = LOOPBACK_NE;
        (*ctx.sock_addr).user_port = TRANSPARENT_PORT_NE as u32;
    }

    Ok(())
}

// ─── cgroup/connect6 — IPv6 transparent proxy redirect ───────────────────────
//
// Mirrors connect4 for AF_INET6 sockets.  Without this, agents can bypass
// enforcement by connecting to LLM APIs over IPv6 (e.g. OpenAI's AAAA records).
//
// `bpf_sock_addr.user_ip6` is a `[u32; 4]` array in network byte order.
// We rewrite it to `::1` (loopback) and the port to 7073, same as connect4.

/// cgroup/connect6 hook — redirects outbound IPv6 HTTPS to the Agentum proxy.
#[cgroup_sock_addr(connect6)]
pub fn agentum_connect6(ctx: SockAddrContext) -> i32 {
    match handle_connect6(&ctx) {
        Ok(_) => 1,
        Err(_) => 1, // safe default — never deny
    }
}

fn handle_connect6(ctx: &SockAddrContext) -> Result<(), ()> {
    let orig_port: u16 = (unsafe { (*ctx.sock_addr).user_port } & 0xFFFF) as u16;

    if orig_port != HTTPS_PORT_NE {
        return Ok(());
    }

    if caller_excluded() {
        return Ok(());
    }

    // Read the original IPv6 address one u32 at a time. A single
    // `[u32; 4]` load compiles to two u64 loads, which combined with a
    // non-zero struct offset trips the BPF verifier's ctx-pointer rule:
    //     dereference of modified ctx ptr R1 off=8 disallowed
    // (captured in /tmp/agentum-intercept.log during the Phase B.2.13
    //  diagnostic). Per-u32 volatile reads force LLVM to emit 4
    // distinct 32-bit loads, each at a known ctx field offset the
    // verifier allows.
    let ip6_0: u32 = unsafe { core::ptr::read_volatile(&(*ctx.sock_addr).user_ip6[0]) };
    let ip6_1: u32 = unsafe { core::ptr::read_volatile(&(*ctx.sock_addr).user_ip6[1]) };
    let ip6_2: u32 = unsafe { core::ptr::read_volatile(&(*ctx.sock_addr).user_ip6[2]) };
    let ip6_3: u32 = unsafe { core::ptr::read_volatile(&(*ctx.sock_addr).user_ip6[3]) };
    let orig_ip6: [u32; 4] = [ip6_0, ip6_1, ip6_2, ip6_3];

    // Skip loopback (::1) — the proxy itself connecting upstream.
    if orig_ip6 == LOOPBACK6_NE {
        return Ok(());
    }

    let cookie: SocketCookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };

    let orig = OrigDest6 {
        addr: orig_ip6,
        port: orig_port,
        _pad: 0,
    };
    let _ = ORIG_DEST6.insert(&cookie, &orig, 0);

    // Rewrite destination → [::1]:7073. Same u32-at-a-time pattern as
    // the read above: a `= LOOPBACK6_NE` slice assignment compiles to
    // u64 stores that hit "dereference of modified ctx ptr ... off=8"
    // on the verifier. Volatile writes preserve LLVM's store sequence
    // and each targets a recognized ctx offset.
    unsafe {
        core::ptr::write_volatile(&mut (*ctx.sock_addr).user_ip6[0], LOOPBACK6_NE[0]);
        core::ptr::write_volatile(&mut (*ctx.sock_addr).user_ip6[1], LOOPBACK6_NE[1]);
        core::ptr::write_volatile(&mut (*ctx.sock_addr).user_ip6[2], LOOPBACK6_NE[2]);
        core::ptr::write_volatile(&mut (*ctx.sock_addr).user_ip6[3], LOOPBACK6_NE[3]);
        (*ctx.sock_addr).user_port = TRANSPARENT_PORT_NE as u32;
    }

    Ok(())
}

// ─── BPF map ─────────────────────────────────────────────────────────────────

/// Shared LRU map between this BPF program and the gateway userspace.
///
/// Written by the gateway after every `EnforcerDecision::Allow`; read here on
/// every incoming TCP packet.  Capacity 65 536 covers ~65k concurrent agents.
#[map]
static WARM_CACHE: LruHashMap<WarmCacheKey, WarmCacheValue> =
    LruHashMap::with_max_entries(65_536, 0);

// ─── Ethernet / IP / TCP header constants ────────────────────────────────────

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;

// ─── TC classifier entry-point ───────────────────────────────────────────────

#[classifier]
pub fn agentum_tc_ingress(ctx: TcContext) -> i32 {
    match handle_ingress(&ctx) {
        Ok(action) => action,
        Err(_) => TC_ACT_PIPE, // never block on BPF error — let userspace decide
    }
}

fn handle_ingress(ctx: &TcContext) -> Result<i32, ()> {
    // ── Parse Ethernet header ────────────────────────────────────────────────
    let eth_type = u16::from_be(unsafe {
        *ptr_at::<u16>(ctx, 12)? // EtherType is at offset 12
    });
    if eth_type != ETH_P_IP {
        return Ok(TC_ACT_PIPE); // not IPv4 — pass through
    }

    // ── Parse IPv4 header ────────────────────────────────────────────────────
    // Byte 0 of IP header: version (4 bits) + IHL (4 bits)
    let ihl_version = unsafe { *ptr_at::<u8>(ctx, ETH_HDR_LEN)? };
    let ihl = (ihl_version & 0x0f) as usize * 4;
    let protocol = unsafe { *ptr_at::<u8>(ctx, ETH_HDR_LEN + 9)? };

    if protocol != IPPROTO_TCP {
        return Ok(TC_ACT_PIPE); // not TCP
    }

    // src_ip is at IP header offset 12 (after ETH header)
    let src_ip = u32::from_be(unsafe { *ptr_at::<u32>(ctx, ETH_HDR_LEN + 12)? });

    // ── Parse TCP header ─────────────────────────────────────────────────────
    let tcp_start = ETH_HDR_LEN + ihl;
    // dst_port is TCP header offset 2
    let dst_port = u16::from_be(unsafe { *ptr_at::<u16>(ctx, tcp_start + 2)? });

    // ── Warm-cache lookup ────────────────────────────────────────────────────
    // agent_id_hash=0: TC hook sees only IP-level data, not JWT claims.
    // Userspace writes entries with agent_id_hash=0 for IP-level fast-path.
    let key = WarmCacheKey {
        src_ip,
        dst_port,
        agent_id_hash: 0,
        _pad: 0,
    };

    if let Some(val) = unsafe { WARM_CACHE.get(&key) } {
        let now = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
        if val.allowed != 0 && val.expires_at > now {
            // Fast-path: verified agent flow within TTL.
            // TC_ACT_OK terminates the filter chain immediately — the packet
            // is delivered to the socket without running any further tc filters.
            debug!(ctx, "warm cache hit: src={} dst_port={}", src_ip, dst_port);
            return Ok(TC_ACT_OK);
        }
    }

    // Cache miss or expired — pass to userspace for full enforcement.
    Ok(TC_ACT_PIPE)
}

// ─── BPF pointer helper ──────────────────────────────────────────────────────

/// Safe bounded pointer into the packet data.
///
/// The BPF verifier requires every packet memory access to be bounds-checked.
/// This helper returns `Err(())` if `offset + size_of::<T>()` would exceed
/// `ctx.data_end()`, preventing the verifier from rejecting the program.
#[inline(always)]
unsafe fn ptr_at<T>(ctx: &TcContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let ptr = start + offset;
    if ptr + core::mem::size_of::<T>() > end {
        return Err(());
    }
    Ok(ptr as *const T)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
