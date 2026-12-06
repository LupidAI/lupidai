//! Userspace side of the eBPF warm-cache fast-path (Idea 5).
//!
//! # Architecture
//!
//! ```text
//! [Gateway enforce loop]
//!       │  EnforcerDecision::Allow
//!       ▼
//! EbpfCache::warm(src_ip, dst_port, ttl=60s)
//!       │  writes to WARM_CACHE BPF LRU map
//!       ▼
//! [Linux kernel TC hook — agentum-ebpf]
//!   reads WARM_CACHE on every TCP SYN from the same src_ip
//!   → TC_ACT_PIPE fast-path (skips remaining tc filters)
//! ```
//!
//! # Enabling the eBPF fast-path
//!
//! The full eBPF path requires Linux + BPF toolchain:
//!
//! ```sh
//! # 1. Install the BPF linker:
//! cargo install bpf-linker
//!
//! # 2. Add the BPF cross-compile target:
//! rustup target add bpfel-unknown-none
//!
//! # 3. Build the BPF ELF object:
//! cargo build --target bpfel-unknown-none -Z build-std=core \
//!             --release -p agentum-ebpf
//!
//! # 4. Build the gateway with the ebpf feature:
//! cargo build --features ebpf -p agentum-gateway
//! ```
//!
//! Without `--features ebpf`, `EbpfCache::warm()` compiles to a no-op so
//! the rest of the gateway code is unchanged and fully testable on macOS.

pub use agentum_ebpf_common::{
    fnv1a_32, OrigDest, OrigDest6, SocketCookie, WarmCacheKey, WarmCacheValue,
};

// ─── eBPF-enabled path (Linux + `--features ebpf` + BPF ELF compiled) ───────

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux {
    use super::*;

    // Embed the compiled BPF ELF, 32-byte aligned. aya/object's ELF
    // parser casts the raw bytes to header structs and rejects any
    // input that isn't at least 8-byte aligned with:
    //     ParseError(ElfError(Error("Invalid ELF header size or alignment")))
    // include_bytes_aligned!(N, "...") guarantees alignment N. The
    // crate-level Cargo.toml comment explicitly called for this macro
    // when this module was first written; somewhere along the way the
    // call site regressed to plain include_bytes! and the resulting
    // silent failure went unnoticed until shield-validate caught it.
    use include_bytes_aligned::include_bytes_aligned;
    const BPF_ELF: &[u8] = include_bytes_aligned!(
        32,
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/bpfel-unknown-none/release/agentum-ebpf"
        )
    );

    use aya::{
        maps::HashMap as AyaHashMap,
        programs::{
            cgroup_sock_addr::{CgroupSockAddr, CgroupSockAddrAttachType},
            tc::TcAttachType,
            SchedClassifier,
        },
        Ebpf, Pod,
    };
    use parking_lot::Mutex;

    // Newtype wrappers for Pod impl — orphan rules prevent implementing
    // aya::Pod directly on types from agentum-ebpf-common.
    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct PodKey(WarmCacheKey);
    unsafe impl Pod for PodKey {}

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct PodVal(WarmCacheValue);
    unsafe impl Pod for PodVal {}

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct PodOrigDest(OrigDest);
    unsafe impl Pod for PodOrigDest {}

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct PodOrigDest6(OrigDest6);
    unsafe impl Pod for PodOrigDest6 {}

    /// Returns nanoseconds on CLOCK_MONOTONIC (time since boot), matching
    /// the `bpf_ktime_get_ns()` helper used in the TC hook.
    pub(super) fn monotonic_now_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts is a valid, initialized timespec; CLOCK_MONOTONIC is always
        // available on Linux.  Return value is ignored — on failure ts stays 0,
        // which gives a conservative (immediately-expired) TTL rather than panic.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }

    use std::sync::Arc;

    pub struct EbpfInner {
        _bpf: Ebpf,
        // Wrapped in Arc<Mutex<…>> so the userspace TTL pruner background task
        // can hold its own handle. Dropping `EbpfInner` aborts the pruner via
        // `_pruner.abort()` on Drop (see impl below) — without that the task
        // would leak and keep the map alive past gateway shutdown.
        map: Arc<Mutex<AyaHashMap<aya::maps::MapData, PodKey, PodVal>>>,
        orig_dest: Mutex<AyaHashMap<aya::maps::MapData, u64, PodOrigDest>>,
        orig_dest6: Mutex<AyaHashMap<aya::maps::MapData, u64, PodOrigDest6>>,
        dst_port: u16,
        // Background tokio task that periodically prunes expired WARM_CACHE
        // entries. Restores the LRU semantics that the original `LruHashMap`
        // provided before the aya 0.13 migration replaced it with `HashMap`
        // (REVIEW.md ISS-038). Without pruning the map fills up and new
        // warm() inserts fail, silently disabling the kernel fast-path for
        // new flows under sustained load. None when load() was called
        // outside a Tokio runtime (only hit in synchronous tests).
        _pruner: Option<tokio::task::JoinHandle<()>>,
    }

    impl Drop for EbpfInner {
        fn drop(&mut self) {
            if let Some(handle) = self._pruner.take() {
                handle.abort();
            }
        }
    }

    /// Userspace TTL prune interval. Map entries' `expires_at` deadlines are
    /// already encoded by `warm()`; this loop just frees the slots once a
    /// deadline has passed so new inserts don't get rejected on a full map.
    /// 30 s is half the default warm TTL of 60 s — bounds dead-weight at
    /// ~one prune cycle worth of expired entries.
    const PRUNE_INTERVAL_SECS: u64 = 30;

    impl EbpfInner {
        /// Walk every entry in WARM_CACHE; delete those whose `expires_at`
        /// has passed. Holds the map mutex for the duration so concurrent
        /// `warm()` writes block — acceptable because (a) the iteration is
        /// O(map_size) at ~µs per syscall (≈10 ms for a 10K-entry map) and
        /// (b) prune contention is highest exactly when warm() is most likely
        /// to fail without it, so the trade-off favours throughput recovery.
        ///
        /// Returns the number of entries removed (test/observability helper).
        fn prune_expired(
            map: &Arc<Mutex<AyaHashMap<aya::maps::MapData, PodKey, PodVal>>>,
        ) -> usize {
            let now_ns = monotonic_now_ns();
            let mut removed = 0usize;
            // parking_lot::Mutex::lock() is infallible (no poisoning).
            let mut guard = map.lock();

            // Two-pass: collect expired keys first, then delete. Avoids the
            // "modify during iteration" footgun that bpf_map_get_next_key has
            // when the current key is removed mid-walk on some kernels.
            let mut to_delete: Vec<PodKey> = Vec::new();
            let keys: Vec<_> = guard.keys().collect();
            for key_res in keys {
                let Ok(key) = key_res else { continue };
                if let Ok(val) = guard.get(&key, 0) {
                    if val.0.expires_at < now_ns {
                        to_delete.push(key);
                    }
                }
            }
            for key in to_delete {
                if guard.remove(&key).is_ok() {
                    removed += 1;
                }
            }
            if removed > 0 {
                tracing::debug!(removed, "ebpf warm-cache pruned expired entries");
            }
            removed
        }

        pub fn load(iface: &str, dst_port: u16, cgroup_path: Option<&str>) -> Option<Self> {
            // Explicit match on every aya call so failures produce a log
            // line instead of a silent `None`. Earlier version used
            // `.ok()?` throughout — which is exactly the "gateway reports
            // success but bpftool sees nothing attached" failure mode
            // shield-validate.sh / shield-diagnose.sh caught on 2026-04-15.
            // Every diagnostic must name the specific aya step that failed
            // so operators don't have to bisect by commenting lines out.
            let mut bpf = match Ebpf::load(BPF_ELF) {
                Ok(b) => b,
                Err(e) => {
                    // %e / Display on aya::EbpfError usually prints just
                    // "error parsing ELF data" and drops the underlying
                    // cause. Debug-format (`?e`) unwraps the inner
                    // aya_obj::ParseError which names the exact section
                    // or BTF field that tripped the parser. Without this
                    // the operator is left guessing which aya/bpf-linker
                    // mismatch is to blame.
                    tracing::error!(
                        error = ?e,
                        "Ebpf::load failed — BPF object rejected (aya cannot parse the embedded agentum-ebpf ELF; \
                         common causes: bpf-linker / aya version skew, missing .BTF section, legacy `maps` vs modern `.maps`)"
                    );
                    return None;
                }
            };

            // ── TC ingress hook (fast-path warm cache) ───────────────────────
            let _ = aya::programs::tc::qdisc_add_clsact(iface);
            let prog: &mut SchedClassifier = match bpf.program_mut("agentum_tc_ingress") {
                Some(p) => match p.try_into() {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::error!(error = %e, "agentum_tc_ingress program present but not a SchedClassifier — BPF ELF corrupted?");
                        return None;
                    }
                },
                None => {
                    tracing::error!(
                        "agentum_tc_ingress program missing from BPF ELF — rebuild agentum-ebpf"
                    );
                    return None;
                }
            };
            if let Err(e) = prog.load() {
                tracing::error!(error = %e, "agentum_tc_ingress load failed");
                return None;
            }
            if let Err(e) = prog.attach(iface, TcAttachType::Ingress) {
                // TC attach failure is sometimes recoverable on headless
                // servers without the target interface (e.g. gateway in a
                // container with no `eth0`). We log an error but continue
                // with cgroup hooks only — the connect4/6 redirect doesn't
                // need the TC program to function.
                tracing::error!(iface, error = %e, "agentum_tc_ingress attach failed — proceeding without TC warm cache");
            } else {
                tracing::info!(iface, dst_port, "eBPF TC hook attached");
            }

            // ── cgroup/connect4 + connect6 hooks (transparent redirect) ───────
            // Attach only when a cgroup path is provided.  In development or
            // environments without cgroup v2 this is a no-op.
            let mut connect4_ok = false;
            let mut connect6_ok = false;
            if let Some(cpath) = cgroup_path {
                match attach_cgroup_hook(
                    &mut bpf,
                    "agentum_connect4",
                    cpath,
                    CgroupSockAddrAttachType::Connect4,
                ) {
                    Ok(_) => {
                        tracing::info!(cgroup = cpath, "eBPF cgroup/connect4 hook attached");
                        connect4_ok = true;
                    }
                    Err(e) => tracing::error!(
                        error = %e,
                        cgroup = cpath,
                        "eBPF cgroup/connect4 attach FAILED — TCP IPv4 bypass is possible until this is fixed"
                    ),
                }
                // IPv6 hook — prevents agents from bypassing via AAAA DNS records.
                match attach_cgroup_hook(
                    &mut bpf,
                    "agentum_connect6",
                    cpath,
                    CgroupSockAddrAttachType::Connect6,
                ) {
                    Ok(_) => {
                        tracing::info!(cgroup = cpath, "eBPF cgroup/connect6 hook attached");
                        connect6_ok = true;
                    }
                    Err(e) => tracing::error!(
                        error = %e,
                        cgroup = cpath,
                        "eBPF cgroup/connect6 attach FAILED — IPv6 bypass is possible until this is fixed"
                    ),
                }
            } else {
                tracing::warn!("no cgroup_path provided; cgroup/connect4+6 hooks NOT attached — transparent redirect disabled");
            }

            // If the cgroup path was supplied but BOTH attach attempts
            // failed, Tier 1 has effectively degraded to "TC warm cache
            // only" which doesn't block anything. Surface that clearly —
            // the outer caller checks `is_active()` and may fall back to
            // Tier 2, but operators need the reason in the log.
            if cgroup_path.is_some() && !connect4_ok && !connect6_ok {
                tracing::error!(
                    "cgroup/connect4 AND cgroup/connect6 both failed to attach — \
                     Shield is loaded but enforces nothing at the connect() layer. \
                     shield-validate.sh bypass tests will show remote_ip = upstream \
                     until the errors above are resolved."
                );
            }

            let map = match bpf.take_map("WARM_CACHE") {
                Some(m) => match AyaHashMap::try_from(m) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::error!(error = %e, "WARM_CACHE map type mismatch");
                        return None;
                    }
                },
                None => {
                    tracing::error!("WARM_CACHE map missing from BPF ELF");
                    return None;
                }
            };
            let orig_dest = match bpf.take_map("ORIG_DEST") {
                Some(m) => match AyaHashMap::try_from(m) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::error!(error = %e, "ORIG_DEST map type mismatch");
                        return None;
                    }
                },
                None => {
                    tracing::error!("ORIG_DEST map missing from BPF ELF");
                    return None;
                }
            };
            let orig_dest6 = match bpf.take_map("ORIG_DEST6") {
                Some(m) => match AyaHashMap::try_from(m) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::error!(error = %e, "ORIG_DEST6 map type mismatch");
                        return None;
                    }
                },
                None => {
                    tracing::error!("ORIG_DEST6 map missing from BPF ELF");
                    return None;
                }
            };

            let map = Arc::new(Mutex::new(map));
            let map_for_pruner = Arc::clone(&map);

            // Userspace TTL pruner — restores LRU-style eviction (ISS-038).
            // Spawned only inside a Tokio runtime; if the gateway hasn't
            // started one yet (load() called from main before
            // #[tokio::main]), we degrade to no pruner. In practice load() is
            // called from within the runtime so the None branch is only hit
            // by synchronous unit tests.
            let pruner = if tokio::runtime::Handle::try_current().is_ok() {
                Some(tokio::spawn(async move {
                    let mut tick =
                        tokio::time::interval(std::time::Duration::from_secs(PRUNE_INTERVAL_SECS));
                    // Skip the immediate first tick — the map starts empty.
                    tick.tick().await;
                    loop {
                        tick.tick().await;
                        // prune_expired blocks on a std::sync::Mutex; offload
                        // to the blocking pool so the async runtime isn't
                        // stalled for the (small but real) syscall window.
                        let map_for_blocking = Arc::clone(&map_for_pruner);
                        let _ = tokio::task::spawn_blocking(move || {
                            Self::prune_expired(&map_for_blocking)
                        })
                        .await;
                    }
                }))
            } else {
                tracing::warn!(
                    "ebpf cache loaded outside Tokio runtime — pruner disabled (WARM_CACHE may fill up)"
                );
                None
            };

            Some(Self {
                _bpf: bpf,
                map,
                orig_dest: Mutex::new(orig_dest),
                orig_dest6: Mutex::new(orig_dest6),
                dst_port,
                _pruner: pruner,
            })
        }

        pub fn warm(&self, src_ip: [u8; 4], agent_id: &str, ttl_secs: u64) {
            let key = PodKey(WarmCacheKey {
                src_ip: u32::from_be_bytes(src_ip),
                dst_port: self.dst_port,
                agent_id_hash: 0,
                _pad: 0,
            });
            let now_ns = monotonic_now_ns();
            let val = PodVal(WarmCacheValue {
                expires_at: now_ns.saturating_add(ttl_secs * 1_000_000_000),
                allowed: 1,
                _pad: [0; 7],
            });
            // parking_lot::Mutex::lock() is infallible — no .unwrap() needed.
            let mut map = self.map.lock();
            if let Err(e) = map.insert(&key, &val, 0) {
                tracing::warn!("ebpf warm insert failed: {e}");
            }
        }

        /// Look up and remove the original IPv4 destination saved by cgroup/connect4.
        pub fn take_orig_dest(&self, cookie: SocketCookie) -> Option<OrigDest> {
            let mut map = self.orig_dest.lock();
            let val: PodOrigDest = map.get(&cookie, 0).ok()?;
            let _ = map.remove(&cookie);
            Some(val.0)
        }

        /// Look up and remove the original IPv6 destination saved by cgroup/connect6.
        pub fn take_orig_dest6(&self, cookie: SocketCookie) -> Option<OrigDest6> {
            let mut map = self.orig_dest6.lock();
            let val: PodOrigDest6 = map.get(&cookie, 0).ok()?;
            let _ = map.remove(&cookie);
            Some(val.0)
        }
    }

    /// Attach a cgroup/sock_addr BPF program to a cgroup path.
    /// The attach type (connect4/connect6) is determined by the BPF section name.
    fn attach_cgroup_hook(
        bpf: &mut Ebpf,
        prog_name: &str,
        cgroup_path: &str,
        _attach_type: CgroupSockAddrAttachType,
    ) -> Result<(), String> {
        let prog: &mut CgroupSockAddr = bpf
            .program_mut(prog_name)
            .ok_or(format!("program {prog_name} not found in ELF"))?
            .try_into()
            .map_err(|e| format!("program type mismatch: {e}"))?;
        prog.load().map_err(|e| format!("load: {e}"))?;
        let cgroup_file = std::fs::File::open(cgroup_path)
            .map_err(|e| format!("open cgroup {cgroup_path}: {e}"))?;
        prog.attach(cgroup_file, aya::programs::CgroupAttachMode::Single)
            .map_err(|e| format!("attach: {e}"))?;
        Ok(())
    }
}

// ─── Public facade ───────────────────────────────────────────────────────────

/// Userspace handle to the eBPF warm-cache BPF map and the cgroup/connect4
/// transparent-redirect infrastructure.
///
/// # Roles
/// 1. **TC warm-cache**: After every `EnforcerDecision::Allow`, call `warm()`
///    to write the agent's source IP into the BPF LRU map.  The kernel TC hook
///    fast-paths future packets from the same IP.
///
/// 2. **cgroup/connect4 transparent redirect**: When `cgroup_path` is set,
///    the `agentum_connect4` BPF program is attached to the agent's cgroup.
///    It intercepts `connect()` calls to port 443 and rewrites them to the
///    Agentum transparent proxy port (7073), storing the original destination
///    in the `ORIG_DEST` BPF map.  The transparent proxy retrieves it with
///    `take_orig_dest(cookie)` after accept().
///
/// On non-Linux or when built without `--features ebpf`, all methods are
/// zero-cost no-ops — gateway behaviour is identical.
pub struct EbpfCache {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    inner: Option<linux::EbpfInner>,
}

impl EbpfCache {
    /// Attempt to load and attach both eBPF programs.
    ///
    /// - `iface`: network interface for the TC ingress hook (e.g. `"eth0"`)
    /// - `dst_port`: gateway listen port written to the warm-cache key
    /// - `cgroup_path`: optional cgroup v2 directory for the connect4 hook
    ///   (e.g. `"/sys/fs/cgroup/agentum"`).  `None` = skip transparent redirect.
    ///
    /// Always succeeds; individual hook failures are logged as warnings.
    pub fn load(iface: &str, dst_port: u16, cgroup_path: Option<&str>) -> Self {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            Self {
                inner: linux::EbpfInner::load(iface, dst_port, cgroup_path),
            }
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            let _ = (iface, dst_port, cgroup_path);
            Self {}
        }
    }

    /// Write an allowed agent flow into the BPF warm-cache map (TTL seconds).
    ///
    /// No-op when the eBPF hook is not loaded or on non-Linux.
    pub fn warm(&self, src_ip: [u8; 4], agent_id: &str, ttl_secs: u64) {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if let Some(ref inner) = self.inner {
            inner.warm(src_ip, agent_id, ttl_secs);
        }
        let _ = (src_ip, agent_id, ttl_secs);
    }

    /// Look up and consume the original IPv4 destination for a transparent-proxy connection.
    pub fn take_orig_dest(&self, cookie: SocketCookie) -> Option<OrigDest> {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if let Some(ref inner) = self.inner {
            return inner.take_orig_dest(cookie);
        }
        let _ = cookie;
        None
    }

    /// Look up and consume the original IPv6 destination for a transparent-proxy connection.
    pub fn take_orig_dest6(&self, cookie: SocketCookie) -> Option<OrigDest6> {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        if let Some(ref inner) = self.inner {
            return inner.take_orig_dest6(cookie);
        }
        let _ = cookie;
        None
    }

    /// `true` when the BPF TC hook is loaded and the map is writable.
    pub fn is_active(&self) -> bool {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            return self.inner.is_some();
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        false
    }
}

// ─── Utilities ───────────────────────────────────────────────────────────────

/// Parse the source IPv4 bytes from a peer address string like `"192.168.1.5"`.
/// Returns `[0,0,0,0]` for IPv6 or unparseable addresses.
pub fn parse_src_ip(peer_ip: &str) -> [u8; 4] {
    peer_ip
        .parse::<std::net::Ipv4Addr>()
        .map(|a| a.octets())
        .unwrap_or([0u8; 4])
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_is_noop_without_ebpf_feature() {
        let cache = EbpfCache::load("eth0", 7070, None);
        // Should not panic.
        cache.warm([127, 0, 0, 1], "test-agent", 60);
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        assert!(!cache.is_active());
    }

    #[test]
    fn parse_src_ip_valid() {
        assert_eq!(parse_src_ip("10.0.0.1"), [10, 0, 0, 1]);
        assert_eq!(parse_src_ip("192.168.1.5"), [192, 168, 1, 5]);
    }

    #[test]
    fn parse_src_ip_invalid_returns_zeros() {
        assert_eq!(parse_src_ip("::1"), [0, 0, 0, 0]);
        assert_eq!(parse_src_ip("not-ip"), [0, 0, 0, 0]);
    }

    #[test]
    fn fnv1a_is_deterministic() {
        assert_eq!(fnv1a_32(b"agent-x"), fnv1a_32(b"agent-x"));
        assert_ne!(fnv1a_32(b"agent-a"), fnv1a_32(b"agent-b"));
    }
}
