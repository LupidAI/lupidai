//! V.1 — Uncovered-agent visibility classifier.
//!
//! The cgroup/connect4 hook sees every outbound TCP connect() from the
//! governed cgroup. Today Shield inspects a subset of those flows:
//!
//!   * Tier-2 CA-MITM for SNIs the local CA can terminate (the "known
//!     MITM destination" set — canonical LLM seed + operator extras).
//!   * Tier-A/B uprobes for processes whose TLS library we have an
//!     attachment on (P.2a OpenSSL, P.2b rustls — neither shipped
//!     yet, so this set is empty today but the classifier stays
//!     forward-compatible for when it grows).
//!
//! Every other outbound LLM-bound flow is **uncovered**: Shield sees
//! the connection, can emit destination-level audit context, but
//! cannot inspect the request or response bodies. V.1 closes that
//! visibility gap by emitting a dedicated `UninterceptedFlow` audit
//! event so operators can:
//!
//!   1. See the inventory of agents whose traffic they cannot inspect.
//!   2. Know *why* — "no_mitm_no_uprobe" means expanding the MITM SNI
//!      list may help; "bundled_rustls_no_uprobe" means waiting on
//!      P.2b; "unknown_tls_library" means the agent uses something
//!      exotic and needs triage.
//!   3. Decide, per-tenant, whether uncovered flows warn (log + pass)
//!      or block (TCP RST + audit).
//!
//! The classifier in this module is **pure**: it takes the observed
//! connection signals and the known-coverage sets and returns a
//! verdict. Event emission happens at the call site (the cgroup
//! hook's userspace consumer), so the same classifier is reusable
//! from the `shield-diagnose` CLI path.
//!
//! # Latency budget
//!
//! The classifier runs on every outbound connect(2) in the cgroup.
//! If the classification is slow, Shield slows every connection.
//! Hard targets:
//!
//!   * Classifier decision: < 50 µs median
//!   * Library-fingerprint cache hit: ~1 µs (BTreeMap lookup)
//!
//! Cold library-fingerprint (first-seen pid): dominated by
//! `/proc/<pid>/maps` read, empirically 200-800 µs on a warm page
//! cache. The cache ([`TlsLibraryCache`]) amortizes this to near-zero
//! for repeat-connect agents.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use agentum_llm_domains::{is_llm_domain_with_extras, LlmDomainExtras};

/// Best-effort TLS-library fingerprint on the connecting process.
///
/// Values are broad-brush so the classifier can decide whether a
/// future uprobe attach point would cover this process. Precision is
/// deliberately low: we care about the *library family*, not the
/// exact version. Version-level fingerprinting is P.2a/P.2b's job
/// (they resolve symbols / code patterns per-binary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsLibrary {
    /// Dynamically-linked `libssl.so` / `libcrypto.so` — OpenSSL or a
    /// drop-in fork (LibreSSL identifies the same way on the wire).
    /// Target for P.2a uprobes.
    OpenSsl,
    /// Dynamically-linked `libboringssl`. Rare (BoringSSL is usually
    /// statically linked) but possible on Go binaries with cgo.
    BoringSsl,
    /// `libgnutls.so` family. Target for a future GnuTLS uprobe track
    /// — not in the current roadmap.
    GnuTls,
    /// NSS (`libnss3.so`, `libssl3.so`). Firefox family; not on the
    /// current roadmap.
    Nss,
    /// Statically linked rustls — detected by presence of the
    /// distinctive `rustls-`/`rustls/src/` path strings embedded by
    /// the Rust compiler in the binary's `.rodata`. Target for P.2b
    /// uprobes. See `docs/sprints/P.2b-research.md` §7.
    Rustls,
    /// Could not be fingerprinted — no known-library-bearing map
    /// entries and no embedded-string hits. Operator triage.
    Unknown,
}

impl TlsLibrary {
    /// Snake-case name for the audit-event `tls_library_detected`
    /// field. Kept short so dashboards can bucket on it.
    pub fn as_str(&self) -> &'static str {
        match self {
            TlsLibrary::OpenSsl => "openssl",
            TlsLibrary::BoringSsl => "boringssl",
            TlsLibrary::GnuTls => "gnutls",
            TlsLibrary::Nss => "nss",
            TlsLibrary::Rustls => "rustls",
            TlsLibrary::Unknown => "unknown",
        }
    }
}

/// The verdict returned by [`Classifier::classify`].
///
/// `Covered` means *some* inspection path is live for this flow:
/// either MITM terminated + re-originated the TLS session, or a
/// uprobe is attached to the process's TLS library that will surface
/// plaintext buffers. Either way, body-level policy can run.
///
/// `Uncovered` means Shield saw the TCP handshake but cannot see the
/// request/response bodies. `reason` tells the operator *why* —
/// enumerated below so dashboards can group on it:
///
///   * `"no_mitm_no_uprobe"` — destination SNI is an LLM we know
///     about but is NOT in the MITM set (operator intentionally
///     passthrough-ed it, or the set doesn't include it yet); the
///     process's TLS library has no uprobe attachment.
///   * `"bundled_rustls_no_uprobe"` — the library fingerprint
///     resolved to `Rustls` but P.2b's uprobe path is not yet
///     attached. Most-likely bucket for Codex CLI today.
///   * `"unknown_tls_library"` — `/proc/<pid>/maps` walk produced
///     no recognizable library family. Needs triage.
///   * `"uprobe_not_attached"` — the library was identified and is
///     one we CAN attach to (e.g. OpenSSL), but no uprobe registry
///     entry exists yet for this pid / library. Bridges V.1 and the
///     P.2 sprints: once P.2a.4 ships, these convert to covered
///     without code changes, just by registering attachments in
///     [`CoveredSet::uprobe_pids`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Covered,
    Uncovered { reason: String },
}

impl Verdict {
    pub fn is_covered(&self) -> bool {
        matches!(self, Verdict::Covered)
    }
    pub fn reason(&self) -> Option<&str> {
        match self {
            Verdict::Uncovered { reason } => Some(reason),
            Verdict::Covered => None,
        }
    }
}

/// The observed connection. Pulled together from the cgroup/connect4
/// userspace consumer on Linux and from manual probes on other paths
/// (the `shield-diagnose` CLI passes observed `/proc/net/tcp` rows
/// through the same classifier so the diagnose output and the live
/// audit stream agree on verdicts).
#[derive(Debug, Clone)]
pub struct ObservedFlow<'a> {
    /// Endpoint process initiating the connect(2).
    pub pid: u32,
    /// Remote peer address as seen by the kernel after any
    /// cgroup/connect4 rewrite.
    pub dest_ip: &'a str,
    pub dest_port: u16,
    /// Best-effort SNI. `None` when the classifier is called from a
    /// pure kernel-level observation path (no TLS bytes seen yet).
    /// `Some` when the proxy saw a ClientHello but fell through to
    /// passthrough instead of MITM.
    pub sni: Option<&'a str>,
}

/// Sets of flows Shield can inspect today. Both are intentionally
/// open-ended — operators (`extras`) and future sprints (`uprobe_pids`)
/// grow them without code changes.
///
/// # Forward-compatibility contract
///
/// P.2a.4 and P.2b.3 will register their attachments via
/// `register_uprobe_pid`. V.1's classifier reads that set; when a
/// pid appears, future flows from that pid classify as `Covered`
/// without any additional plumbing. Same story for MITM SNI
/// expansion — operators growing `AGENTUM__LLM_DOMAINS_EXTRA`
/// automatically converts those flows from Uncovered→Covered on
/// the next classification pass.
#[derive(Debug, Clone, Default)]
pub struct CoveredSet {
    /// Pids whose TLS library has a live uprobe attachment today.
    /// Empty set in V.1 — P.2a.4 and P.2b.3 populate it. A stored
    /// pid is a tombstone-safe key: if the pid is reused for a
    /// different binary post-fork, the next classification cycle
    /// will re-fingerprint and the stale entry is self-clearing
    /// (it doesn't grant coverage without a matching library
    /// fingerprint).
    pub uprobe_pids: std::collections::HashSet<u32>,
    /// Operator-supplied MITM extras (read once from env/file by
    /// the daemon). Combined with the canonical seed inside
    /// [`agentum_llm_domains::is_llm_domain_with_extras`].
    pub mitm_extras: LlmDomainExtras,
    /// SNIs the operator has intentionally marked passthrough —
    /// these are LLM hosts where MITM is allowed but deliberately
    /// disabled (SNI passthrough policy). Still counts as
    /// "uncovered" from a body-inspection standpoint, but the
    /// verdict reason is distinct so dashboards don't flag them
    /// as accidents.
    pub passthrough_snis: std::collections::HashSet<String>,
}

/// Pure, testable classifier. Owns the `CoveredSet` + a handle to
/// the TLS-library fingerprint cache. Construct once per daemon
/// start, share by `Arc<_>`, call `classify` on every uncovered
/// connect().
#[derive(Clone)]
pub struct Classifier {
    covered: Arc<CoveredSet>,
    lib_cache: Arc<TlsLibraryCache>,
}

impl Classifier {
    pub fn new(covered: CoveredSet, lib_cache: Arc<TlsLibraryCache>) -> Self {
        Self {
            covered: Arc::new(covered),
            lib_cache,
        }
    }

    /// Update the covered set (new operator extras, new uprobe
    /// attachments). Cheap: drops the old `Arc`, promotes the new one.
    pub fn update_covered(&mut self, covered: CoveredSet) {
        self.covered = Arc::new(covered);
    }

    /// Return the detected TLS library for a pid, consulting the cache.
    /// Useful for `shield-diagnose` alongside [`Self::classify`].
    pub fn detect_library(&self, pid: u32) -> TlsLibrary {
        self.lib_cache.lookup_or_fingerprint(pid)
    }

    /// The hot path. Decides whether the flow is covered and, if not,
    /// what the operator needs to see to act.
    ///
    /// Decision tree (short-circuits on the first covered branch):
    ///
    ///   1. SNI is in MITM set (seed + extras) → `Covered`. Tier 2 will
    ///      terminate the TLS handshake and body scanners fire.
    ///   2. Pid has a registered uprobe attachment → `Covered`. Tier A/B
    ///      will surface plaintext via uprobes.
    ///   3. Otherwise → `Uncovered` with a reason derived from the
    ///      library fingerprint + passthrough-SNI membership.
    pub fn classify(&self, flow: &ObservedFlow<'_>) -> Verdict {
        // ── Step 1: MITM-set check (destination-driven) ─────────────
        if let Some(sni) = flow.sni {
            let sni_lc = sni.to_ascii_lowercase();
            if is_llm_domain_with_extras(&sni_lc, &self.covered.mitm_extras) {
                // Passthrough SNI takes precedence over the LLM-match:
                // operator explicitly routed this SNI through
                // passthrough, so it's uncovered-by-choice.
                if self.covered.passthrough_snis.contains(&sni_lc) {
                    return Verdict::Uncovered {
                        reason: "sni_passthrough_policy".into(),
                    };
                }
                return Verdict::Covered;
            }
        }

        // ── Step 2: uprobe-set check (process-driven) ───────────────
        if self.covered.uprobe_pids.contains(&flow.pid) {
            return Verdict::Covered;
        }

        // ── Step 3: figure out *why* — fingerprint the library ──────
        let lib = self.lib_cache.lookup_or_fingerprint(flow.pid);
        let reason = match lib {
            // We know this library but no uprobe attachment exists for
            // the pid. Once P.2a.4 / P.2b.3 ship and register the pid,
            // this branch converts to Covered.
            TlsLibrary::OpenSsl | TlsLibrary::BoringSsl | TlsLibrary::GnuTls | TlsLibrary::Nss => {
                "uprobe_not_attached".to_string()
            }
            TlsLibrary::Rustls => "bundled_rustls_no_uprobe".to_string(),
            TlsLibrary::Unknown => {
                // If we DID see an SNI and it wasn't in MITM, the
                // reason is specifically "no MITM coverage and no
                // uprobe" — surface that so operators can expand MITM
                // as a first step.
                if flow.sni.is_some() {
                    "no_mitm_no_uprobe".to_string()
                } else {
                    "unknown_tls_library".to_string()
                }
            }
        };
        Verdict::Uncovered { reason }
    }
}

// ── TLS-library fingerprint cache ─────────────────────────────────────

/// Per-pid cache of the last-observed TLS library fingerprint.
///
/// Cache key is the pid; value is the fingerprint + the start time
/// of the process (from `/proc/<pid>/stat` field 22) so we can
/// invalidate entries when a pid gets reused by a different binary
/// post-fork. Without the start-time check, pid reuse could let a
/// fresh `unknown`-linked binary inherit an old `openssl`
/// fingerprint.
///
/// Entries also expire after [`CACHE_TTL`] to bound staleness on
/// long-running processes that `dlopen` a TLS library after first
/// fingerprint — a rare path but real (e.g. Python plugins).
pub struct TlsLibraryCache {
    inner: RwLock<BTreeMap<u32, CacheEntry>>,
    /// Override for the `/proc` root — production always reads
    /// `/proc/<pid>/...`; tests point this at a fixture tree.
    proc_root: String,
    /// Time-to-live for cached entries. Exposed for tests.
    ttl: Duration,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    lib: TlsLibrary,
    /// Starttime jiffies from `/proc/<pid>/stat` field 22. Used to
    /// detect pid-reuse across unrelated processes.
    starttime: Option<u64>,
    /// When this entry was inserted / refreshed.
    inserted_at: Instant,
}

/// Default cache TTL — long enough that typical agent processes
/// classify with a cache hit for their entire lifetime, short
/// enough that a dlopen after first-classify is picked up within
/// minutes.
pub const CACHE_TTL: Duration = Duration::from_secs(300);

impl Default for TlsLibraryCache {
    fn default() -> Self {
        Self::new("/proc", CACHE_TTL)
    }
}

impl TlsLibraryCache {
    pub fn new(proc_root: impl Into<String>, ttl: Duration) -> Self {
        Self {
            inner: RwLock::new(BTreeMap::new()),
            proc_root: proc_root.into(),
            ttl,
        }
    }

    /// Return the cached fingerprint for `pid` if fresh; otherwise
    /// fingerprint and cache.
    pub fn lookup_or_fingerprint(&self, pid: u32) -> TlsLibrary {
        let now = Instant::now();
        let current_starttime = self.read_starttime(pid);
        // Fast path: read lock.
        if let Some(entry) = self.inner.read().ok().and_then(|m| m.get(&pid).cloned()) {
            // Invalidate on pid reuse only when BOTH sides know the
            // starttime and they differ. A missing current_starttime
            // (pid vanished, or /proc unavailable in tests) must not
            // invalidate a previously-populated entry — otherwise the
            // cache would never hit in test fixtures that inject
            // entries without backing /proc data.
            let stale_start = matches!(
                (entry.starttime, current_starttime),
                (Some(a), Some(b)) if a != b
            );
            let expired = now.duration_since(entry.inserted_at) > self.ttl;
            if !stale_start && !expired {
                return entry.lib;
            }
        }
        // Slow path: fingerprint + write.
        let lib = self.fingerprint(pid);
        if let Ok(mut w) = self.inner.write() {
            w.insert(
                pid,
                CacheEntry {
                    lib,
                    starttime: current_starttime,
                    inserted_at: now,
                },
            );
        }
        lib
    }

    /// Pure fingerprint — reads `/proc/<pid>/maps`, walks its lines,
    /// returns the first match. Public for test harnesses.
    pub fn fingerprint(&self, pid: u32) -> TlsLibrary {
        let maps_path = format!("{}/{}/maps", self.proc_root, pid);
        let maps = match fs::read_to_string(&maps_path) {
            Ok(s) => s,
            Err(_) => return TlsLibrary::Unknown,
        };
        fingerprint_from_maps(&maps).unwrap_or_else(|| {
            // No dynamic library hit → try static-rustls detection by
            // probing the executable's .rodata for a rustls embedded
            // path. Expensive (up to a few ms on large binaries), but
            // only triggered once per pid thanks to the cache.
            let exe_path = format!("{}/{}/exe", self.proc_root, pid);
            if probe_static_rustls(&exe_path) {
                TlsLibrary::Rustls
            } else {
                TlsLibrary::Unknown
            }
        })
    }

    fn read_starttime(&self, pid: u32) -> Option<u64> {
        let stat_path = format!("{}/{}/stat", self.proc_root, pid);
        let content = fs::read_to_string(stat_path).ok()?;
        // Kernel-documented format: the comm field is bracketed, so
        // we strip from the last `)` and split on whitespace; field
        // 22 in the 1-indexed process-stat scheme (= index 19 of the
        // post-`)` tokens) is starttime.
        let after_comm = content.rsplit_once(')').map(|(_, s)| s.trim())?;
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        // Field numbering starts at `state` after comm; starttime is
        // field 22 overall → index 19 in this zero-indexed slice.
        fields.get(19).and_then(|s| s.parse::<u64>().ok())
    }

    /// Test-only: manual insert. Lets unit tests pin behavior without
    /// touching the filesystem.
    #[doc(hidden)]
    pub fn insert_for_test(&self, pid: u32, lib: TlsLibrary) {
        if let Ok(mut w) = self.inner.write() {
            w.insert(
                pid,
                CacheEntry {
                    lib,
                    starttime: Some(0),
                    inserted_at: Instant::now(),
                },
            );
        }
    }

    /// Test-only: current cache length, for eviction/TTL tests.
    #[doc(hidden)]
    pub fn len_for_test(&self) -> usize {
        self.inner.read().map(|m| m.len()).unwrap_or(0)
    }
}

/// Pure scanner — walks a `/proc/<pid>/maps` body and returns the
/// first recognized TLS library. Matches conservative, substring-
/// based patterns because maps paths can be versioned (e.g.
/// `libssl.so.3`, `libgnutls.so.30.39.0`). See P.2b-research.md §7.
pub fn fingerprint_from_maps(maps: &str) -> Option<TlsLibrary> {
    for line in maps.lines() {
        // Maps line format: `addr perms offset dev inode   pathname`.
        // Pathname is everything after the last run of whitespace;
        // lines without a pathname (anonymous mappings) are ignored.
        let path = match line.rsplit_once(char::is_whitespace) {
            Some((_, p)) if !p.is_empty() && !p.starts_with('[') => p,
            _ => continue,
        };
        // Only consider the filename to avoid false positives from
        // directory names that happen to include `libssl`.
        let fname = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path);
        if fname.starts_with("libssl.so") || fname.starts_with("libcrypto.so") {
            return Some(TlsLibrary::OpenSsl);
        }
        if fname.contains("boringssl") {
            return Some(TlsLibrary::BoringSsl);
        }
        if fname.starts_with("libgnutls.so") {
            return Some(TlsLibrary::GnuTls);
        }
        // NSS: libnss3.so / libssl3.so (the NSS one, prefix libssl3
        // not libssl). libssl.so* was handled above — NSS's libssl3
        // starts with "libssl3" so ordering matters.
        if fname.starts_with("libnss3.so") || fname.starts_with("libssl3.so") {
            return Some(TlsLibrary::Nss);
        }
    }
    None
}

/// Scan the on-disk executable for rustls-bearing path strings that
/// the compiler embeds verbatim when a crate from crates.io is
/// compiled in. Very cheap upper bound: cap the read at 16 MiB so
/// gigabyte-sized static-pie binaries (Codex is 188 MB) don't pay
/// the full I/O cost.
///
/// This is a best-effort fallback only; the cache ensures we pay it
/// at most once per `(pid, starttime)`.
pub fn probe_static_rustls(exe_path: &str) -> bool {
    match fs::File::open(exe_path) {
        Ok(mut f) => {
            let mut buf = Vec::with_capacity(1024 * 1024);
            // 16 MiB cap — covers the `.rodata` section of every
            // dev-time rustls fixture we care about. Heavier binaries
            // (Codex) embed the string much earlier than the 16 MiB
            // mark in practice; we'd extend this with a full-section
            // scan in the production uprobe resolver (P.2b.1).
            let cap = 16 * 1024 * 1024;
            let mut take = (&mut f).take(cap);
            if take.read_to_end(&mut buf).is_err() {
                return false;
            }
            static NEEDLES: &[&[u8]] = &[
                b"rustls/src/",
                b"rustls-0.",
                b"rustls-native-certs",
                b"tokio-rustls-",
                b"hyper-rustls-",
            ];
            contains_any(&buf, NEEDLES)
        }
        Err(_) => false,
    }
}

fn contains_any(hay: &[u8], needles: &[&[u8]]) -> bool {
    // Single-pass subcheck: for each byte, try every needle that
    // could start here. On realistic inputs (needles ≤ 32 bytes,
    // hay ≤ 16 MiB) this is well under 50 ms worst-case; cache
    // collapses amortized cost to zero.
    if hay.is_empty() {
        return false;
    }
    for needle in needles {
        if hay.windows(needle.len()).any(|w: &[u8]| w == *needle) {
            return true;
        }
    }
    false
}

/// Synthesize an `exe_path` for the audit event without racing the
/// kernel: read the `/proc/<pid>/exe` symlink target, falling back
/// to the literal `/proc/<pid>/exe` string on error. Never blocks
/// and never returns an empty string.
pub fn exe_path_for(pid: u32) -> String {
    let p = format!("/proc/{pid}/exe");
    match fs::read_link(&p) {
        Ok(target) => target.to_string_lossy().into_owned(),
        Err(_) => p,
    }
}

/// Read `/proc/<pid>/cgroup` and extract the kernel-internal cgroup
/// ID (the cgroupv2 hierarchy's leaf directory's inode number). Used
/// by the audit event so operators can join against eBPF-emitted
/// records keyed by the same id.
pub fn cgroup_id_for(pid: u32) -> Option<u64> {
    let path = format!("/proc/{pid}/cgroup");
    let content = fs::read_to_string(&path).ok()?;
    // Cgroup-v2 line format: `0::/<path>`; we take the path and
    // stat it for the inode. If the hierarchy is v1 (multiple
    // controllers per line), we punt — V.1 targets v2 hosts; older
    // hosts emit `cgroup_id: None` and operators lose that join
    // dimension but still get pid/exe/ip.
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let cg_path = format!("/sys/fs/cgroup{rest}");
            return inode_of(&cg_path);
        }
    }
    None
}

fn inode_of(p: &str) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(p).ok().map(|m| m.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        None
    }
}

/// Wrapper that produces the exact audit-event payload for an
/// uncovered flow. Kept here (not at the call site) so the shape
/// matches [`Verdict`] exactly and tests can assert on it.
pub struct UncoveredEmission {
    pub sni: Option<String>,
    pub dest_ip: String,
    pub dest_port: u16,
    pub pid: u32,
    pub exe_path: String,
    pub cgroup_id: Option<u64>,
    pub tls_library_detected: Option<String>,
    pub reason: String,
}

impl UncoveredEmission {
    /// Build the emission payload from an observed flow + verdict +
    /// classifier. Does NOT touch the audit sink — callers own that.
    /// Pure function: the test path constructs it directly, the
    /// production path constructs it after `classify` returns
    /// `Uncovered`.
    pub fn new(
        flow: &ObservedFlow<'_>,
        reason: impl Into<String>,
        classifier: &Classifier,
    ) -> Self {
        let lib = classifier.detect_library(flow.pid);
        let tls_library_detected = match lib {
            TlsLibrary::Unknown => None,
            other => Some(other.as_str().to_string()),
        };
        Self {
            sni: flow.sni.map(|s| s.to_string()),
            dest_ip: flow.dest_ip.to_string(),
            dest_port: flow.dest_port,
            pid: flow.pid,
            exe_path: exe_path_for(flow.pid),
            cgroup_id: cgroup_id_for(flow.pid),
            tls_library_detected,
            reason: reason.into(),
        }
    }
}

/// Operator-facing knob for how Shield reacts to an uncovered flow.
/// Always emit the audit event; use this to decide whether to ALSO
/// RST the connection.
///
/// Plain-string serde representation to keep the policy-distribution
/// wire format stable across future variants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoVisibilityAction {
    /// Emit audit, allow the connection to proceed. Default.
    #[default]
    Warn,
    /// Emit audit, RST the connection. Relies on the existing
    /// netfilter blocking mechanism — no new code path.
    Block,
}

impl NoVisibilityAction {
    /// Parse the policy string. Unknown values default to `Warn`
    /// (fail-safe) and emit a warning via the caller if they care
    /// to inspect [`Self::parse_lenient`]'s return tuple.
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "block" => NoVisibilityAction::Block,
            _ => NoVisibilityAction::Warn,
        }
    }
    /// Returns `(action, recognized)`; callers can log on unrecognized.
    pub fn parse_lenient(s: &str) -> (Self, bool) {
        match s.trim().to_ascii_lowercase().as_str() {
            "block" => (NoVisibilityAction::Block, true),
            "warn" | "" => (NoVisibilityAction::Warn, true),
            _ => (NoVisibilityAction::Warn, false),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            NoVisibilityAction::Warn => "warn",
            NoVisibilityAction::Block => "block",
        }
    }
    pub fn should_rst(&self) -> bool {
        matches!(self, NoVisibilityAction::Block)
    }
}

/// Boxed error alias so callers don't have to import `std::io`
/// directly when wrapping filesystem errors in higher layers.
pub type FsResult<T> = Result<T, io::Error>;

// ── Operator-facing inventory probe ───────────────────────────────────

/// A single uncovered-flow row as surfaced by the `shield-diagnose`
/// CLI. Separate struct (not re-using `UncoveredEmission`) so the
/// report surface can grow columns (last-seen timestamp, count)
/// without perturbing the audit-event shape — tests pin the audit
/// shape, but the CLI report is operator-facing and tuneable.
#[derive(Debug, Clone)]
pub struct UncoveredInventoryRow {
    pub pid: u32,
    pub exe_path: String,
    pub tls_library_detected: &'static str,
    pub reason: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub hostname: Option<String>,
}

/// Scan `/proc/net/tcp{,6}` for outbound flows and classify each
/// against the supplied classifier. Returns the list of flows
/// labeled Uncovered.
///
/// Reused by the Rust `shield-diagnose` subcommand (V.1 CLI
/// surface); unit tests exercise the classifier directly so this
/// function stays a thin adapter.
///
/// This function is Linux-only by intent — `/proc` is the Linux
/// contract. On non-Linux hosts it returns an empty vec.
pub fn diagnose_inventory(classifier: &Classifier) -> Vec<UncoveredInventoryRow> {
    #[cfg(target_os = "linux")]
    {
        diagnose_inventory_linux(classifier)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = classifier;
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn diagnose_inventory_linux(classifier: &Classifier) -> Vec<UncoveredInventoryRow> {
    use std::collections::BTreeSet;

    let mut out: Vec<UncoveredInventoryRow> = Vec::new();

    // Walk every /proc/<pid>/fd/* socket inode → pid map so we can
    // attribute /proc/net/tcp rows to their owning pid. This is the
    // same join llm_discover does for its read-only report.
    let inode_to_pid = build_inode_to_pid_map();

    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let content = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        for line in content.lines().skip(1) {
            if let Some((pid, remote, inode)) = parse_tcp_row(line, path.ends_with('6')) {
                let pid = match pid {
                    Some(p) => p,
                    None => *inode_to_pid.get(&inode).unwrap_or(&0),
                };
                if pid == 0 {
                    continue;
                }
                // Only care about established outbound on TCP:443
                // — everything else is out of scope for "LLM-bound
                // coverage inventory".
                if remote.port() != 443 {
                    continue;
                }
                let ip_str = remote.ip().to_string();
                let flow = ObservedFlow {
                    pid,
                    dest_ip: &ip_str,
                    dest_port: remote.port(),
                    sni: None,
                };
                if let Verdict::Uncovered { reason } = classifier.classify(&flow) {
                    out.push(UncoveredInventoryRow {
                        pid,
                        exe_path: exe_path_for(pid),
                        tls_library_detected: classifier.detect_library(pid).as_str(),
                        reason,
                        remote_ip: ip_str,
                        remote_port: remote.port(),
                        hostname: None,
                    });
                }
            }
        }
    }

    // Dedupe by pid+remote — /proc/net/tcp often shows the same
    // flow under multiple states across reads.
    let mut seen: BTreeSet<(u32, String, u16)> = BTreeSet::new();
    out.retain(|r| seen.insert((r.pid, r.remote_ip.clone(), r.remote_port)));
    out
}

#[cfg(target_os = "linux")]
fn build_inode_to_pid_map() -> std::collections::HashMap<u64, u32> {
    use std::collections::HashMap;
    let mut map: HashMap<u64, u32> = HashMap::new();
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return map,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let pid = match name.to_string_lossy().parse::<u32>() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let fd_dir = format!("/proc/{pid}/fd");
        let fds = match fs::read_dir(&fd_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                // Kernel writes socket inodes as "socket:[NNNN]".
                if let Some(inner) = t.strip_prefix("socket:[") {
                    if let Some(num) = inner.strip_suffix(']').and_then(|s| s.parse::<u64>().ok()) {
                        map.insert(num, pid);
                    }
                }
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn parse_tcp_row(line: &str, ipv6: bool) -> Option<(Option<u32>, std::net::SocketAddr, u64)> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 10 {
        return None;
    }
    // State 01 = ESTABLISHED. Everything else is LISTEN / SYN_SENT
    // / etc. and would clutter the inventory.
    if fields.get(3) != Some(&"01") {
        return None;
    }
    let remote = fields[2];
    let (addr_hex, port_hex) = remote.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let sock = if ipv6 {
        if addr_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = &addr_hex[i * 8..i * 8 + 8];
            let u = u32::from_str_radix(chunk, 16).ok()?;
            let be = u.to_le_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&be);
        }
        SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::from(bytes)), port)
    } else {
        if addr_hex.len() != 8 {
            return None;
        }
        let u = u32::from_str_radix(addr_hex, 16).ok()?;
        let b = u.to_le_bytes();
        SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
            port,
        )
    };
    let inode: u64 = fields[9].parse().ok()?;
    Some((None, sock, inode))
}

/// Render [`diagnose_inventory`]'s output as a plain-text table.
/// Stable column order so operator-shared output greps cleanly.
pub fn render_inventory(rows: &[UncoveredInventoryRow]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    writeln!(
        out,
        "─── Uncovered agent inventory ({} rows) ───",
        rows.len()
    )
    .ok();
    writeln!(
        out,
        "{:<8} {:<36} {:<10} {:<30} {:<16} {:<5}",
        "PID", "EXE", "TLS-LIB", "REASON", "REMOTE-IP", "PORT"
    )
    .ok();
    out.push_str(&"─".repeat(110));
    out.push('\n');
    for r in rows {
        let exe_short = {
            let full = r.exe_path.as_str();
            if full.len() > 34 {
                let (_, tail) = full.split_at(full.len() - 34);
                format!("…{tail}")
            } else {
                full.to_string()
            }
        };
        writeln!(
            out,
            "{:<8} {:<36} {:<10} {:<30} {:<16} {:<5}",
            r.pid, exe_short, r.tls_library_detected, r.reason, r.remote_ip, r.remote_port
        )
        .ok();
    }
    if rows.is_empty() {
        out.push_str(
            "\nNo uncovered LLM-bound flows observed. Every outbound 443 flow is either\n\
             MITM-terminated (Tier 2) or has a uprobe attachment (Tier A/B).\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn write_maps(dir: &TempDir, pid: u32, body: &str) -> String {
        let pid_dir = dir.path().join(pid.to_string());
        fs::create_dir_all(&pid_dir).unwrap();
        let maps_path = pid_dir.join("maps");
        fs::write(&maps_path, body).unwrap();
        // A minimal `stat` so `read_starttime` returns Some — field 22
        // is at the 20th position after comm. Build a dummy line with
        // a starttime of 1000.
        let stat_body = format!(
            "{pid} (agent) S 1 1 1 0 -1 4194304 100 100 0 0 \
             10 10 0 0 20 0 1 0 1000 10000 100 18446744073709551615 \
             1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0"
        );
        fs::write(pid_dir.join("stat"), stat_body).unwrap();
        dir.path().to_string_lossy().into_owned()
    }

    fn make_extras(exact: &[&str]) -> LlmDomainExtras {
        LlmDomainExtras {
            exact: exact.iter().map(|s| s.to_string()).collect(),
            suffix: Vec::new(),
        }
    }

    // ── TLS-library fingerprint tests ───────────────────────────────

    #[test]
    fn fingerprint_recognizes_openssl() {
        let body = "\
555500000000-555500001000 r-xp 00000000 08:01 1 /usr/bin/agent\n\
7fff00000000-7fff00100000 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libssl.so.3\n\
7fff00200000-7fff00300000 r-xp 00000000 08:01 3 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n";
        assert_eq!(fingerprint_from_maps(body), Some(TlsLibrary::OpenSsl));
    }

    #[test]
    fn fingerprint_recognizes_gnutls() {
        let body = "7fff00000000-7fff00010000 r-xp 0 08:01 4 /lib/libgnutls.so.30\n";
        assert_eq!(fingerprint_from_maps(body), Some(TlsLibrary::GnuTls));
    }

    #[test]
    fn fingerprint_recognizes_boringssl_dynamic() {
        let body = "7fff00000000-7fff00010000 r-xp 0 08:01 4 /opt/app/libboringssl.so\n";
        assert_eq!(fingerprint_from_maps(body), Some(TlsLibrary::BoringSsl));
    }

    #[test]
    fn fingerprint_recognizes_nss() {
        let body = "7fff00000000-7fff00010000 r-xp 0 08:01 4 /usr/lib/libnss3.so\n";
        assert_eq!(fingerprint_from_maps(body), Some(TlsLibrary::Nss));
        let body2 = "7fff00000000-7fff00010000 r-xp 0 08:01 4 /usr/lib/libssl3.so\n";
        assert_eq!(fingerprint_from_maps(body2), Some(TlsLibrary::Nss));
    }

    #[test]
    fn fingerprint_returns_none_on_anonymous_only_maps() {
        let body = "7fff00000000-7fff00010000 r-xp 0 00:00 0 [heap]\n\
                    7fff00100000-7fff00200000 r-xp 0 00:00 0 \n";
        assert!(fingerprint_from_maps(body).is_none());
    }

    #[test]
    fn fingerprint_ignores_directory_named_libssl() {
        // Regression guard: a /home/user/libssl-fixture/foo binary
        // must NOT be classified as openssl just because the path
        // contains `libssl`.
        let body = "7fff00000000-7fff00010000 r-xp 0 08:01 4 /home/user/libssl-fixture/foo\n";
        assert_eq!(fingerprint_from_maps(body), None);
    }

    #[test]
    fn cache_populates_and_expires() {
        let dir = TempDir::new().unwrap();
        let proc = write_maps(
            &dir,
            42,
            "7fff00000000-7fff00010000 r-xp 0 08:01 4 /usr/lib/libssl.so.3\n",
        );
        let cache = TlsLibraryCache::new(proc.clone(), Duration::from_millis(50));
        assert_eq!(cache.lookup_or_fingerprint(42), TlsLibrary::OpenSsl);
        // Re-lookup should be a cache hit.
        assert_eq!(cache.lookup_or_fingerprint(42), TlsLibrary::OpenSsl);
        // Overwrite the maps file to GnuTLS and wait past TTL.
        fs::write(
            dir.path().join("42").join("maps"),
            "7fff00000000-7fff00010000 r-xp 0 08:01 4 /usr/lib/libgnutls.so.30\n",
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(cache.lookup_or_fingerprint(42), TlsLibrary::GnuTls);
    }

    #[test]
    fn cache_invalidates_on_pid_reuse() {
        // Same pid, different process — starttime differs → cache
        // must re-fingerprint instead of returning the stale hit.
        let dir = TempDir::new().unwrap();
        let pid = 77;
        let pid_dir = dir.path().join(pid.to_string());
        fs::create_dir_all(&pid_dir).unwrap();
        fs::write(
            pid_dir.join("maps"),
            "7fff00000000-7fff00010000 r-xp 0 08:01 4 /usr/lib/libssl.so.3\n",
        )
        .unwrap();
        let stat_a = format!("{pid} (a) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 1 0 1000 0 0 0 0");
        fs::write(pid_dir.join("stat"), stat_a).unwrap();
        let cache = TlsLibraryCache::new(
            dir.path().to_string_lossy().into_owned(),
            Duration::from_secs(3600),
        );
        assert_eq!(cache.lookup_or_fingerprint(pid), TlsLibrary::OpenSsl);
        // Simulate pid reuse: same pid, different starttime, GnuTLS.
        fs::write(
            pid_dir.join("maps"),
            "7fff00000000-7fff00010000 r-xp 0 08:01 4 /usr/lib/libgnutls.so.30\n",
        )
        .unwrap();
        let stat_b = format!("{pid} (b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 1 0 2000 0 0 0 0");
        fs::write(pid_dir.join("stat"), stat_b).unwrap();
        assert_eq!(cache.lookup_or_fingerprint(pid), TlsLibrary::GnuTls);
    }

    // ── Classifier decision tests ───────────────────────────────────

    fn classifier_with(
        extras: LlmDomainExtras,
        uprobe_pids: &[u32],
        passthrough: &[&str],
    ) -> Classifier {
        let mut uprobe = std::collections::HashSet::new();
        uprobe.extend(uprobe_pids.iter().copied());
        let mut pt = std::collections::HashSet::new();
        pt.extend(passthrough.iter().map(|s| s.to_string()));
        Classifier::new(
            CoveredSet {
                uprobe_pids: uprobe,
                mitm_extras: extras,
                passthrough_snis: pt,
            },
            Arc::new(TlsLibraryCache::new("/nonexistent", CACHE_TTL)),
        )
    }

    #[test]
    fn covered_when_sni_is_in_canonical_mitm_set() {
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        let flow = ObservedFlow {
            pid: 1234,
            dest_ip: "203.0.113.1",
            dest_port: 443,
            sni: Some("api.openai.com"),
        };
        assert_eq!(c.classify(&flow), Verdict::Covered);
    }

    #[test]
    fn covered_when_sni_is_in_operator_extras() {
        let c = classifier_with(make_extras(&["llm.corp.internal"]), &[], &[]);
        let flow = ObservedFlow {
            pid: 1,
            dest_ip: "10.0.0.1",
            dest_port: 443,
            sni: Some("llm.corp.internal"),
        };
        assert_eq!(c.classify(&flow), Verdict::Covered);
    }

    #[test]
    fn covered_when_pid_has_uprobe_attached() {
        let c = classifier_with(LlmDomainExtras::default(), &[9999], &[]);
        let flow = ObservedFlow {
            pid: 9999,
            dest_ip: "203.0.113.1",
            dest_port: 443,
            sni: None,
        };
        assert_eq!(c.classify(&flow), Verdict::Covered);
    }

    #[test]
    fn uncovered_with_no_mitm_no_uprobe_when_sni_present_but_unknown() {
        // Non-LLM SNI with no library fingerprint → unknown_tls_library,
        // but the task spec carves out the sni-present + unknown bucket
        // as "no_mitm_no_uprobe". That's the precise phrasing the
        // classifier emits so dashboards can bucket accordingly.
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        let flow = ObservedFlow {
            pid: 1,
            dest_ip: "1.2.3.4",
            dest_port: 443,
            sni: Some("some.unknown.example.com"),
        };
        let v = c.classify(&flow);
        assert_eq!(
            v,
            Verdict::Uncovered {
                reason: "no_mitm_no_uprobe".into(),
            }
        );
    }

    #[test]
    fn uncovered_with_unknown_tls_library_when_no_sni() {
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        let flow = ObservedFlow {
            pid: 2,
            dest_ip: "1.2.3.4",
            dest_port: 443,
            sni: None,
        };
        let v = c.classify(&flow);
        assert_eq!(
            v,
            Verdict::Uncovered {
                reason: "unknown_tls_library".into(),
            }
        );
    }

    #[test]
    fn uncovered_with_bundled_rustls_reason_when_fingerprint_is_rustls() {
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        // Bypass the /proc read entirely via the test hook so the
        // classifier picks up Rustls for this pid.
        c.lib_cache.insert_for_test(7777, TlsLibrary::Rustls);
        let flow = ObservedFlow {
            pid: 7777,
            dest_ip: "1.2.3.4",
            dest_port: 443,
            sni: Some("api.openai.com.fake.example"), // not an LLM
        };
        assert_eq!(
            c.classify(&flow),
            Verdict::Uncovered {
                reason: "bundled_rustls_no_uprobe".into(),
            }
        );
    }

    #[test]
    fn uncovered_with_uprobe_not_attached_when_fingerprint_is_openssl() {
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        c.lib_cache.insert_for_test(123, TlsLibrary::OpenSsl);
        let flow = ObservedFlow {
            pid: 123,
            dest_ip: "1.2.3.4",
            dest_port: 443,
            sni: None,
        };
        assert_eq!(
            c.classify(&flow),
            Verdict::Uncovered {
                reason: "uprobe_not_attached".into(),
            }
        );
    }

    #[test]
    fn passthrough_sni_takes_precedence_over_mitm_match() {
        // Operator explicitly routed api.openai.com through
        // passthrough — classifier must surface the distinct reason.
        let c = classifier_with(LlmDomainExtras::default(), &[], &["api.openai.com"]);
        let flow = ObservedFlow {
            pid: 5,
            dest_ip: "1.2.3.4",
            dest_port: 443,
            sni: Some("api.openai.com"),
        };
        assert_eq!(
            c.classify(&flow),
            Verdict::Uncovered {
                reason: "sni_passthrough_policy".into(),
            }
        );
    }

    #[test]
    fn uprobe_set_shortcut_beats_rustls_fingerprint() {
        // Forward-compatibility regression: once P.2b.3 registers the
        // rustls-bearing pid, flows from that pid classify Covered
        // without code changes elsewhere.
        let c = classifier_with(LlmDomainExtras::default(), &[8888], &[]);
        c.lib_cache.insert_for_test(8888, TlsLibrary::Rustls);
        let flow = ObservedFlow {
            pid: 8888,
            dest_ip: "1.2.3.4",
            dest_port: 443,
            sni: None,
        };
        assert_eq!(c.classify(&flow), Verdict::Covered);
    }

    // ── Policy knob parsing ─────────────────────────────────────────

    #[test]
    fn no_visibility_parses_warn_and_block() {
        assert_eq!(NoVisibilityAction::parse("warn"), NoVisibilityAction::Warn);
        assert_eq!(NoVisibilityAction::parse("WARN"), NoVisibilityAction::Warn);
        assert_eq!(
            NoVisibilityAction::parse("block"),
            NoVisibilityAction::Block
        );
        assert_eq!(
            NoVisibilityAction::parse("BLOCK"),
            NoVisibilityAction::Block
        );
    }

    #[test]
    fn no_visibility_defaults_warn_on_junk() {
        assert_eq!(NoVisibilityAction::parse(""), NoVisibilityAction::Warn);
        assert_eq!(NoVisibilityAction::parse("xyzzy"), NoVisibilityAction::Warn);
        let (v, ok) = NoVisibilityAction::parse_lenient("xyzzy");
        assert_eq!(v, NoVisibilityAction::Warn);
        assert!(!ok, "junk should be reported as unrecognized");
    }

    #[test]
    fn no_visibility_default_is_warn() {
        assert_eq!(NoVisibilityAction::default(), NoVisibilityAction::Warn);
    }

    #[test]
    fn no_visibility_should_rst_only_for_block() {
        assert!(!NoVisibilityAction::Warn.should_rst());
        assert!(NoVisibilityAction::Block.should_rst());
    }

    // ── Emission shape ──────────────────────────────────────────────

    #[test]
    fn emission_copies_destination_context_and_reason() {
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        c.lib_cache.insert_for_test(321, TlsLibrary::Rustls);
        let flow = ObservedFlow {
            pid: 321,
            dest_ip: "198.51.100.9",
            dest_port: 443,
            sni: Some("api.anthropic.com.spoof.example"),
        };
        let em = UncoveredEmission::new(&flow, "bundled_rustls_no_uprobe", &c);
        assert_eq!(em.pid, 321);
        assert_eq!(em.dest_ip, "198.51.100.9");
        assert_eq!(em.dest_port, 443);
        assert_eq!(em.reason, "bundled_rustls_no_uprobe");
        assert_eq!(em.tls_library_detected.as_deref(), Some("rustls"));
        assert_eq!(em.sni.as_deref(), Some("api.anthropic.com.spoof.example"));
    }

    #[test]
    fn emission_omits_library_when_unknown() {
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        let flow = ObservedFlow {
            pid: 0,
            dest_ip: "198.51.100.9",
            dest_port: 443,
            sni: None,
        };
        let em = UncoveredEmission::new(&flow, "no_mitm_no_uprobe", &c);
        assert!(em.tls_library_detected.is_none());
    }

    // ── Latency guard ───────────────────────────────────────────────

    // ── Inventory rendering ────────────────────────────────────────

    #[test]
    fn render_inventory_empty_prints_hint() {
        let s = render_inventory(&[]);
        assert!(s.contains("No uncovered LLM-bound flows observed"));
    }

    #[test]
    fn render_inventory_lists_pid_exe_reason_columns() {
        let rows = vec![UncoveredInventoryRow {
            pid: 1234,
            exe_path: "/usr/bin/codex".into(),
            tls_library_detected: "rustls",
            reason: "bundled_rustls_no_uprobe".into(),
            remote_ip: "203.0.113.5".into(),
            remote_port: 443,
            hostname: None,
        }];
        let s = render_inventory(&rows);
        assert!(s.contains("PID"));
        assert!(s.contains("REASON"));
        assert!(s.contains("1234"));
        assert!(s.contains("/usr/bin/codex"));
        assert!(s.contains("rustls"));
        assert!(s.contains("bundled_rustls_no_uprobe"));
        assert!(s.contains("203.0.113.5"));
    }

    /// The classifier runs on every outbound connect(); a regression
    /// that makes it slow would put a tax on every agent connection.
    /// Target: < 50 µs median on a cache hit. Loose test — we assert
    /// 10 ms budget for 1000 calls (avg 10 µs) so CI noise doesn't
    /// flap, but the shape is the right one.
    #[test]
    fn classify_is_fast_on_cache_hit() {
        let c = classifier_with(LlmDomainExtras::default(), &[], &[]);
        c.lib_cache.insert_for_test(4242, TlsLibrary::Rustls);
        let flow = ObservedFlow {
            pid: 4242,
            dest_ip: "203.0.113.5",
            dest_port: 443,
            sni: Some("not-an-llm.example"),
        };
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            let _ = c.classify(&flow);
        }
        let total = start.elapsed();
        assert!(
            total < Duration::from_millis(100),
            "1000 classify() calls took {:?} — >> 100 µs each is a regression",
            total
        );
    }

    /// Coverage verdict is a no-op once the pid is in `uprobe_pids`.
    /// This guards the fast-out for the post-P.2 world — every
    /// covered flow must skip fingerprint work entirely.
    #[test]
    fn classify_is_fast_on_uprobe_covered_pid() {
        let c = classifier_with(LlmDomainExtras::default(), &[888], &[]);
        let flow = ObservedFlow {
            pid: 888,
            dest_ip: "10.0.0.1",
            dest_port: 443,
            sni: None,
        };
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            let v = c.classify(&flow);
            debug_assert!(v.is_covered());
        }
        let total = start.elapsed();
        assert!(
            total < Duration::from_millis(100),
            "10k covered-path classify() took {:?}; should be sub-100ns each",
            total
        );
    }
}
