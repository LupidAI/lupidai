//! R52 — PID → `(exec_path, exec_hash, parent_launcher)` resolution.
//!
//! The proxy already resolves the originating **local PID** per
//! connection (R42c, `conn_owner.rs`). Central's `resolve_agent_ids`
//! content-addresses the agent binary by its `exec_hash` to
//! find-or-create the `agent_id`; without the hash the event lands with
//! a nil agent. This module turns a PID into that identity tuple:
//!
//!  - `exec_path`       — `readlink /proc/<pid>/exe`
//!  - `exec_hash`       — blake3 hex of that binary file
//!  - `parent_launcher` — `comm` of the parent process: ppid from
//!    `/proc/<pid>/stat` field 4, then `/proc/<ppid>/comm`
//!
//! **The hash cache is load-bearing.** Hashing the (potentially large)
//! agent binary on *every* audit event is hot-path-prohibitive. Agent
//! binaries are long-lived, so the hash is stable across the process
//! lifetime; we cache it keyed by `(exec_path, inode, mtime_nanos)` so a
//! single content-address survives for the life of the binary on disk.
//! A rebuild/redeploy changes inode+mtime → cache miss → re-hash, which
//! is correct.
//!
//! Every lookup is best-effort: on non-Linux platforms, a raced inode,
//! EACCES on a foreign `/proc` entry, or any other `/proc` failure the
//! resolver returns `None` and the caller emits the event *without*
//! identity — exactly today's behavior. We never drop an event.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::sync::Mutex;

#[cfg(target_os = "linux")]
use once_cell::sync::Lazy;

/// Resolved process-identity tuple for an originating PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcIdentity {
    /// Absolute path of the originating process's executable.
    pub exec_path: String,
    /// blake3 hex digest of the executable's bytes.
    pub exec_hash: String,
    /// `comm` of the parent process (the launcher), if recoverable.
    pub parent_launcher: Option<String>,
}

/// Cache key: a binary is uniquely identified by its path plus the
/// inode + mtime of the file currently at that path. A redeploy that
/// swaps the binary changes inode and/or mtime, invalidating the entry.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HashCacheKey {
    exec_path: String,
    inode: u64,
    mtime_nanos: i128,
}

/// Process-wide blake3 cache keyed by `(exec_path, inode, mtime)`.
/// Repeated events for the same long-lived agent process reuse the
/// stored hash instead of re-reading + re-hashing the binary.
#[cfg(target_os = "linux")]
static HASH_CACHE: Lazy<Mutex<HashMap<HashCacheKey, String>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Resolve the `(exec_path, exec_hash, parent_launcher)` tuple for
/// `pid`. Returns `None` on any failure (non-Linux, raced inode,
/// EACCES, /proc not mounted) — the caller emits the event unresolved.
#[cfg(target_os = "linux")]
pub fn resolve_proc_identity(pid: u32) -> Option<ProcIdentity> {
    use std::fs;

    let exe_link = format!("/proc/{pid}/exe");
    let exec_path = fs::read_link(&exe_link).ok()?;
    let exec_path_str = exec_path.to_str()?.to_string();

    let exec_hash = hash_executable(&exec_path_str)?;
    let parent_launcher = resolve_parent_launcher(pid);

    Some(ProcIdentity {
        exec_path: exec_path_str,
        exec_hash,
        parent_launcher,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn resolve_proc_identity(_pid: u32) -> Option<ProcIdentity> {
    // /proc is Linux-only. Off-Linux the resolver always returns
    // `None`; the caller emits events with empty identity (the same
    // shape as the cloud gateway). No per-OS branches beyond this.
    None
}

/// blake3-hex the file at `exec_path`, reusing the process-wide cache
/// keyed on `(path, inode, mtime)`. Returns `None` if the file's
/// metadata or bytes can't be read (raced delete, EACCES).
#[cfg(target_os = "linux")]
fn hash_executable(exec_path: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(exec_path).ok()?;
    let key = HashCacheKey {
        exec_path: exec_path.to_string(),
        inode: meta.ino(),
        // mtime in nanoseconds; widened to i128 to hold the full range
        // without overflow on the multiply.
        mtime_nanos: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
    };

    // Cache hit — return the stored hash without re-reading the binary.
    // Guard scope is kept tight and never spans the file read below.
    if let Ok(cache) = HASH_CACHE.lock() {
        if let Some(hash) = cache.get(&key) {
            return Some(hash.clone());
        }
    }

    // Cache miss — read + hash the binary, then memoize.
    let bytes = std::fs::read(exec_path).ok()?;
    let hash = blake3::hash(&bytes).to_hex().to_string();

    if let Ok(mut cache) = HASH_CACHE.lock() {
        cache.insert(key, hash.clone());
    }

    Some(hash)
}

/// Resolve the launcher (`comm` of the parent) for `pid`: read the
/// ppid from `/proc/<pid>/stat` field 4, then `/proc/<ppid>/comm`.
/// Returns `None` when either step fails.
#[cfg(target_os = "linux")]
fn resolve_parent_launcher(pid: u32) -> Option<String> {
    let ppid = read_ppid(pid)?;
    let comm = std::fs::read_to_string(format!("/proc/{ppid}/comm")).ok()?;
    let comm = comm.trim();
    if comm.is_empty() {
        return None;
    }
    Some(comm.to_string())
}

/// Parse the ppid (field 4) from `/proc/<pid>/stat`.
///
/// The `comm` field (field 2) is wrapped in parentheses and may itself
/// contain spaces and parentheses (e.g. `(my (weird) proc)`), so we
/// anchor on the *last* `')'` and split the remainder. After the
/// closing paren the fields are space-separated:
///   `<state> <ppid> <pgrp> ...`
/// → state is the first token, ppid the second.
#[cfg(target_os = "linux")]
fn read_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_ppid_from_stat(&stat)
}

/// Pull the ppid out of a `/proc/<pid>/stat` body. Exposed at module
/// scope so tests can feed fixture strings (including the adversarial
/// `comm`-with-parens case) without touching the system.
#[cfg(target_os = "linux")]
pub(crate) fn parse_ppid_from_stat(stat: &str) -> Option<u32> {
    let close = stat.rfind(')')?;
    let after = stat.get(close + 1..)?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?; // field 3
    let ppid = fields.next()?; // field 4
    ppid.parse::<u32>().ok()
}

// ─── Tests ──────────────────────────────────────────────────────────

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Our own PID always resolves: `/proc/self/exe` is readable and
    /// hashable, so the tuple is populated.
    #[test]
    fn resolves_own_pid() {
        let pid = std::process::id();
        let id = resolve_proc_identity(pid).expect("self pid must resolve");
        assert!(!id.exec_path.is_empty());
        // blake3 hex is 64 chars.
        assert_eq!(id.exec_hash.len(), 64);
        assert!(id.exec_hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// A PID that cannot exist (`u32::MAX` is above the kernel pid_max
    /// on every supported platform) returns `None` rather than panicking.
    #[test]
    fn bogus_pid_returns_none() {
        assert!(resolve_proc_identity(u32::MAX).is_none());
    }

    /// Cache hit: the second hash of the same binary returns the same
    /// digest. (The binary under test is our own exe, which doesn't
    /// change between calls, so inode+mtime are stable → cache hit on
    /// the second call.)
    #[test]
    fn hash_cache_returns_same_hash() {
        let exe = std::fs::read_link("/proc/self/exe").expect("readlink self exe");
        let exe = exe.to_str().expect("exe path utf8");
        let first = hash_executable(exe).expect("first hash");
        let second = hash_executable(exe).expect("second hash (cache hit)");
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
    }

    /// ppid parsing handles the simple case.
    #[test]
    fn parse_ppid_simple() {
        // pid 1234, comm "(bash)", state R, ppid 1000.
        let stat = "1234 (bash) R 1000 1234 1234 0 -1 4194304 ...";
        assert_eq!(parse_ppid_from_stat(stat), Some(1000));
    }

    /// ppid parsing survives a `comm` that itself contains spaces and
    /// parentheses — we anchor on the last `)`.
    #[test]
    fn parse_ppid_with_parens_in_comm() {
        let stat = "1234 (my (weird) proc) S 4242 1234 ...";
        assert_eq!(parse_ppid_from_stat(stat), Some(4242));
    }

    /// Malformed stat → None, never a panic.
    #[test]
    fn parse_ppid_rejects_malformed() {
        assert_eq!(parse_ppid_from_stat("no parens here"), None);
        assert_eq!(parse_ppid_from_stat("1234 (bash)"), None);
    }
}
