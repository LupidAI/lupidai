//! R42 — C-narrow launcher walker.
//!
//! Walks up `/proc/<pid>/status` (PPid) reading `/proc/<pid>/comm` at
//! each rung. When a `comm` matches the curated [`KNOWN_LAUNCHERS`]
//! list the walk stops and that comm is returned. If no launcher is
//! found within [`MAX_DEPTH`] steps or before PID 1, the immediate
//! parent's `comm` is returned as the fallback. `None` only when
//! `/proc` was completely unwalkable for the starting PID.
//!
//! All filesystem reads are best-effort — processes can exit during
//! the walk, foreign-user proc entries can EACCES — so the walker
//! never propagates errors; missing data degrades to `None`.
//!
//! See `docs/superpowers/specs/2026-06-04-r42-endpoint-identity-design.md`
//! §2.2 + §2.3 for the design rationale.

/// Curated list of process names that mark "the launcher" in the
/// ancestry chain. Extensible only via PR in v1 — runtime config is
/// deliberately omitted so the cardinality stays bounded by code
/// review.
pub const KNOWN_LAUNCHERS: &[&str] = &[
    "claude",
    "claude-code",
    "codex",
    "cursor",
    "gemini",
    "gemini-cli",
    "windsurf",
    "aider",
    "continue",
];

/// Maximum depth the walker climbs before giving up and returning the
/// immediate parent's `comm` as the fallback. Matches §2.2 of the R42
/// design.
pub const MAX_DEPTH: usize = 8;

/// Abstraction over `/proc` reads so the pure walker can be unit
/// tested without a real `/proc` filesystem. Implementors return
/// `None` to model "read failed" (EACCES, ENOENT, race with process
/// exit) — every walker call site already tolerates `None`.
pub trait ProcReader {
    /// Returns the contents of `/proc/<pid>/comm`, trimmed of trailing
    /// newline whitespace. `None` on any read failure.
    fn read_comm(&self, pid: u32) -> Option<String>;
    /// Returns the `PPid` from `/proc/<pid>/status`. `None` when the
    /// file couldn't be read or the line couldn't be parsed.
    fn read_ppid(&self, pid: u32) -> Option<u32>;
}

/// Real `/proc` reader used by the production [`resolve_launcher`]
/// entry point. Unit tests use an in-memory fake; see the tests
/// module below.
pub struct RealProcReader;

impl ProcReader for RealProcReader {
    fn read_comm(&self, pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_string())
    }

    fn read_ppid(&self, pid: u32) -> Option<u32> {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("PPid:") {
                return rest.trim().parse::<u32>().ok();
            }
        }
        None
    }
}

/// Resolve the launcher for `start_pid` using the supplied
/// [`ProcReader`]. Pure function — every `/proc` read goes through the
/// reader, so callers can inject a fake for tests.
pub fn resolve_launcher<R: ProcReader + ?Sized>(start_pid: u32, reader: &R) -> Option<String> {
    let mut current = start_pid;
    let mut immediate_parent_comm: Option<String> = None;
    let mut depth: usize = 0;

    while depth < MAX_DEPTH {
        // Read this rung's comm. A match terminates the walk
        // immediately — including at the starting PID, which is the
        // expected case when shield resolves identity for a launcher
        // process that happens to be the originator itself.
        if let Some(comm) = reader.read_comm(current) {
            if KNOWN_LAUNCHERS.iter().any(|launcher| *launcher == comm) {
                return Some(comm);
            }
        }

        // Walk to the parent. If we can't read PPid we stop and return
        // whatever fallback we accumulated so far.
        let ppid = match reader.read_ppid(current) {
            Some(p) => p,
            None => break,
        };

        // PID 1 (the init system) terminates the walk per §2.2.
        if ppid == 0 || ppid == 1 {
            // Try to record the parent's comm as the fallback if we
            // can read it — typically "systemd" or "init".
            if ppid == 1 {
                if let Some(parent_comm) = reader.read_comm(ppid) {
                    immediate_parent_comm.get_or_insert(parent_comm);
                }
            }
            break;
        }

        // First rung above `start_pid` is the immediate parent — cache
        // its comm so we can return it as the fallback if no known
        // launcher matches before MAX_DEPTH / PID 1.
        if depth == 0 {
            if let Some(parent_comm) = reader.read_comm(ppid) {
                immediate_parent_comm = Some(parent_comm);
            }
        }

        current = ppid;
        depth += 1;
    }

    immediate_parent_comm
}

/// Convenience wrapper for production callers that always read the
/// real `/proc`.
pub fn resolve_launcher_real(start_pid: u32) -> Option<String> {
    resolve_launcher(start_pid, &RealProcReader)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// In-memory fake that backs both `read_comm` and `read_ppid` with
    /// a single map. Each entry models one `/proc/<pid>/` snapshot:
    /// `(pid, comm, ppid)`.
    #[derive(Default)]
    struct FakeProc {
        entries: HashMap<u32, (String, Option<u32>)>,
    }

    impl FakeProc {
        fn insert(&mut self, pid: u32, comm: &str, ppid: Option<u32>) {
            self.entries.insert(pid, (comm.to_string(), ppid));
        }
    }

    impl ProcReader for FakeProc {
        fn read_comm(&self, pid: u32) -> Option<String> {
            self.entries.get(&pid).map(|(c, _)| c.clone())
        }
        fn read_ppid(&self, pid: u32) -> Option<u32> {
            self.entries.get(&pid).and_then(|(_, p)| *p)
        }
    }

    /// Walker matches a known launcher mid-chain and returns its comm
    /// rather than walking all the way to PID 1.
    #[test]
    fn known_launcher_match() {
        let mut fake = FakeProc::default();
        // PID 1 (systemd) ← 1234 (sshd) ← 5000 (zsh) ← 6000 (claude) ← 6100 (node, originator)
        fake.insert(1, "systemd", None);
        fake.insert(1234, "sshd", Some(1));
        fake.insert(5000, "zsh", Some(1234));
        fake.insert(6000, "claude", Some(5000));
        fake.insert(6100, "node", Some(6000));

        let got = resolve_launcher(6100, &fake);
        assert_eq!(
            got.as_deref(),
            Some("claude"),
            "known launcher mid-chain must be returned"
        );
    }

    /// Walker matches when the originator itself is a launcher — this
    /// is the expected case when shield runs identity resolution
    /// against the launcher process directly.
    #[test]
    fn known_launcher_at_originator() {
        let mut fake = FakeProc::default();
        fake.insert(1, "systemd", None);
        fake.insert(4242, "codex", Some(1));
        let got = resolve_launcher(4242, &fake);
        assert_eq!(got.as_deref(), Some("codex"));
    }

    /// 20 ancestors deep, no launcher in the chain — walker bails at
    /// MAX_DEPTH=8 and returns the immediate parent's comm.
    #[test]
    fn depth_bound_8() {
        let mut fake = FakeProc::default();
        fake.insert(1, "init", None);
        // Build chain: 1 ← 100 ← 101 ← ... ← 119 (20 entries deep)
        for i in 100..120u32 {
            let parent = if i == 100 { 1 } else { i - 1 };
            fake.insert(i, &format!("stage{i}"), Some(parent));
        }
        // Originator = 119. Immediate parent = 118 ("stage118").
        // No comm in the chain matches a known launcher, so we expect
        // the immediate parent's comm as fallback.
        let got = resolve_launcher(119, &fake);
        assert_eq!(
            got.as_deref(),
            Some("stage118"),
            "depth-bound walker must return immediate parent's comm"
        );
    }

    /// Walker reaches PID 1 without a launcher match — fallback is
    /// the immediate parent's comm (NOT PID 1's comm).
    #[test]
    fn pid_1_terminator() {
        let mut fake = FakeProc::default();
        fake.insert(1, "systemd", None);
        fake.insert(500, "bash", Some(1));
        fake.insert(600, "node", Some(500));

        let got = resolve_launcher(600, &fake);
        assert_eq!(
            got.as_deref(),
            Some("bash"),
            "PID-1 terminator must return immediate parent's comm, not init's"
        );
    }

    /// Starting PID is missing from `/proc` entirely — walker still
    /// returns None gracefully (no panic, no infinite loop).
    #[test]
    fn missing_pid_returns_none() {
        let fake = FakeProc::default();
        assert!(resolve_launcher(99999, &fake).is_none());
    }

    /// `read_ppid` failing on the originator (status file unreadable)
    /// — walker returns None, never panics.
    #[test]
    fn unreadable_status_returns_none() {
        let mut fake = FakeProc::default();
        // comm readable but no PPid available — simulates a partial
        // race where /proc/<pid>/comm survived but /proc/<pid>/status
        // didn't.
        fake.insert(4242, "node", None);
        let got = resolve_launcher(4242, &fake);
        // We couldn't walk anywhere and "node" isn't a known launcher,
        // so the result is None (no immediate-parent fallback to
        // record).
        assert!(got.is_none());
    }

    /// Every entry in KNOWN_LAUNCHERS resolves on a single-rung chain
    /// — catches typos in the constant.
    #[test]
    fn every_known_launcher_resolves() {
        for &launcher in KNOWN_LAUNCHERS {
            let mut fake = FakeProc::default();
            fake.insert(1, "systemd", None);
            fake.insert(42, launcher, Some(1));
            let got = resolve_launcher(42, &fake);
            assert_eq!(
                got.as_deref(),
                Some(launcher),
                "KNOWN_LAUNCHERS entry {launcher:?} did not resolve"
            );
        }
    }
}
