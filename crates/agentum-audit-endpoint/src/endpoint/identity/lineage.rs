//! R42 — full process ancestry walker.
//!
//! Returns the chain root → leaf, depth-capped at
//! [`MAX_LINEAGE_DEPTH`]. This is the forensic trail rendered as a
//! breadcrumb on the firing-detail page (`systemd › sshd › zsh ›
//! claude › node`). It is separate from the C-narrow launcher walker
//! in [`super::launcher`]: that one collapses the chain
//! into a single identity field; this one preserves every rung.
//!
//! See `docs/superpowers/specs/2026-06-04-r42-endpoint-identity-design.md`
//! §2.4. All `/proc` reads are best-effort; failed reads degrade to
//! empty fields, never errors.

use crate::endpoint::event::ProcessAncestor;

use super::launcher::ProcReader;

/// Mirrors [`super::launcher::MAX_DEPTH`]; kept as a separate
/// constant because the two walkers have independently-evolving caps.
pub const MAX_LINEAGE_DEPTH: usize = 8;

/// Reader for `/proc/<pid>/exe`, kept separate from [`ProcReader`] so
/// tests can mock just the exe lookup without dragging in the
/// status/comm reader implementations.
pub trait ExeReader {
    /// Returns the resolved exec path for `pid`, or empty string when
    /// the symlink couldn't be read. Empty is what the `ProcessAncestor`
    /// wire field carries on EACCES, so the walker can pass through
    /// unchanged.
    fn read_exe(&self, pid: u32) -> String;
}

/// Real `/proc/<pid>/exe` reader for production callers.
pub struct RealExeReader;

impl ExeReader for RealExeReader {
    fn read_exe(&self, pid: u32) -> String {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|p| p.to_str().map(String::from))
            .unwrap_or_default()
    }
}

/// Trait-injected walker. Climbs `start_pid` up to depth
/// [`MAX_LINEAGE_DEPTH`] or PID 1, recording one [`ProcessAncestor`]
/// per rung. Returns the chain in root → leaf order
/// (`[PID 1, ..., originator]`) so dashboards render naturally.
pub fn walk_lineage_with<R, E>(start_pid: u32, reader: &R, exe_reader: &E) -> Vec<ProcessAncestor>
where
    R: ProcReader + ?Sized,
    E: ExeReader + ?Sized,
{
    let mut chain: Vec<ProcessAncestor> = Vec::new();
    let mut current = start_pid;
    let mut depth: usize = 0;

    loop {
        // Bound the walk strictly: we record at most MAX_LINEAGE_DEPTH
        // rungs (including the originator). This matches §2.4's
        // depth-8 cap.
        if depth >= MAX_LINEAGE_DEPTH {
            break;
        }

        let comm = reader.read_comm(current).unwrap_or_default();
        let exec_path = exe_reader.read_exe(current);
        chain.push(ProcessAncestor {
            pid: current,
            comm,
            exec_path,
        });
        depth += 1;

        // Stop at PID 1 (after we've recorded it) so the chain always
        // includes the init system when reachable.
        if current == 1 {
            break;
        }

        let ppid = match reader.read_ppid(current) {
            Some(p) => p,
            None => break,
        };
        if ppid == 0 {
            break;
        }
        current = ppid;
    }

    chain.reverse();
    chain
}

/// Convenience wrapper used by [`super::Resolver`]. Always
/// reads against the real `/proc` filesystem.
pub fn walk_lineage<R: ProcReader + ?Sized>(start_pid: u32, reader: &R) -> Vec<ProcessAncestor> {
    walk_lineage_with(start_pid, reader, &RealExeReader)
}

#[cfg(test)]
mod tests {
    use super::super::launcher::ProcReader;
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeProc {
        entries: HashMap<u32, (String, Option<u32>, String)>,
    }

    impl FakeProc {
        fn insert(&mut self, pid: u32, comm: &str, ppid: Option<u32>, exe: &str) {
            self.entries
                .insert(pid, (comm.to_string(), ppid, exe.to_string()));
        }
    }

    impl ProcReader for FakeProc {
        fn read_comm(&self, pid: u32) -> Option<String> {
            self.entries.get(&pid).map(|(c, _, _)| c.clone())
        }
        fn read_ppid(&self, pid: u32) -> Option<u32> {
            self.entries.get(&pid).and_then(|(_, p, _)| *p)
        }
    }

    impl ExeReader for FakeProc {
        fn read_exe(&self, pid: u32) -> String {
            self.entries
                .get(&pid)
                .map(|(_, _, e)| e.clone())
                .unwrap_or_default()
        }
    }

    /// Lineage from `originator` to PID 1 must be returned in root →
    /// leaf order, with every rung populated.
    #[test]
    fn walks_to_pid_1() {
        let mut fake = FakeProc::default();
        fake.insert(1, "systemd", None, "/usr/lib/systemd/systemd");
        fake.insert(1234, "sshd", Some(1), "/usr/sbin/sshd");
        fake.insert(5000, "zsh", Some(1234), "/usr/bin/zsh");
        fake.insert(6100, "node", Some(5000), "/usr/local/bin/node");

        let chain = walk_lineage_with(6100, &fake, &fake);
        let comms: Vec<&str> = chain.iter().map(|a| a.comm.as_str()).collect();
        assert_eq!(comms, vec!["systemd", "sshd", "zsh", "node"]);
        assert_eq!(chain[0].pid, 1);
        assert_eq!(chain[0].exec_path, "/usr/lib/systemd/systemd");
        assert_eq!(chain.last().expect("non-empty").pid, 6100);
        assert_eq!(
            chain.last().expect("non-empty").exec_path,
            "/usr/local/bin/node"
        );
    }

    /// EACCES on an intermediate ancestor's `/proc/<pid>/exe` must
    /// land as an empty `exec_path` on that rung, not abort the walk.
    #[test]
    fn empty_exe_on_eacces_passes_through() {
        let mut fake = FakeProc::default();
        fake.insert(1, "systemd", None, "/usr/lib/systemd/systemd");
        fake.insert(500, "foreignuser", Some(1), ""); // models EACCES
        fake.insert(600, "node", Some(500), "/usr/local/bin/node");

        let chain = walk_lineage_with(600, &fake, &fake);
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[1].comm, "foreignuser");
        assert_eq!(chain[1].exec_path, "");
        assert_eq!(chain[2].comm, "node");
    }

    /// A 20-deep ancestor chain truncates at MAX_LINEAGE_DEPTH (= 8)
    /// — the deepest 8 PIDs are kept, in root → leaf order from the
    /// truncation boundary.
    #[test]
    fn truncates_at_depth_8() {
        let mut fake = FakeProc::default();
        // Build chain: 1 ← 100 ← 101 ← ... ← 119 (originator = 119, 20 rungs incl. PID 1)
        fake.insert(1, "init", None, "/init");
        for i in 100..120u32 {
            let parent = if i == 100 { 1 } else { i - 1 };
            fake.insert(
                i,
                &format!("stage{i}"),
                Some(parent),
                &format!("/bin/stage{i}"),
            );
        }

        let chain = walk_lineage_with(119, &fake, &fake);
        // Cap is 8 rungs total — never more.
        assert_eq!(chain.len(), MAX_LINEAGE_DEPTH);
        // The originator must be the leaf, regardless of truncation
        // (truncation drops the root-side, not the leaf-side).
        assert_eq!(chain.last().expect("non-empty").pid, 119);
        // Walker recorded the 8 rungs nearest the originator:
        // 112, 113, 114, 115, 116, 117, 118, 119 — in that order.
        let pids: Vec<u32> = chain.iter().map(|a| a.pid).collect();
        assert_eq!(pids, vec![112, 113, 114, 115, 116, 117, 118, 119]);
    }

    /// Unwalkable starting PID — return a single best-effort rung
    /// (the originator's pid with empty comm/exe) rather than
    /// silently producing an empty vec. Empty-vec semantics belong to
    /// "we never got into the walker at all", which happens at the
    /// `Resolver::resolve` layer (Phase 4 will exercise that path).
    #[test]
    fn unwalkable_pid_records_originator_rung() {
        let fake = FakeProc::default();
        let chain = walk_lineage_with(99999, &fake, &fake);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].pid, 99999);
        assert_eq!(chain[0].comm, "");
        assert_eq!(chain[0].exec_path, "");
    }

    /// A single-rung chain (originator IS PID 1) produces exactly one
    /// rung — no infinite loop.
    #[test]
    fn pid_1_originator_yields_single_rung() {
        let mut fake = FakeProc::default();
        fake.insert(1, "systemd", None, "/usr/lib/systemd/systemd");
        let chain = walk_lineage_with(1, &fake, &fake);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].pid, 1);
        assert_eq!(chain[0].comm, "systemd");
    }
}
