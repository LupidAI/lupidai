//! R42 — process identity primitives.
//!
//! Owns the four-field tuple
//! `(exec_path, exec_hash, parent_launcher, process_lineage)` that
//! central uses to resolve a real `agent_id` from each endpoint audit
//! event. See
//! `docs/superpowers/specs/2026-06-04-r42-endpoint-identity-design.md`
//! §2 for the full design.
//!
//! This module lives in `agentum-audit` (not `agentum-shield`) so the
//! generic body-filter in `agentum-mitm-core` can reach it without
//! inverting the cloud/endpoint crate dep direction: `agentum-shield`
//! depends on `agentum-audit`, and `agentum-mitm-core` also depends on
//! `agentum-audit`, so `agentum-audit` is the only natural common
//! ancestor for the identity surface.
//!
//! The R42 path is exposed via [`Resolver::resolve`], which returns
//! a [`ProcessIdentity`].

pub mod hasher;
pub mod launcher;
pub mod lineage;

// `ProcessAncestor` is the wire type that the lineage walker produces.
// It already lives in `super::event`; re-export it here so callers
// using `agentum_audit::endpoint::identity::*` see a coherent surface.
pub use crate::endpoint::event::ProcessAncestor;

use self::hasher::hash_binary;
use self::launcher::{resolve_launcher, RealProcReader};
use self::lineage::walk_lineage;

/// R42 — the four-field process identity tuple shield attaches to every
/// uprobe-originated audit event so central can resolve a real `agent_id`
/// at ingest. All fields are best-effort; producers must tolerate
/// `None`/empty for any subset (the wire skips empty fields).
///
/// Named `ProcessIdentity` (not just `Identity`) to avoid colliding
/// with the R24 device-side `Identity` re-exported from
/// `agentum_shield::identity`. The two are orthogonal: device identity
/// answers "which laptop?", process identity answers "which agent
/// binary on that laptop?".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Result of `readlink /proc/<pid>/exe`. `None` if the read failed
    /// (process exited, EACCES on a foreign-user proc entry).
    pub exec_path: Option<String>,
    /// blake3 hex of the binary at `exec_path`. `None` when `exec_path`
    /// was unknown or the file couldn't be read.
    pub exec_hash: Option<String>,
    /// C-narrow launcher walker result — distinguishes `node running
    /// claude` from `node running codex`. Falls back to the immediate
    /// parent's `comm` when no known launcher matches up to depth 8;
    /// `None` only when `/proc` was unwalkable.
    pub parent_launcher: Option<String>,
    /// Full forensic ancestry chain (root → leaf, depth-capped at 8).
    /// Empty when `/proc` was unwalkable for the originating PID.
    pub process_lineage: Vec<ProcessAncestor>,
}

/// Per-resolver state. Holds no per-PID caches today — the only cache
/// is the process-global blake3 hash cache in
/// [`hasher`], which keys on `(dev, inode, mtime)` so
/// it survives across resolver instances.
#[derive(Debug, Default)]
pub struct Resolver {
    _priv: (),
}

impl Resolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Best-effort resolution. Each field independently falls back to
    /// `None`/empty on read failure — callers MUST treat missing fields
    /// as "shield couldn't determine that piece of identity", not as
    /// "shield says there is no such thing".
    pub fn resolve(&self, pid: u32) -> ProcessIdentity {
        let exec_path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|p| p.to_str().map(String::from));
        let exec_hash = exec_path.as_deref().and_then(hash_binary);
        let parent_launcher = resolve_launcher(pid, &RealProcReader);
        let process_lineage = walk_lineage(pid, &RealProcReader);
        ProcessIdentity {
            exec_path,
            exec_hash,
            parent_launcher,
            process_lineage,
        }
    }
}
