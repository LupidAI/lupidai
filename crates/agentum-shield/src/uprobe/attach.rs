//! P.2a.2 — userspace uprobe manager for the OpenSSL interception chain.
//!
//! Orchestrates the four BPF programs shipped by `agentum-ebpf-uprobe`:
//! `ssl_write_enter`, `ssl_write_exit`, `ssl_read_enter`, `ssl_read_exit`.
//! For each target pid we:
//!
//! 1. Ask `agentum_tls_probe_resolver::resolve_libssl_for_pid` (P.2a.1) for
//!    the libssl path + `SSL_write/_read` file offsets.
//! 2. Verify the pid sits inside Shield's governed cgroup — attaching to
//!    anything outside would cause a self-interception loop on Shield's own
//!    outbound HTTPS (see memory `feedback_endpoint_gateway_zero_overlap`).
//! 3. Attach all four programs via the [`UprobeAttacher`] trait. On partial
//!    failure we roll back already-attached programs (LIFO) so the pid
//!    ends in a clean all-or-nothing state.
//! 4. Register the pid with a V.1 classifier callback so the endpoint
//!    instantly reports the pid as Covered instead of Uncovered.
//!
//! ## Trait abstraction
//!
//! Real attach uses `aya::Ebpf` + `aya::programs::UProbe`. Unit tests can't
//! easily construct an `Ebpf` instance without a kernel, so [`UprobeAttacher`]
//! is a thin trait that either the real [`AyaAttacher`] or a mock
//! implementation satisfies. The generic `UprobeManager<A>` takes whichever
//! you pass in. Integration tests marked `#[ignore]` use the real attacher
//! and require sudo + CAP_BPF; unit tests use a mock.
//!
//! ## What P.2a.2 does NOT do
//!
//! - Actually load the compiled BPF ELF. The `AyaAttacher::from_bytes`
//!   constructor takes the ELF bytes; the daemon's startup wiring (shield.rs)
//!   is what will call `include_bytes_aligned!(...)` on the compiled
//!   output. P.2a.2 ships the loader interface; the daemon wire-up can
//!   follow in a later step without re-shaping the public API.
//! - Process-watcher integration. `llm_discover` already finds LLM-bound
//!   processes; wiring the pid-observer callback to `attach_for_pid`
//!   lives in the daemon bootstrap (future step).
//! - Flip V.1 `Uncovered → Covered`. The classifier registration callback
//!   is plumbed but the concrete wire-up happens in P.2a.4 alongside the
//!   DLP feed.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agentum_tls_probe_resolver::{resolve_libssl_for_pid, LibsslSymbols};
use dashmap::DashMap;
use thiserror::Error;

/// Which BPF program is being attached.
///
/// The 8-program set: 4 entry/exit pairs covering both the classic
/// `SSL_write`/`SSL_read` functions AND their `SSL_write_ex`/`SSL_read_ex`
/// counterparts. OpenSSL 3.0+ and Python 3.11+ route through the `_ex`
/// variants exclusively — `SSL_write`/`SSL_read` alone covers nearly no
/// real-world agents. Live-kernel test on Arch + Python 3.14 + OpenSSL
/// 3.6.1 confirmed Python's `_ssl.so` imports only `SSL_write_ex`/`SSL_read_ex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UprobeProgram {
    SslWriteEnter,
    SslWriteExit,
    SslReadEnter,
    SslReadExit,
    SslWriteExEnter,
    SslWriteExExit,
    SslReadExEnter,
    SslReadExExit,
    /// P.2b.3 — rustls `CommonState::buffer_plaintext` / `send_some_plaintext`.
    /// Entry probe only; plaintext is at *RSI (pointer to OutboundChunks)
    /// already at function entry, so no exit pairing is needed.
    RustlsBufferPlaintext,
}

impl UprobeProgram {
    /// The section name as emitted by the BPF ELF — aya's attach API keys
    /// programs by this. Stable wire string; do not rename casually.
    pub fn section_name(self) -> &'static str {
        match self {
            Self::SslWriteEnter => "uprobe/ssl_write_enter",
            Self::SslWriteExit => "uretprobe/ssl_write_exit",
            Self::SslReadEnter => "uprobe/ssl_read_enter",
            Self::SslReadExit => "uretprobe/ssl_read_exit",
            Self::SslWriteExEnter => "uprobe/ssl_write_ex_enter",
            Self::SslWriteExExit => "uretprobe/ssl_write_ex_exit",
            Self::SslReadExEnter => "uprobe/ssl_read_ex_enter",
            Self::SslReadExExit => "uretprobe/ssl_read_ex_exit",
            Self::RustlsBufferPlaintext => "uprobe/rustls_buffer_plaintext",
        }
    }

    /// Offset selector within a [`LibsslSymbols`]. Returns `None` for
    /// `_ex` programs when the target libssl doesn't export them
    /// (OpenSSL < 1.1.1); the attach loop then skips those programs
    /// rather than failing the entire pid.
    pub fn offset(self, sym: &LibsslSymbols) -> Option<u64> {
        match self {
            Self::SslWriteEnter | Self::SslWriteExit => Some(sym.ssl_write_offset),
            Self::SslReadEnter | Self::SslReadExit => Some(sym.ssl_read_offset),
            Self::SslWriteExEnter | Self::SslWriteExExit => sym.ssl_write_ex_offset,
            Self::SslReadExEnter | Self::SslReadExExit => sym.ssl_read_ex_offset,
            // rustls program: file offset lives in `ResolvedRustlsSymbol`,
            // not `LibsslSymbols`. Callers attach rustls via
            // `UprobeManager::attach_rustls_for_pid` which passes the
            // offset directly.
            Self::RustlsBufferPlaintext => None,
        }
    }

    /// Full set of programs in attach order. Programs whose offset
    /// resolves to `None` (`_ex` missing on older libssls) are
    /// skipped; the pid is still considered fully covered if all
    /// REQUIRED programs landed.
    pub const fn all() -> [UprobeProgram; 8] {
        [
            Self::SslWriteEnter,
            Self::SslWriteExit,
            Self::SslReadEnter,
            Self::SslReadExit,
            Self::SslWriteExEnter,
            Self::SslWriteExExit,
            Self::SslReadExEnter,
            Self::SslReadExExit,
        ]
    }
}

/// Opaque handle returned by an [`UprobeAttacher`] to identify one
/// attached-program → (pid, lib, offset) tuple. The manager holds onto
/// these so `detach_for_pid` can undo them in LIFO order.
#[derive(Debug)]
pub struct AttachHandle {
    /// Stable monotonic counter — lets the manager sort LIFO on detach
    /// without carrying more state in the handle than necessary.
    pub seq: u64,
    /// Raw aya link id (real attacher) or a test-assigned id (mock).
    pub link_id: u64,
}

/// One attachment record held by [`UprobeManager`].
#[derive(Debug)]
pub struct UprobeAttachment {
    pub program: UprobeProgram,
    pub pid: u32,
    pub libssl_path: PathBuf,
    pub offset: u64,
    pub handle: AttachHandle,
}

/// Abstraction over the kernel-side BPF attach mechanism. Real impl is
/// [`AyaAttacher`]; unit tests use [`MockAttacher`].
pub trait UprobeAttacher: Send + Sync {
    // `target_lib` is `symbols.path` — the ELF file path on disk.
    /// Attach `program` to `target_lib` at `offset` inside `pid`. Returns
    /// a handle the manager holds for later detach. May be called
    /// concurrently from multiple tokio tasks.
    fn attach(
        &self,
        program: UprobeProgram,
        target_lib: &Path,
        offset: u64,
        pid: u32,
    ) -> Result<AttachHandle, AttachError>;

    /// Detach a previously-returned handle. Called in LIFO order by
    /// [`UprobeManager::detach_for_pid`] on rollback or explicit detach.
    fn detach(&self, handle: AttachHandle) -> Result<(), AttachError>;
}

/// Errors surfaced by attach / detach.
#[derive(Debug, Error)]
pub enum AttachError {
    #[error(
        "pid {0} is not in Shield's governed cgroup; refusing to attach (self-interception guard)"
    )]
    NotInGovernedCgroup(u32),
    #[error("libssl resolution failed for pid {pid}: {source}")]
    ResolverFailed {
        pid: u32,
        #[source]
        source: agentum_tls_probe_resolver::ResolveError,
    },
    #[error("rustls resolution failed for pid {pid}: {source}")]
    RustlsResolverFailed {
        pid: u32,
        #[source]
        source: agentum_tls_probe_resolver::rustls::RustlsResolveError,
    },
    #[error("aya attach failed for {program:?} (pid={pid}, offset={offset:x}): {reason}")]
    AttachFailed {
        program: UprobeProgram,
        pid: u32,
        offset: u64,
        reason: String,
    },
    #[error("aya detach failed for link_id={link_id}: {reason}")]
    DetachFailed { link_id: u64, reason: String },
    #[error("pid {0} is not currently attached; nothing to detach")]
    NotAttached(u32),
}

/// Trait used by the manager to check whether a pid belongs to Shield's
/// governed cgroup. Cgroup membership is the self-interception guard —
/// without it, attaching to "every libssl process" would fire on Shield
/// itself (reqwest + rustls talking to central) and cause a feedback
/// loop. The check is trait-injected so tests can mock it.
pub trait CgroupMembership: Send + Sync {
    fn is_in_governed_cgroup(&self, pid: u32) -> bool;
}

/// Callback invoked when a pid becomes Covered / Uncovered so V.1's
/// classifier can flip its verdict. Plumbed in P.2a.2; the concrete
/// wire-up from the daemon lives in P.2a.4 alongside the DLP feed.
pub trait CoveredRegistrar: Send + Sync {
    fn mark_covered(&self, pid: u32);
    fn mark_uncovered(&self, pid: u32);
}

/// Orchestrates libssl symbol resolution + uprobe attach/detach for a
/// set of governed pids. Generic over the attacher so unit tests run
/// without kernel privileges.
pub struct UprobeManager {
    attacher: Arc<dyn UprobeAttacher>,
    cgroup: Arc<dyn CgroupMembership>,
    registrar: Arc<dyn CoveredRegistrar>,
    attachments: DashMap<u32, Vec<UprobeAttachment>>,
    seq: std::sync::atomic::AtomicU64,
}

impl UprobeManager {
    pub fn new(
        attacher: Arc<dyn UprobeAttacher>,
        cgroup: Arc<dyn CgroupMembership>,
        registrar: Arc<dyn CoveredRegistrar>,
    ) -> Self {
        Self {
            attacher,
            cgroup,
            registrar,
            attachments: DashMap::new(),
            seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Attach all four BPF programs to `pid`. On any partial failure,
    /// rolls back already-attached programs (LIFO) so the pid ends in a
    /// clean all-or-nothing state. Registers with the V.1 classifier
    /// only on full success.
    pub fn attach_for_pid(&self, pid: u32) -> Result<(), AttachError> {
        // Self-interception guard.
        if !self.cgroup.is_in_governed_cgroup(pid) {
            return Err(AttachError::NotInGovernedCgroup(pid));
        }

        // Resolve libssl symbols.
        let symbols = resolve_libssl_for_pid(pid)
            .map_err(|source| AttachError::ResolverFailed { pid, source })?;

        // Attach in deterministic order so LIFO rollback is deterministic.
        // Programs whose offset is None (`_ex` on older libssls) are
        // SKIPPED without failing the pid — OpenSSL 1.0.x agents only
        // have the non-`_ex` path.
        let mut attached: Vec<UprobeAttachment> = Vec::with_capacity(8);
        for program in UprobeProgram::all() {
            let offset = match program.offset(&symbols) {
                Some(o) => o,
                None => continue, // `_ex` absent on this libssl; skip
            };
            match self.attacher.attach(program, &symbols.path, offset, pid) {
                Ok(handle) => attached.push(UprobeAttachment {
                    program,
                    pid,
                    libssl_path: symbols.path.clone(),
                    offset,
                    handle,
                }),
                Err(e) => {
                    // LIFO rollback. Swallow secondary errors — the
                    // user cares about the original attach failure.
                    for record in attached.into_iter().rev() {
                        let _ = self.attacher.detach(record.handle);
                    }
                    return Err(e);
                }
            }
        }

        // All four landed — record + register.
        self.attachments.insert(pid, attached);
        self.registrar.mark_covered(pid);
        Ok(())
    }

    /// P.2b.3 — attach the rustls plaintext uprobe to a pid whose main
    /// executable statically links rustls 0.21/0.22/0.23 on x86_64 Linux.
    /// Uses `resolve_with_fallback_for_pid` (symtab → pattern-fingerprint)
    /// from `agentum-tls-probe-resolver::rustls`. Single-program attach
    /// (entry probe only — plaintext is at RSI on entry). Coexists
    /// cleanly with libssl attachments on the same pid: `attached_pids`
    /// reports the pid as covered if either produced an attachment.
    pub fn attach_rustls_for_pid(&self, pid: u32) -> Result<(), AttachError> {
        if !self.cgroup.is_in_governed_cgroup(pid) {
            return Err(AttachError::NotInGovernedCgroup(pid));
        }

        let resolved = agentum_tls_probe_resolver::rustls::resolve_with_fallback_for_pid(pid)
            .map_err(|source| AttachError::RustlsResolverFailed { pid, source })?;

        let handle = self.attacher.attach(
            UprobeProgram::RustlsBufferPlaintext,
            &resolved.path,
            resolved.file_offset,
            pid,
        )?;

        let record = UprobeAttachment {
            program: UprobeProgram::RustlsBufferPlaintext,
            pid,
            libssl_path: resolved.path.clone(),
            offset: resolved.file_offset,
            handle,
        };
        // Merge with any existing libssl attachments rather than replace;
        // a process may link both (rare but theoretically possible).
        self.attachments.entry(pid).or_default().push(record);
        self.registrar.mark_covered(pid);
        Ok(())
    }

    /// Detach all BPF programs attached to `pid`. Unregisters with the
    /// V.1 classifier on full detach. Returns `NotAttached` if the pid
    /// has no recorded attachments.
    pub fn detach_for_pid(&self, pid: u32) -> Result<(), AttachError> {
        let records = self
            .attachments
            .remove(&pid)
            .map(|(_, v)| v)
            .ok_or(AttachError::NotAttached(pid))?;

        let mut first_err: Option<AttachError> = None;
        // LIFO detach — last attached is first detached. Continue on
        // error so a failing program doesn't leak the rest.
        for record in records.into_iter().rev() {
            if let Err(e) = self.attacher.detach(record.handle) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }

        // Unregister with V.1 regardless — if detach partially failed,
        // the classifier should err on the side of reporting
        // Uncovered (conservative) rather than falsely claiming Covered.
        self.registrar.mark_uncovered(pid);

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// List of pids currently attached. Used by `shield-diagnose`.
    pub fn attached_pids(&self) -> Vec<u32> {
        self.attachments.iter().map(|e| *e.key()).collect()
    }

    /// Next sequence number for a new attach handle. Real attacher can
    /// use this as the `seq` field.
    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }
}

// ─── Mock attacher for unit tests ────────────────────────────────────────────

/// Mock [`UprobeAttacher`] — records attach/detach calls for assertions,
/// never touches the kernel. Enabled under `#[cfg(any(test, feature =
/// "test-support"))]` so integration tests in the same crate can use it.
#[cfg(any(test, feature = "test-support"))]
pub struct MockAttacher {
    pub inner: std::sync::Mutex<MockAttacherInner>,
    pub fail_at: std::sync::atomic::AtomicUsize,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct MockAttacherInner {
    pub attaches: Vec<(UprobeProgram, PathBuf, u64, u32)>,
    pub detaches: Vec<u64>,
    pub next_id: u64,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for MockAttacher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl MockAttacher {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(MockAttacherInner::default()),
            fail_at: std::sync::atomic::AtomicUsize::new(usize::MAX),
        }
    }

    /// Fail the Nth attach call (0-indexed). Used to test rollback.
    pub fn fail_at(&self, n: usize) {
        self.fail_at.store(n, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl UprobeAttacher for MockAttacher {
    fn attach(
        &self,
        program: UprobeProgram,
        target_lib: &Path,
        offset: u64,
        pid: u32,
    ) -> Result<AttachHandle, AttachError> {
        let mut inner = self.inner.lock().unwrap();
        let call_idx = inner.attaches.len();
        if self.fail_at.load(std::sync::atomic::Ordering::Relaxed) == call_idx {
            return Err(AttachError::AttachFailed {
                program,
                pid,
                offset,
                reason: "mock failure".into(),
            });
        }
        inner
            .attaches
            .push((program, target_lib.to_path_buf(), offset, pid));
        let id = inner.next_id;
        inner.next_id += 1;
        Ok(AttachHandle {
            seq: id,
            link_id: id,
        })
    }

    fn detach(&self, handle: AttachHandle) -> Result<(), AttachError> {
        let mut inner = self.inner.lock().unwrap();
        inner.detaches.push(handle.link_id);
        Ok(())
    }
}

// ─── Mock cgroup + registrar for unit tests ──────────────────────────────────

#[cfg(any(test, feature = "test-support"))]
pub struct AllowAllCgroup;
#[cfg(any(test, feature = "test-support"))]
impl CgroupMembership for AllowAllCgroup {
    fn is_in_governed_cgroup(&self, _pid: u32) -> bool {
        true
    }
}

#[cfg(any(test, feature = "test-support"))]
pub struct DenyAllCgroup;
#[cfg(any(test, feature = "test-support"))]
impl CgroupMembership for DenyAllCgroup {
    fn is_in_governed_cgroup(&self, _pid: u32) -> bool {
        false
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct RecordingRegistrar {
    pub covered: std::sync::Mutex<Vec<u32>>,
    pub uncovered: std::sync::Mutex<Vec<u32>>,
}

#[cfg(any(test, feature = "test-support"))]
impl CoveredRegistrar for RecordingRegistrar {
    fn mark_covered(&self, pid: u32) {
        self.covered.lock().unwrap().push(pid);
    }
    fn mark_uncovered(&self, pid: u32) {
        self.uncovered.lock().unwrap().push(pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_manager(
        cgroup: Arc<dyn CgroupMembership>,
    ) -> (Arc<MockAttacher>, Arc<RecordingRegistrar>, UprobeManager) {
        let attacher = Arc::new(MockAttacher::new());
        let registrar = Arc::new(RecordingRegistrar::default());
        let mgr = UprobeManager::new(
            attacher.clone() as Arc<dyn UprobeAttacher>,
            cgroup,
            registrar.clone() as Arc<dyn CoveredRegistrar>,
        );
        (attacher, registrar, mgr)
    }

    #[test]
    fn cgroup_not_governed_is_rejected() {
        let (attacher, registrar, mgr) = mk_manager(Arc::new(DenyAllCgroup));
        let own_pid = std::process::id();

        let err = mgr
            .attach_for_pid(own_pid)
            .expect_err("expected NotInGovernedCgroup");
        assert!(matches!(err, AttachError::NotInGovernedCgroup(p) if p == own_pid));

        // No attach calls should have reached the attacher.
        assert!(attacher.inner.lock().unwrap().attaches.is_empty());
        // No covered/uncovered events should have fired.
        assert!(registrar.covered.lock().unwrap().is_empty());
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    fn attach_success_records_all_four_programs_and_marks_covered() {
        let (attacher, registrar, mgr) = mk_manager(Arc::new(AllowAllCgroup));
        // Use our own pid so the resolver can walk /proc/<pid>/maps.
        // On Linux dev hosts this will resolve libssl.so.3. On non-
        // Linux the test is gated out.
        #[cfg(target_os = "linux")]
        {
            let own_pid = std::process::id();
            let res = mgr.attach_for_pid(own_pid);
            // Our own process (claude) links libssl dynamically via tokio
            // on Linux; when it doesn't, the resolver returns Err which
            // becomes AttachError::ResolverFailed — that's the expected
            // "this host can't attach" path and not a bug.
            match res {
                Ok(()) => {
                    assert_eq!(attacher.inner.lock().unwrap().attaches.len(), 4);
                    assert_eq!(*registrar.covered.lock().unwrap(), vec![own_pid]);
                    assert_eq!(mgr.attached_pids(), vec![own_pid]);
                }
                Err(AttachError::ResolverFailed { .. }) => {
                    // Acceptable — the test host's binary doesn't link
                    // libssl. Real integration test uses a fixture.
                }
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    fn attach_partial_failure_rolls_back_lifo() {
        // Force attach to fail on the 3rd call (SslReadEnter) — the first
        // two (write enter + exit) should be rolled back.
        let attacher = Arc::new(MockAttacher::new());
        attacher.fail_at(2);
        let registrar = Arc::new(RecordingRegistrar::default());
        let mgr = UprobeManager::new(
            attacher.clone() as Arc<dyn UprobeAttacher>,
            Arc::new(AllowAllCgroup),
            registrar.clone() as Arc<dyn CoveredRegistrar>,
        );

        #[cfg(target_os = "linux")]
        {
            let own_pid = std::process::id();
            let res = mgr.attach_for_pid(own_pid);
            match res {
                Err(AttachError::AttachFailed { program, .. }) => {
                    assert_eq!(program, UprobeProgram::SslReadEnter);
                    // Rollback: two detach calls should have fired on
                    // link_ids 1 and 0 (LIFO).
                    let inner = attacher.inner.lock().unwrap();
                    assert_eq!(inner.detaches, vec![1, 0]);
                    // covered should NOT have been called — attach failed.
                    assert!(registrar.covered.lock().unwrap().is_empty());
                    assert!(mgr.attached_pids().is_empty());
                }
                Err(AttachError::ResolverFailed { .. }) => {
                    // Host can't link libssl; integration test covers.
                }
                other => panic!("unexpected: {other:?}"),
            }
        }
    }

    #[test]
    fn detach_not_attached_returns_error() {
        let (_attacher, _registrar, mgr) = mk_manager(Arc::new(AllowAllCgroup));
        let err = mgr.detach_for_pid(999_999).expect_err("should fail");
        assert!(matches!(err, AttachError::NotAttached(p) if p == 999_999));
    }

    #[test]
    fn uprobe_program_section_names_are_stable() {
        // Regression-pin: the BPF ELF exposes these section names. If
        // they drift from `agentum-ebpf-uprobe/src/main.rs` the attach
        // loop won't find the programs.
        assert_eq!(
            UprobeProgram::SslWriteEnter.section_name(),
            "uprobe/ssl_write_enter"
        );
        assert_eq!(
            UprobeProgram::SslReadExit.section_name(),
            "uretprobe/ssl_read_exit"
        );
    }

    #[test]
    fn uprobe_program_offset_selector() {
        let sym = LibsslSymbols {
            path: PathBuf::from("/tmp/fake.so"),
            flavor: agentum_tls_probe_resolver::LibsslFlavor::OpenSsl,
            ssl_write_offset: 0x1000,
            ssl_read_offset: 0x2000,
            ssl_write_ex_offset: Some(0x3000),
            ssl_read_ex_offset: Some(0x4000),
        };
        assert_eq!(UprobeProgram::SslWriteEnter.offset(&sym), Some(0x1000));
        assert_eq!(UprobeProgram::SslWriteExit.offset(&sym), Some(0x1000));
        assert_eq!(UprobeProgram::SslReadEnter.offset(&sym), Some(0x2000));
        assert_eq!(UprobeProgram::SslReadExit.offset(&sym), Some(0x2000));
        assert_eq!(UprobeProgram::SslWriteExEnter.offset(&sym), Some(0x3000));
        assert_eq!(UprobeProgram::SslWriteExExit.offset(&sym), Some(0x3000));
        assert_eq!(UprobeProgram::SslReadExEnter.offset(&sym), Some(0x4000));
        assert_eq!(UprobeProgram::SslReadExExit.offset(&sym), Some(0x4000));
    }

    #[test]
    fn uprobe_program_offset_none_for_missing_ex() {
        // Older libssl without _ex exports — offset() returns None so
        // the attach loop skips those programs rather than failing.
        let sym = LibsslSymbols {
            path: PathBuf::from("/tmp/old-libssl.so"),
            flavor: agentum_tls_probe_resolver::LibsslFlavor::OpenSsl,
            ssl_write_offset: 0x1000,
            ssl_read_offset: 0x2000,
            ssl_write_ex_offset: None,
            ssl_read_ex_offset: None,
        };
        assert_eq!(UprobeProgram::SslWriteEnter.offset(&sym), Some(0x1000));
        assert_eq!(UprobeProgram::SslWriteExEnter.offset(&sym), None);
        assert_eq!(UprobeProgram::SslReadExEnter.offset(&sym), None);
    }
}
