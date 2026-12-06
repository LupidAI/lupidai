//! P.2a.2 — real kernel-side uprobe loader + ringbuf consumer.
//!
//! `agentum-shield::uprobe_attach` defined the [`UprobeAttacher`] /
//! [`CgroupMembership`] / [`CoveredRegistrar`] traits + the
//! `UprobeManager`. This module supplies the Linux-production
//! implementations:
//!
//! - [`AyaAttacher`] — wraps `aya::Ebpf` + `aya::programs::UProbe`. The
//!   daemon constructs it with `from_bytes` against the compiled BPF
//!   ELF (`crates/agentum-ebpf-uprobe`).
//! - [`ProcCgroupMembership`] — reads `/proc/<pid>/cgroup` and matches
//!   against Shield's governed cgroup prefix (typically
//!   `/system.slice/agentum-shield.service` per B.7 systemd unit).
//! - [`UprobeConsumer`] — spawns a tokio task that drains the BPF
//!   ringbuf map, decodes [`TlsPlaintextEvent`]s, and pushes them into
//!   a bounded flume channel for P.2a.3's stream reassembler to consume.
//!
//! The tokio-runtime / aya bits only compile on Linux. Non-Linux
//! targets get stub types that return meaningful "not available on
//! this platform" errors so the shield library compiles uniformly.
//!
//! # Integration test handoff
//!
//! A kernel-attach test exercising the full path lives in
//! `tests/p2a2_uprobe_integration.rs`, marked `#[ignore]` because it
//! requires `sudo` + `CAP_BPF`. Invocation:
//!
//! ```bash
//! sudo -E cargo test -p agentum-shield \
//!     --test p2a2_uprobe_integration \
//!     -- --ignored --nocapture
//! ```

use std::path::Path;

use crate::uprobe::attach::{
    AttachError, AttachHandle, CgroupMembership, UprobeAttacher, UprobeProgram,
};

// ─── Linux-native aya attacher ────────────────────────────────────────────────

#[cfg(target_os = "linux")]
pub use linux::{AyaAttacher, ProcCgroupMembership, UprobeConsumer};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::sync::Mutex;

    use agentum_ebpf_uprobe_common::TlsPlaintextEvent;
    use aya::{
        maps::{MapData, RingBuf},
        programs::{trace_point::TracePointLink, uprobe::UProbeLink, TracePoint, UProbe},
        Ebpf,
    };
    use flume::Receiver;

    /// Production [`UprobeAttacher`] that drives aya.
    ///
    /// # Construction
    ///
    /// The BPF ELF is produced by:
    /// ```bash
    /// cargo +nightly build -Z build-std=core --release \
    ///     --package agentum-ebpf-uprobe
    /// ```
    /// The daemon embeds the result via `include_bytes_aligned!` at its
    /// startup path and hands the bytes to [`AyaAttacher::from_bytes`].
    ///
    /// # Concurrency
    ///
    /// `aya::Ebpf` holds program state that must be mutated to install
    /// attach links. We guard it with a `Mutex` — attach / detach is
    /// infrequent (per-pid lifecycle events, not per-packet), so the
    /// serialization point is cheap.
    pub struct AyaAttacher {
        ebpf: Mutex<Ebpf>,
        links: Mutex<std::collections::HashMap<u64, UProbeLink>>,
        next_id: std::sync::atomic::AtomicU64,
        /// V.2a — the `sched:sched_process_exec` link. Installed once
        /// via [`AyaAttacher::attach_tracepoint`] and held for the
        /// daemon's lifetime; dropping detaches from the kernel.
        /// `None` until attached. Using a separate field (not the
        /// `links` map) because tracepoint links don't share the
        /// id-scheme used for per-pid uprobe attach.
        tracepoint_link: Mutex<Option<TracePointLink>>,
    }

    impl AyaAttacher {
        /// Load an already-compiled BPF ELF from bytes. The bytes must
        /// come from a `-Z build-std=core --release` build of
        /// `agentum-ebpf-uprobe` — debug builds usually bust the BPF
        /// verifier's instruction-count limit.
        pub fn from_bytes(bpf_bytes: &[u8]) -> Result<Self, AttachError> {
            let ebpf = Ebpf::load(bpf_bytes).map_err(|e| AttachError::AttachFailed {
                program: UprobeProgram::SslWriteEnter,
                pid: 0,
                offset: 0,
                reason: format!("aya::Ebpf::load: {e}"),
            })?;
            Ok(Self {
                ebpf: Mutex::new(ebpf),
                links: Mutex::new(std::collections::HashMap::new()),
                next_id: std::sync::atomic::AtomicU64::new(1),
                tracepoint_link: Mutex::new(None),
            })
        }

        /// Take ownership of the `EVENTS` ringbuf map for the consumer
        /// to drain. May only be called once; subsequent calls return
        /// `None`. The daemon calls this right after construction,
        /// before any pid attachments.
        pub fn take_events_ringbuf(&self) -> Option<RingBuf<MapData>> {
            let mut ebpf = self.ebpf.lock().ok()?;
            let map = ebpf.take_map("EVENTS")?;
            RingBuf::try_from(map).ok()
        }

        /// V.2a — take ownership of the `PROCESS_EXEC_EVENTS` ringbuf.
        /// Separate from `EVENTS` because exec events ride their own
        /// ringbuf (see `agentum-ebpf-uprobe/src/main.rs`). Idempotent
        /// contract same as `take_events_ringbuf`: once taken, returns
        /// `None`.
        pub fn take_process_exec_ringbuf(&self) -> Option<RingBuf<MapData>> {
            let mut ebpf = self.ebpf.lock().ok()?;
            let map = ebpf.take_map("PROCESS_EXEC_EVENTS")?;
            RingBuf::try_from(map).ok()
        }

        /// V.2a — attach the `sched:sched_process_exec` tracepoint.
        /// Idempotent at the contract level: if already attached,
        /// returns `Ok(())` without touching kernel state. Tracepoints
        /// don't need per-pid attach (they fire for every exec on the
        /// host); call once from the daemon bootstrap.
        ///
        /// Failure modes:
        /// - `ProgramNotFound` — BPF ELF is missing the tracepoint
        ///   program (stale build without this sprint).
        /// - `LoadFailed` — verifier rejected the program, typically
        ///   because CAP_BPF is missing or lockdown is enforced.
        /// - `AttachFailed` — perf_event_open_trace_point(2) failed;
        ///   common cause is `kernel.perf_event_paranoid` > 2 without
        ///   root.
        pub fn attach_tracepoint(&self) -> Result<(), AttachError> {
            // Fast path: already attached.
            {
                let guard = self
                    .tracepoint_link
                    .lock()
                    .map_err(|_| AttachError::AttachFailed {
                        program: UprobeProgram::SslWriteEnter,
                        pid: 0,
                        offset: 0,
                        reason: "tracepoint_link mutex poisoned".into(),
                    })?;
                if guard.is_some() {
                    return Ok(());
                }
            }

            let mut ebpf = self.ebpf.lock().map_err(|_| AttachError::AttachFailed {
                program: UprobeProgram::SslWriteEnter,
                pid: 0,
                offset: 0,
                reason: "ebpf mutex poisoned".into(),
            })?;
            let tp: &mut TracePoint = ebpf
                .program_mut("sched_process_exec")
                .ok_or_else(|| AttachError::AttachFailed {
                    program: UprobeProgram::SslWriteEnter,
                    pid: 0,
                    offset: 0,
                    reason: "sched_process_exec program not in BPF ELF (stale build?)".into(),
                })?
                .try_into()
                .map_err(|e| AttachError::AttachFailed {
                    program: UprobeProgram::SslWriteEnter,
                    pid: 0,
                    offset: 0,
                    reason: format!("cast to TracePoint: {e}"),
                })?;
            if let Err(e) = tp.load() {
                let msg = e.to_string();
                if !msg.contains("already loaded") {
                    return Err(AttachError::AttachFailed {
                        program: UprobeProgram::SslWriteEnter,
                        pid: 0,
                        offset: 0,
                        reason: format!("tracepoint load: {e}"),
                    });
                }
            }
            let link_id = tp.attach("sched", "sched_process_exec").map_err(|e| {
                AttachError::AttachFailed {
                    program: UprobeProgram::SslWriteEnter,
                    pid: 0,
                    offset: 0,
                    reason: format!("tracepoint attach: {e}"),
                }
            })?;
            let link = tp
                .take_link(link_id)
                .map_err(|e| AttachError::AttachFailed {
                    program: UprobeProgram::SslWriteEnter,
                    pid: 0,
                    offset: 0,
                    reason: format!("tracepoint take_link: {e}"),
                })?;

            let mut guard = self
                .tracepoint_link
                .lock()
                .map_err(|_| AttachError::AttachFailed {
                    program: UprobeProgram::SslWriteEnter,
                    pid: 0,
                    offset: 0,
                    reason: "tracepoint_link mutex poisoned".into(),
                })?;
            *guard = Some(link);
            Ok(())
        }
    }

    impl UprobeAttacher for AyaAttacher {
        fn attach(
            &self,
            program: UprobeProgram,
            target_lib: &Path,
            offset: u64,
            pid: u32,
        ) -> Result<AttachHandle, AttachError> {
            let mut ebpf = self.ebpf.lock().map_err(|_| AttachError::AttachFailed {
                program,
                pid,
                offset,
                reason: "ebpf mutex poisoned".into(),
            })?;

            // aya's program handle is keyed by the function name (stripped
            // of SEC prefix). Our section names are e.g.
            // "uprobe/ssl_write_enter" — aya looks up by the fn name
            // alone, not the section.
            let program_name = match program {
                UprobeProgram::SslWriteEnter => "ssl_write_enter",
                UprobeProgram::SslWriteExit => "ssl_write_exit",
                UprobeProgram::SslReadEnter => "ssl_read_enter",
                UprobeProgram::SslReadExit => "ssl_read_exit",
                UprobeProgram::SslWriteExEnter => "ssl_write_ex_enter",
                UprobeProgram::SslWriteExExit => "ssl_write_ex_exit",
                UprobeProgram::SslReadExEnter => "ssl_read_ex_enter",
                UprobeProgram::SslReadExExit => "ssl_read_ex_exit",
                UprobeProgram::RustlsBufferPlaintext => "rustls_buffer_plaintext",
            };

            let uprobe: &mut UProbe = ebpf
                .program_mut(program_name)
                .ok_or_else(|| AttachError::AttachFailed {
                    program,
                    pid,
                    offset,
                    reason: format!("program {program_name} not in BPF ELF"),
                })?
                .try_into()
                .map_err(|e| AttachError::AttachFailed {
                    program,
                    pid,
                    offset,
                    reason: format!("cast to UProbe: {e}"),
                })?;

            // aya requires load() before attach(); idempotent after
            // first call per program.
            if let Err(e) = uprobe.load() {
                // Already-loaded is not an error.
                let msg = e.to_string();
                if !msg.contains("already loaded") {
                    return Err(AttachError::AttachFailed {
                        program,
                        pid,
                        offset,
                        reason: format!("program load: {e}"),
                    });
                }
            }

            let link_id_obj = uprobe
                .attach(None::<&str>, offset, target_lib, Some(pid as i32))
                .map_err(|e| AttachError::AttachFailed {
                    program,
                    pid,
                    offset,
                    reason: format!("aya attach: {e}"),
                })?;

            let link = uprobe
                .take_link(link_id_obj)
                .map_err(|e| AttachError::AttachFailed {
                    program,
                    pid,
                    offset,
                    reason: format!("take_link: {e}"),
                })?;

            let id = self
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.links
                .lock()
                .map_err(|_| AttachError::AttachFailed {
                    program,
                    pid,
                    offset,
                    reason: "links mutex poisoned".into(),
                })?
                .insert(id, link);

            Ok(AttachHandle {
                seq: id,
                link_id: id,
            })
        }

        fn detach(&self, handle: AttachHandle) -> Result<(), AttachError> {
            // Dropping the UProbeLink detaches the kernel program.
            let mut links = self.links.lock().map_err(|_| AttachError::DetachFailed {
                link_id: handle.link_id,
                reason: "links mutex poisoned".into(),
            })?;
            match links.remove(&handle.link_id) {
                Some(_link) => Ok(()), // drop detaches.
                None => Err(AttachError::DetachFailed {
                    link_id: handle.link_id,
                    reason: "link_id not in registry".into(),
                }),
            }
        }
    }

    /// Production [`CgroupMembership`] that reads `/proc/<pid>/cgroup`.
    ///
    /// Matches against a configured cgroup path prefix — typically
    /// `/system.slice/agentum-shield.service` when Shield runs under
    /// the systemd unit from B.7. Prefix match (not exact) so sub-
    /// cgroups Shield itself creates under its slice are still matched.
    pub struct ProcCgroupMembership {
        prefix: String,
    }

    impl ProcCgroupMembership {
        /// Build a probe that accepts pids whose cgroup hierarchy
        /// contains the given prefix. Common values:
        /// - `/system.slice/agentum-shield.service` (systemd unit)
        /// - `/agentum` (manual docker / bare-metal bring-up)
        pub fn new(prefix: impl Into<String>) -> Self {
            Self {
                prefix: prefix.into(),
            }
        }
    }

    impl CgroupMembership for ProcCgroupMembership {
        fn is_in_governed_cgroup(&self, pid: u32) -> bool {
            let path = format!("/proc/{pid}/cgroup");
            match std::fs::read_to_string(&path) {
                Ok(content) => content.lines().any(|line| {
                    line.split(':')
                        .nth(2)
                        .is_some_and(|p| p.contains(&self.prefix))
                }),
                Err(_) => false,
            }
        }
    }

    // ── Ringbuf consumer ────────────────────────────────────────────────

    /// Consumer that drains `EVENTS` and pushes [`TlsPlaintextEvent`]s
    /// into a flume channel. Capacity 1024 matches V.1's pattern and
    /// keeps backpressure bounded; on overflow the newest event is
    /// dropped + a future `AuditGap` emission lands here (P.2a.3).
    ///
    /// **Shutdown contract:** dropping the [`UprobeConsumer`] cancels
    /// the drain task via `shutdown: Arc<AtomicBool>`. The task polls
    /// the flag on every empty-ringbuf sleep tick and exits cleanly,
    /// releasing the ringbuf back to the kernel. Without this the
    /// tokio task would be detached from the `JoinHandle` drop and
    /// loop forever — a slow leak in daemon-restart scenarios.
    pub struct UprobeConsumer {
        pub rx: Receiver<TlsPlaintextEvent>,
        shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<tokio::task::JoinHandle<()>>,
    }

    impl UprobeConsumer {
        /// Spawn the drain task. Takes ownership of the ringbuf — the
        /// caller obtains it once via `AyaAttacher::take_events_ringbuf`.
        ///
        /// The task loops:
        /// 1. Poll the ringbuf in a tight loop with a small async yield.
        /// 2. Decode each record as a `TlsPlaintextEvent` (bytes copied
        ///    into a stack event via `ptr::read_unaligned`).
        /// 3. `try_send` into the bounded channel; drop on full.
        /// 4. Check the shutdown flag on every no-record sleep; exit
        ///    if set.
        pub fn spawn(mut ringbuf: RingBuf<MapData>) -> Self {
            let (tx, rx) = flume::bounded::<TlsPlaintextEvent>(1024);
            let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let task_shutdown = shutdown.clone();
            let handle = tokio::spawn(async move {
                loop {
                    if let Some(record) = ringbuf.next() {
                        let bytes: &[u8] = &record;
                        // Safety: the BPF program writes a
                        // `TlsPlaintextEvent` into the reservation
                        // before `submit()`. The length invariant is
                        // enforced by the BPF reservation API. We
                        // conservatively check before reading.
                        if bytes.len() >= std::mem::size_of::<TlsPlaintextEvent>() {
                            let event = unsafe {
                                std::ptr::read_unaligned(bytes.as_ptr() as *const TlsPlaintextEvent)
                            };
                            // Bounded send — drop on full. The P.2a.3
                            // reassembler will account for drops via
                            // AuditGap emission downstream.
                            let _ = tx.try_send(event);
                        }
                    } else {
                        // Shutdown check happens on the empty-ringbuf
                        // branch because that's where the loop spends
                        // >99% of its time in steady state.
                        if task_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        // No record — yield to avoid busy spin. aya's
                        // ringbuf has no async poll; the yield lets
                        // the tokio scheduler run other tasks.
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                }
            });
            Self {
                rx,
                shutdown,
                handle: Some(handle),
            }
        }

        /// Explicitly request shutdown and wait for the drain task to
        /// exit. Idempotent; safe to call multiple times. Also called
        /// automatically on `Drop` — prefer `stop().await` when you
        /// need deterministic teardown (e.g. in tests).
        pub async fn stop(&mut self) {
            self.shutdown
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.await;
            }
        }
    }

    impl Drop for UprobeConsumer {
        fn drop(&mut self) {
            // Signal the task to exit; it'll notice on the next 5 ms
            // tick. We can't .await here — best-effort. Callers who
            // need deterministic shutdown should call `stop().await`
            // before drop.
            self.shutdown
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

// ─── Non-Linux stubs ──────────────────────────────────────────────────────────

#[cfg(not(target_os = "linux"))]
pub struct AyaAttacher;

#[cfg(not(target_os = "linux"))]
impl AyaAttacher {
    pub fn from_bytes(_bpf_bytes: &[u8]) -> Result<Self, AttachError> {
        Err(AttachError::AttachFailed {
            program: UprobeProgram::SslWriteEnter,
            pid: 0,
            offset: 0,
            reason: "aya uprobes are only supported on Linux".into(),
        })
    }
}

#[cfg(not(target_os = "linux"))]
impl UprobeAttacher for AyaAttacher {
    fn attach(
        &self,
        program: UprobeProgram,
        _target_lib: &Path,
        offset: u64,
        pid: u32,
    ) -> Result<AttachHandle, AttachError> {
        Err(AttachError::AttachFailed {
            program,
            pid,
            offset,
            reason: "uprobes require Linux".into(),
        })
    }

    fn detach(&self, handle: AttachHandle) -> Result<(), AttachError> {
        Err(AttachError::DetachFailed {
            link_id: handle.link_id,
            reason: "uprobes require Linux".into(),
        })
    }
}

#[cfg(not(target_os = "linux"))]
pub struct ProcCgroupMembership {
    _prefix: String,
}

#[cfg(not(target_os = "linux"))]
impl ProcCgroupMembership {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            _prefix: prefix.into(),
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl CgroupMembership for ProcCgroupMembership {
    fn is_in_governed_cgroup(&self, _pid: u32) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn proc_cgroup_membership_finds_our_own_pid() {
        // /proc/self/cgroup exists on every Linux we care about. We
        // don't know what slice this test runs under, so we match
        // against "/" which every cgroup line contains.
        let probe = ProcCgroupMembership::new("/");
        assert!(probe.is_in_governed_cgroup(std::process::id()));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn proc_cgroup_membership_rejects_nonexistent_pid() {
        let probe = ProcCgroupMembership::new("/");
        // Pid 0 is reserved; /proc/0/cgroup never exists.
        assert!(!probe.is_in_governed_cgroup(0));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn proc_cgroup_membership_prefix_miss_returns_false() {
        let probe = ProcCgroupMembership::new("/definitely-not-a-real-slice-xyz123");
        assert!(!probe.is_in_governed_cgroup(std::process::id()));
    }
}
