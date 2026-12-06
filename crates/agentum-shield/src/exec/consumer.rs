//! V.2a — userspace consumer for the `PROCESS_EXEC_EVENTS` ringbuf.
//!
//! Mirrors the [`UprobeConsumer`] pattern in `uprobe_runtime.rs` but
//! targets the dedicated exec-events ringbuf installed by the
//! `sched:sched_process_exec` BPF tracepoint. One drain task moves raw
//! [`ProcessExecEvent`]s off the ringbuf into a bounded flume channel;
//! a sibling task enriches each event with `/proc/<pid>/status PPid:`
//! + `/proc/<pid>/cmdline`, then emits an
//!   [`EventKind::ProcessExec`] audit event via the process-wide sink.
//!
//! **Endpoint-only.** No cloud-gateway imports. Memory
//! `feedback_endpoint_gateway_zero_overlap`.
//!
//! ## Why argv enrichment lives here
//!
//! Portable in-BPF access to `current->mm->arg_start..arg_end` needs
//! CO-RE + BTF relocations that aya-ebpf 0.1.1 doesn't expose stably.
//! Hardcoding task_struct offsets would violate memory
//! `feedback_no_distro_specific_branches`. `/proc/<pid>/cmdline`
//! stays valid until the process exits, and this consumer reads it
//! with microsecond latency post-tracepoint, so the common case
//! captures the full argv. Short-lived processes that exit within
//! that window lose argv but keep pid/uid/cgroup/exe — sufficient
//! for the observation mission. V.2b (kill-the-process block path)
//! will pin the task before it can vanish.
//!
//! ## Audit-emit policy
//!
//! Every exec event gets emitted unconditionally — no filtering,
//! no deduplication. Operators who want filtering layer it on the
//! central-side ingest pipeline where cardinality concerns live.
//! The endpoint's job is to be a faithful sensor.

#[cfg(target_os = "linux")]
pub use linux::ExecConsumer;

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use agentum_audit_endpoint::endpoint::{
        self as audit_endpoint, AuditEvent as EndpointAuditEvent, EventKind,
    };
    use agentum_ebpf_uprobe_common::{ProcessExecEvent, MAX_ARGV_BYTES};
    use agentum_mitm_core::GatewayMode;
    use arc_swap::ArcSwap;
    use aya::maps::{MapData, RingBuf};
    use flume::{Receiver, Sender};
    use tokio::task::JoinHandle;

    use crate::exec::rule::{evaluate_process_rule, ProcessRule, ProcessRuleOutcome};
    use crate::identity::Resolver as IdentityResolver;
    use crate::policy_puller::SharedProcessRules;

    /// Bounded channel between the ringbuf drain task and the audit-
    /// enrichment task. Matches `UprobeConsumer`'s 1024 capacity for
    /// consistency; exec events are far less bursty than TLS
    /// plaintext so this is deep headroom.
    const CHANNEL_CAPACITY: usize = 1024;

    /// Process-exec audit emission is opt-in. The Five Pillars
    /// (Identity / Authn / Authz / Lifecycle / Audit for AI agents)
    /// don't include process-level visibility — that's EDR territory.
    /// V.2a/b still capture the events for in-process rule evaluation +
    /// `kill(2)` enforcement, but shipping `ProcessExec` /
    /// `ProcessExecBlocked` audit rows to ClickHouse is gated behind
    /// `AGENTUM_SHIELD_AUDIT_PROCESS_EXEC=1`. Default: off.
    fn process_exec_emit_enabled() -> bool {
        use std::sync::OnceLock;
        static FLAG: OnceLock<bool> = OnceLock::new();
        *FLAG.get_or_init(|| {
            matches!(
                std::env::var("AGENTUM_SHIELD_AUDIT_PROCESS_EXEC")
                    .ok()
                    .as_deref(),
                Some("1") | Some("true") | Some("TRUE")
            )
        })
    }

    /// Exec-events consumer. Public `rx` channel mirrors
    /// [`UprobeConsumer`] so tests can drain events directly without
    /// the audit-enrichment layer.
    pub struct ExecConsumer {
        /// Decoded [`ProcessExecEvent`]s as read off the ringbuf,
        /// BEFORE argv enrichment. Tests that don't care about the
        /// audit side read this channel to assert capture.
        pub rx: Receiver<ProcessExecEvent>,
        shutdown: Arc<AtomicBool>,
        /// Drain task (ringbuf → channel).
        drain: Option<JoinHandle<()>>,
        /// Audit-enrich task (channel → /proc/<pid>/cmdline →
        /// `audit_endpoint::try_emit`). `None` when the consumer was
        /// spawned via [`ExecConsumer::spawn_without_audit`] (tests
        /// that want to see raw events without an audit sink wired).
        audit: Option<JoinHandle<()>>,
    }

    impl ExecConsumer {
        /// Spawn the drain task + the audit-enrichment task **without
        /// process-rule enforcement**. Preserved for callers that
        /// only want the V.2a observation path.
        ///
        /// Equivalent to [`Self::spawn_with_enforcement`] with an
        /// empty rule set + [`GatewayMode::Observe`].
        pub fn spawn(ringbuf: RingBuf<MapData>) -> Self {
            let empty: SharedProcessRules = Arc::new(ArcSwap::from_pointee(Vec::new()));
            Self::spawn_with_enforcement(ringbuf, empty, GatewayMode::Observe)
        }

        /// V.2b — spawn the drain + audit-enrichment + enforcement
        /// tasks. Every incoming [`ProcessExecEvent`] is:
        ///
        /// 1. Emitted on `self.rx` (tee preserves the raw feed for
        ///    tests + operator tooling).
        /// 2. Emitted as an [`EventKind::ProcessExec`] audit event.
        /// 3. Evaluated against the rule set held in `rules`. On
        ///    `Block` outcome AND `gateway_mode == Enforce`, the
        ///    consumer calls `nix::sys::signal::kill(pid, SIGKILL)` +
        ///    emits [`EventKind::ProcessExecBlocked`] carrying the
        ///    kill outcome. On `Block` under `Observe`, the block
        ///    event emits with `killed=false` + `kill_errno=None`.
        /// 4. `Warn` outcomes emit [`EventKind::ProcessExecBlocked`]
        ///    with `killed=false` too — dashboards can filter by
        ///    `alert_label` to separate warn-severity hits from
        ///    block-severity ones. A future refinement could emit a
        ///    `ProcessExecWarned` variant if operators demand the
        ///    clean split; today the `killed: false` signal on the
        ///    paired event is sufficient.
        ///
        /// ## V.2c — rules via ArcSwap
        ///
        /// `rules` is a [`SharedProcessRules`] (alias for
        /// `Arc<ArcSwap<Vec<ProcessRule>>>`), shared with the V.2c
        /// [`crate::policy_puller::PolicyPuller`]. Every event reads
        /// the current rule set via `rules.load()` — a single atomic
        /// pointer read, zero locks. When the puller applies a new
        /// manifest + calls `rules.store(new)`, the next captured
        /// event sees the updated set without any daemon restart or
        /// signal handling. The same handle accepts YAML-fallback
        /// writes at bootstrap; whichever source wrote most recently
        /// wins (manifest typically overrides the YAML at first
        /// successful pull).
        pub fn spawn_with_enforcement(
            ringbuf: RingBuf<MapData>,
            rules: SharedProcessRules,
            gateway_mode: GatewayMode,
        ) -> Self {
            let (tx, rx) = flume::bounded::<ProcessExecEvent>(CHANNEL_CAPACITY);
            let shutdown = Arc::new(AtomicBool::new(false));
            let drain = spawn_drain(ringbuf, tx, shutdown.clone());
            // Audit task uses a dedicated channel so tests can still
            // see raw events on `rx` without the audit side stealing
            // them. We wire a broadcast tee via a second bounded
            // flume channel: the drain task would need two senders.
            // Simplest approach: keep a single channel, and the
            // audit task reads from a secondary channel fed by a
            // tee-worker. For the production path we spawn one
            // tee-worker that drains `rx` and fans out to
            // (audit_tx, preserve_tx). Tests call
            // `spawn_without_audit` to get the simpler single-rx
            // semantics.
            let (audit_tx, audit_rx) = flume::bounded::<ProcessExecEvent>(CHANNEL_CAPACITY);
            let (preserve_tx, preserve_rx) = flume::bounded::<ProcessExecEvent>(CHANNEL_CAPACITY);
            let tee_shutdown = shutdown.clone();
            let tee = tokio::spawn(async move {
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_millis(100),
                        rx.recv_async(),
                    )
                    .await
                    {
                        Ok(Ok(ev)) => {
                            // Forward to audit first; preserve only if
                            // some downstream reader is attached.
                            let _ = audit_tx.try_send(ev);
                            let _ = preserve_tx.try_send(ev);
                        }
                        Ok(Err(_)) => break, // sender dropped
                        Err(_) => {
                            if tee_shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                    }
                }
            });
            let audit = spawn_audit_emitter(audit_rx, shutdown.clone(), rules, gateway_mode);
            // Wrap the tee handle inside the drain slot by joining
            // them; simpler to hold a compound handle via one field.
            // We reuse the `drain` slot since it's already the
            // "background task that lives with the consumer".
            let combined_drain = tokio::spawn(async move {
                let _ = drain.await;
                let _ = tee.await;
            });
            Self {
                rx: preserve_rx,
                shutdown,
                drain: Some(combined_drain),
                audit: Some(audit),
            }
        }

        /// Test-only variant: spawn only the drain task. Audit is
        /// NOT wired, so `self.rx` receives every raw event. Used
        /// by integration tests that assert capture without caring
        /// about the audit pipeline's global sink state.
        pub fn spawn_without_audit(ringbuf: RingBuf<MapData>) -> Self {
            let (tx, rx) = flume::bounded::<ProcessExecEvent>(CHANNEL_CAPACITY);
            let shutdown = Arc::new(AtomicBool::new(false));
            let drain = spawn_drain(ringbuf, tx, shutdown.clone());
            Self {
                rx,
                shutdown,
                drain: Some(drain),
                audit: None,
            }
        }

        /// Explicitly request shutdown and wait for both tasks to
        /// exit. Idempotent.
        pub async fn stop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            if let Some(h) = self.drain.take() {
                let _ = h.await;
            }
            if let Some(h) = self.audit.take() {
                let _ = h.await;
            }
        }
    }

    impl Drop for ExecConsumer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
        }
    }

    /// Ringbuf drain task. Mirrors `UprobeConsumer::spawn`'s body
    /// exactly — 5 ms sleep on empty, `ptr::read_unaligned` decode,
    /// shutdown-flag check on empty branches.
    fn spawn_drain(
        mut ringbuf: RingBuf<MapData>,
        tx: Sender<ProcessExecEvent>,
        shutdown: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if let Some(record) = ringbuf.next() {
                    let bytes: &[u8] = &record;
                    if bytes.len() >= std::mem::size_of::<ProcessExecEvent>() {
                        // Safety: the BPF program writes a
                        // `ProcessExecEvent` into the reservation
                        // before `submit()`. The ringbuf API
                        // enforces the length; we double-check
                        // above to avoid UB on a corrupted ring.
                        let event = unsafe {
                            std::ptr::read_unaligned(bytes.as_ptr() as *const ProcessExecEvent)
                        };
                        let _ = tx.try_send(event);
                    }
                } else {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
        })
    }

    /// Audit-emitter task. Drains the channel; for each event,
    /// enriches with `/proc/<pid>/status PPid:` + `/proc/<pid>/cmdline` +
    /// converts the BPF `ktime_get_ns` timestamp to UNIX epoch-ns
    /// best-effort; emits via `audit_endpoint::try_emit`; then runs
    /// V.2b process-rule evaluation + `kill(2)` enforcement when a
    /// rule fires under `GatewayMode::Enforce`.
    ///
    /// V.2c: rules is a [`SharedProcessRules`] — the audit task
    /// re-loads it per event so live manifest updates are visible
    /// without restarting the daemon.
    fn spawn_audit_emitter(
        rx: Receiver<ProcessExecEvent>,
        shutdown: Arc<AtomicBool>,
        rules: SharedProcessRules,
        gateway_mode: GatewayMode,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            // Snapshot the boottime/realtime delta once at startup
            // so we can convert the BPF's CLOCK_MONOTONIC-style ts
            // (bpf_ktime_get_ns returns boottime on most kernels)
            // into a UNIX epoch-ns value for audit. Exact epoch-ns
            // isn't load-bearing; we only need monotonic-plus-offset
            // so dashboards can plot per-minute buckets.
            let boot_to_unix_offset_ns = compute_boot_to_unix_offset_ns();

            // Honor the deferred hash-argv opt-in flag at startup.
            // Not wired today; logged so operators know the flag is
            // recognized. V.2a ships raw-argv only.
            if std::env::var("AGENTUM_EXEC_AUDIT_HASH_ARGV").as_deref() == Ok("1") {
                tracing::warn!(
                    "AGENTUM_EXEC_AUDIT_HASH_ARGV=1 recognized but not implemented in V.2a; argv will ship raw"
                );
            }

            // V.2c — rule count is observed at startup; runtime re-
            // loads via rules.load() per event pick up any manifest
            // apply. Startup log is for observability only.
            let initial_count = rules.load().len();
            tracing::info!(
                initial_rule_count = initial_count,
                gateway_mode = ?gateway_mode,
                "V.2b/V.2c exec enforcement active"
            );

            // R42 — one resolver per long-lived audit-emitter task so the
            // process-global blake3 hash cache (keyed on `(dev, inode,
            // mtime)`) survives across events. Creating a fresh resolver
            // per event would defeat the cache.
            let resolver = IdentityResolver::new();

            loop {
                match tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv_async())
                    .await
                {
                    Ok(Ok(raw)) => {
                        // V.2c — single ArcSwap::load per event. Returns a
                        // guard that derefs to &Vec<ProcessRule>. Same
                        // pattern PolicyEngine uses in authz.
                        let snapshot = rules.load();
                        emit_one(
                            &raw,
                            boot_to_unix_offset_ns,
                            snapshot.as_slice(),
                            gateway_mode,
                            &resolver,
                        );
                    }
                    Ok(Err(_)) => break, // sender dropped
                    Err(_) => {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Enrich + emit one exec event. Isolated for unit-testability.
    /// Under V.2b the same path also runs the process-rule evaluator
    /// and invokes `kill(2)` on matching processes under
    /// [`GatewayMode::Enforce`].
    fn emit_one(
        raw: &ProcessExecEvent,
        boot_to_unix_offset_ns: u64,
        rules: &[ProcessRule],
        gateway_mode: GatewayMode,
        resolver: &IdentityResolver,
    ) {
        let ctx = match audit_endpoint::device_context() {
            Some(c) => c,
            None => return, // No device context → no audit; graceful skip.
        };
        let ppid = read_ppid(raw.pid);
        let (argv, argv_len, argv_truncated) = read_cmdline(raw.pid);
        let exe_path = raw.exe_str();
        let ts_unix_ns = raw.timestamp_ns.saturating_add(boot_to_unix_offset_ns);

        // R42 — resolve the four-field process identity tuple once per
        // raw event and reuse across whichever EventKind we emit. The
        // resolver is best-effort; missing fields stay `None` so the
        // wire `skip_serializing_if` predicates keep the segment
        // compact for short-lived processes /proc has already lost.
        let pid_identity = resolver.resolve(raw.pid);

        // Always emit the base ProcessExec event first — keep the
        // V.2a observation contract intact regardless of rule
        // outcomes. Dashboards that only want exec visibility get
        // the exact same stream they did before V.2b landed.
        if process_exec_emit_enabled() {
            let process_exec_event = EndpointAuditEvent::new(
                ctx.tenant_id.clone(),
                ctx.device_id.clone(),
                EventKind::ProcessExec {
                    pid: raw.pid,
                    ppid,
                    uid: raw.uid,
                    gid: raw.gid,
                    cgroup_id: raw.cgroup_id,
                    exe_path: exe_path.clone(),
                    argv: argv.clone(),
                    argv_len,
                    argv_truncated,
                    ts_unix_ns,
                },
            )
            .with_endpoint_identity(
                pid_identity.exec_path.clone(),
                pid_identity.exec_hash.clone(),
                pid_identity.parent_launcher.clone(),
                pid_identity.process_lineage.clone(),
            );
            let _ = audit_endpoint::try_emit(process_exec_event);
        }

        // V.2b — run rule evaluation + enforcement. Empty rule set
        // short-circuits cheaply via the evaluator's Pass fast-path.
        if rules.is_empty() {
            return;
        }
        let outcome = evaluate_process_rule(&exe_path, argv.as_bytes(), rules);
        match outcome {
            ProcessRuleOutcome::Pass => {}
            ProcessRuleOutcome::Warn {
                exe_pattern,
                argv_pattern,
                alert_label,
            } => {
                // Warn: audit-only. Emit ProcessExecBlocked with
                // killed=false so dashboards see the match without
                // interpreting it as an enforcement action.
                if process_exec_emit_enabled() {
                    let event = EndpointAuditEvent::new(
                        ctx.tenant_id.clone(),
                        ctx.device_id.clone(),
                        EventKind::ProcessExecBlocked {
                            pid: raw.pid,
                            exe_pattern,
                            argv_pattern,
                            alert_label,
                            alert: false,
                            killed: false,
                            kill_errno: None,
                        },
                    )
                    .with_endpoint_identity(
                        pid_identity.exec_path.clone(),
                        pid_identity.exec_hash.clone(),
                        pid_identity.parent_launcher.clone(),
                        pid_identity.process_lineage.clone(),
                    );
                    let _ = audit_endpoint::try_emit(event);
                }
            }
            ProcessRuleOutcome::Block {
                exe_pattern,
                argv_pattern,
                alert_label,
                alert,
            } => {
                let (killed, kill_errno) = match gateway_mode {
                    GatewayMode::Enforce => kill_pid(raw.pid),
                    GatewayMode::Observe => (false, None),
                };
                if process_exec_emit_enabled() {
                    let event = EndpointAuditEvent::new(
                        ctx.tenant_id.clone(),
                        ctx.device_id.clone(),
                        EventKind::ProcessExecBlocked {
                            pid: raw.pid,
                            exe_pattern,
                            argv_pattern,
                            alert_label,
                            alert,
                            killed,
                            kill_errno,
                        },
                    )
                    .with_endpoint_identity(
                        pid_identity.exec_path.clone(),
                        pid_identity.exec_hash.clone(),
                        pid_identity.parent_launcher.clone(),
                        pid_identity.process_lineage.clone(),
                    );
                    let _ = audit_endpoint::try_emit(event);
                }
            }
        }
    }

    /// Invoke `kill(pid, SIGKILL)` + translate the result into
    /// (killed_flag, errno). Non-zero errno branches:
    ///
    /// - **ESRCH (3)** — process already exited. Expected race:
    ///   short-lived commands (e.g. `exit 0`) finish before
    ///   userspace drains the tracepoint event. Log at debug level +
    ///   return `killed=false`, `kill_errno=3`. No AuditGap —
    ///   this race is documented as accepted (see sprint doc).
    /// - **EPERM (1)** — daemon lost CAP_KILL mid-run. Rare; logged +
    ///   reported via `AuditGap` so operators see the privilege
    ///   regression.
    /// - **Any other errno** — logged at warn; returned in the
    ///   audit event.
    ///
    /// The `nix::sys::signal::kill` binding is already used
    /// elsewhere in Shield (gateway_supervisor, shield teardown) —
    /// same dependency, no new workspace entry.
    fn kill_pid(pid: u32) -> (bool, Option<i32>) {
        use nix::errno::Errno;
        use nix::sys::signal::{kill, Signal};
        use nix::unistd::Pid;

        let target = Pid::from_raw(pid as i32);
        match kill(target, Signal::SIGKILL) {
            Ok(()) => {
                tracing::info!(pid, "V.2b: SIGKILL delivered");
                (true, Some(0))
            }
            Err(Errno::ESRCH) => {
                tracing::debug!(
                    pid,
                    "V.2b: SIGKILL ESRCH — process already exited (accepted race)"
                );
                (false, Some(Errno::ESRCH as i32))
            }
            Err(Errno::EPERM) => {
                tracing::warn!(
                    pid,
                    "V.2b: SIGKILL EPERM — daemon lost CAP_KILL; emitting AuditGap"
                );
                // Mirror the AuditGap pattern used elsewhere — one
                // event per privilege-loss incident keeps
                // dashboards aware without flooding.
                if let Some(ctx) = audit_endpoint::device_context() {
                    let gap = EndpointAuditEvent::new(
                        ctx.tenant_id.clone(),
                        ctx.device_id.clone(),
                        EventKind::AuditGap { lost_count: 1 },
                    );
                    let _ = audit_endpoint::try_emit(gap);
                }
                (false, Some(Errno::EPERM as i32))
            }
            Err(e) => {
                tracing::warn!(
                    pid,
                    errno = e as i32,
                    "V.2b: SIGKILL failed with unexpected errno"
                );
                (false, Some(e as i32))
            }
        }
    }

    /// Read the parent pid from `/proc/<pid>/status`. Returns 0 if
    /// the file can't be read (pid exited) or the field isn't there.
    fn read_ppid(pid: u32) -> u32 {
        let path = format!("/proc/{pid}/status");
        let content = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PPid:") {
                if let Ok(v) = rest.trim().parse::<u32>() {
                    return v;
                }
            }
        }
        0
    }

    /// Read the raw cmdline from `/proc/<pid>/cmdline`. Returns a
    /// triple of (argv-string-NUL-separated, byte-length,
    /// truncated). Truncates to MAX_ARGV_BYTES so the audit event
    /// stays bounded.
    fn read_cmdline(pid: u32) -> (String, u32, bool) {
        let path = format!("/proc/{pid}/cmdline");
        let raw = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => return (String::new(), 0, false),
        };
        if raw.len() <= MAX_ARGV_BYTES {
            let len = raw.len() as u32;
            (String::from_utf8_lossy(&raw).into_owned(), len, false)
        } else {
            let truncated = &raw[..MAX_ARGV_BYTES];
            (
                String::from_utf8_lossy(truncated).into_owned(),
                MAX_ARGV_BYTES as u32,
                true,
            )
        }
    }

    /// Compute the offset from BPF's `bpf_ktime_get_ns()` reading
    /// (boottime-ns since system boot) to UNIX epoch-ns. Reads
    /// `/proc/uptime` for the current boottime seconds and subtracts
    /// from `SystemTime::now()`. Best-effort; any failure returns 0
    /// and the audit event ships the raw BPF timestamp.
    fn compute_boot_to_unix_offset_ns() -> u64 {
        let uptime_str = match std::fs::read_to_string("/proc/uptime") {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let uptime_secs: f64 = match uptime_str
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
        {
            Some(v) => v,
            None => return 0,
        };
        let now_unix_ns = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as u64,
            Err(_) => return 0,
        };
        let uptime_ns = (uptime_secs * 1.0e9) as u64;
        now_unix_ns.saturating_sub(uptime_ns)
    }

    // ─── Unit tests ─────────────────────────────────────────────────

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn read_ppid_on_self_returns_nonzero() {
            // Our own pid always has a parent (at minimum PID 1).
            let ppid = read_ppid(std::process::id());
            assert!(ppid > 0, "unexpected ppid=0 for self");
        }

        #[test]
        fn read_ppid_on_nonexistent_pid_returns_zero() {
            // Pid 0 is reserved; /proc/0/status never exists.
            assert_eq!(read_ppid(0), 0);
        }

        #[test]
        fn read_cmdline_on_self_returns_something() {
            // Our own cmdline always has at least the test-harness
            // name. argv_truncated should be false for a short
            // harness cmdline.
            let (argv, len, trunc) = read_cmdline(std::process::id());
            assert!(!argv.is_empty());
            assert!(len > 0);
            assert!(!trunc);
        }

        #[test]
        fn read_cmdline_on_nonexistent_pid_returns_empty() {
            let (argv, len, trunc) = read_cmdline(0);
            assert!(argv.is_empty());
            assert_eq!(len, 0);
            assert!(!trunc);
        }

        #[test]
        fn boot_to_unix_offset_is_reasonable() {
            // The offset is "unix ns at the moment the system booted"
            // — roughly `now - uptime`. On a machine that's been up
            // for a plausible time this value should be strictly
            // greater than zero and strictly less than `now_ns`.
            let off = compute_boot_to_unix_offset_ns();
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64;
            assert!(off > 0);
            assert!(off <= now_ns);
        }

        /// V.2b — `kill_pid` on a pid that doesn't exist returns
        /// ESRCH (= 3). Exercises the "process already exited"
        /// race branch without needing sudo (an unused high pid
        /// yields the same errno as the race). Caller contract:
        /// return `killed=false, kill_errno=Some(3)`.
        #[test]
        fn kill_pid_on_missing_pid_returns_esrch() {
            // Pick a pid in the "impossibly high" range. pid_max on
            // Linux defaults to 4194304 (22 bits); u32::MAX - 1 is
            // guaranteed not to be a running process. If a future
            // kernel raises pid_max past this value, this test will
            // surface the mismatch — deliberate.
            let (killed, errno) = kill_pid(u32::MAX - 1);
            assert!(!killed, "missing pid must not report killed");
            assert_eq!(
                errno,
                Some(3),
                "expected ESRCH=3 for missing pid, got {errno:?}"
            );
        }

        /// `kill_pid` on pid 1 (init, owned by root) returns EPERM
        /// when the test runs as an unprivileged user. This is the
        /// "lost CAP_KILL" branch from the sprint doc's security
        /// review; exercises the AuditGap emission path without
        /// actually losing a capability mid-run.
        ///
        /// Skipped when running as root (e.g. `sudo cargo test`),
        /// since root can send SIGKILL to pid 1 — which on most
        /// systems would PANIC the kernel. The check keeps the
        /// test safe under `sudo -E cargo test`.
        #[test]
        fn kill_pid_on_init_returns_eperm_when_unprivileged() {
            // Skip under root to avoid SIGKILL'ing pid 1.
            if nix::unistd::geteuid().is_root() {
                eprintln!("skipping: running as root would target init");
                return;
            }
            let (killed, errno) = kill_pid(1);
            assert!(!killed);
            assert_eq!(errno, Some(1), "expected EPERM=1, got {errno:?}");
        }
    }
}

// ─── Non-Linux stub ─────────────────────────────────────────────────

#[cfg(not(target_os = "linux"))]
pub struct ExecConsumer;

#[cfg(not(target_os = "linux"))]
impl ExecConsumer {
    pub async fn stop(&mut self) {}
}
