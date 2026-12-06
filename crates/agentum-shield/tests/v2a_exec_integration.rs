//! V.2a kernel-attach integration tests — sched_process_exec tracepoint.
//!
//! **Requires sudo + CAP_BPF + CAP_PERFMON.** All tests in this file are
//! marked `#[ignore]` so `cargo test` skips them in CI + sandboxes.
//! Run them by hand against a real Linux kernel with:
//!
//! ```bash
//! # Build the BPF ELF first (nightly + build-std).
//! cargo +nightly build -Z build-std=core --release \
//!     --package agentum-ebpf-uprobe
//!
//! # Run the ignored integration tests with root privileges.
//! sudo -E env "PATH=$PATH" cargo test -p agentum-shield \
//!     --test v2a_exec_integration \
//!     --features test-support \
//!     -- --ignored --nocapture
//! ```
//!
//! What each test does on a real kernel:
//!
//! - `tracepoint_attach_loads_cleanly` — constructs `AyaAttacher::from_bytes`
//!   against the compiled BPF ELF + calls `attach_tracepoint()`. Exercises
//!   aya's verifier + tracepoint perf_event_open(2) path end-to-end.
//! - `captures_exec_of_echo_fixture` — attaches the tracepoint, spawns
//!   `/usr/bin/echo hello v2a`, reads a `ProcessExecEvent` off the exec
//!   consumer's channel within 3 seconds, asserts pid + exe_path match
//!   the fixture. argv enrichment happens in the audit path; this test
//!   only asserts the kernel-side capture.
//!
//! None of these run in unit-test mode. Both compile at every
//! `cargo test` so drift between the `ExecConsumer` API and the
//! sudo-invoked tests is caught immediately.

#![cfg(target_os = "linux")]

use std::path::PathBuf;

/// Path to the compiled BPF ELF. Mirrors the resolver in
/// `p2a2_uprobe_integration.rs` so both files pick up the same
/// artifact after either a repo-root build or a per-crate build.
fn compiled_bpf_elf_path() -> PathBuf {
    let shield_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    shield_manifest
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe")
}

#[test]
#[ignore = "requires sudo + CAP_BPF + compiled BPF ELF"]
fn tracepoint_attach_loads_cleanly() {
    use agentum_shield::uprobe_runtime::AyaAttacher;

    let path = compiled_bpf_elf_path();
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "failed to read compiled BPF ELF at {}: {e}\n\n\
             Did you run:\n  \
             cargo +nightly build -Z build-std=core --release --package agentum-ebpf-uprobe\n",
            path.display()
        )
    });
    let attacher =
        AyaAttacher::from_bytes(&bytes).expect("aya::Ebpf::load succeeded (requires CAP_BPF)");

    // First attach — must succeed.
    attacher
        .attach_tracepoint()
        .expect("attach_tracepoint succeeded (requires CAP_BPF + tracefs)");

    // Idempotency contract: second attach returns Ok without
    // touching kernel state.
    attacher
        .attach_tracepoint()
        .expect("second attach_tracepoint is idempotent");
}

#[test]
#[ignore = "requires sudo + CAP_BPF + the ringbuf-capture harness"]
fn captures_exec_of_echo_fixture() {
    use agentum_shield::exec_consumer::ExecConsumer;
    use agentum_shield::uprobe_runtime::AyaAttacher;

    let path = compiled_bpf_elf_path();
    let bytes = std::fs::read(&path).expect("compiled BPF ELF");
    let attacher = AyaAttacher::from_bytes(&bytes).expect("aya load");
    let ringbuf = attacher
        .take_process_exec_ringbuf()
        .expect("PROCESS_EXEC_EVENTS ringbuf map");

    // Attach the tracepoint BEFORE spawning the fixture — otherwise
    // the fixture's exec happens before the hook is live and we
    // miss the event.
    attacher
        .attach_tracepoint()
        .expect("tracepoint attach succeeded");

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    // `spawn_without_audit` keeps every raw event on the `rx`
    // channel so the test doesn't race the audit-enrich task for
    // the message.
    let consumer = rt.block_on(async { ExecConsumer::spawn_without_audit(ringbuf) });

    // Small delay so the tracepoint attach has settled before
    // `execve` fires.
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Spawn the fixture: /usr/bin/echo hello v2a. echo is almost
    // always at /usr/bin/echo on modern distros; if it's somewhere
    // else the test will still assert on the actual resolved path.
    let mut child = std::process::Command::new("/usr/bin/echo")
        .args(["hello", "v2a"])
        .spawn()
        .expect("spawn echo fixture");
    let fixture_pid = child.id();
    // Reap the fixture so it doesn't linger as a zombie (echo exits
    // immediately; the execve event was already captured by the tracepoint
    // at spawn). Avoids clippy::zombie_processes.
    let _ = child.wait();

    // Wait up to 3 seconds for an event matching the fixture pid.
    let event = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(timeout, consumer.rx.recv_async()).await {
                Ok(Ok(ev)) => {
                    if ev.pid == fixture_pid {
                        return Some(ev);
                    }
                    // Event from some other exec on the host; keep
                    // draining until we see our fixture's pid or
                    // the deadline fires.
                    continue;
                }
                _ => return None,
            }
        }
    });

    // Teardown regardless of assertion outcome.
    let _ = std::process::Command::new("sh")
        .args(["-c", &format!("wait {fixture_pid} 2>/dev/null; true")])
        .status();

    let ev = event.expect("received at least one ProcessExecEvent for echo fixture within 3s");
    assert_eq!(ev.pid, fixture_pid, "event pid matches fixture pid");
    assert_eq!(
        ev.exe_bytes(),
        b"/usr/bin/echo",
        "exe_path in event should be /usr/bin/echo; got {:?}",
        ev.exe_str()
    );
    // argv is populated in userspace from /proc/<pid>/cmdline
    // downstream of this raw event — we don't assert it here.
    // Timestamp must be nonzero (bpf_ktime_get_ns always returns
    // something > 0 once the system has been up).
    assert!(ev.timestamp_ns > 0);
}
