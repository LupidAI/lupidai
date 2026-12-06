//! V.2b kernel-attach integration test — exec-layer SIGKILL block.
//!
//! **Requires sudo + CAP_BPF + CAP_PERFMON + CAP_KILL.** The `#[ignore]`
//! annotation keeps `cargo test` from running it in CI + sandboxes.
//! Run it by hand against a real Linux kernel with:
//!
//! ```bash
//! # Build the BPF ELF first (nightly + build-std).
//! cargo +nightly build -Z build-std=core --release \
//!     --package agentum-ebpf-uprobe
//!
//! # Run the V.2b test with root privileges.
//! sudo -E env "PATH=$PATH" cargo test -p agentum-shield \
//!     --test v2b_exec_block \
//!     --features test-support \
//!     -- --ignored --nocapture
//! ```
//!
//! ## What this test proves
//!
//! Given a rule `{exe="*/sh", argv_pattern="sleep 0\\.5", mode=block}`
//! and `GatewayMode::Enforce`:
//!
//! 1. A subprocess that invokes `/bin/sh -c "sleep 0.5 && echo ..."`
//!    has its exec captured by the `sched:sched_process_exec` BPF
//!    tracepoint.
//! 2. The ExecConsumer's enforcement path matches the rule + calls
//!    `nix::sys::signal::kill(pid, SIGKILL)` within microseconds of
//!    the exec.
//! 3. The child exits before the 0.5s sleep completes — observable
//!    because `should_not_print` never reaches stdout + `wait()`
//!    returns `WIFSIGNALED(status)` with signal 9.
//!
//! The test uses the ExecConsumer directly (not the full uprobe_boot
//! bootstrap) so the fixture stays hermetic — no `/etc/agentum/`
//! side-effects, no policy-puller interaction, no audit-segment
//! flushing.
//!
//! ## What this test does NOT prove
//!
//! Audit-event shape (ProcessExecBlocked fields, errno values on
//! unusual failures) is covered by the `agentum-audit` lib tests +
//! the `process_rule` unit tests. This integration test is about the
//! kernel → userspace → syscall end-to-end path.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::time::Duration;

use agentum_llm_filter::RuleSeverity;

/// Path to the compiled BPF ELF. Mirrors the resolver in
/// `v2a_exec_integration.rs`.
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
#[ignore = "requires sudo + CAP_BPF + CAP_KILL + compiled BPF ELF"]
fn block_rule_sigkills_matching_child_before_completion() {
    use agentum_mitm_core::GatewayMode;
    use agentum_shield::exec_consumer::ExecConsumer;
    use agentum_shield::policy_puller::new_shared_process_rules;
    use agentum_shield::process_rule::ProcessRule;
    use agentum_shield::uprobe_runtime::AyaAttacher;
    use std::sync::Arc;

    // 1. Load the BPF ELF + take the exec-events ringbuf + attach
    //    the tracepoint. Same sequence as V.2a integration test.
    let path = compiled_bpf_elf_path();
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "failed to read compiled BPF ELF at {}: {e}\n\n\
             Did you run:\n  \
             cargo +nightly build -Z build-std=core --release --package agentum-ebpf-uprobe\n",
            path.display()
        )
    });
    let attacher = AyaAttacher::from_bytes(&bytes).expect("aya load");
    let ringbuf = attacher
        .take_process_exec_ringbuf()
        .expect("PROCESS_EXEC_EVENTS ringbuf map");
    attacher
        .attach_tracepoint()
        .expect("sched_process_exec tracepoint attach");

    // 2. Build the rule set: block any `*/sh` that sleeps 0.5.
    //    Pattern matches `/bin/sh` + `/usr/bin/sh` regardless of
    //    distro. The argv regex anchors to the `sleep 0.5` literal
    //    the fixture passes to `sh -c` so unrelated shells on the
    //    host don't trip the rule.
    let rules = new_shared_process_rules();
    rules.store(Arc::new(vec![ProcessRule::compile(
        "*/sh",
        Some(r"sleep 0\.5"),
        RuleSeverity::Block,
        Some("v2b_test".into()),
    )
    .expect("compile rule")]));

    // 3. Spawn the ExecConsumer with enforcement enabled. The
    //    tokio runtime is needed for the consumer's internal tasks;
    //    we reuse it to await the child.
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let consumer = rt.block_on(async {
        ExecConsumer::spawn_with_enforcement(ringbuf, rules, GatewayMode::Enforce)
    });

    // Let the tracepoint + consumer settle before the fixture
    // execs. Without this short grace period the first exec can
    // race the consumer's first poll and we'd miss the event.
    std::thread::sleep(Duration::from_millis(100));

    // 4. Spawn the fixture: a sh that sleeps 0.5 s and then tries
    //    to print "should_not_print". SIGKILL before the 0.5 s
    //    sleep completes means stdout never emits.
    //
    //    Use Command::new("/bin/sh") directly — we're asserting the
    //    kill path reaches THIS shell, so we pin the exe path and
    //    let the tracepoint resolve it.
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 0.5 && echo should_not_print"])
        .output()
        .expect("spawn /bin/sh fixture");

    // 5. Assert the fixture was killed:
    //    - It exited WITHOUT status 0 (success would mean the
    //      `echo` ran, which means SIGKILL didn't arrive first).
    //    - Its stdout does NOT contain "should_not_print".
    //    - Its status signal reports SIGKILL.

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("should_not_print"),
        "fixture reached the echo statement (stdout: {stdout:?}); \
         V.2b SIGKILL path did not fire in time"
    );

    // The sh process was killed by signal; ExitStatus::code() is
    // None in that case on Unix. A clean exit (status 0) would
    // indicate the block path failed.
    assert!(
        output.status.code().is_none() || output.status.code() == Some(137),
        "fixture exited with code {:?} instead of being signaled; \
         V.2b SIGKILL path did not fire",
        output.status.code()
    );

    // On Unix, ExitStatusExt exposes the signal number (9 = SIGKILL).
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(
        output.status.signal(),
        Some(9),
        "fixture was not SIGKILL'd (signal={:?}, code={:?}); \
         V.2b enforcement did not fire",
        output.status.signal(),
        output.status.code()
    );

    // Drop the consumer so the internal tasks wind down.
    drop(consumer);
}

/// Negative control — a subprocess whose exe matches the rule but
/// whose argv does NOT match is allowed to run to completion. Proves
/// the evaluator gates correctly on BOTH fields, not just exe.
#[test]
#[ignore = "requires sudo + CAP_BPF + compiled BPF ELF"]
fn non_matching_argv_does_not_block() {
    use agentum_mitm_core::GatewayMode;
    use agentum_shield::exec_consumer::ExecConsumer;
    use agentum_shield::policy_puller::new_shared_process_rules;
    use agentum_shield::process_rule::ProcessRule;
    use agentum_shield::uprobe_runtime::AyaAttacher;
    use std::sync::Arc;

    let path = compiled_bpf_elf_path();
    let bytes = std::fs::read(&path).expect("compiled BPF ELF");
    let attacher = AyaAttacher::from_bytes(&bytes).expect("aya load");
    let ringbuf = attacher
        .take_process_exec_ringbuf()
        .expect("PROCESS_EXEC_EVENTS ringbuf");
    attacher.attach_tracepoint().expect("tracepoint attach");

    // Rule requires argv to contain `sleep 0.5` — the fixture's
    // argv carries `sleep 0.1` instead, so the rule must NOT fire.
    let rules = new_shared_process_rules();
    rules.store(Arc::new(vec![ProcessRule::compile(
        "*/sh",
        Some(r"sleep 0\.5"),
        RuleSeverity::Block,
        Some("v2b_argv_gate".into()),
    )
    .unwrap()]));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let consumer = rt.block_on(async {
        ExecConsumer::spawn_with_enforcement(ringbuf, rules, GatewayMode::Enforce)
    });

    std::thread::sleep(Duration::from_millis(100));

    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 0.1 && echo ok"])
        .output()
        .expect("spawn /bin/sh fixture");

    assert!(
        output.status.success(),
        "expected clean exit (rule argv did not match); \
         got status={:?}, stdout={:?}, stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim() == "ok",
        "expected 'ok' on stdout; got {stdout:?}"
    );

    drop(consumer);
}

/// Observe-mode must NOT kill. Same rule as the enforce-mode test,
/// but with `GatewayMode::Observe` — the fixture runs to completion
/// and prints the tail string. The audit-event side (ProcessExecBlocked
/// with killed=false) is covered by the lib-level roundtrip tests.
#[test]
#[ignore = "requires sudo + CAP_BPF + compiled BPF ELF"]
fn observe_mode_emits_but_does_not_kill() {
    use agentum_mitm_core::GatewayMode;
    use agentum_shield::exec_consumer::ExecConsumer;
    use agentum_shield::policy_puller::new_shared_process_rules;
    use agentum_shield::process_rule::ProcessRule;
    use agentum_shield::uprobe_runtime::AyaAttacher;
    use std::sync::Arc;

    let path = compiled_bpf_elf_path();
    let bytes = std::fs::read(&path).expect("compiled BPF ELF");
    let attacher = AyaAttacher::from_bytes(&bytes).expect("aya load");
    let ringbuf = attacher
        .take_process_exec_ringbuf()
        .expect("PROCESS_EXEC_EVENTS ringbuf");
    attacher.attach_tracepoint().expect("tracepoint attach");

    let rules = new_shared_process_rules();
    rules.store(Arc::new(vec![ProcessRule::compile(
        "*/sh",
        Some(r"sleep 0\.2"),
        RuleSeverity::Block,
        Some("v2b_observe_mode".into()),
    )
    .unwrap()]));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let consumer = rt.block_on(async {
        ExecConsumer::spawn_with_enforcement(ringbuf, rules, GatewayMode::Observe)
    });

    std::thread::sleep(Duration::from_millis(100));

    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 0.2 && echo ran_anyway"])
        .output()
        .expect("spawn /bin/sh fixture");

    assert!(
        output.status.success(),
        "Observe mode must not SIGKILL; got status={:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim() == "ran_anyway",
        "expected 'ran_anyway' on stdout under Observe; got {stdout:?}"
    );

    drop(consumer);
}
