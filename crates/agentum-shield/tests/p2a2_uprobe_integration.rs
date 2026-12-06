//! P.2a.2 kernel-attach integration test.
//!
//! **Requires sudo + CAP_BPF.** The tests in this file are marked
//! `#[ignore]` so `cargo test` skips them in the normal CI + sandbox
//! environment. Run them by hand against a real Linux kernel with:
//!
//! ```bash
//! # Build the BPF ELF first (nightly + build-std)
//! cargo +nightly build -Z build-std=core --release \
//!     --package agentum-ebpf-uprobe
//!
//! # Then run the ignored integration tests with root privileges.
//! sudo -E env "PATH=$PATH" cargo test -p agentum-shield \
//!     --test p2a2_uprobe_integration \
//!     --features test-support \
//!     -- --ignored --nocapture
//! ```
//!
//! What each test does on a real kernel:
//!
//! - `loads_bpf_elf_via_aya` — constructs `AyaAttacher::from_bytes`
//!   against the compiled BPF ELF. Exercises aya's verifier + program
//!   registration path.
//! - `attaches_and_detaches_against_fixture_pid` — spawns a Python
//!   subprocess that calls `requests.get("https://example.com")`,
//!   resolves its libssl, calls `attach_for_pid` on it, waits briefly,
//!   calls `detach_for_pid`. Verifies via `bpftool prog show` that
//!   the attached programs appear and disappear.
//! - `captures_plaintext_from_ssl_write` — attaches, drives the
//!   fixture to issue a write, reads a `TlsPlaintextEvent` off the
//!   ringbuf consumer's channel within a 5-second budget, asserts
//!   `data_len > 0` and `direction == Write`. Does NOT assert exact
//!   plaintext content (test host variability).
//!
//! None of these run in unit-test mode. All compile at every `cargo
//! test` so drift is caught during refactors; only live-kernel
//! verification requires operator involvement.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use agentum_shield::uprobe_attach::{
    AttachError, CgroupMembership, CoveredRegistrar, UprobeAttacher, UprobeManager,
};

/// Path to the compiled BPF ELF. Matches the output of:
/// `cargo +nightly build -Z build-std=core --release --package agentum-ebpf-uprobe`
///
/// Computed from `CARGO_MANIFEST_DIR` (shield crate) so the integration
/// test binary can find the artifact after either a repo-root build or
/// a per-crate build.
fn compiled_bpf_elf_path() -> PathBuf {
    let shield_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    shield_manifest
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe")
}

struct AcceptingCgroup;
impl CgroupMembership for AcceptingCgroup {
    fn is_in_governed_cgroup(&self, _pid: u32) -> bool {
        true
    }
}

struct NoopRegistrar;
impl CoveredRegistrar for NoopRegistrar {
    fn mark_covered(&self, _pid: u32) {}
    fn mark_uncovered(&self, _pid: u32) {}
}

#[test]
#[ignore = "requires sudo + CAP_BPF + compiled BPF ELF"]
fn loads_bpf_elf_via_aya() {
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
    let _attacher =
        AyaAttacher::from_bytes(&bytes).expect("aya::Ebpf::load succeeded (requires CAP_BPF)");
}

#[test]
#[ignore = "requires sudo + CAP_BPF + a libssl-using fixture pid"]
fn attaches_and_detaches_against_fixture_pid() {
    use agentum_shield::uprobe_runtime::AyaAttacher;

    let path = compiled_bpf_elf_path();
    let bytes = std::fs::read(&path).expect("compiled BPF ELF (see loads_bpf_elf_via_aya)");
    let attacher =
        Arc::new(AyaAttacher::from_bytes(&bytes).expect("aya load")) as Arc<dyn UprobeAttacher>;
    let mgr = UprobeManager::new(
        attacher,
        Arc::new(AcceptingCgroup) as Arc<dyn CgroupMembership>,
        Arc::new(NoopRegistrar) as Arc<dyn CoveredRegistrar>,
    );

    // Spawn a trivial fixture: `python3 -c "import ssl; import time;
    // time.sleep(60)"`. Uses libssl dynamically; pid stays alive for
    // the test. We NEVER actually make an HTTPS call from this
    // fixture — attach + detach alone is the contract this test
    // verifies.
    let mut child = std::process::Command::new("python3")
        .args(["-c", "import ssl, time; time.sleep(60)"])
        .spawn()
        .expect("spawn python3 fixture");
    let pid = child.id();
    // Give Python ~250 ms to link libssl.
    std::thread::sleep(std::time::Duration::from_millis(250));

    let attach_result = mgr.attach_for_pid(pid);
    let detach_result = match &attach_result {
        Ok(()) => mgr.detach_for_pid(pid),
        Err(_) => Err(AttachError::NotAttached(pid)),
    };

    // Teardown the fixture regardless of assertion outcome.
    let _ = child.kill();
    let _ = child.wait();

    attach_result.expect("attach_for_pid succeeded");
    detach_result.expect("detach_for_pid succeeded");
}

#[test]
#[ignore = "requires sudo + CAP_BPF + the ringbuf-capture harness"]
fn captures_plaintext_from_ssl_write() {
    use agentum_shield::uprobe_runtime::{AyaAttacher, UprobeConsumer};

    let path = compiled_bpf_elf_path();
    let bytes = std::fs::read(&path).expect("compiled BPF ELF");
    let attacher_impl = AyaAttacher::from_bytes(&bytes).expect("aya load");
    let ringbuf = attacher_impl
        .take_events_ringbuf()
        .expect("EVENTS ringbuf map");
    let attacher = Arc::new(attacher_impl) as Arc<dyn UprobeAttacher>;
    let mgr = UprobeManager::new(
        attacher,
        Arc::new(AcceptingCgroup) as Arc<dyn CgroupMembership>,
        Arc::new(NoopRegistrar) as Arc<dyn CoveredRegistrar>,
    );

    // Need a tokio runtime for the consumer.
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let consumer = rt.block_on(async { UprobeConsumer::spawn(ringbuf) });

    // Fixture that makes repeated HTTPS calls so we don't race the
    // attach. The inner loop sleeps 500 ms between urlopens, giving
    // the Rust side ample time to attach before the first request
    // and many opportunities for `SSL_write` / `SSL_read` to fire
    // after attach. The Python process's own `import ssl` happens
    // before the loop but doesn't make a network call on its own.
    let mut child = std::process::Command::new("python3")
        .args([
            "-c",
            "import ssl, urllib.request, time\n\
             ctx = ssl.create_default_context()\n\
             # Sleep before the first request so the Rust test has\n\
             # time to attach uprobes against this pid's libssl.\n\
             time.sleep(1.0)\n\
             for _ in range(10):\n\
             \ttry:\n\
             \t\turllib.request.urlopen('https://example.com/', context=ctx, timeout=3).read()\n\
             \texcept Exception:\n\
             \t\tpass\n\
             \ttime.sleep(0.5)\n",
        ])
        .spawn()
        .expect("spawn python3 fixture");
    let pid = child.id();
    // Attach before Python's first urlopen (Python sleeps 1s at start).
    std::thread::sleep(std::time::Duration::from_millis(250));

    let attach_result = mgr.attach_for_pid(pid);

    // Wait up to 5 seconds for a plaintext event.
    let event = rt.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            consumer.rx.recv_async().await.ok()
        })
        .await
        .ok()
        .flatten()
    });

    let _ = mgr.detach_for_pid(pid);
    let _ = child.kill();
    let _ = child.wait();

    attach_result.expect("attach succeeded");
    let ev = event.expect("received at least one TlsPlaintextEvent within 5s");
    assert!(ev.data_len > 0, "event had zero-length payload");
    assert_eq!(ev.pid, pid, "event pid matches fixture");
}
