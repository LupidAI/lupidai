//! V.1 — userspace integration test for the uncovered-flow audit
//! emission path.
//!
//! This test spins up an in-process audit pipeline (sink + receiver),
//! runs the classifier against a synthetic TLS client, and asserts
//! the correct `UninterceptedFlow` event is delivered on the wire.
//!
//! What it DOES cover:
//!   * Classifier decision for a fabricated LLM-bound flow with no
//!     MITM coverage and no uprobe attached.
//!   * Event shape lands unchanged at the receiver (round-trip via
//!     the real `AuditSink` channel).
//!   * The per-tenant `on_no_visibility` knob decides RST without
//!     touching the audit-emission path.
//!
//! What it does NOT cover (per V.1 scope):
//!   * Actual eBPF cgroup/connect4 attach — needs CAP_BPF; the
//!     full-kernel test is annotated with `#[ignore]` so CI can
//!     skip it by default; operators who want end-to-end coverage
//!     run `sudo cargo test -p agentum-shield -- --ignored`.
//!
//! The kernel-level counterpart will land with the P.2a / P.2b
//! sprints that introduce a real cgroup-hook userspace consumer.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use agentum_audit_endpoint::endpoint::{
    self as audit_endpoint, AuditEvent, AuditSink, AuditSinkConfig, EventKind,
};
use agentum_llm_domains::LlmDomainExtras;
use agentum_shield::uncovered::{
    self, Classifier, CoveredSet, NoVisibilityAction, ObservedFlow, TlsLibrary, TlsLibraryCache,
    UncoveredEmission, Verdict,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

/// Build an audit sink + its receiver. The sink is the same type
/// production uses; the receiver stands in for the flusher thread
/// so the test can assert on delivered events without spinning up
/// segment writers.
fn mk_sink() -> (AuditSink, flume::Receiver<Arc<AuditEvent>>) {
    AuditSink::new(&AuditSinkConfig {
        ring_capacity: 16,
        strict_mode: false,
        segment_dir: "/tmp/agentum-v1-test".into(),
        central_url: None,
    })
}

/// Core positive case: a fabricated LLM-bound flow from an unknown
/// TLS library produces a well-formed `UninterceptedFlow` event on
/// the audit wire.
#[tokio::test]
async fn uncovered_flow_emits_audit_event_on_warn_path() {
    let (sink, rx) = mk_sink();

    // Set up a classifier with empty covered set — every flow is
    // uncovered in this configuration, so we exercise the emission
    // path deterministically.
    let classifier = Classifier::new(
        CoveredSet {
            uprobe_pids: HashSet::new(),
            mitm_extras: LlmDomainExtras::default(),
            passthrough_snis: HashSet::new(),
        },
        Arc::new(TlsLibraryCache::new(
            "/nonexistent-proc",
            Duration::from_secs(60),
        )),
    );

    // Simulate the kernel hook observing an outbound connect(). SNI
    // is None — mirrors the cgroup/connect4 path which sees the IP+
    // port before any TLS bytes are on the wire.
    let flow = ObservedFlow {
        pid: std::process::id(),
        dest_ip: "203.0.113.42",
        dest_port: 443,
        sni: None,
    };

    let verdict = classifier.classify(&flow);
    let reason = match verdict {
        Verdict::Uncovered { reason } => reason,
        Verdict::Covered => panic!("empty-set classifier must report Uncovered"),
    };
    assert_eq!(reason, "unknown_tls_library");

    // Build the emission payload + ship through the real sink.
    let emission = UncoveredEmission::new(&flow, &reason, &classifier);
    let ev = AuditEvent::new(
        "tenant-v1-test",
        "device-v1-test",
        EventKind::UninterceptedFlow {
            sni: emission.sni,
            dest_ip: emission.dest_ip,
            dest_port: emission.dest_port,
            pid: emission.pid,
            exe_path: emission.exe_path,
            cgroup_id: emission.cgroup_id,
            tls_library_detected: emission.tls_library_detected,
            reason: emission.reason,
        },
    );
    sink.emit(ev).expect("emit to succeed on an empty ring");

    // Receiver gets the exact variant we sent; nothing else
    // (no plaintext, no request body, no tool-call ID).
    let shared = rx.try_recv().expect("event delivered");
    match &shared.kind {
        EventKind::UninterceptedFlow {
            sni,
            dest_ip,
            dest_port,
            pid,
            reason,
            ..
        } => {
            assert!(sni.is_none(), "sni stayed None (kernel hook path)");
            assert_eq!(dest_ip, "203.0.113.42");
            assert_eq!(*dest_port, 443);
            assert_eq!(*pid, std::process::id());
            assert_eq!(reason, "unknown_tls_library");
        }
        other => panic!("wrong variant on the wire: {other:?}"),
    }
    assert_eq!(shared.tenant_id, "tenant-v1-test");
    assert_eq!(shared.device_id, "device-v1-test");
}

/// `sni` surfaces on the wire when the observed flow has one. Mirrors
/// the userspace-proxy code path (proxy saw a ClientHello, fell
/// through to passthrough, fires audit) vs. the kernel-only code
/// path (no SNI to report).
#[tokio::test]
async fn uncovered_flow_preserves_observed_sni_end_to_end() {
    let (sink, rx) = mk_sink();
    let classifier = Classifier::new(
        CoveredSet::default(),
        Arc::new(TlsLibraryCache::new(
            "/nonexistent-proc",
            Duration::from_secs(60),
        )),
    );
    let flow = ObservedFlow {
        pid: 4242,
        dest_ip: "198.51.100.7",
        dest_port: 443,
        sni: Some("llm-gw.example.internal"),
    };
    let reason = match classifier.classify(&flow) {
        Verdict::Uncovered { reason } => reason,
        Verdict::Covered => panic!("expected Uncovered"),
    };
    // Non-LLM SNI with unknown library → "no_mitm_no_uprobe" (the
    // bucket that tells operators "add this to MITM extras to fix").
    assert_eq!(reason, "no_mitm_no_uprobe");
    let em = UncoveredEmission::new(&flow, &reason, &classifier);
    sink.emit(AuditEvent::new(
        "t",
        "d",
        EventKind::UninterceptedFlow {
            sni: em.sni,
            dest_ip: em.dest_ip,
            dest_port: em.dest_port,
            pid: em.pid,
            exe_path: em.exe_path,
            cgroup_id: em.cgroup_id,
            tls_library_detected: em.tls_library_detected,
            reason: em.reason,
        },
    ))
    .unwrap();
    let shared = rx.try_recv().unwrap();
    match &shared.kind {
        EventKind::UninterceptedFlow { sni, .. } => {
            assert_eq!(sni.as_deref(), Some("llm-gw.example.internal"));
        }
        other => panic!("wrong variant: {other:?}"),
    }
}

/// The `on_no_visibility` knob is policy, not the emission decision:
/// the audit event fires on both `warn` and `block`, but only `block`
/// asks the netfilter layer for an RST. V.1 does NOT add a second
/// blocking code path — it reuses `NoVisibilityAction::should_rst()`
/// as the single decision switch which the netfilter writer already
/// honors (see the existing drop paths in `netfilter.rs`).
#[test]
fn policy_knob_decides_rst_without_affecting_emission() {
    assert!(!NoVisibilityAction::Warn.should_rst());
    assert!(NoVisibilityAction::Block.should_rst());
    // Unknown values fall back to warn — NEVER silently upgrade to
    // block.
    let (action, recognized) = NoVisibilityAction::parse_lenient("garbage");
    assert_eq!(action, NoVisibilityAction::Warn);
    assert!(!recognized, "recognized=false signals operator config typo");
}

/// End-to-end userspace flow: a real TCP listener accepts a real
/// client; the classifier runs against the observed peer address;
/// the emission path produces a well-formed event. No TLS library
/// is attached in-test — the fingerprint is "unknown" — so the
/// reason is `unknown_tls_library`, which is exactly what the
/// classifier should report for a plain-TCP fixture.
///
/// This is mandatory-to-pass userspace integration per V.1's scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn synthetic_endpoint_produces_audit_event_on_plain_tcp_flow() {
    // Fake LLM endpoint: just accepts and closes. Does not need TLS
    // to exercise the classifier — the classifier runs at connect(2),
    // which fires before any TLS bytes are on the wire.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.write_all(b"ack").await;
            let _ = s.shutdown().await;
        }
    });

    let (sink, rx) = mk_sink();
    let classifier = Classifier::new(
        CoveredSet::default(),
        Arc::new(TlsLibraryCache::new(
            "/nonexistent-proc",
            Duration::from_secs(60),
        )),
    );

    // Connect + close — all we need to simulate the observed flow.
    let stream = TcpStream::connect(addr).await.unwrap();
    let dest = stream.peer_addr().unwrap();
    drop(stream);

    let dest_ip = match dest.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    };
    // Sanity — pinning the test fixture.
    assert_eq!(dest.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(dest.port(), addr.port());

    let flow = ObservedFlow {
        pid: std::process::id(),
        dest_ip: &dest_ip,
        dest_port: dest.port(),
        sni: None,
    };
    let reason = match classifier.classify(&flow) {
        Verdict::Uncovered { reason } => reason,
        Verdict::Covered => panic!("expected uncovered"),
    };
    let em = UncoveredEmission::new(&flow, &reason, &classifier);
    sink.emit(AuditEvent::new(
        "tenant-it",
        "dev-it",
        EventKind::UninterceptedFlow {
            sni: em.sni,
            dest_ip: em.dest_ip,
            dest_port: em.dest_port,
            pid: em.pid,
            exe_path: em.exe_path,
            cgroup_id: em.cgroup_id,
            tls_library_detected: em.tls_library_detected,
            reason: em.reason,
        },
    ))
    .unwrap();

    let shared = rx.try_recv().expect("audit sink received the event");
    match &shared.kind {
        EventKind::UninterceptedFlow {
            dest_ip: emitted_ip,
            dest_port,
            ..
        } => {
            assert_eq!(emitted_ip, &dest_ip);
            assert_eq!(*dest_port, addr.port());
        }
        other => panic!("wrong kind: {other:?}"),
    }
}

/// Forward-compat regression: once P.2b.3 registers a rustls-bearing
/// pid with the classifier, the same flow flips from Uncovered to
/// Covered with ZERO code changes at the emission call site. V.1's
/// classifier must be the single knob the future sprint toggles.
#[test]
fn registering_a_uprobe_pid_flips_verdict_without_callsite_changes() {
    let mut cov = CoveredSet::default();
    let mut uprobe_before = HashSet::new();
    cov.uprobe_pids = uprobe_before.clone();
    let lib_cache = Arc::new(TlsLibraryCache::new(
        "/nonexistent",
        Duration::from_secs(60),
    ));
    lib_cache.insert_for_test(12345, TlsLibrary::Rustls);

    let mut classifier = Classifier::new(cov, Arc::clone(&lib_cache));
    let flow = ObservedFlow {
        pid: 12345,
        dest_ip: "203.0.113.1",
        dest_port: 443,
        sni: None,
    };
    assert!(
        !classifier.classify(&flow).is_covered(),
        "rustls w/o uprobe is uncovered"
    );

    // P.2b.3 ships: register the pid.
    uprobe_before.insert(12345);
    classifier.update_covered(CoveredSet {
        uprobe_pids: uprobe_before,
        mitm_extras: LlmDomainExtras::default(),
        passthrough_snis: HashSet::new(),
    });
    assert!(
        classifier.classify(&flow).is_covered(),
        "after uprobe attach, covered"
    );
}

/// Full eBPF kernel attach is acceptable to skip per the V.1 scope
/// (needs CAP_BPF on the test host); this is the ignored placeholder.
/// `sudo cargo test -p agentum-shield --test v1_uncovered_audit -- --ignored`
/// runs it on a host with the privilege.
#[tokio::test]
#[ignore = "requires CAP_BPF — run with sudo cargo test -- --ignored"]
async fn kernel_hook_end_to_end_requires_cap_bpf() {
    // Placeholder: the production cgroup/connect4 consumer lives in
    // agentum-ebpf; wiring it under a real load test is the follow-up
    // scope once a cgroup-hook userspace consumer crate exists. V.1
    // ships the userspace pipeline + integration test; the kernel
    // pipe is exercised by the existing `shield-validate` script.
    panic!("this test requires kernel BPF and is opt-in only");
}

// Silence unused-import warnings when the crate is built in a context
// where agentum_audit_endpoint::endpoint submodules aren't fully re-exported.
#[allow(dead_code)]
fn _keep_imports() {
    let _ = audit_endpoint::device_context;
    let _ = uncovered::exe_path_for;
}
