//! End-to-end integration test for the endpoint MITM path.
//!
//! This file is the load-bearing verification that sprint P.1c's step-3
//! extraction (`agentum-mitm-core::body_filter`) and step-5 wiring
//! (`EndpointMitmContext` → `handle_mitm_connection`) compose correctly.
//! It contains two tests that together cover the whole critical surface:
//!
//! 1. [`endpoint_mitm_full_stack_decrypts_and_rewrites`] — full-stack
//!    path: a real TLS client flows through a real
//!    `handle_mitm_connection` against a real TLS upstream. Proves that
//!    the proxy decrypts the body, runs the Gate pipeline, rewrites the
//!    response with the admin-block notice, and emits `ToolCallObserved`
//!    + `DecisionEmitted{Deny}` through the audit pipeline.
//!
//!    Today the endpoint hardcodes `declared_tools: &[]` in
//!    `src/mitm.rs`, so Gate 1 denies every tool call before Gate 2
//!    gets a chance to fire. The argument-rule assertion is covered by
//!    test #2 instead.
//!
//! 2. [`argument_rule_denies_as_cedar_via_mitm_core`] — focussed slice:
//!    drives `agentum_mitm_core::body_filter::filter_non_streaming_body`
//!    directly against a local mock `MitmContext` with
//!    `declared_tools = ["bash"]` so Gate 1 allows, and a real local PDP
//!    as Gate 2 whose Cedar rule on `context.arguments_text` (the R23 form
//!    of the retired Gate-3 `\bpwd\b` rule) is the decisive gate. Proves
//!    the call is denied and the response rewritten, the decision is
//!    audited as a deny.
//!
//! The two tests together verify: (a) real TLS termination works with a
//! `LocalCa`-signed leaf, (b) the body parser runs inside
//! `handle_mitm_connection`, (c) audit events route through the global
//! pipeline, and (d) an argument rule is a Cedar deny like any other.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentum_audit_endpoint::endpoint::{
    self as audit_endpoint, AuditEvent, AuditSink, AuditSinkConfig, Decision, DeviceContext,
    EventKind,
};
use agentum_llm_domains::LlmDomainExtras;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved};
use agentum_shield_proxy::{handle_mitm_connection, EndpointMitmContext};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// SNI the fake upstream certifies and the test client connects to.
/// Matters for two reasons: (a) the proxy uses it for `detect_provider`
/// host-based routing, and (b) the server leaf cert's SAN must include
/// it so the client-side TLS validation succeeds.
const SNI: &str = "api.openai.com";

/// Path the proxy uses to route to OpenAI.
const REQ_PATH: &str = "/v1/chat/completions";

/// Canned assistant response carrying a single `bash` tool call with
/// arguments that would hit a `\bpwd\b` Gate-3 rule. Must serialise
/// `arguments` as a STRING (OpenAI Chat Completions shape), not an
/// object — `agentum_llm_filter::response::parse_response` reads it via
/// `.as_str()`.
const CANNED_RESPONSE_BODY: &str = r#"{
    "id": "chatcmpl-x",
    "object": "chat.completion",
    "model": "gpt-4o",
    "choices": [{
        "index": 0,
        "message": {
            "role": "assistant",
            "content": null,
            "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "bash", "arguments": "{\"command\":\"pwd\"}"}}
            ]
        },
        "finish_reason": "tool_calls"
    }]
}"#;

/// The exact byte sequence the proxy hashes for `ToolCallObserved`.
/// Must match the string value of `function.arguments` in the canned
/// response (not the surrounding JSON).
const ARGS_JSON: &[u8] = br#"{"command":"pwd"}"#;

// ─────────────────────────────────────────────────────────────────────────
// Test 1 — full-stack decrypt + rewrite + audit emission
// ─────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_mitm_full_stack_decrypts_and_rewrites() {
    // Hard wall-clock cap so a regression can't hang CI.
    tokio::time::timeout(Duration::from_secs(10), run_full_stack())
        .await
        .expect("mitm full-stack e2e test exceeded 10s deadline");
}

async fn run_full_stack() {
    // ── rustls provider (idempotent across test + prod code) ──────────
    let _ = rustls::crypto::ring::default_provider().install_default();

    // ── Audit pipeline: install a real sink, hold the rx for draining ─
    let (sink, audit_rx) = AuditSink::new(&AuditSinkConfig::default());
    // OnceLock: safe to call once per test binary. `AuditSink` is not
    // `Debug`, so we drop the returned `Err(AuditSink)` manually
    // instead of calling `.expect()`.
    if audit_endpoint::install_global(sink).is_err() {
        panic!("audit sink already installed — test must own the process-wide sink");
    }
    let _ = audit_endpoint::install_device_context(DeviceContext {
        tenant_id: "tenant-test".into(),
        device_id: "device-test".into(),
    });

    // ── Trust roots ────────────────────────────────────────────────────
    // `upstream_ca` signs the fake upstream's server cert.
    let upstream_ca = LocalCa::generate().expect("generate upstream CA");
    let upstream_host_cert = upstream_ca
        .issue_for_host(SNI)
        .expect("issue upstream leaf cert");

    // `proxy_ca` — used inside the proxy to sign the per-host leaf cert
    // it presents to the test client. Persisted to a tempdir because
    // `EndpointMitmContext` takes an `Arc<LocalCa>` loaded via
    // `load_or_generate` in prod.
    let proxy_ca_dir = tempfile::tempdir().expect("tempdir for proxy CA");
    let proxy_ca =
        Arc::new(LocalCa::load_or_generate(proxy_ca_dir.path()).expect("load or gen proxy CA"));
    let proxy_ca_pem = proxy_ca.ca_cert_pem().to_string();

    // ── Fake upstream: serves HTTPS on 127.0.0.1:0, replies to any POST ─
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_acceptor =
        build_server_acceptor(&upstream_host_cert.cert_pem, &upstream_host_cert.key_pem);

    tokio::spawn(async move {
        let (tcp, _peer) = upstream_listener.accept().await.unwrap();
        let mut tls = upstream_acceptor.accept(tcp).await.unwrap();

        // Drain request bytes up to end-of-headers — the canned
        // request has no body so we don't need to follow
        // Content-Length past the headers.
        let mut req = [0u8; 4096];
        let mut filled = 0;
        while filled < req.len() {
            let n = tls.read(&mut req[filled..]).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            filled += n;
            if req[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }

        // Write a well-formed HTTP/1.1 response. Content-Length is
        // required because `handle_mitm_connection::read_http_message`
        // uses it to know when the response body has finished.
        let body = CANNED_RESPONSE_BODY.as_bytes();
        let headers = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            body.len()
        );
        tls.write_all(headers.as_bytes()).await.unwrap();
        tls.write_all(body).await.unwrap();
        let _ = tls.shutdown().await;
    });

    // ── Upstream connector the proxy uses to talk to the fake upstream ─
    let upstream_connector = build_test_connector(upstream_ca.ca_cert_pem());

    // ── Endpoint MITM context ─────────────────────────────────────────
    // The endpoint hard-codes `declared_tools: &[]` in `src/mitm.rs` so
    // Gate 1 denies every tool call before Gate 2 can ever run. The test
    // still proves the extraction is sound — the response is rewritten
    // (Gate-1 deny → rewrite), `ToolCallObserved` fires regardless of the
    // gate outcome, and the audit pipeline receives a `DecisionEmitted`
    // event with `decision = Deny`. An argument rule (Cedar) is covered by
    // the second test in this file, which drives the body filter directly.
    let mitm_ctx = Arc::new(EndpointMitmContext {
        local_ca: Arc::clone(&proxy_ca),
        llm_domain_extras: LlmDomainExtras::default(),
        pdp_engine: None,
        agent_id: None,
        // R42c — integration test runs against synthesized upstreams; no
        // real originating process to resolve. Body filter tolerates
        // `None` by emitting events with empty identity.
        local_pid: None,
        gateway_mode: agentum_mitm_core::GatewayMode::Enforce,
        posture: agentum_shield_proxy::posture::EndpointPosture::enforce(),
    });

    // ── Proxy entry listener. Single-connection service for the test ──
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy entry");
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let upstream_addr_str = upstream_addr.to_string();
    let mitm_ctx_task = Arc::clone(&mitm_ctx);
    let proxy_task = tokio::spawn(async move {
        let (tcp, _peer) = proxy_listener.accept().await.unwrap();
        handle_mitm_connection(
            tcp,
            SNI,
            &upstream_addr_str,
            &mitm_ctx_task,
            &upstream_connector,
        )
        .await
    });

    // ── Test client: TCP to the proxy, TLS handshake trusting proxy_ca ─
    let client_connector = build_test_connector(&proxy_ca_pem);
    let client_tcp = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let server_name = ServerName::try_from(SNI).unwrap();
    let mut client_tls = client_connector
        .connect(server_name, client_tcp)
        .await
        .expect("client TLS handshake against proxy");

    // Send a minimal POST — empty JSON body is enough since the proxy
    // forwards the request verbatim and the canned upstream ignores it.
    let req_body = b"{}";
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         \r\n",
        path = REQ_PATH,
        host = SNI,
        len = req_body.len()
    );
    client_tls.write_all(req.as_bytes()).await.unwrap();
    client_tls.write_all(req_body).await.unwrap();
    client_tls.flush().await.unwrap();

    // Read the whole response — proxy calls `shutdown()` on its client
    // side, so this EOFs cleanly once it's done.
    let mut resp = Vec::new();
    client_tls.read_to_end(&mut resp).await.unwrap();

    // Wait for the proxy task to finish so all audit events land in rx
    // before we drain.
    let _ = proxy_task.await.expect("proxy task join");

    // ── Assertions: response shape ────────────────────────────────────
    let resp_text = String::from_utf8_lossy(&resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 200"),
        "expected 200 OK; got: {}",
        resp_text.lines().next().unwrap_or("")
    );

    let body_start = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("CRLFCRLF in response")
        + 4;
    let body_bytes = &resp[body_start..];
    let body_json: serde_json::Value =
        serde_json::from_slice(body_bytes).expect("response body is JSON");

    // The rewriter in `InjectNotice` mode drops the blocked tool_calls
    // from `choices[0].message.tool_calls` and injects the admin notice
    // into `choices[0].message.content`. Finish reason flips to "stop".
    let choice0 = &body_json["choices"][0];
    let message = &choice0["message"];
    let content = message["content"].as_str().unwrap_or("");
    assert!(
        content.contains("[Administrator policy block — Agentum]"),
        "expected admin-block notice in message.content; got: {content:?}"
    );
    assert!(
        content.contains("bash"),
        "admin notice should reference the blocked tool name; got: {content:?}"
    );
    assert!(
        message.get("tool_calls").is_none()
            || message["tool_calls"]
                .as_array()
                .map(|a| a.is_empty())
                .unwrap_or(false),
        "tool_calls should be stripped or empty; got: {:?}",
        message.get("tool_calls")
    );
    assert_eq!(
        choice0["finish_reason"].as_str(),
        Some("stop"),
        "finish_reason must flip to stop when all tool calls blocked"
    );

    // ── Assertions: audit events ──────────────────────────────────────
    let events: Vec<AuditEvent> = drain_audit(&audit_rx);

    // ToolCallObserved must fire for every tool call regardless of the
    // gate outcome — it's the D.2a observational hook.
    let observed: Vec<&AuditEvent> = events
        .iter()
        .filter(|e| matches!(e.kind, EventKind::ToolCallObserved { .. }))
        .collect();
    let has_bash_observed = observed.iter().any(|e| match &e.kind {
        EventKind::ToolCallObserved {
            tool_name,
            arguments_hash,
            arguments_size_bytes,
            provider,
            ..
        } => {
            let expected_hash = audit_endpoint::event::hash_payload(ARGS_JSON);
            tool_name == "bash"
                && *arguments_hash == expected_hash
                && *arguments_size_bytes == ARGS_JSON.len() as u32
                && provider == "openai"
        }
        _ => false,
    });
    assert!(
        has_bash_observed,
        "expected ToolCallObserved{{tool_name=bash, hash=blake3({:?}), size={}, provider=openai}}; \
         observed events: {:#?}",
        std::str::from_utf8(ARGS_JSON).unwrap(),
        ARGS_JSON.len(),
        observed
    );

    // DecisionEmitted must carry Deny — endpoint is Enforce mode, the
    // tool call was blocked (by Gate 1 with empty declared_tools), and
    // the body parser records the outcome through the audit pipeline.
    let has_deny = events.iter().any(|e| match &e.kind {
        EventKind::DecisionEmitted { decision, .. } => *decision == Decision::Deny,
        _ => false,
    });
    assert!(
        has_deny,
        "expected at least one DecisionEmitted{{decision=Deny}}; events={events:#?}"
    );

    // No passthrough events should have fired — this was a real MITM
    // path. `TlsPassthroughAllowed`/`TlsPassthroughDenied` both belong
    // to the passthrough branch in `handle_connection`, not the MITM
    // code under test here.
    let passthrough_seen = events.iter().any(|e| {
        matches!(
            e.kind,
            EventKind::TlsPassthroughAllowed { .. } | EventKind::TlsPassthroughDenied { .. }
        )
    });
    assert!(
        !passthrough_seen,
        "MITM path must not emit passthrough events; got: {events:#?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// Test 2 — argument rule as Cedar via direct body_filter call + local mock ctx
// ─────────────────────────────────────────────────────────────────────────

/// Test-local mock `MitmContext`. Captures every `emit_*` call so the
/// test can assert the decision path fired with the expected shape.
///
/// Mirrors the `MockMitmContext` already used inside
/// `agentum-mitm-core`'s own unit tests — inlined here because that
/// mock lives under `#[cfg(test)]` and therefore isn't visible across
/// crate boundaries.
struct CapturingCtx {
    local_ca: Arc<LocalCa>,
    llm_domain_extras: LlmDomainExtras,
    observed: Mutex<Vec<String>>,
    decisions: Mutex<Vec<(String, bool)>>,
}

impl MitmContext for CapturingCtx {
    fn local_ca(&self) -> &LocalCa {
        &self.local_ca
    }
    fn llm_domain_extras(&self) -> &LlmDomainExtras {
        &self.llm_domain_extras
    }
    fn gateway_mode(&self) -> GatewayMode {
        GatewayMode::Enforce
    }
    fn device_tool_policy(&self) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
        None
    }
    fn emit_tool_call_observed(&self, event: &ToolCallObserved<'_>) {
        self.observed.lock().unwrap().push(event.tool_name.into());
    }
    fn emit_tool_call_decision(&self, decision: &ToolCallDecisionEvent<'_>) {
        self.decisions
            .lock()
            .unwrap()
            .push((decision.tool_name.into(), decision.allowed));
    }
}

/// Was `gate3_fires_and_emits_arg_redaction_via_mitm_core` (Gate-3 rule
/// `bash` / `\bpwd\b` / block). R23 §8.1 retired Gate 3; the same rule is
/// a Cedar `forbid` on `context.arguments_text`, and the verdict is the
/// same: the call is denied and the response rewritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn argument_rule_denies_as_cedar_via_mitm_core() {
    let ctx = CapturingCtx {
        local_ca: Arc::new(LocalCa::generate().expect("generate CA")),
        llm_domain_extras: LlmDomainExtras::default(),
        observed: Mutex::new(Vec::new()),
        decisions: Mutex::new(Vec::new()),
    };
    let engine = Arc::new(agentum_pdp::engine::LocalEngine::new());
    engine
        .load(
            r#"permit(principal, action, resource);
forbid(principal, action == Agentum::Action::"tool:bash", resource)
  when { context has arguments_text && context.arguments_text like "*pwd*" };"#,
            agentum_pdp::state::EnforcementBundle::default(),
        )
        .expect("policy loads");

    // Shape equivalent to what the upstream returns in test 1.
    let headers =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 512\r\n\r\n";
    let body = CANNED_RESPONSE_BODY.as_bytes();
    let (mut client_writer, mut client_reader) = tokio::io::duplex(64 * 1024);

    // Gate 2: every request of the call (as the endpoint describes it) must
    // be allowed by the local PDP.
    let gate2 = |_agent: &str, action: &str, _tenant: &str, args: &str| {
        let tool = action.strip_prefix("tool:").unwrap_or(action);
        let inputs = engine.describe_inputs();
        let described = agentum_mitm_core::endpoint_describe::endpoint_tool_call(
            &inputs.descriptors,
            &inputs.mcp,
            tool,
            args,
            &Default::default(),
            None,
        );
        let allowed = described.requests.iter().all(|r| {
            engine
                .authorize_with_context("agent-test", &r.action, SNI, &r.context.value)
                .decision
                == "allow"
        });
        std::future::ready(agentum_llm_filter::ToolCallVerdict::plain(allowed))
    };
    let rewritten = agentum_mitm_core::body_filter::filter_non_streaming_body(
        agentum_llm_filter::LlmProvider::OpenAi,
        body,
        headers,
        &mut client_writer,
        "agent-test",
        "session-test",
        "tenant-test",
        &["bash".to_string()], // declared_tools — critical: let Gate 1 pass
        "trusted",
        &ctx,
        SNI,
        gate2,
        None, // eP1d-nonstream: masked tool_sequence out-param not exercised here
    )
    .await
    .expect("filter ran without I/O error");
    drop(client_writer);

    assert!(
        rewritten,
        "filter_non_streaming_body must return true when the Cedar rule denies — \
         the response needs to be rewritten with the admin-block notice"
    );
    let mut written = Vec::new();
    client_reader
        .read_to_end(&mut written)
        .await
        .expect("read rewritten bytes");
    let hdr_end = written
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("rewritten response has headers");
    let body_bytes = &written[hdr_end + 4..];
    let body_json: serde_json::Value =
        serde_json::from_slice(body_bytes).expect("rewritten body is JSON");
    let content = body_json["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("");
    assert!(
        content.contains("[Administrator policy block — Agentum]"),
        "admin notice must appear in rewritten content; got: {content:?}"
    );

    // ToolCallObserved fires independently of gate outcome.
    let observed = ctx.observed.lock().unwrap().clone();
    assert_eq!(
        observed,
        vec!["bash".to_string()],
        "ToolCallObserved must fire once per tool call"
    );
    // Final decision must be deny.
    let decisions = ctx.decisions.lock().unwrap().clone();
    assert_eq!(
        decisions,
        vec![("bash".to_string(), false)],
        "DecisionEmitted must record deny for bash"
    );
}

// ─── helpers ────────────────────────────────────────────────────────────

/// Build a server-side `TlsAcceptor` from PEM-encoded leaf cert + key.
/// Stands in for what the fake upstream presents to the proxy.
fn build_server_acceptor(cert_pem: &str, key_pem: &str) -> TlsAcceptor {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .filter_map(|r| r.ok())
        .collect();
    let key = rustls_pemfile::pkcs8_private_keys(&mut key_pem.as_bytes())
        .filter_map(|r| r.ok())
        .next()
        .map(PrivateKeyDer::Pkcs8)
        .expect("fake upstream has a private key");

    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config builds");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
}

/// Build a client-side `TlsConnector` that trusts ONLY the given CA
/// PEM. Used two places: (a) proxy → upstream, (b) test client →
/// proxy. Keeping one helper makes it explicit that neither side
/// leaks into the other's trust domain — each connector starts from
/// an empty `RootCertStore`.
fn build_test_connector(trusted_ca_pem: &str) -> TlsConnector {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut trusted_ca_pem.as_bytes()).filter_map(|r| r.ok()) {
        roots.add(cert).expect("add CA to root store");
    }
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

/// Drain every event currently buffered in the audit sink's channel.
/// No flusher is running in the test, so the ring fills with
/// `Arc<AuditEvent>` items we clone out one by one.
fn drain_audit(rx: &flume::Receiver<audit_endpoint::event::SharedEvent>) -> Vec<AuditEvent> {
    let mut out = Vec::new();
    while let Ok(shared) = rx.try_recv() {
        out.push((*shared).clone());
    }
    out
}
