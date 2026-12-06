//! P.2a.4 — DLP wire-up + block-vs-warn enforcement on the uprobe path.
//!
//! Consumes [`HttpMessage`]s from the P.2a.3 reassembler channel,
//! detects the LLM provider from the request, and feeds the body into
//! the existing `scan_request_*` entry points in
//! [`agentum_mitm_core::body_filter`] — the same scanners the CA-MITM
//! path calls.
//!
//! ## What connects to what
//!
//! ```text
//! uprobe BPF → ringbuf → UprobeConsumer (P.2a.2) → TlsPlaintextEvent
//!                                                         |
//!                      spawn_reassembler (P.2a.3)          v
//!                                       ← HttpMessage ───
//!                                                         |
//!                                                         v
//!       Reassembler::feed → flume<HttpMessage> → UprobeDlpWire (this crate)
//!                                                         |
//!                                                         v
//!                   scan_request_{prompts,tool_results,tool_call_arguments}
//!                                                         |
//!                                   (via UprobeMitmContext + GatewayMode)
//!                                                         |
//!                                                         v
//!                      DlpOutcome::{Pass, Block{...}} + audit events
//! ```
//!
//! ## Enforcement
//!
//! Per memory `feedback_enforcement_is_operator_configurable`,
//! block-vs-warn is a per-tenant operator decision. The `GatewayMode`
//! on the `UprobeMitmContext` decides whether a `DlpOutcome::Block`
//! short-circuits. Under `Observe` the block signal is advisory and
//! audited only. Under `Enforce` we:
//!
//! 1. Emit the audit decision (happens regardless of mode inside
//!    `scan_request_*`; the existing M.2 code path).
//! 2. Log a `warn!` with pid + ssl_ptr + severity + reason so
//!    operator dashboards can thread the decision back to the
//!    connection.
//! 3. Signal the TCP RST backend (follow-up: the socket-cookie ↔
//!    4-tuple bridge is P.2a.4.1; today we just emit the decision).
//!
//! ## Direction
//!
//! Today the DLP scanners accept REQUEST bodies only. Read-side
//! (response) captures are logged + audited but not run through
//! `scan_request_*` (wrong-direction: the scanners look for request
//! structures like `messages[]`). Response-side scanning is P.2a.4.1
//! work — needs `scan_response_*` variants or a dedicated response
//! analyzer.
//!
//! ## Endpoint only
//!
//! No cloud-gateway imports here. Memory
//! `feedback_endpoint_gateway_zero_overlap` applies.

use std::sync::Arc;

use agentum_ebpf_uprobe_common::Direction;
use agentum_llm_filter::detect_provider;
use agentum_mitm_core::body_filter::{
    scan_request_prompts_with_truncation, scan_request_tool_call_arguments,
    scan_request_tool_results, DlpOutcome,
};
use agentum_mitm_core::{GatewayMode, MitmContext};
use flume::{Receiver, Sender};

use crate::uprobe::reassembler::{HttpMessage, HttpVersion};

/// EP-ATTRIBUTION fault 4 — resolve the FULL process identity (incl. the
/// blake3 `exec_hash`) from the uprobe-supplied PID and convert it into the
/// neutral [`agentum_mitm_core::body_filter::EndpointProcIdentity`] the
/// prompt scan now takes. `agentum-mitm-core` can't hash the binary itself
/// (it must stay lean); `agentum-shield` already depends on `agentum-audit`,
/// whose `identity::Resolver` computes the tuple. We require BOTH
/// `exec_path` and `exec_hash` (all-or-nothing, matching the cloud / no-PID
/// posture) — a partial resolution yields `None` so events emit without
/// identity rather than carrying a half-tuple.
fn resolve_prompt_identity(
    pid: u32,
) -> Option<agentum_mitm_core::body_filter::EndpointProcIdentity> {
    let id = agentum_audit_endpoint::endpoint::identity::Resolver::new().resolve(pid);
    match (id.exec_path, id.exec_hash) {
        (Some(exec_path), Some(exec_hash)) => {
            Some(agentum_mitm_core::body_filter::EndpointProcIdentity {
                exec_path,
                exec_hash,
                parent_launcher: id.parent_launcher,
            })
        }
        _ => None,
    }
}

/// One DLP decision emitted by [`UprobeDlpWire`]. Wraps the
/// `DlpOutcome` returned by the scanner with the stream identity so
/// downstream consumers (dashboard feed, TCP RST scheduler in
/// P.2a.4.1) can correlate back to the connection.
#[derive(Debug, Clone)]
pub struct DlpDecision {
    pub pid: u32,
    pub ssl_ptr: u64,
    pub direction: Direction,
    pub host: String,
    pub outcome: DlpOutcome,
    /// Whether the runtime policy asked us to actually enforce
    /// (`GatewayMode::Enforce`) at the moment of scan. If `false`
    /// the `outcome` is advisory.
    pub enforce_mode: bool,
}

/// Wire-up that drains `HttpMessage`s and drives DLP. Generic over
/// any `MitmContext` so `UprobeMitmContext` (production) + a mock
/// context (tests) both work.
pub struct UprobeDlpWire<C: MitmContext + Send + Sync + 'static> {
    ctx: Arc<C>,
    decisions_out: Sender<DlpDecision>,
}

impl<C: MitmContext + Send + Sync + 'static> UprobeDlpWire<C> {
    pub fn new(ctx: Arc<C>, decisions_out: Sender<DlpDecision>) -> Self {
        Self { ctx, decisions_out }
    }

    /// Run one `HttpMessage` through the scanners synchronously.
    /// Returns the worst outcome across all three scanners (Pass if
    /// nothing triggered). Always emits audit via the ctx.
    pub fn scan_one(&self, msg: &HttpMessage) -> DlpOutcome {
        // Only scan request-side plaintext. Response-side (Read) is
        // observational only for now — the existing `scan_request_*`
        // scanners look for request structures.
        if msg.direction != Direction::Write {
            tracing::trace!(
                pid = msg.pid,
                ssl_ptr = format!("{:x}", msg.ssl_ptr),
                "uprobe dlp: skipping response-side message (direction=Read)"
            );
            return DlpOutcome::Pass;
        }

        // Extract host from headers for the scanner's `host` param +
        // provider detection.
        let host = extract_host(msg).unwrap_or_default();

        // Figure out the provider from (host, path). The start_line on
        // HTTP/1.1 is "METHOD PATH HTTP/1.x"; split on space for path.
        let path = msg.start_line.split_whitespace().nth(1).unwrap_or("/");
        let provider = detect_provider(&host, path);

        let provider = match provider {
            Some(p) => p,
            None => {
                // Not a recognized LLM destination; emit a trace and
                // skip. The V.1 uncovered-agent path handles
                // "unknown destination" audits separately.
                tracing::trace!(
                    host = host.as_str(),
                    path = path,
                    "uprobe dlp: non-LLM destination, skipping"
                );
                return DlpOutcome::Pass;
            }
        };

        // HTTP/2 HPACK isn't decoded in P.2a.3 — headers are empty,
        // body is DATA-frame concatenation. The scanners run on the
        // body bytes anyway, which is what matters for DLP.
        let _ = HttpVersion::Http2; // silence unused-import under feature gates

        // Run all three scanners. Each emits its own audit event
        // internally (via the UprobeMitmContext's emit_* methods,
        // which reach through to audit_endpoint::try_emit). Track the
        // worst outcome for the caller.
        let mut worst = DlpOutcome::Pass;
        let ctx_ref: &C = self.ctx.as_ref();

        let o1 = scan_request_prompts_with_truncation(
            provider,
            &msg.body,
            ctx_ref,
            // R42 — identity tuple resolved at body-filter emit site from the uprobe PID.
            "",
            "", // session_id
            "", // tenant_id — filled from DeviceContext
            &host,
            // R06 — endpoint default capture mode is `Redacted`. Per-
            // tenant override comes through the policy puller in a
            // follow-up sprint; until then the safe-by-default mode
            // gives operators visibility into prompts shipped via the
            // uprobe wire path.
            agentum_core::tier_limits::PromptCaptureMode::Redacted,
            // R44 — propagate the reassembler's transport-truncation
            // flag so the emitted `PromptCaptured` event surfaces
            // "on-wire stream was longer than what got captured" to
            // operators.
            msg.truncated,
            // EP-ATTRIBUTION fault 4 — resolve the FULL process identity
            // (incl. blake3 `exec_hash`) from the uprobe PID here and
            // thread it in; the body-filter no longer hashes the binary.
            resolve_prompt_identity(msg.pid),
        );
        worst = merge_outcome(worst, o1);

        let o2 = scan_request_tool_results(provider, &msg.body, ctx_ref, "", "", "", &host);
        worst = merge_outcome(worst, o2);

        let o3 = scan_request_tool_call_arguments(
            provider,
            &msg.body,
            ctx_ref,
            "",
            "",
            "",
            &host,
            // R42b — see scan_request_prompts_with_truncation above.
            Some(msg.pid),
        );
        worst = merge_outcome(worst, o3);

        // If a block triggered and the ctx is in Enforce mode, log
        // warn so operator tailing journalctl sees it immediately.
        let enforce_mode = ctx_ref.gateway_mode() == GatewayMode::Enforce;
        if let DlpOutcome::Block {
            severity, reason, ..
        } = &worst
        {
            if enforce_mode {
                tracing::warn!(
                    pid = msg.pid,
                    ssl_ptr = format!("{:x}", msg.ssl_ptr),
                    host = host.as_str(),
                    provider = provider.as_str(),
                    severity = ?severity,
                    reason = reason.as_str(),
                    "M.2+P.2a.4 uprobe DLP BLOCK (enforce mode)"
                );
            } else {
                tracing::info!(
                    pid = msg.pid,
                    ssl_ptr = format!("{:x}", msg.ssl_ptr),
                    host = host.as_str(),
                    severity = ?severity,
                    reason = reason.as_str(),
                    "M.2+P.2a.4 uprobe DLP block advisory (observe mode)"
                );
            }
        }

        let _ = self.decisions_out.send(DlpDecision {
            pid: msg.pid,
            ssl_ptr: msg.ssl_ptr,
            direction: msg.direction,
            host,
            outcome: worst.clone(),
            enforce_mode,
        });

        worst
    }
}

fn extract_host(msg: &HttpMessage) -> Option<String> {
    for (name, value) in &msg.headers {
        if name.eq_ignore_ascii_case("host") {
            return std::str::from_utf8(value).ok().map(|s| s.to_string());
        }
    }
    None
}

fn merge_outcome(a: DlpOutcome, b: DlpOutcome) -> DlpOutcome {
    // Prefer the higher-severity Block if either is Block.
    match (&a, &b) {
        (DlpOutcome::Pass, DlpOutcome::Pass) => DlpOutcome::Pass,
        (DlpOutcome::Pass, DlpOutcome::Block { .. }) => b,
        (DlpOutcome::Block { .. }, DlpOutcome::Pass) => a,
        (DlpOutcome::Block { severity: sa, .. }, DlpOutcome::Block { severity: sb, .. }) => {
            if sb > sa {
                b
            } else {
                a
            }
        }
    }
}

/// Spawn a tokio task that drains a `HttpMessage` channel through
/// the DLP wire. Each successful scan emits one `DlpDecision` on the
/// output channel (including Pass outcomes, so dashboards can count
/// scan volume).
pub fn spawn_dlp_wire<C>(
    input: Receiver<HttpMessage>,
    ctx: Arc<C>,
    decisions_out: Sender<DlpDecision>,
) -> DlpWireHandle
where
    C: MitmContext + Send + Sync + 'static,
{
    let wire = Arc::new(UprobeDlpWire::new(ctx, decisions_out));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_shutdown = shutdown.clone();
    let task_wire = wire.clone();
    let handle = tokio::spawn(async move {
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(100), input.recv_async())
                .await
            {
                Ok(Ok(msg)) => {
                    let _ = task_wire.scan_one(&msg);
                }
                Ok(Err(_)) => break, // sender dropped
                Err(_elapsed) => {
                    if task_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                }
            }
        }
    });

    DlpWireHandle {
        shutdown,
        handle: Some(handle),
    }
}

pub struct DlpWireHandle {
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl DlpWireHandle {
    pub async fn stop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
    }
}

impl Drop for DlpWireHandle {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

// ─── Pipeline-assembly helper ────────────────────────────────────────────────

/// Assembled uprobe pipeline: ringbuf consumer → reassembler →
/// inspection wire. One call builds the full chain the daemon
/// bootstrap needs. Owns every handle so dropping the pipeline
/// signals all three tasks to stop.
///
/// ## Flow
///
/// ```text
/// Consumer     →  flume<TlsPlaintextEvent>
///    ↓
/// Reassembler  →  flume<HttpMessage>
///    ↓
/// InspectionWire→  flume<DlpDecision>  (your consumer: dashboard, RST scheduler, metrics)
/// ```
///
/// The final decisions channel is returned so the caller can consume
/// `DlpDecision`s — typically wire them into the dashboard feed or
/// (future) a TCP-RST scheduler that enforces block decisions at the
/// connection layer.
pub struct UprobePipeline {
    pub decisions: Receiver<DlpDecision>,
    reassembler_handle: Option<crate::uprobe::reassembler::ReassemblerHandle>,
    wire_handle: Option<DlpWireHandle>,
}

impl UprobePipeline {
    /// Assemble a pipeline consuming from `events_in` (the ringbuf
    /// consumer's output channel) under the given `ctx`. Returns a
    /// handle you keep alive for the lifetime of the daemon.
    pub fn assemble<C>(
        events_in: Receiver<agentum_ebpf_uprobe_common::TlsPlaintextEvent>,
        ctx: Arc<C>,
    ) -> Self
    where
        C: MitmContext + Send + Sync + 'static,
    {
        let (http_tx, http_rx) = flume::bounded(1024);
        let reassembler_handle = crate::uprobe::reassembler::spawn_reassembler(events_in, http_tx);

        let (dec_tx, dec_rx) = flume::bounded(1024);
        let wire_handle = spawn_dlp_wire(http_rx, ctx, dec_tx);

        Self {
            decisions: dec_rx,
            reassembler_handle: Some(reassembler_handle),
            wire_handle: Some(wire_handle),
        }
    }

    /// Deterministic shutdown — stops the inspection wire first, then
    /// the reassembler, so in-flight HttpMessages get drained before
    /// the reassembler's feed task exits. Caller should drop the
    /// decisions channel last.
    pub async fn stop(&mut self) {
        if let Some(mut w) = self.wire_handle.take() {
            w.stop().await;
        }
        if let Some(mut r) = self.reassembler_handle.take() {
            r.stop().await;
        }
    }
}

#[cfg(test)]
mod pipeline_tests {
    use super::*;
    use agentum_core::models::device_policy::DeviceToolPolicy;
    use agentum_ebpf_uprobe_common::{Direction, TlsPlaintextEvent, MAX_CHUNK_BYTES};
    use agentum_llm_domains::LlmDomainExtras;
    use agentum_local_ca::LocalCa;
    use agentum_mitm_core::{ToolCallDecisionEvent, ToolCallObserved};
    use std::sync::Mutex;

    struct PipeCtx {
        local_ca: LocalCa,
        llm_domain_extras: LlmDomainExtras,
        gateway_mode: GatewayMode,
        _decisions: Mutex<Vec<String>>,
    }

    impl MitmContext for PipeCtx {
        fn local_ca(&self) -> &LocalCa {
            &self.local_ca
        }
        fn llm_domain_extras(&self) -> &LlmDomainExtras {
            &self.llm_domain_extras
        }
        fn gateway_mode(&self) -> GatewayMode {
            self.gateway_mode
        }
        fn device_tool_policy(&self) -> Option<&DeviceToolPolicy> {
            None
        }
        fn emit_tool_call_observed(&self, _e: &ToolCallObserved<'_>) {}
        fn emit_tool_call_decision(&self, _d: &ToolCallDecisionEvent<'_>) {}
    }

    fn mk_event(pid: u32, ssl_ptr: u64, dir: Direction, payload: &[u8]) -> TlsPlaintextEvent {
        let mut ev = TlsPlaintextEvent {
            pid,
            tid: pid,
            cgroup_id: 0,
            timestamp_ns: 1,
            ssl_ptr,
            data_len: payload.len() as u32,
            direction: dir as u8,
            _pad: [0; 3],
            data: [0; MAX_CHUNK_BYTES],
        };
        ev.data[..payload.len().min(MAX_CHUNK_BYTES)]
            .copy_from_slice(&payload[..payload.len().min(MAX_CHUNK_BYTES)]);
        ev
    }

    #[tokio::test]
    async fn end_to_end_pipeline_emits_one_decision_per_http_message() {
        let ctx = Arc::new(PipeCtx {
            local_ca: LocalCa::generate().expect("CA"),
            llm_domain_extras: LlmDomainExtras::default(),
            gateway_mode: GatewayMode::Observe,
            _decisions: Mutex::new(Vec::new()),
        });

        let (evt_tx, evt_rx) = flume::bounded(256);
        let mut pipeline = UprobePipeline::assemble(evt_rx, ctx);

        // Synthetic: one complete HTTP/1.1 POST with benign body
        // aimed at api.openai.com. Should get Pass outcome + one
        // decision on the output channel.
        let body = r#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#;
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        evt_tx
            .send(mk_event(999, 0xCAFE, Direction::Write, req.as_bytes()))
            .expect("send event");

        // Give the pipeline time: reassembler polls every 100 ms;
        // add buffer for parse + scan.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let decision = pipeline.decisions.try_recv().expect("decision emitted");
        assert_eq!(decision.pid, 999);
        assert_eq!(decision.ssl_ptr, 0xCAFE);
        assert_eq!(decision.direction, Direction::Write);
        assert_eq!(decision.host, "api.openai.com");
        assert!(matches!(decision.outcome, DlpOutcome::Pass));
        assert!(!decision.enforce_mode); // Observe

        pipeline.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::device_policy::DeviceToolPolicy;
    use agentum_llm_domains::LlmDomainExtras;
    use agentum_local_ca::LocalCa;
    use agentum_mitm_core::{ToolCallDecisionEvent, ToolCallObserved};
    use std::sync::Mutex;

    /// Test-local ctx — same pattern as the prompt_dlp / m1_mcp_dlp
    /// integration tests in agentum-mitm-core/tests/.
    struct TestCtx {
        local_ca: LocalCa,
        llm_domain_extras: LlmDomainExtras,
        gateway_mode: GatewayMode,
        decisions: Mutex<Vec<String>>,
    }

    impl TestCtx {
        fn new(mode: GatewayMode) -> Self {
            Self {
                local_ca: LocalCa::generate().expect("CA"),
                llm_domain_extras: LlmDomainExtras::default(),
                gateway_mode: mode,
                decisions: Mutex::new(Vec::new()),
            }
        }
    }

    impl MitmContext for TestCtx {
        fn local_ca(&self) -> &LocalCa {
            &self.local_ca
        }
        fn llm_domain_extras(&self) -> &LlmDomainExtras {
            &self.llm_domain_extras
        }
        fn gateway_mode(&self) -> GatewayMode {
            self.gateway_mode
        }
        fn device_tool_policy(&self) -> Option<&DeviceToolPolicy> {
            None
        }
        fn emit_tool_call_observed(&self, _e: &ToolCallObserved<'_>) {}
        fn emit_tool_call_decision(&self, d: &ToolCallDecisionEvent<'_>) {
            self.decisions.lock().unwrap().push(d.reason.to_string());
        }
    }

    fn mk_http_message(direction: Direction, body: Vec<u8>, host: &str) -> HttpMessage {
        HttpMessage {
            pid: 1000,
            ssl_ptr: 0xDEAD,
            direction,
            start_line: "POST /v1/chat/completions HTTP/1.1".into(),
            headers: vec![("Host".into(), host.as_bytes().to_vec())],
            body,
            http_version: HttpVersion::Http1_1,
            truncated: false,
        }
    }

    #[test]
    fn non_llm_host_yields_pass() {
        let ctx = Arc::new(TestCtx::new(GatewayMode::Enforce));
        let (tx, rx) = flume::unbounded();
        let wire = UprobeDlpWire::new(ctx, tx);
        let msg = mk_http_message(Direction::Write, b"hello".to_vec(), "example.com");
        let outcome = wire.scan_one(&msg);
        assert!(matches!(outcome, DlpOutcome::Pass));
        // Decision emitted anyway for dashboards
        let d = rx.try_recv().expect("decision emitted");
        assert_eq!(d.pid, 1000);
        assert_eq!(d.host, "example.com");
    }

    #[test]
    fn response_direction_is_skipped() {
        let ctx = Arc::new(TestCtx::new(GatewayMode::Enforce));
        let (tx, _rx) = flume::unbounded();
        let wire = UprobeDlpWire::new(ctx.clone(), tx);
        let msg = mk_http_message(
            Direction::Read,
            b"HTTP/1.1 200 OK\r\n".to_vec(),
            "api.openai.com",
        );
        let outcome = wire.scan_one(&msg);
        assert!(matches!(outcome, DlpOutcome::Pass));
        // No ctx decisions should have been recorded — we skipped
        assert!(ctx.decisions.lock().unwrap().is_empty());
    }

    #[test]
    fn llm_destination_with_benign_body_passes() {
        let ctx = Arc::new(TestCtx::new(GatewayMode::Enforce));
        let (tx, rx) = flume::unbounded();
        let wire = UprobeDlpWire::new(ctx, tx);
        let body = serde_json::json!({
            "model": "gpt-4",
            "messages": [{"role": "user", "content": "What is 2+2?"}]
        })
        .to_string()
        .into_bytes();
        let msg = mk_http_message(Direction::Write, body, "api.openai.com");
        let outcome = wire.scan_one(&msg);
        assert!(matches!(outcome, DlpOutcome::Pass));
        // Decision is recorded
        let d = rx.try_recv().expect("decision");
        assert!(d.enforce_mode);
    }

    #[test]
    fn merge_outcome_prefers_higher_severity() {
        use agentum_dlp::Severity;
        let low = DlpOutcome::Block {
            severity: Severity::Medium,
            kinds: vec!["email".into()],
            reason: "low".into(),
        };
        let high = DlpOutcome::Block {
            severity: Severity::Critical,
            kinds: vec!["aws".into()],
            reason: "crit".into(),
        };
        match merge_outcome(low.clone(), high.clone()) {
            DlpOutcome::Block {
                severity, reason, ..
            } => {
                assert_eq!(severity, Severity::Critical);
                assert_eq!(reason, "crit");
            }
            _ => panic!("expected Block"),
        }
        match merge_outcome(DlpOutcome::Pass, low.clone()) {
            DlpOutcome::Block { reason, .. } => assert_eq!(reason, "low"),
            _ => panic!("expected Block"),
        }
        match merge_outcome(high.clone(), DlpOutcome::Pass) {
            DlpOutcome::Block { reason, .. } => assert_eq!(reason, "crit"),
            _ => panic!("expected Block"),
        }
        assert!(matches!(
            merge_outcome(DlpOutcome::Pass, DlpOutcome::Pass),
            DlpOutcome::Pass
        ));
    }

    #[tokio::test]
    async fn spawn_and_stop_cleanly() {
        let ctx = Arc::new(TestCtx::new(GatewayMode::Observe));
        let (msg_tx, msg_rx) = flume::unbounded();
        let (dec_tx, dec_rx) = flume::unbounded();
        let mut handle = spawn_dlp_wire(msg_rx, ctx, dec_tx);

        let msg = mk_http_message(Direction::Write, b"ping".to_vec(), "example.com");
        msg_tx.send(msg).expect("send");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let dec = dec_rx.try_recv().expect("decision");
        assert!(matches!(dec.outcome, DlpOutcome::Pass));
        assert!(!dec.enforce_mode);
        handle.stop().await;
    }
}
