//! P.2a.5 — synthetic-latency bench for the uprobe pipeline.
//!
//! **Runs entirely in userspace.** No BPF attach, no kernel, no sudo
//! required. Each benchmark drives one layer of the P.2a pipeline with
//! a synthetic [`TlsPlaintextEvent`] or [`HttpMessage`] and measures the
//! transform to the next layer.
//!
//! Run with:
//!
//! ```bash
//! cargo bench -p agentum-shield --bench uprobe_pipeline
//! ```
//!
//! HTML reports land in `target/criterion/uprobe_pipeline/`. The p50 /
//! p95 / p99 numbers are printed in the bench output; the sprint doc
//! (`docs/sprints/P.2a.5.md`) tabulates the published results.
//!
//! ## What each group measures
//!
//! | Group | Drives | Measures |
//! |---|---|---|
//! | `reassembler_http11_request_4kb` | `Reassembler::feed` with a full 4 KB HTTP/1.1 POST | Parse + reassembly cost per complete message |
//! | `reassembler_http2_data_frames_16kb` | `Reassembler::feed` with 4× 4 KB HTTP/2 DATA frames | Frame header decode + DATA accumulation |
//! | `inspection_wire_benign_body_1kb` | `UprobeDlpWire::scan_one` on a clean OpenAI-shaped body | Full scan cost on the Pass path |
//! | `inspection_wire_ssn_finding` | `UprobeDlpWire::scan_one` on a body with a synthetic SSN | Full scan cost on the Block path |
//! | `pipeline_throughput_256_events_synthetic` | 256 synthetic events through the whole pipeline | End-to-end assembly + transform + teardown cost per batch |
//!
//! ## Caveats
//!
//! These are **synthetic** numbers. They don't include:
//!
//! * Uprobe dispatch cost (~300 ns — kernel boundary, irreducible).
//! * `bpf_probe_read_user_buf` (~800 ns per 16 KiB page).
//! * Ringbuf wake latency to userspace (~200 ns batched).
//!
//! The live kernel-attach numbers land in a future sprint when a
//! dedicated CI host with CAP_BPF is stood up. Synthetic numbers here
//! bound the userspace-only cost — anything measured live on top of
//! these is the kernel-side overhead, separately measured.

use std::sync::Arc;
use std::time::Duration;

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

use agentum_core::models::device_policy::DeviceToolPolicy;
use agentum_ebpf_uprobe_common::{Direction, TlsPlaintextEvent, MAX_CHUNK_BYTES};
use agentum_llm_domains::LlmDomainExtras;
use agentum_local_ca::LocalCa;
use agentum_mitm_core::{GatewayMode, MitmContext, ToolCallDecisionEvent, ToolCallObserved};
use agentum_shield::uprobe_dlp_wire::{UprobeDlpWire, UprobePipeline};
use agentum_shield::uprobe_reassembler::{HttpMessage, HttpVersion, Reassembler};

// ─── Bench-local MitmContext ─────────────────────────────────────────────────

/// Minimal ctx for scanner-driving benches. No audit emission (the
/// scanner wire's audit path is identical Pass vs Block — what we want
/// to isolate is the scanner hot path, not the audit sink cost).
struct BenchCtx {
    local_ca: LocalCa,
    llm_domain_extras: LlmDomainExtras,
    gateway_mode: GatewayMode,
}

impl BenchCtx {
    fn new(mode: GatewayMode) -> Self {
        Self {
            local_ca: LocalCa::generate().expect("bench CA"),
            llm_domain_extras: LlmDomainExtras::default(),
            gateway_mode: mode,
        }
    }
}

impl MitmContext for BenchCtx {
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

// ─── Synthetic event + message builders ──────────────────────────────────────

/// Build one `TlsPlaintextEvent` carrying `payload[..min(len, MAX_CHUNK_BYTES)]`.
/// Zero-copies the payload into the event's fixed-size data buffer.
fn mk_event(pid: u32, ssl_ptr: u64, dir: Direction, payload: &[u8]) -> TlsPlaintextEvent {
    let mut ev = TlsPlaintextEvent {
        pid,
        tid: pid,
        cgroup_id: 0,
        timestamp_ns: 1,
        ssl_ptr,
        data_len: payload.len().min(MAX_CHUNK_BYTES) as u32,
        direction: dir as u8,
        _pad: [0; 3],
        data: [0; MAX_CHUNK_BYTES],
    };
    let take = payload.len().min(MAX_CHUNK_BYTES);
    ev.data[..take].copy_from_slice(&payload[..take]);
    ev
}

/// HTTP/1.1 POST with a 4 KB body (typical LLM chat-completions call
/// size — one system prompt + one user message of moderate length).
fn http11_4kb_request() -> Vec<u8> {
    let body: Vec<u8> = {
        // Pattern-fill rather than all-zeros so json-path scanners
        // (should they ever be added) don't trivially short-circuit.
        let mut b = Vec::with_capacity(4096);
        let filler = br#""content":"The quick brown fox jumps over the lazy dog. "#;
        b.extend_from_slice(br#"{"model":"gpt-4","messages":[{"role":"user",""#);
        while b.len() < 3900 {
            b.extend_from_slice(filler);
        }
        b.extend_from_slice(br#""}]}"#);
        b.truncate(4096);
        b
    };
    let mut req = Vec::with_capacity(4500);
    req.extend_from_slice(b"POST /v1/chat/completions HTTP/1.1\r\n");
    req.extend_from_slice(b"Host: api.openai.com\r\n");
    req.extend_from_slice(b"Content-Type: application/json\r\n");
    req.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(&body);
    req
}

/// Raw HTTP/2 frame stream: preface + one SETTINGS frame + four DATA
/// frames of 4 KB each = 16 KB total payload. The reassembler will
/// accumulate the DATA payloads; the 256 KB internal threshold for
/// emitting HTTP/2 bodies means 16 KB worth stays resident (we measure
/// the feed cost, not the emit cost).
fn http2_preface_and_data_frames(total_body: usize, frame_size: usize) -> Vec<u8> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut out = Vec::with_capacity(PREFACE.len() + total_body + 9 * 8);
    out.extend_from_slice(PREFACE);

    // Mandatory initial SETTINGS frame (length 0, type 0x04, stream 0).
    out.extend_from_slice(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]);

    let mut emitted = 0usize;
    let payload_filler = vec![b'D'; frame_size];
    while emitted < total_body {
        let len = frame_size.min(total_body - emitted);
        // 3-byte big-endian length.
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        // Type 0 = DATA, flags = 0, stream id = 1.
        out.extend_from_slice(&[0, 0, 0, 0, 0, 1]);
        out.extend_from_slice(&payload_filler[..len]);
        emitted += len;
    }
    out
}

/// One canonical HTTP/1.1 OpenAI request message (clean body).
fn mk_http_message_clean(host: &str, size: usize) -> HttpMessage {
    let body = format!(
        r#"{{"model":"gpt-4","messages":[{{"role":"user","content":"{}"}}]}}"#,
        "x".repeat(size.saturating_sub(64))
    )
    .into_bytes();
    HttpMessage {
        pid: 12345,
        ssl_ptr: 0xCAFEBABE,
        direction: Direction::Write,
        start_line: "POST /v1/chat/completions HTTP/1.1".into(),
        headers: vec![("Host".into(), host.as_bytes().to_vec())],
        body,
        http_version: HttpVersion::Http1_1,
        truncated: false,
    }
}

/// Variant with an embedded synthetic SSN-looking pattern. The number
/// used (`078-05-1120`) is a well-known public-test SSN from published
/// SSA literature — not a real person's number. Exercises the Block
/// path of the scanner pipeline (scan cost on a finding).
fn mk_http_message_ssn(host: &str) -> HttpMessage {
    let body = br#"{"model":"gpt-4","messages":[{"role":"user","content":"My SSN is 078-05-1120, please help."}]}"#
        .to_vec();
    HttpMessage {
        pid: 12345,
        ssl_ptr: 0xDEADBEEF,
        direction: Direction::Write,
        start_line: "POST /v1/chat/completions HTTP/1.1".into(),
        headers: vec![("Host".into(), host.as_bytes().to_vec())],
        body,
        http_version: HttpVersion::Http1_1,
        truncated: false,
    }
}

// ─── Benches ─────────────────────────────────────────────────────────────────

fn bench_reassembler_http11_4kb(c: &mut Criterion) {
    let mut g = c.benchmark_group("reassembler_http11_request_4kb");
    g.throughput(Throughput::Bytes(4500));

    let req = http11_4kb_request();
    let total = req.len();

    g.bench_function("feed_one_event", |b| {
        b.iter_batched(
            || {
                // Fresh channel + reassembler per iteration so we're
                // always benching the cold path on an empty stream.
                let (tx, _rx) = flume::unbounded();
                let r = Reassembler::new(tx);
                // Each iteration gets a unique ssl_ptr — avoids any
                // stream-state reuse hiding cost.
                let ev = mk_event(1, rand_u64(), Direction::Write, &req);
                (r, ev)
            },
            |(r, ev)| {
                r.feed(black_box(&ev));
            },
            criterion::BatchSize::SmallInput,
        );
    });

    g.bench_function("feed_split_two_halves", |b| {
        // More realistic: the ringbuf may split the request across
        // two chunks. Bench the cost of driving two feed() calls.
        let (first, second) = req.split_at(total / 2);
        b.iter_batched(
            || {
                let (tx, _rx) = flume::unbounded();
                let r = Reassembler::new(tx);
                (
                    r,
                    mk_event(1, rand_u64(), Direction::Write, first),
                    mk_event(1, 0, Direction::Write, second),
                )
            },
            |(r, e1, mut e2)| {
                r.feed(black_box(&e1));
                // Match the second event's ssl_ptr to the first.
                e2.ssl_ptr = e1.ssl_ptr;
                r.feed(black_box(&e2));
            },
            criterion::BatchSize::SmallInput,
        );
    });

    g.finish();
}

fn bench_reassembler_http2_16kb(c: &mut Criterion) {
    let mut g = c.benchmark_group("reassembler_http2_data_frames_16kb");
    let stream = http2_preface_and_data_frames(16 * 1024, 4 * 1024);
    g.throughput(Throughput::Bytes(stream.len() as u64));

    g.bench_function("feed_four_frames", |b| {
        b.iter_batched(
            || {
                let (tx, _rx) = flume::unbounded();
                let r = Reassembler::new(tx);
                let ev = mk_event(1, rand_u64(), Direction::Write, &stream);
                (r, ev)
            },
            |(r, ev)| {
                r.feed(black_box(&ev));
            },
            criterion::BatchSize::SmallInput,
        );
    });

    g.finish();
}

fn bench_inspection_wire_benign_1kb(c: &mut Criterion) {
    let ctx = Arc::new(BenchCtx::new(GatewayMode::Enforce));
    let (tx, _rx) = flume::unbounded();
    let wire = UprobeDlpWire::new(ctx, tx);
    let msg = mk_http_message_clean("api.openai.com", 1024);

    let mut g = c.benchmark_group("inspection_wire_benign_body_1kb");
    g.throughput(Throughput::Bytes(msg.body.len() as u64));

    g.bench_function("scan_one", |b| {
        b.iter(|| {
            let _ = wire.scan_one(black_box(&msg));
        });
    });
    g.finish();
}

fn bench_inspection_wire_ssn_finding(c: &mut Criterion) {
    let ctx = Arc::new(BenchCtx::new(GatewayMode::Enforce));
    let (tx, _rx) = flume::unbounded();
    let wire = UprobeDlpWire::new(ctx, tx);
    let msg = mk_http_message_ssn("api.openai.com");

    let mut g = c.benchmark_group("inspection_wire_ssn_finding");
    g.throughput(Throughput::Bytes(msg.body.len() as u64));

    g.bench_function("scan_one", |b| {
        b.iter(|| {
            let _ = wire.scan_one(black_box(&msg));
        });
    });
    g.finish();
}

fn bench_pipeline_throughput(c: &mut Criterion) {
    // The pipeline bench measures end-to-end assembly + teardown +
    // per-event parse + scan + decision-channel drain. Known bound:
    // the reassembler + wire tasks poll `recv_async` wrapped in a
    // 100 ms timeout (the shutdown-flag check pattern from P.2a.3/4).
    // Per iteration therefore floors at ~100 ms of task shutdown
    // latency plus the event-driving cost.
    //
    // For a useful measurement we pick 256 events per iteration —
    // enough to amortize the ~100 ms fixed cost across multiple
    // events, small enough that 20 iterations finish in ~30 s. This
    // is a "does the whole pipeline hold together" integration
    // measurement, not a micro-benchmark; the per-transform numbers
    // above bound the individual layer costs.
    const EVENTS_PER_ITER: usize = 256;

    let mut g = c.benchmark_group("pipeline_throughput_256_events_synthetic");
    g.sample_size(20);
    g.measurement_time(Duration::from_secs(30));

    let req = http11_4kb_request();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio rt");

    g.throughput(Throughput::Elements(EVENTS_PER_ITER as u64));
    g.bench_function("assemble_and_drive", |b| {
        b.iter_custom(|iters| {
            let total_start = std::time::Instant::now();
            for _i in 0..iters {
                let ctx = Arc::new(BenchCtx::new(GatewayMode::Observe));
                let (evt_tx, evt_rx) = flume::bounded(4096);
                rt.block_on(async {
                    let mut pipeline = UprobePipeline::assemble(evt_rx, ctx);

                    // Drain decisions in a sidecar task so the
                    // 1024-slot decisions channel never backpressures
                    // the wire (the wire uses blocking send).
                    let decisions_rx = pipeline.decisions.clone();
                    let drain = tokio::spawn(async move {
                        let mut count = 0usize;
                        while decisions_rx.recv_async().await.is_ok() {
                            count += 1;
                            if count >= EVENTS_PER_ITER {
                                break;
                            }
                        }
                        count
                    });

                    for i in 0..EVENTS_PER_ITER as u32 {
                        let ssl_ptr = 0x1000 + (i as u64 % 32);
                        let _ = evt_tx
                            .send_async(mk_event(100 + (i % 16), ssl_ptr, Direction::Write, &req))
                            .await;
                    }
                    drop(evt_tx);
                    // 2 s is comfortable headroom for 256 events to
                    // drain on a cold-cache iteration. The ~100 ms
                    // task-poll floor dominates the lower end.
                    let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
                    pipeline.stop().await;
                });
            }
            total_start.elapsed()
        });
    });
    g.finish();
}

// ─── Small util: monotonic random u64 without pulling rand into the bench ────

fn rand_u64() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0xABCD_1234_0000_0000);
    CTR.fetch_add(1, Ordering::Relaxed)
}

criterion_group!(
    benches,
    bench_reassembler_http11_4kb,
    bench_reassembler_http2_16kb,
    bench_inspection_wire_benign_1kb,
    bench_inspection_wire_ssn_finding,
    bench_pipeline_throughput,
);
criterion_main!(benches);
