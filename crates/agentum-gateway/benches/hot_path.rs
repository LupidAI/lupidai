//! Criterion micro-benchmarks for the gateway hot-path functions.
//!
//! Run with:
//!   cargo bench --features bench-internals -p agentum-gateway
//!
//! Results land in `target/criterion/` as HTML reports.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

// ─── Sample HTTP payloads ─────────────────────────────────────────────────────

/// Typical LLM API request (POST to /v1/chat/completions, ~450 bytes headers).
static CHAT_REQUEST: &[u8] = b"\
POST /v1/chat/completions HTTP/1.1\r\n\
Host: api.openai.com\r\n\
Authorization: Bearer sk-proj-AAABBBCCCDDDEEEFFF0001112223334445556667778889990\r\n\
Content-Type: application/json\r\n\
Content-Length: 128\r\n\
User-Agent: openai-python/1.35.0\r\n\
Accept: application/json\r\n\
Connection: keep-alive\r\n\
X-Agent-Id: agt_01HZPQR4T5U6V7W8X9Y0Z1A2B3\r\n\
\r\n\
{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Hello\"}],\"max_tokens\":512}";

/// GET with minimal headers (~150 bytes).
static SMALL_REQUEST: &[u8] = b"\
GET /health HTTP/1.1\r\n\
Host: api.example.com\r\n\
Connection: keep-alive\r\n\
\r\n";

/// Heavy request with many headers (~800 bytes).
static LARGE_HEADERS_REQUEST: &[u8] = b"\
POST /v1/messages HTTP/1.1\r\n\
Host: api.anthropic.com\r\n\
Authorization: Bearer sk-ant-api03-AAABBBCCCDDDEEEFFF000111222333444555666777888999000AAABBBCCC\r\n\
Content-Type: application/json\r\n\
Content-Length: 256\r\n\
User-Agent: anthropic-sdk-python/0.28.0\r\n\
Accept: application/json\r\n\
Accept-Encoding: gzip, deflate, br\r\n\
Connection: keep-alive\r\n\
X-Agent-Id: agt_01HZPQR4T5U6V7W8X9Y0Z1A2B3\r\n\
X-Request-Id: req_01HZPQR4T5U6V7W8X9Y0Z1A2B3\r\n\
X-Forwarded-For: 10.0.0.1\r\n\
Anthropic-Version: 2023-06-01\r\n\
Anthropic-Beta: tools-2024-04-04\r\n\
\r\n\
{\"model\":\"claude-3-5-sonnet-20241022\",\"max_tokens\":1024,\"messages\":[{\"role\":\"user\",\"content\":\"Write a hello world\"}]}";

// Synthetic 16 KiB buffer — simulates the common case of reading header bytes
// out of a partial TCP segment before the full message arrives.
fn make_large_buf(size: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(size);
    // Fill with fake header-ish data; put the terminator near the end.
    for i in 0..size - 64 {
        buf.push(b'a' + (i % 26) as u8);
        if i % 80 == 79 {
            buf.extend_from_slice(b"\r\n");
        }
    }
    buf.extend_from_slice(b"\r\n\r\n");
    buf.resize(size, 0);
    buf
}

// ─── find_header_end ─────────────────────────────────────────────────────────

fn bench_find_header_end(c: &mut Criterion) {
    use agentum_gateway::bench_internals::find_header_end;

    let mut g = c.benchmark_group("find_header_end");

    // Measure on realistic payload sizes.
    for (label, payload) in [
        ("small_150B", SMALL_REQUEST),
        ("chat_450B", CHAT_REQUEST),
        ("large_headers_800B", LARGE_HEADERS_REQUEST),
    ] {
        g.throughput(Throughput::Bytes(payload.len() as u64));
        g.bench_with_input(BenchmarkId::new("memmem", label), payload, |b, p| {
            b.iter(|| find_header_end(black_box(p)));
        });
    }

    // Worst-case: terminator near the end of a 16 KiB buffer.
    let large = make_large_buf(16 * 1024);
    g.throughput(Throughput::Bytes(large.len() as u64));
    g.bench_function("memmem/worst_16KB", |b| {
        b.iter(|| find_header_end(black_box(&large)));
    });

    g.finish();
}

// ─── parse_content_length_bytes ──────────────────────────────────────────────

fn bench_parse_content_length(c: &mut Criterion) {
    use agentum_gateway::bench_internals::parse_content_length_bytes;

    let mut g = c.benchmark_group("parse_content_length_bytes");

    g.bench_function("present_early", |b| {
        // CL is the 3rd header — typical for POST bodies.
        let raw = b"POST / HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 128\r\nContent-Type: application/json\r\n\r\n";
        b.iter(|| parse_content_length_bytes(black_box(raw)));
    });

    g.bench_function("absent", |b| {
        // GET with no CL — must scan all headers.
        let raw = b"GET /health HTTP/1.1\r\nHost: api.openai.com\r\nAccept: */*\r\n\r\n";
        b.iter(|| parse_content_length_bytes(black_box(raw)));
    });

    g.bench_function("many_headers", |b| {
        // CL is the 10th header — tests linear scan.
        let raw = LARGE_HEADERS_REQUEST;
        b.iter(|| parse_content_length_bytes(black_box(raw)));
    });

    g.finish();
}

// ─── parse_request_once ──────────────────────────────────────────────────────

fn bench_parse_request_once(c: &mut Criterion) {
    use agentum_gateway::bench_internals::parse_request_once_fields;

    let mut g = c.benchmark_group("parse_request_once");

    for (label, payload) in [
        ("small_GET", SMALL_REQUEST),
        ("chat_POST", CHAT_REQUEST),
        ("large_POST", LARGE_HEADERS_REQUEST),
    ] {
        g.bench_with_input(BenchmarkId::new("single_pass", label), payload, |b, p| {
            b.iter(|| {
                let (method, path, auth) = parse_request_once_fields(black_box(p));
                // Prevent the compiler from optimizing the call away.
                black_box((method, path, auth));
            });
        });
    }

    g.finish();
}

// ─── BufferPool ──────────────────────────────────────────────────────────────

fn bench_buffer_pool(c: &mut Criterion) {
    use agentum_gateway::BufferPool;

    let mut g = c.benchmark_group("BufferPool");

    // Pre-warm: ensure the pool has a buffer ready so we measure the hot path.
    let pool = BufferPool::new(64);
    drop(pool.acquire_req()); // returned on drop → pool has 1 idle buf

    g.bench_function("acquire_req_warm", |b| {
        b.iter(|| {
            let buf = pool.acquire_req();
            black_box(buf.len());
            // buf drops here → returned to pool automatically
        });
    });

    // Cold path: pool starts empty → allocation on every iteration.
    let cold_pool = BufferPool::new(0); // capacity 0 → never retains
    g.bench_function("acquire_req_cold_alloc", |b| {
        b.iter(|| {
            let buf = cold_pool.acquire_req();
            black_box(buf.len());
        });
    });

    g.bench_function("acquire_resp_warm", |b| {
        drop(pool.acquire_resp());
        b.iter(|| {
            let buf = pool.acquire_resp();
            black_box(buf.len());
        });
    });

    // Concurrent acquire+release cycle (simulates N parallel tunnel tasks).
    // Run on a single-threaded tokio executor — measures lock-free CAS cost.
    g.bench_function("concurrent_32_tasks", |b| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let pool = BufferPool::new(64);

        b.iter(|| {
            rt.block_on(async {
                let mut handles = Vec::with_capacity(32);
                for _ in 0..32 {
                    let p = pool.clone();
                    handles.push(tokio::spawn(async move {
                        let buf = p.acquire_req();
                        black_box(buf.len());
                        // drop → release
                    }));
                }
                for h in handles {
                    h.await.unwrap();
                }
            });
        });
    });

    g.finish();
}

// ─── UpstreamPool ────────────────────────────────────────────────────────────

fn bench_upstream_pool(c: &mut Criterion) {
    use agentum_gateway::UpstreamPool;

    let mut g = c.benchmark_group("UpstreamPool");

    let pool = UpstreamPool::new(32);

    // Acquire on empty pool — pure DashMap get() + None.
    // This is the cold path we can benchmark without real TLS streams.
    g.bench_function("acquire_miss", |b| {
        b.iter(|| {
            let result = pool.acquire(black_box("api.openai.com:443"));
            black_box(result);
        });
    });

    // Idle count query — used by the fill-ahead check on every cold connect.
    g.bench_function("idle_count_for_miss", |b| {
        b.iter(|| {
            let n = pool.idle_count_for(black_box("api.openai.com:443"));
            black_box(n);
        });
    });

    // host_count() and idle_count() — called on metrics scrapes.
    g.bench_function("idle_count_empty", |b| {
        b.iter(|| black_box(pool.idle_count()));
    });

    g.finish();
}

// ─── R23: Cedar context of an HTTP request ───────────────────────────────────

/// `ctx_build_http`: the complete context v3 of a proxied request. The
/// enforcer probes its decision cache with `hit_key_*` (no JSON) and builds
/// the context only on a miss, next to a Cedar evaluation. R23 WP-F budget:
/// ≤ 40 µs p99 added on the CI runner.
fn bench_ctx_build_http(c: &mut Criterion) {
    use agentum_gateway::enforcer::http_cedar_context;

    let mut g = c.benchmark_group("ctx_build_http");
    let user = serde_json::json!({
        "id": "u-1",
        "email": "ops@example.test",
        "trust": "high",
        "attributes": {"team": "sre"},
    });
    g.bench_function("anonymous", |b| {
        b.iter(|| {
            black_box(http_cedar_context(
                black_box("POST"),
                black_box("api.openai.com"),
                black_box("/v1/chat/completions"),
                black_box("sess-1"),
                black_box("medium"),
                None,
            ))
        });
    });
    g.bench_function("with_user", |b| {
        b.iter(|| {
            black_box(http_cedar_context(
                black_box("POST"),
                black_box("api.openai.com"),
                black_box("/v1/chat/completions"),
                black_box("sess-1"),
                black_box("medium"),
                Some(&user),
            ))
        });
    });
    // The cache-hit path: the key over the context's inputs, no JSON built.
    g.bench_function("hit_key_with_user", |b| {
        use agentum_gateway::enforcer::http_context_key;
        b.iter(|| {
            black_box(http_context_key(
                black_box("POST"),
                black_box("api.openai.com"),
                black_box("/v1/chat/completions"),
                black_box("sess-1"),
                black_box("medium"),
                Some(&user),
            ))
        });
    });
    g.finish();
}

// ─── Registry ────────────────────────────────────────────────────────────────

criterion_group!(
    benches,
    // First: `bench_buffer_pool` panics in its setup (`BufferPool::new(0)`,
    // a zero-capacity `ArrayQueue`) whatever the filter, ending the run.
    bench_ctx_build_http,
    bench_find_header_end,
    bench_parse_content_length,
    bench_parse_request_once,
    bench_buffer_pool,
    bench_upstream_pool,
);
criterion_main!(benches);
