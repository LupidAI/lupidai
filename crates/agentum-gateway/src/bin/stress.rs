//! Gateway hot-path stress tester.
//!
//! Exercises the lock-free data structures and parsing primitives under
//! concurrent load without requiring a live database, TLS certificates, or
//! external services.  Reports throughput (ops/sec) and latency percentiles
//! (p50 / p95 / p99 / p999) for each component.
//!
//! # Usage
//!
//! ```
//! cargo run --bin stress -p agentum-gateway --release -- \
//!     --workers 32 --iterations 200000
//! ```
//!
//! For the parsing benchmarks the tool also compares the SIMD `memmem` path
//! against the naive `windows(4)` baseline so the speedup is immediately
//! visible on your hardware.

use std::sync::Arc;
use std::time::{Duration, Instant};

use agentum_gateway::BufferPool;

// Re-import parsing deps available in the crate.
// These are identical to the production implementations in proxy.rs so the
// stress binary exercises exactly the same code paths.
extern crate httparse;
extern crate memchr;

// ─── CLI ─────────────────────────────────────────────────────────────────────

#[derive(Debug)]
struct Args {
    workers: usize,
    iterations: u64,
}

impl Args {
    fn parse() -> Self {
        let mut workers = 32usize;
        let mut iterations = 500_000u64;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--workers" => {
                    if let Some(v) = args.next() {
                        workers = v.parse().unwrap_or(workers);
                    }
                }
                "--iterations" => {
                    if let Some(v) = args.next() {
                        iterations = v.parse().unwrap_or(iterations);
                    }
                }
                _ => {}
            }
        }
        Self {
            workers,
            iterations,
        }
    }
}

// ─── Stats helper ────────────────────────────────────────────────────────────

struct Stats {
    samples: Vec<u64>, // nanoseconds
}

impl Stats {
    fn new(capacity: usize) -> Self {
        Self {
            samples: Vec::with_capacity(capacity),
        }
    }

    fn record(&mut self, ns: u64) {
        self.samples.push(ns);
    }

    fn percentile(&mut self, pct: f64) -> u64 {
        if self.samples.is_empty() {
            return 0;
        }
        self.samples.sort_unstable();
        let idx = ((self.samples.len() as f64 - 1.0) * pct / 100.0).round() as usize;
        self.samples[idx]
    }

    #[allow(dead_code)]
    fn mean_ns(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        self.samples.iter().map(|&v| v as f64).sum::<f64>() / self.samples.len() as f64
    }

    fn throughput_per_sec(&self, elapsed: Duration) -> f64 {
        self.samples.len() as f64 / elapsed.as_secs_f64()
    }
}

// ─── Naive baseline for find_header_end ──────────────────────────────────────

#[inline(never)]
fn find_header_end_naive(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// ─── SIMD variant (same as production) ───────────────────────────────────────

#[inline(never)]
fn find_header_end_simd(buf: &[u8]) -> Option<usize> {
    use std::cell::OnceCell;
    thread_local! {
        static FINDER: OnceCell<memchr::memmem::Finder<'static>> = const { OnceCell::new() };
    }
    FINDER.with(|f| {
        f.get_or_init(|| memchr::memmem::Finder::new(b"\r\n\r\n").into_owned())
            .find(buf)
    })
}

// ─── Single-pass parser (same as production) ─────────────────────────────────

#[inline(never)]
fn parse_request_once_fields(raw: &[u8]) -> (&str, &str, &str) {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(raw);
    let method = req.method.unwrap_or("GET");
    let path = req.path.unwrap_or("/");
    let mut authorization = "";
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("authorization") {
            authorization = std::str::from_utf8(h.value).unwrap_or("").trim();
            break;
        }
    }
    (method, path, authorization)
}

// ─── Sections ────────────────────────────────────────────────────────────────

const HEADER: &str = "─────────────────────────────────────────────────────────────────────";

fn print_table_row(label: &str, ops_per_sec: f64, p50: u64, p95: u64, p99: u64, p999: u64) {
    println!(
        "  {:<38} {:>12.0} ops/s   p50={:>5}ns   p95={:>5}ns   p99={:>5}ns   p999={:>6}ns",
        label, ops_per_sec, p50, p95, p99, p999
    );
}

// ─── Individual stress sections ──────────────────────────────────────────────

/// Stress the SIMD find_header_end against the naive baseline on 3 payload sizes.
fn stress_find_header_end(iterations: u64) {
    const SMALL: &[u8] =
        b"GET /health HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n";
    const MEDIUM: &[u8] = b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\n\
Authorization: Bearer sk-proj-AAABBBCCCDDDEEEFFF\r\nContent-Type: application/json\r\n\
Content-Length: 128\r\nUser-Agent: openai-python/1.35.0\r\nConnection: keep-alive\r\n\r\n";

    // 1 KiB with the terminator near the end — tests full scan.
    let large: Vec<u8> = {
        let mut v = vec![b'x'; 900];
        v.extend_from_slice(b"\r\nX-Header: value\r\nAnother: header\r\n\r\n");
        v
    };

    println!("\n  find_header_end  (SIMD memmem vs naive windows)");
    println!("  {HEADER}");

    for (label, payload) in [
        ("small  ~75B", SMALL as &[u8]),
        ("medium ~350B", MEDIUM as &[u8]),
        ("large  ~950B", &large),
    ] {
        // SIMD
        let mut stats_simd = Stats::new(iterations as usize);
        let t0 = Instant::now();
        for _ in 0..iterations {
            let t = Instant::now();
            let r = find_header_end_simd(std::hint::black_box(payload));
            std::hint::black_box(r);
            stats_simd.record(t.elapsed().as_nanos() as u64);
        }
        let elapsed_simd = t0.elapsed();

        // Naive
        let mut stats_naive = Stats::new(iterations as usize);
        let t0 = Instant::now();
        for _ in 0..iterations {
            let t = Instant::now();
            let r = find_header_end_naive(std::hint::black_box(payload));
            std::hint::black_box(r);
            stats_naive.record(t.elapsed().as_nanos() as u64);
        }
        let elapsed_naive = t0.elapsed();

        let simd_rps = stats_simd.throughput_per_sec(elapsed_simd);
        let naive_rps = stats_naive.throughput_per_sec(elapsed_naive);
        let speedup = simd_rps / naive_rps;

        print_table_row(
            &format!("SIMD  {label}"),
            simd_rps,
            stats_simd.percentile(50.0),
            stats_simd.percentile(95.0),
            stats_simd.percentile(99.0),
            stats_simd.percentile(99.9),
        );
        print_table_row(
            &format!("naive {label}"),
            naive_rps,
            stats_naive.percentile(50.0),
            stats_naive.percentile(95.0),
            stats_naive.percentile(99.0),
            stats_naive.percentile(99.9),
        );
        println!("  → SIMD speedup: {speedup:.2}×");
        println!();
    }
}

/// Stress the single-pass parser.
fn stress_parse_request_once(iterations: u64) {
    const CHAT: &[u8] = b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\n\
Authorization: Bearer sk-proj-AAABBBCCCDDDEEEFFF\r\nContent-Type: application/json\r\n\
Content-Length: 128\r\nUser-Agent: openai-python/1.35.0\r\nConnection: keep-alive\r\n\
X-Agent-Id: agt_01HZPQR4T5U6V7W8X9Y0Z1A2B3\r\n\r\n";

    let mut stats = Stats::new(iterations as usize);
    let t0 = Instant::now();
    for _ in 0..iterations {
        let t = Instant::now();
        let (m, p, a) = parse_request_once_fields(std::hint::black_box(CHAT));
        std::hint::black_box((m, p, a));
        stats.record(t.elapsed().as_nanos() as u64);
    }
    let elapsed = t0.elapsed();

    println!("\n  parse_request_once  (single httparse pass)");
    println!("  {HEADER}");
    print_table_row(
        "POST /v1/chat/completions",
        stats.throughput_per_sec(elapsed),
        stats.percentile(50.0),
        stats.percentile(95.0),
        stats.percentile(99.0),
        stats.percentile(99.9),
    );
}

/// Stress BufferPool acquire+release under concurrent Tokio tasks.
fn stress_buffer_pool(workers: usize, iterations: u64, rt: &tokio::runtime::Runtime) {
    let pool = BufferPool::new(256);
    let iters_per_worker = iterations / workers as u64;

    println!("\n  BufferPool  (lock-free acquire+release, {workers} concurrent tasks)");
    println!("  {HEADER}");

    for (label, is_req) in [
        ("acquire_req (64 KiB)", true),
        ("acquire_resp (128 KiB)", false),
    ] {
        // Pre-warm: fill the pool so every acquire is a CAS hit, not an alloc.
        for _ in 0..workers.min(256) {
            if is_req {
                drop(pool.acquire_req());
            } else {
                drop(pool.acquire_resp());
            }
        }

        let pool = pool.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u64>>();

        let t0 = Instant::now();
        rt.block_on(async {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let p = pool.clone();
                let tx = tx.clone();
                handles.push(tokio::spawn(async move {
                    let mut samples = Vec::with_capacity(iters_per_worker as usize);
                    for _ in 0..iters_per_worker {
                        let t = Instant::now();
                        let buf = if is_req {
                            p.acquire_req()
                        } else {
                            p.acquire_resp()
                        };
                        std::hint::black_box(buf.len());
                        // buf drops here → CAS release back to pool
                        samples.push(t.elapsed().as_nanos() as u64);
                    }
                    let _ = tx.send(samples);
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
        });
        drop(tx);
        let elapsed = t0.elapsed();

        let mut stats = Stats::new((iters_per_worker * workers as u64) as usize);
        for samples in rx {
            for s in samples {
                stats.record(s);
            }
        }

        print_table_row(
            label,
            stats.throughput_per_sec(elapsed),
            stats.percentile(50.0),
            stats.percentile(95.0),
            stats.percentile(99.0),
            stats.percentile(99.9),
        );
    }
}

/// Stress UpstreamPool acquire (miss path) under concurrent load.
fn stress_upstream_pool_miss(workers: usize, iterations: u64, rt: &tokio::runtime::Runtime) {
    use agentum_gateway::UpstreamPool;

    let pool = Arc::new(UpstreamPool::new(32));
    let iters_per_worker = iterations / workers as u64;

    println!("\n  UpstreamPool acquire (miss, {workers} concurrent tasks)");
    println!("  {HEADER}");

    let pool_clone = pool.clone();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u64>>();

    let t0 = Instant::now();
    rt.block_on(async {
        let mut handles = Vec::with_capacity(workers);
        for i in 0..workers {
            let p = pool_clone.clone();
            let tx = tx.clone();
            // Use different host per worker to avoid any per-host state sharing.
            let host = format!("api{i}.openai.com:443");
            handles.push(tokio::spawn(async move {
                let mut samples = Vec::with_capacity(iters_per_worker as usize);
                for _ in 0..iters_per_worker {
                    let t = Instant::now();
                    let r = p.acquire(&host);
                    std::hint::black_box(r);
                    samples.push(t.elapsed().as_nanos() as u64);
                }
                let _ = tx.send(samples);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    });
    drop(tx);
    let elapsed = t0.elapsed();

    let mut stats = Stats::new((iters_per_worker * workers as u64) as usize);
    for samples in rx {
        for s in samples {
            stats.record(s);
        }
    }

    print_table_row(
        "acquire (empty pool)",
        stats.throughput_per_sec(elapsed),
        stats.percentile(50.0),
        stats.percentile(95.0),
        stats.percentile(99.0),
        stats.percentile(99.9),
    );

    // Also test idle_count_for (called on every cold connect fill-ahead check).
    let mut stats2 = Stats::new(iterations as usize);
    let t0 = Instant::now();
    for _ in 0..iterations {
        let t = Instant::now();
        let n = pool.idle_count_for(std::hint::black_box("api.openai.com:443"));
        std::hint::black_box(n);
        stats2.record(t.elapsed().as_nanos() as u64);
    }
    let elapsed2 = t0.elapsed();

    print_table_row(
        "idle_count_for (miss)",
        stats2.throughput_per_sec(elapsed2),
        stats2.percentile(50.0),
        stats2.percentile(95.0),
        stats2.percentile(99.0),
        stats2.percentile(99.9),
    );
}

// ─── main ─────────────────────────────────────────────────────────────────────

fn main() {
    let args = Args::parse();

    println!();
    println!("╔══════════════════════════════════════════════════════════════════════╗");
    println!("║          Agentum Gateway Hot-Path Stress Test                        ║");
    println!("╠══════════════════════════════════════════════════════════════════════╣");
    println!("║  workers    : {:<57}║", args.workers);
    println!("║  iterations : {:<57}║", args.iterations);
    println!("╚══════════════════════════════════════════════════════════════════════╝");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers)
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Single-threaded parsing benchmarks (no async needed).
    stress_find_header_end(args.iterations.min(1_000_000));
    stress_parse_request_once(args.iterations.min(1_000_000));

    // Concurrent data-structure benchmarks.
    stress_buffer_pool(args.workers, args.iterations, &rt);
    stress_upstream_pool_miss(args.workers, args.iterations, &rt);

    println!("\n  Done.\n");
}
