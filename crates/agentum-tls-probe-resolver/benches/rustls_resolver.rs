//! P.2b.4 — rustls resolver latency bench.
//!
//! Measures both paths against `/proc/self/exe` — the same trick the
//! `rustls_live.rs` integration test uses, so the bench binary's
//! `.text` contains a real rustls 0.23 `CommonState::buffer_plaintext`.
//!
//! Run with:
//!
//! ```bash
//! cargo bench -p agentum-tls-probe-resolver --bench rustls_resolver
//! ```
//!
//! HTML reports land in `target/criterion/rustls_resolver/`. Published
//! p50/p95 numbers go in `docs/sprints/P.2b.4.md`.

use std::path::PathBuf;

use agentum_tls_probe_resolver::rustls::{self, pattern};
use criterion::{black_box, criterion_group, criterion_main, Criterion};

// Same linker-pin trick as the integration test — keep rustls from
// being dead-code-eliminated from the bench binary.
// `::rustls` disambiguates from `agentum_tls_probe_resolver::rustls`.
// See the matching test file for why we need `conn.writer().write_all`.
#[allow(dead_code)]
fn keep_rustls_linked() {
    use std::io::Write;
    use std::sync::Arc;

    let _ = ::rustls::crypto::ring::default_provider().install_default();
    let roots = ::rustls::RootCertStore::empty();
    let cfg = ::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name: ::rustls::pki_types::ServerName =
        "localhost".try_into().expect("valid dns name");
    if let Ok(mut conn) = ::rustls::ClientConnection::new(Arc::new(cfg), server_name) {
        let _ = conn.writer().write_all(b"keep-rustls-linked");
    }
    let _: Option<tokio_rustls::TlsConnector> = None;
}

fn self_exe() -> PathBuf {
    std::fs::canonicalize("/proc/self/exe").unwrap()
}

fn bench_symtab_resolver(c: &mut Criterion) {
    keep_rustls_linked();
    let exe = self_exe();
    c.bench_function("rustls_resolver/symtab/self_exe", |b| {
        b.iter(|| {
            let r = rustls::resolve_rustls_at_path(black_box(&exe));
            black_box(r.ok());
        })
    });
}

fn bench_pattern_resolver(c: &mut Criterion) {
    keep_rustls_linked();
    let exe = self_exe();
    c.bench_function("rustls_resolver/pattern/self_exe", |b| {
        b.iter(|| {
            let r = pattern::resolve_by_pattern_at_path(black_box(&exe));
            black_box(r.ok());
        })
    });
}

fn bench_resolve_with_fallback(c: &mut Criterion) {
    keep_rustls_linked();
    let exe = self_exe();
    c.bench_function("rustls_resolver/with_fallback/self_exe", |b| {
        b.iter(|| {
            let r = rustls::resolve_with_fallback(black_box(&exe));
            black_box(r.ok());
        })
    });
}

criterion_group!(
    name = benches;
    config = Criterion::default()
        .sample_size(30)
        .measurement_time(std::time::Duration::from_secs(8));
    targets = bench_symtab_resolver, bench_pattern_resolver, bench_resolve_with_fallback
);
criterion_main!(benches);
