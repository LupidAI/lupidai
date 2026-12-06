//! Transport-overhead bench for the PDP.
//!
//! Three scenarios:
//!   1. `transport.uds.roundtrip.permit_all` — full UDS `/v1/authorize`
//!      round-trip, raw HTTP/1.1 framing over `tokio::net::UnixStream`.
//!   2. `transport.tcp.roundtrip.permit_all` — same but over a `127.0.0.1:0`
//!      TCP listener.
//!   3. `transport.inproc.reference.permit_all` — in-process
//!      `engine.authorize(...)` with no transport. Subtraction floor: the
//!      transport-only cost ≈ (1) − (3).
//!
//! Why raw HTTP/1.1 framing instead of `reqwest`/`hyperlocal`: the bench is
//! supposed to measure OS-level UDS round-trip cost, not a high-level HTTP
//! client. A hand-rolled single-shot request keeps allocations stable across
//! iterations and avoids pulling in a UDS-aware client dependency.
//!
//! Pattern (multi-thread tokio runtime built inside the bench fn,
//! `b.iter_custom` + `rt.block_on`) mirrors
//! `crates/agentum-shield/benches/uprobe_pipeline.rs:348-352`, the only
//! pre-existing async Criterion bench in the workspace.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use agentum_pdp::engine::LocalEngine;
use agentum_pdp::server::{build_router_with_auth, AppState, TransportAuth};
use agentum_pdp::state::EnforcementBundle;
use agentum_pdp::sync::PolicySyncer;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const PERMIT_ALL: &str = "permit(principal, action, resource);";
const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";
const SECRET_BYTES: [u8; 32] = [0xcc; 32];

/// JSON body sent on every iteration. Kept short and constant so the
/// `Content-Length` header is byte-stable and we don't measure formatting
/// cost.
const AUTHZ_BODY: &str = r#"{"action":"http.get","resource":"r"}"#;

// ─── Builder helpers ──────────────────────────────────────────────────────────

fn build_state(allowed_uids: Arc<[u32]>) -> AppState {
    let engine = Arc::new(LocalEngine::new());
    engine
        .load(PERMIT_ALL, EnforcementBundle::default())
        .expect("PERMIT_ALL must load");

    let syncer = Arc::new(
        PolicySyncer::new(
            // Unreachable — the bench never triggers a sync.
            "http://127.0.0.1:1".to_owned(),
            AGENT_ID.to_owned(),
            "bench@example.com".to_owned(),
            "viewer".to_owned(),
            TENANT_ID.to_owned(),
            SECRET_BYTES.to_vec(),
        )
        .expect("PolicySyncer::new"),
    );

    AppState {
        engine,
        syncer,
        agent_id: AGENT_ID.to_owned(),
        started_at: Instant::now(),
        service_token: None,
        allowed_uids,
        audit_shipper: None,
        max_staleness_secs: None,
        sync_clock: std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0)),
        boot_grace_until_secs: 0,
    }
}

/// Spawn a PDP UDS server on a fresh `tempdir` socket path. Returns the
/// socket path and a shutdown sender that, when dropped, terminates the
/// accept loop. The accept loop mirrors `crates/agentum-pdp/src/main.rs::run_uds_server`
/// in miniature — peer-cred extension injection so the
/// `TransportAuth::PeerCred` middleware passes for the running uid.
async fn spawn_pdp_uds(state: AppState, dir: &tempfile::TempDir) -> (PathBuf, oneshot::Sender<()>) {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto;
    use hyper_util::service::TowerToHyperService;
    use tower::ServiceExt;

    let path = dir.path().join("pdp.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind pdp uds");
    let router = build_router_with_auth(state, TransportAuth::PeerCred);

    let (tx, mut rx) = oneshot::channel::<()>();
    let _path = path.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let (stream, _) = match accepted {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    let creds = match stream.peer_cred() {
                        Ok(c) => c,
                        Err(_) => continue,
                    };
                    let svc = router
                        .clone()
                        .map_request(move |mut req: hyper::Request<_>| {
                            req.extensions_mut().insert(creds);
                            req
                        });
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = auto::Builder::new(TokioExecutor::new())
                            .serve_connection(io, TowerToHyperService::new(svc))
                            .await;
                    });
                }
            }
        }
    });

    (path, tx)
}

/// Spawn a PDP TCP server on `127.0.0.1:0`. Returns the bound socket and a
/// shutdown sender. Mirrors `tests/integration.rs:97`'s TCP boot.
async fn spawn_pdp_tcp(state: AppState) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    let router = build_router_with_auth(state, TransportAuth::ServiceToken);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("local_addr");

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });

    (addr, tx)
}

// ─── Raw HTTP/1.1 single-shot framing ─────────────────────────────────────────

/// Pre-format a fixed-size HTTP/1.1 POST request. Returned as bytes so the
/// hot path is `write_all` + `read_to_end` only — no string building per
/// iteration.
fn build_authorize_request(host: &str) -> Vec<u8> {
    let body = AUTHZ_BODY;
    let req = format!(
        "POST /v1/authorize HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    req.into_bytes()
}

/// Send one authorize request over UDS, read the full response, and discard.
/// Uses `Connection: close` so a single `read_to_end` drains the response
/// without parsing `Content-Length` — keeps the framing trivial and the
/// measurement honest (we wait for the server's full reply byte-for-byte).
async fn send_authorize_over_uds(sock_path: &PathBuf, req: &[u8]) {
    let mut stream = UnixStream::connect(sock_path).await.expect("connect uds");
    stream.write_all(req).await.expect("write_all uds");
    stream.flush().await.expect("flush uds");
    let mut buf = Vec::with_capacity(512);
    stream.read_to_end(&mut buf).await.expect("read_to_end uds");
    assert!(!buf.is_empty(), "empty response from PDP over UDS");
}

async fn send_authorize_over_tcp(addr: std::net::SocketAddr, req: &[u8]) {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect tcp");
    stream.write_all(req).await.expect("write_all tcp");
    stream.flush().await.expect("flush tcp");
    let mut buf = Vec::with_capacity(512);
    stream.read_to_end(&mut buf).await.expect("read_to_end tcp");
    assert!(!buf.is_empty(), "empty response from PDP over TCP");
}

// ─── Bench fns ────────────────────────────────────────────────────────────────

fn bench_uds_roundtrip(c: &mut Criterion) {
    let rt: Runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio rt");
    // SAFETY: getuid() is signal-safe and side-effect-free on POSIX.
    let real_uid = unsafe { libc::getuid() };
    let state = build_state(Arc::from([real_uid]));
    let dir = tempfile::tempdir().expect("tempdir");
    let (sock_path, _shutdown) = rt.block_on(spawn_pdp_uds(state, &dir));
    let req = build_authorize_request("localhost");

    c.bench_function("transport.uds.roundtrip.permit_all", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let start = Instant::now();
                for _ in 0..iters {
                    send_authorize_over_uds(black_box(&sock_path), black_box(&req)).await;
                }
                start.elapsed()
            })
        })
    });
    // `_shutdown` and `dir` drop here, closing the accept loop and removing
    // the socket file.
    drop(_shutdown);
    drop(dir);
}

fn bench_tcp_roundtrip(c: &mut Criterion) {
    let rt: Runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio rt");
    let state = build_state(Arc::from([] as [u32; 0]));
    let (addr, _shutdown) = rt.block_on(spawn_pdp_tcp(state));
    let req = build_authorize_request(&addr.to_string());

    c.bench_function("transport.tcp.roundtrip.permit_all", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let start = Instant::now();
                for _ in 0..iters {
                    send_authorize_over_tcp(black_box(addr), black_box(&req)).await;
                }
                start.elapsed()
            })
        })
    });
    drop(_shutdown);
}

fn bench_inproc_reference(c: &mut Criterion) {
    // In-process reference — no transport, no JSON, no axum. The floor
    // against which (uds, tcp) overhead is measured. Same PERMIT_ALL policy
    // so the Cedar work is identical to the over-the-wire benches.
    let engine = LocalEngine::new();
    engine
        .load(PERMIT_ALL, EnforcementBundle::default())
        .expect("PERMIT_ALL must load");

    c.bench_function("transport.inproc.reference.permit_all", |b| {
        b.iter(|| engine.authorize(black_box("agent-1"), black_box("http.get"), black_box("r")))
    });
}

criterion_group!(
    benches,
    bench_uds_roundtrip,
    bench_tcp_roundtrip,
    bench_inproc_reference,
);
criterion_main!(benches);
