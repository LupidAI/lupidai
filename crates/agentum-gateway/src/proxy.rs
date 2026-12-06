use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{info, warn};

use agentum_audit::FlightRecorder;
use agentum_authn::JwtVerifier;
use agentum_authz::{CapabilityTokenIssuer, DataClassifier, PolicyEngine};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};

use crate::buffer_pool::{BufferPool, REQ_BUF_CAP, RESP_BUF_CAP};
use crate::ebpf_cache::{parse_src_ip, EbpfCache};
use crate::h2_translate::h1_to_h2_request;
use crate::http2_pool::{
    build_h2_from_tls, build_new_h2_conn, detect_protocol, Http2Pool, UpstreamProtocol,
};
use crate::local_ca::LocalCa;
use crate::shadow_probe::ShadowProbe;
use crate::upstream_pool::{PooledStream, UpstreamPool};

type BoxBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn full_body(s: impl Into<Bytes>) -> BoxBody {
    Full::new(s.into()).map_err(|never| match never {}).boxed()
}

/// Collect a hyper request/response body up to `limit` bytes.
///
/// Wraps the body in `http_body_util::Limited` so a malicious client cannot
/// pin the gateway by sending arbitrary `Content-Length` and dribbling bytes
/// until the process OOMs (unbounded `body.collect()` on
/// the hyper handler paths).
///
/// On overflow returns `Err(413 Payload Too Large)`. On other transport
/// failures returns `Err(400 Bad Request)`. Callers convert the `Err` into
/// `Ok(response)` so the function signature stays `Result<_, hyper::Error>`
/// while still surfacing a clean status code to the client.
///
/// Cost on the happy path is one `Pin<Box<…>>` and one running byte counter —
/// O(1) per chunk, no per-request allocation beyond what `collect()` already
/// did. The limit is only ever observed on the slow path (oversized body).
async fn collect_body_limited<B>(body: B, limit: usize) -> Result<Bytes, Response<BoxBody>>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let limited = http_body_util::Limited::new(body, limit);
    match limited.collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(boxed) => {
            if boxed
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                warn!(limit_bytes = limit, "body exceeded size limit");
                Err(error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds the configured size limit",
                ))
            } else {
                warn!(error = %boxed, "body collect failed");
                Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "failed to read body",
                ))
            }
        }
    }
}

// ─── Edge DoS-hardening limits ───────────────────────────────────────────────
// All values are conservative envelopes for LLM/MCP traffic: typical chat-
// completion / embeddings requests sit well under 1 MiB; MCP tool schemas and
// fine-tune / vision payloads can exceed the 64 KiB REQ_BUF_CAP but rarely
// exceed a few MiB. These caps short-circuit attacker-driven body-collect,
// slow-read, and decompression-bomb paths without adding any work to in-band
// requests below the cap. Override via env vars at startup for operators with
// outlier workloads.

/// Maximum bytes accepted for a request body fed to `body.collect()` in the
/// hyper handler paths (handle_http / handle_https_absolute / forward_*).
/// Distinct from `MAX_HTTP_MSG_BYTES`, which caps the raw-TCP CONNECT-tunnel
/// path's `read_http_message` framing buffer.
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes accepted for an upstream response body collected for
/// post-flight inspection (DLP / usage extraction in forward_https_absolute).
const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

// WebSocket frame-size / inflate caps now live with the parser in
// `agentum_mitm_core::ws` (`MAX_WS_FRAME_SIZE`, `MAX_WS_INFLATE_BYTES`) since
// the parser moved there in EP-WS-H2 P1.3.

/// How long the H1 server will wait for a complete request-header block before
/// closing the connection. Defeats Slowloris on the inbound accept path.
const HEADER_READ_TIMEOUT_SECS: u64 = 30;

/// How long the CONNECT-tunnel keep-alive loop will wait for the next complete
/// HTTP message (request from client, response from upstream) before tearing
/// the tunnel down. Bounds the zero-send / slow-response leak.
const TUNNEL_READ_TIMEOUT_SECS: u64 = 60;

/// Default per-process cap on concurrently accepted inbound connections.
/// Bounds task and FD exhaustion under connection-flood / Slowloris combos.
/// Overridable via `AGENTUM_GATEWAY_MAX_CONNECTIONS`.
const DEFAULT_MAX_INBOUND_CONNECTIONS: usize = 10_000;

fn max_inbound_connections() -> usize {
    std::env::var("AGENTUM_GATEWAY_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_INBOUND_CONNECTIONS)
}

/// Gateway operating mode — controls whether policy denials block traffic or just log.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum GatewayMode {
    /// Log everything, block nothing. Use to observe traffic before enforcement.
    Observe,
    /// Log + block on policy deny / auth failure. Production enforcement mode.
    Enforce,
}

/// Shared state for all proxy connections.
#[derive(Clone)]
pub struct GatewayState {
    pub verifier: Arc<JwtVerifier>,
    pub policy: Arc<PolicyEngine>,
    pub capability: Arc<CapabilityTokenIssuer>,
    pub classifier: Arc<DataClassifier>,
    pub recorder: Arc<FlightRecorder>,
    pub shadow: Arc<ShadowProbe>,
    pub local_ca: Arc<LocalCa>,
    /// Shared TLS connector — single instance so session tickets accumulate
    /// in the built-in in-memory session store and resumption actually fires.
    pub tls_connector: Arc<TlsConnector>,
    /// Idle upstream connection pool — reuse TLS sessions across CONNECT tunnels.
    pub upstream_pool: Arc<UpstreamPool>,
    /// Reusable read buffers — eliminates 192 KiB of per-request heap allocation.
    pub buffer_pool: BufferPool,
    /// eBPF TC warm-cache handle.  After every Allow decision the source IP is
    /// written here so the kernel TC hook can fast-path future packets from
    /// the same agent without userspace involvement.  No-op on non-Linux.
    pub ebpf_cache: Arc<EbpfCache>,
    pub mode: GatewayMode,
    /// Pre-built enforcer pipeline — shared across all request dispatches.
    /// Avoids cloning 4 Arcs on every proxied request.
    pub enforcer: Arc<crate::enforcer::EnforcerPipeline>,
    /// Per-hostname TlsAcceptor cache.  Building a TlsAcceptor from PEM requires
    /// parsing the cert chain + private key + setting up cipher suite tables (~2-8 ms).
    /// After the first CONNECT for a host the acceptor is stored here so all
    /// subsequent tunnels to the same host pay only a DashMap lookup (~200 ns).
    pub tls_acceptor_cache: Arc<dashmap::DashMap<String, TlsAcceptor, ahash::RandomState>>,
    /// HTTP/2-capable TLS connector — ALPN `["h2", "http/1.1"]`.
    /// Separate from `tls_connector` (which pins to `http/1.1`) so H1.1-only
    /// paths are never accidentally upgraded.
    pub h2_connector: Arc<TlsConnector>,
    /// Per-host ALPN negotiation result.  After the first connect to a host the
    /// chosen protocol is cached here so subsequent connections skip ALPN probing.
    pub protocol_cache: Arc<dashmap::DashMap<String, UpstreamProtocol, ahash::RandomState>>,
    /// HTTP/2 multiplexed connection pool.  One live H2 connection per upstream
    /// host; streams are multiplexed over it instead of opening a new TLS conn
    /// per request.
    pub http2_pool: Arc<Http2Pool>,
    /// Optional upstream corporate proxy URL.
    ///
    /// When set, all outbound HTTPS connections from Agentum to LLM API
    /// providers are tunnelled through this proxy via HTTP CONNECT.  This
    /// places Agentum's enforcement upstream of any corporate DLP appliance.
    ///
    /// Format: `http://host:port` or `https://host:port`.
    pub upstream_proxy: Option<String>,
    /// Device-level tool policy for request-side tool schema filtering.
    /// None = allow-all (no device policy configured). Loaded from DB on startup.
    pub device_tool_policy: Option<agentum_core::models::device_policy::DeviceToolPolicy>,
    /// Vault service for resolving `agentum://` credential placeholders in proxied requests.
    pub vault: Option<Arc<agentum_vault::VaultService>>,
    /// The port the proxy listens on. Used to generate the PAC file served at /proxy.pac.
    pub proxy_listen_port: u16,
    /// Operator-supplied LLM hostnames beyond the canonical seed. Loaded
    /// from `AGENTUM__LLM_DOMAINS_EXTRA` (comma-separated) and/or
    /// `AGENTUM__LLM_DOMAINS_EXTRA_FILE` (one per line) at startup. See
    /// `llm_domains::LlmDomainExtras` for syntax. Default-empty so the
    /// canonical seed is the sole decider when operators configure
    /// nothing.
    pub llm_domain_extras: crate::llm_domains::LlmDomainExtras,
    /// Operator-supplied hosts pinned to the H1.1 bytes-passthrough path —
    /// skips ALPN H2 promotion. See `crate::force_h1::ForceH1Hosts` and
    /// `AGENTUM__GATEWAY_FORCE_H1_HOSTS`. Default-empty.
    pub force_h1_hosts: crate::force_h1::ForceH1Hosts,
    /// LLM pricing book for cost attribution. Maps model IDs
    /// to input/output rates per million tokens. Gateway uses this to enrich
    /// LlmCall events with cost_usd at emission time.
    pub pricing: Arc<agentum_audit::PricingBook>,
    /// Debounced writer that records "I just saw this agent
    /// successfully traverse the proxy" into the agents row. Used by the
    /// `GET /api/v1/agents/:id/interception-health` endpoint to surface
    /// silent misconfigs (HTTPS_PROXY missing in a webapp container, etc.).
    /// The handle is cheap to clone (one mpsc::Sender) and the hot path
    /// only ever calls `observe()` which is non-blocking.
    pub interception_health: crate::interception_health::InterceptionHealthWriter,
}

/// Start the HTTPS MITM proxy listener on the given address.
pub async fn run_proxy(addr: SocketAddr, state: GatewayState) -> Result<(), AgentumError> {
    // Use TcpSocket so we can set SO_REUSEPORT before bind.
    // SO_REUSEPORT lets the kernel distribute accepted connections across all
    // Tokio worker threads without a shared accept lock — eliminates the
    // thundering-herd bottleneck at high concurrency.
    // Backlog of 1024 prevents SYN drops under connection bursts (OS default is ~128).
    use tokio::net::TcpSocket;
    let socket = if addr.is_ipv6() {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }
    .map_err(|e| AgentumError::Gateway(format!("create socket: {e}")))?;
    socket
        .set_reuseaddr(true)
        .map_err(|e| AgentumError::Gateway(format!("SO_REUSEADDR: {e}")))?;
    #[cfg(unix)]
    socket
        .set_reuseport(true)
        .map_err(|e| AgentumError::Gateway(format!("SO_REUSEPORT: {e}")))?;
    socket
        .bind(addr)
        .map_err(|e| AgentumError::Gateway(format!("bind {addr}: {e}")))?;
    let listener = socket
        .listen(1024)
        .map_err(|e| AgentumError::Gateway(format!("listen: {e}")))?;

    let state = Arc::new(state);
    let conn_limit = max_inbound_connections();
    let conn_semaphore = Arc::new(Semaphore::new(conn_limit));
    info!(
        "Agentum gateway listening on {addr} (mode={:?}, max_inbound_connections={conn_limit})",
        state.mode
    );

    loop {
        let (stream, peer_addr) = listener
            .accept()
            .await
            .map_err(|e| AgentumError::Gateway(format!("accept: {e}")))?;

        // Bound concurrent inbound connections. `acquire_owned` returns a
        // permit tied to the spawned task's lifetime — the permit is released
        // when the task drops it on connection close (normal or error).
        // If the cap is hit, the accepted socket is closed immediately
        // (`stream` drops at end of scope) rather than queued — this gives the
        // client a clean RST under load instead of an unbounded latency tail.
        let permit = match conn_semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!("inbound connection cap ({conn_limit}) reached; dropping {peer_addr}");
                drop(stream);
                continue;
            }
        };

        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, state, peer_addr, permit).await {
                warn!("connection error from {peer_addr}: {e}");
            }
        });
    }
}

/// Handle a single inbound TCP connection.
///
/// `_permit` is the `OwnedSemaphorePermit` issued by `run_proxy`'s accept-loop
/// cap. It is intentionally unused inside the body — its sole job is to live
/// for the duration of this task so the connection counts against the cap and
/// is released exactly once when the task completes.
async fn handle_connection(
    stream: TcpStream,
    state: Arc<GatewayState>,
    peer_addr: SocketAddr,
    _permit: OwnedSemaphorePermit,
) -> Result<(), AgentumError> {
    // Disable Nagle's algorithm — without this, small writes (e.g. HTTP headers
    // followed by a body) may be held for up to 40 ms waiting to fill a segment.
    if let Err(e) = stream.set_nodelay(true) {
        warn!("TCP_NODELAY on accepted stream: {e}");
    }
    let source_ip = peer_addr.ip().to_string();
    let io = TokioIo::new(stream);

    // `header_read_timeout` requires a `timer` to be configured on the builder
    // — without one the timeout is silently ignored. `TokioTimer` is the
    // hyper_util adapter for the tokio runtime we're already on. Defeats
    // Slowloris on the request-header read with zero cost on well-behaved
    // clients (the timer is only ever consulted on the slow path).
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(HEADER_READ_TIMEOUT_SECS))
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(
            io,
            service_fn(move |req| {
                let state = state.clone();
                let source_ip = source_ip.clone();
                async move { dispatch(req, state, source_ip).await }
            }),
        )
        .with_upgrades() // required for CONNECT tunnel hijacking
        .await
        .map_err(|e| AgentumError::Gateway(e.to_string()))
}

/// Top-level dispatcher: routes CONNECT vs absolute-form HTTPS vs plain HTTP.
async fn dispatch(
    req: Request<Incoming>,
    state: Arc<GatewayState>,
    source_ip: String,
) -> Result<Response<BoxBody>, hyper::Error> {
    if req.method() == Method::CONNECT {
        handle_connect(req, state, source_ip).await
    } else if req.uri().path() == "/proxy.pac" {
        // Serve PAC file — secondary fallback for apps that honor PAC but not
        // HTTPS_PROXY env vars (browsers, some desktop apps).
        Ok(serve_pac(state.proxy_port()))
    } else if req.uri().scheme_str() == Some("https") {
        // Absolute-form `https://` request line over plain HTTP to the proxy.
        // axios v1.x with HTTPS_PROXY env takes this legacy code path for
        // HTTPS targets instead of CONNECT — the gateway must TLS-connect to
        // the upstream itself and ALPN-negotiate H2 vs H1.1, otherwise the
        // generic plain-HTTP path would dial port 80 and never reach an
        // HTTPS-only origin.
        handle_https_absolute(req, state, source_ip).await
    } else {
        handle_http(req, state, source_ip).await
    }
}

/// Serve the PAC (Proxy Auto-Configuration) file.
///
/// Routes only LLM API domains through the proxy. Everything else goes DIRECT.
/// This is a secondary fallback — the primary mechanism is system-wide HTTPS_PROXY
/// (set by the Shield daemon via `system_proxy.rs`).
fn serve_pac(proxy_port: u16) -> Response<BoxBody> {
    let pac = crate::llm_domains::generate_pac(proxy_port);
    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/x-ns-proxy-autoconfig")
        .header("Cache-Control", "max-age=300") // 5 min cache
        .body(full_body(pac))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

// ─── HTTPS CONNECT tunnel ─────────────────────────────────────────────────────

/// Handle an HTTP CONNECT request with selective MITM.
///
/// LLM API domains → full MITM tunnel (TLS interception, tool filtering,
/// credential resolution, audit). Everything else → blind TCP tunnel
/// (`copy_bidirectional`, zero inspection, no CA cert needed).
///
/// This is critical for system-wide HTTPS_PROXY mode: without selective
/// MITM, all HTTPS traffic (npm, git, browsing) would be intercepted.
async fn handle_connect(
    req: Request<Incoming>,
    state: Arc<GatewayState>,
    source_ip: String,
) -> Result<Response<BoxBody>, hyper::Error> {
    let host = match req.uri().host() {
        Some(h) => h.to_string(),
        None => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "missing CONNECT host",
            ));
        }
    };
    let port = req.uri().port_u16().unwrap_or(443);

    let state_clone = state.clone();
    let host_clone = host.clone();
    let is_llm = crate::llm_domains::is_llm_domain_with_extras(&host, &state.llm_domain_extras);

    // Extract Proxy-Authorization from the CONNECT request BEFORE it is consumed
    // by `hyper::upgrade::on()`.  HTTP clients only send Proxy-Authorization on
    // the outer CONNECT request, not on inner tunneled requests.  We thread this
    // value through to the MITM tunnel so the enforcer can authenticate every
    // inner request using the tunnel owner's proxy token.
    let connect_proxy_auth = req
        .headers()
        .get(hyper::header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Spawn the upgrade handler — runs after we return 200 Connection Established
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if is_llm {
                    // LLM domain: full MITM — TLS interception, tool filtering,
                    // credential resolution, Cedar policy, audit logging.
                    if let Err(e) = mitm_tunnel(
                        upgraded,
                        state_clone,
                        host_clone,
                        port,
                        source_ip,
                        connect_proxy_auth,
                    )
                    .await
                    {
                        warn!("MITM tunnel error for {host}: {e}");
                    }
                } else {
                    // Non-LLM domain: blind TCP tunnel — no TLS interception,
                    // no inspection, no CA cert needed. Zero overhead.
                    if let Err(e) = blind_tunnel(upgraded, &host_clone, port).await {
                        // Connection reset / client disconnect is normal — only
                        // warn on unexpected errors.
                        if !is_benign_tunnel_error(&e) {
                            warn!("blind tunnel error for {host}: {e}");
                        }
                    }
                }
            }
            Err(e) => warn!("upgrade error for CONNECT {host}: {e}"),
        }
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        .unwrap_or_else(|_| Response::new(empty_body())))
}

/// Blind TCP tunnel: connect to upstream and copy bytes bidirectionally.
/// No TLS interception, no inspection, no CA cert. Used for non-LLM traffic
/// when the proxy operates as system-wide HTTPS_PROXY.
async fn blind_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    host: &str,
    port: u16,
) -> Result<(), AgentumError> {
    let addr = format!("{host}:{port}");
    let mut upstream = TcpStream::connect(&addr)
        .await
        .map_err(|e| AgentumError::Gateway(format!("blind tunnel connect to {addr}: {e}")))?;

    let mut client = TokioIo::new(upgraded);

    // copy_bidirectional shuttles bytes between client and upstream
    // without any inspection. Returns when either side closes.
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map_err(|e| AgentumError::Gateway(format!("blind tunnel copy for {addr}: {e}")))?;

    Ok(())
}

/// Check if a tunnel error is benign (connection reset, broken pipe, etc.)
/// These are normal when clients close connections early.
fn is_benign_tunnel_error(e: &AgentumError) -> bool {
    let msg = e.to_string();
    msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("Connection reset")
        || msg.contains("Broken pipe")
}

/// Full MITM TLS tunnel: terminate TLS on both sides, inspect traffic.
///
/// `connect_proxy_auth` carries the `Proxy-Authorization` header from the
/// outer CONNECT request.  HTTP clients only send this header on CONNECT,
/// not on inner tunneled requests, so we thread it here and inject it into
/// each inner request's [`RequestContext`] for enforcer authentication.
async fn mitm_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    state: Arc<GatewayState>,
    host: String,
    port: u16,
    source_ip: String,
    connect_proxy_auth: Option<String>,
) -> Result<(), AgentumError> {
    // Look up cached TlsAcceptor for this host; build and cache on first CONNECT.
    // `entry().or_try_insert_with()` performs the lookup and conditional-insert
    // under a single shard lock, eliminating the TOCTOU window that the previous
    // get→insert two-step had: two concurrent CONNECTs to the same host could
    // both miss the cache, both generate a cert (wasted CPU), and the loser's
    // insert would silently overwrite the winner's already-cached acceptor.
    let acceptor = state
        .tls_acceptor_cache
        .entry(host.clone())
        .or_try_insert_with(|| {
            let host_cert = state.local_ca.issue_for_host(&host)?;
            let tls_config = build_server_tls_config(&host_cert.cert_pem, &host_cert.key_pem)?;
            Ok::<TlsAcceptor, AgentumError>(TlsAcceptor::from(Arc::new(tls_config)))
        })?
        .clone();

    // Wrap the upgraded stream in a TokioIo adapter for rustls
    let io = TokioIo::new(upgraded);
    let client_stream = acceptor
        .accept(io)
        .await
        .map_err(|e| AgentumError::Gateway(format!("TLS accept for {host}: {e}")))?;

    let upstream_addr = format!("{host}:{port}");

    // ── WebSocket-capable hosts: force H1.1 ────────────────────────────────────
    // Hosts that use WebSocket (e.g. chatgpt.com for Codex CLI) must use H1.1
    // because WebSocket upgrade is an H1.1-only mechanism. Bypass the H2 cache
    // and ALPN negotiation for these hosts so the connection goes through the
    // H1.1 path where the WebSocket upgrade handler lives.
    // ── Operator-pinned H1.1 hosts ─────────────────────────────────────────
    // Some upstreams (e.g. api.firecrawl.dev) misbehave on the gateway's
    // H1→H2 translation path — most commonly returning a 308 self-redirect
    // that loops the client's HTTP library. Operators can pin those hosts
    // to the same H1.1 bytes-passthrough path WebSocket hosts use, via
    // `AGENTUM__GATEWAY_FORCE_H1_HOSTS`. Cedar/audit still apply (this is a
    // protocol decision, not an enforcement bypass).
    let force_h1 = is_websocket_host(&host) || state.force_h1_hosts.matches(&host);

    // ── Fast path: previously detected H2 host ───────────────────────────────
    // After the first ALPN probe, protocol_cache stores the result so all
    // subsequent tunnels to the same host skip detection entirely.
    if !force_h1
        && state.protocol_cache.get(&upstream_addr).as_deref() == Some(&UpstreamProtocol::H2)
    {
        return proxy_h2_upstream(
            client_stream,
            state,
            host,
            upstream_addr,
            source_ip,
            connect_proxy_auth,
        )
        .await;
    }

    // ── H1.1 / first-contact path ─────────────────────────────────────────────
    // Try the H1.1 idle pool first; on a miss, open a fresh TLS connection
    // using the H2-capable connector so we can probe ALPN.
    let upstream_stream = if let Some(pooled) = state.upstream_pool.acquire(&upstream_addr) {
        // Previously confirmed H1.1 — use pooled stream directly.
        pooled
    } else {
        // Cold connect — use h2_connector (ALPN ["h2","http/1.1"]) to detect the
        // protocol once; result is cached for all future connections to this host.
        // For forced H1.1 hosts (WebSocket-capable), use tls_connector instead
        // to avoid H2 ALPN negotiation.
        let connector = if force_h1 {
            &state.tls_connector
        } else {
            &state.h2_connector
        };
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| AgentumError::Gateway(format!("invalid server name {host}: {e}")))?;
        // Route through upstream corporate proxy when configured.
        let upstream_tcp =
            connect_upstream_tcp(&upstream_addr, state.upstream_proxy.as_deref()).await?;
        // Disable Nagle + enable TCP_QUICKACK on the upstream side.
        set_upstream_sock_opts(&upstream_tcp);

        let fresh = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            connector.connect(server_name, upstream_tcp),
        )
        .await
        .map_err(|_| AgentumError::Gateway(format!("TLS handshake timed out after 15s: {host}")))?
        .map_err(|e| AgentumError::Gateway(format!("TLS connect to {host}: {e}")))?;

        // Detect and permanently cache the negotiated protocol for this host.
        let protocol = if force_h1 {
            UpstreamProtocol::Http11
        } else {
            detect_protocol(&fresh)
        };
        if !force_h1 {
            state.protocol_cache.insert(upstream_addr.clone(), protocol);
        }

        if protocol == UpstreamProtocol::H2 {
            // Promote the fresh TLS stream to an H2 multiplexed connection,
            // adopt it into the pool, then route to the H2 handler.
            // `fresh` is consumed here — we return early either way.
            match build_h2_from_tls(&upstream_addr, fresh, Arc::clone(&state.http2_pool)).await {
                Ok(sender) => {
                    state.http2_pool.adopt(upstream_addr.clone(), sender);
                    return proxy_h2_upstream(
                        client_stream,
                        state,
                        host,
                        upstream_addr,
                        source_ip,
                        connect_proxy_auth,
                    )
                    .await;
                }
                Err(e) => {
                    warn!(host, error = %e, "H2 handshake failed after ALPN h2 — clearing cache");
                    state.protocol_cache.remove(&upstream_addr);
                    return Err(AgentumError::Gateway(e));
                }
            }
        }

        // H1.1 — pre-fill the pool so the next tunnel to this host is warm.
        spawn_upstream_pre_fill(host.clone(), port, state.clone());
        fresh
    };

    // Proxy one H1.1 request/response cycle; receive stream back if healthy.
    let returned = proxy_tls_streams(
        client_stream,
        upstream_stream,
        state.clone(),
        host,
        source_ip,
        connect_proxy_auth,
    )
    .await?;
    if let Some(stream) = returned {
        state.upstream_pool.release(upstream_addr, stream);
    }

    Ok(())
}

/// Handle a CONNECT tunnel where the upstream server negotiated HTTP/2 via ALPN.
///
/// # Protocol path
///
/// ```text
/// browser/agent  ──H1.1 bytes──►  client_stream (MITM TLS)
///                                        │ h1_to_h2_request()
///                                        ▼
///                              H2 SendRequest (http2_pool)
///                                        │ send_request()
///                                        ▼
///                              upstream server (H2 over TLS)
///                                        │ h2_response_to_h1_bytes()
///                                        ▼
///                              client_stream ◄── H1.1 wire bytes
/// ```
///
/// Like `proxy_tls_streams`, this function loops over HTTP/1.1 keep-alive
/// requests.  Each request is translated to an H2 stream, dispatched, and the
/// response translated back to HTTP/1.1 wire format for the browser/agent.
///
/// # Connection recovery
///
/// If the H2 pool slot is None (GOAWAY or idle timeout), a new H2 connection
/// is established transparently before the first request.
async fn proxy_h2_upstream<S1>(
    mut client: S1,
    state: Arc<GatewayState>,
    host: String,
    upstream_addr: String,
    source_ip: String,
    connect_proxy_auth: Option<String>,
) -> Result<(), AgentumError>
where
    S1: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Acquire read buffers from the shared pool — same pattern as proxy_tls_streams.
    let mut req_buf = state.buffer_pool.acquire_req();
    if req_buf.len() < REQ_BUF_CAP {
        req_buf.resize(REQ_BUF_CAP, 0);
    }

    // Per-tunnel memoisation of Allow decisions — same design as proxy_tls_streams.
    // Arc<Vec<String>> so memo-hit clone is a single atomic increment (~5 ns).
    struct TunnelMemo {
        auth_header: String,
        method: String,
        path: String,
        agent_id: String,
        session_id: String,
        data_classes_cleared: Arc<Vec<String>>,
        llm_provider: Option<agentum_llm_filter::LlmProvider>,
        declared_tools: Arc<Vec<String>>,
        tenant_id: String,
        trust_level: String,
        /// The session's user record, `context.user` of the tool calls.
        user: Option<serde_json::Value>,
    }
    let mut tunnel_memo: Option<TunnelMemo> = None;

    loop {
        // Bounded keep-alive read — defeats the zero-send tunnel leak.
        // Treats timeout as a graceful client close so
        // the tunnel is torn down deterministically rather than pinning a
        // Tokio task indefinitely.
        let n = match tokio::time::timeout(
            std::time::Duration::from_secs(TUNNEL_READ_TIMEOUT_SECS),
            read_http_message(&mut client, &mut req_buf),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                warn!(
                    timeout_secs = TUNNEL_READ_TIMEOUT_SECS,
                    "mitm tunnel client read timed out; closing"
                );
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(()); // client closed
        }

        let req_bytes = &req_buf[..n];

        // Single httparse pass — same pattern as proxy_tls_streams.
        let parsed = parse_request_once(req_bytes);
        let method = parsed.method;
        let path = parsed.path;
        let auth_header = parsed.authorization;

        // Pre-compute header boundary once per request — shared between llm_provider
        // detection, body_complete check, and apply_tunnel_enforcement.  Eliminates
        // two redundant find_header_end calls on the LLM request hot path.
        let hdr_end = find_header_end(req_bytes).map(|p| p + 4).unwrap_or(n);
        // Set by the Allow branch when the path matches an LLM provider; None
        // on non-LLM traffic and on memo-hit requests (body differs per request).
        let mut pre_parsed_body: Option<serde_json::Value> = None;

        // ── Enforcement (same memo-logic as proxy_tls_streams) ───────────────
        // The block result is intentionally unused — data_classes_cleared is
        // stored inside tunnel_memo for use by the response scanner path;
        // the outer binding just drives the labeled-break control flow.
        let _data_classes_cleared: Arc<Vec<String>> = 'enforce: {
            if let Some(ref memo) = tunnel_memo {
                // String: PartialEq<str> — no allocation for comparison.
                if memo.auth_header == auth_header && memo.method == method && memo.path == path {
                    // Memo hit, but the agent's lifecycle status may have
                    // flipped (suspended/quarantined/decommissioned) since
                    // the tunnel was authenticated. The CONNECT-time check
                    // is one-shot; without this re-validation, an operator
                    // clicking Suspend in the UI doesn't actually stop
                    // traffic on already-open keep-alive tunnels (HTTP/2
                    // multiplexes hundreds of requests over one tunnel,
                    // making this a real and dangerous gap).
                    //
                    // The registry lookup is cache-only on the hot path
                    // (~200 ns moka hit). On status change the API-side
                    // `update_status` calls `cache.invalidate(agent_id)`
                    // — the next lookup re-fetches from DB and we deny.
                    if let Ok(uuid) = uuid::Uuid::parse_str(&memo.agent_id) {
                        if let Ok(agent) = state.enforcer().registry().lookup(&uuid).await {
                            if agent.status != agentum_core::models::agent::AgentStatus::Active {
                                // reason: defensive invalidation — control flow
                                // currently always returns/breaks below in both
                                // Enforce and Observe paths, but a future edit
                                // that drops the early `return` must not see a
                                // stale memo. Cheap belt-and-braces.
                                #[allow(unused_assignments)]
                                {
                                    tunnel_memo = None;
                                }
                                if state.mode == GatewayMode::Enforce {
                                    let reason = format!("agent is not active: {}", agent.status);
                                    let body = blocked_body(&reason);
                                    let response = format!(
                                        "HTTP/1.1 403 Blocked\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        body.len(),
                                        body,
                                    );
                                    client
                                        .write_all(response.as_bytes())
                                        .await
                                        .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                                    return Ok(());
                                }
                            } else {
                                break 'enforce Arc::clone(&memo.data_classes_cleared);
                            }
                        } else {
                            break 'enforce Arc::clone(&memo.data_classes_cleared);
                        }
                    } else {
                        break 'enforce Arc::clone(&memo.data_classes_cleared);
                    }
                }
            }

            // Shadow detection for H2 tunnel (same pattern as H1.1).
            if let Some(ua) = parsed.user_agent {
                if let Err(e) = state
                    .shadow
                    .inspect(Some(ua), &source_ip, &host, None)
                    .await
                {
                    tracing::debug!(error = %e, "shadow probe error in H2 tunnel");
                }
            }

            // Prefer the CONNECT-level proxy_auth over any inner-request
            // Proxy-Authorization (inner requests rarely carry one inside a
            // CONNECT tunnel).  This lets the enforcer authenticate every
            // inner request using the tunnel owner's proxy token.
            let effective_proxy_auth = if parsed.proxy_authorization.is_empty() {
                connect_proxy_auth.clone()
            } else {
                Some(parsed.proxy_authorization.to_string())
            };

            let ctx = crate::enforcer::RequestContext {
                authorization: if auth_header.is_empty() {
                    None
                } else {
                    Some(auth_header.to_string())
                },
                proxy_authorization: effective_proxy_auth,
                user_agent: parsed.user_agent.map(str::to_string),
                body: String::from_utf8_lossy(req_bytes).into_owned(),
                target_host: host.clone(),
                method: method.to_string(),
                path: path.to_string(),
                source_ip: Some(source_ip.clone()),
            };

            let decision = state.enforcer().enforce(&ctx).await;
            match decision {
                crate::enforcer::EnforcerDecision::Deny {
                    reason,
                    status_code,
                    headers,
                } => {
                    tunnel_memo = None;
                    if state.mode == GatewayMode::Enforce {
                        let body = blocked_body(&reason);
                        let extra = render_extra_headers(&headers);
                        let response = format!(
                            "HTTP/1.1 {status_code} Blocked\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{}",
                            body.len(),
                            body,
                        );
                        client
                            .write_all(response.as_bytes())
                            .await
                            .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                        return Ok(());
                    }
                    warn!(host, reason, "H2 policy deny (observe mode — forwarding)");
                    break 'enforce Arc::new(vec![]);
                }
                crate::enforcer::EnforcerDecision::Allow {
                    agent_id,
                    session_id: sess_id,
                    data_classes_cleared,
                    declared_tools,
                    tenant_id: tid,
                    trust_level: tl,
                    user,
                } => {
                    state
                        .ebpf_cache
                        .warm(parse_src_ip(&source_ip), &agent_id, 60);
                    // Record successful interception so the
                    // dashboard can show "last seen X ago via https-proxy".
                    state.interception_health.observe(
                        &agent_id,
                        &source_ip,
                        crate::interception_health::TrafficMode::HttpsProxy,
                    );
                    // Detect LLM provider from path (cheap hint).
                    // Parse body once here and store in pre_parsed_body so
                    // apply_tunnel_enforcement can reuse it — no second from_slice.
                    let llm_provider =
                        agentum_llm_filter::detect_provider(&host, path).and_then(|hint| {
                            let body =
                                serde_json::from_slice::<serde_json::Value>(&req_bytes[hdr_end..])
                                    .ok();
                            let provider = body
                                .as_ref()
                                .and_then(|b| agentum_llm_filter::confirm_llm_request(hint, b));
                            pre_parsed_body = body;
                            provider
                        });
                    let cleared = Arc::new(data_classes_cleared);
                    tunnel_memo = Some(TunnelMemo {
                        auth_header: auth_header.to_string(),
                        method: method.to_string(),
                        path: path.to_string(),
                        agent_id,
                        session_id: sess_id,
                        data_classes_cleared: Arc::clone(&cleared),
                        llm_provider,
                        declared_tools: Arc::new(declared_tools),
                        tenant_id: tid,
                        trust_level: tl,
                        user,
                    });
                    break 'enforce cleared;
                }
            }
        };

        // ── Request-side DLP (GR-02) ─────────────────────────────────────
        // Runs on EVERY request through the tunnel — including memo-hit
        // keep-alive repeats, which previously skipped scanning entirely
        // (the scans lived inside the memo-miss Allow arm only). Identity
        // comes from tunnel_memo, which is Some on both the Allow and
        // memo-hit paths; it is None only on the observe-mode Deny
        // pass-through, which was never scanned before either.
        if let Some(ref memo) = tunnel_memo {
            if let Some(p) = memo.llm_provider {
                let outcome = run_request_dlp_scans(
                    p,
                    &req_bytes[hdr_end..],
                    &state,
                    &memo.agent_id,
                    &memo.session_id,
                    &memo.tenant_id,
                    &host,
                );
                if let Some(resp) = dlp_enforcement_response(state.mode, &outcome) {
                    if let agentum_mitm_core::body_filter::DlpOutcome::Block {
                        severity,
                        reason,
                        ..
                    } = &outcome
                    {
                        warn!(
                            host,
                            severity = ?severity,
                            reason = reason.as_str(),
                            "request DLP block: short-circuiting (H2 tunnel)"
                        );
                    }
                    client
                        .write_all(resp.as_bytes())
                        .await
                        .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                    return Ok(());
                }
                if let agentum_mitm_core::body_filter::DlpOutcome::Block {
                    severity, reason, ..
                } = &outcome
                {
                    warn!(
                        host,
                        severity = ?severity,
                        reason = reason.as_str(),
                        "request DLP block (observe mode — forwarding)"
                    );
                }
            }
        }

        // ── Credential resolution + tool schema filtering ───────────
        // hdr_end pre-computed above — no second find_header_end call needed.
        let h2_body_declared = parse_content_length_bytes(req_bytes);
        let h2_body_buffered = n.saturating_sub(hdr_end);
        let h2_body_complete = h2_body_declared > 0 && h2_body_declared <= h2_body_buffered;

        let enforced = apply_tunnel_enforcement(
            req_bytes,
            &state,
            &host,
            tunnel_memo
                .as_ref()
                .map(|m| m.agent_id.as_str())
                .unwrap_or(""),
            tunnel_memo
                .as_ref()
                .map(|m| m.session_id.as_str())
                .unwrap_or(""),
            tunnel_memo
                .as_ref()
                .map(|m| m.tenant_id.as_str())
                .unwrap_or(""),
            h2_body_complete,
            hdr_end,
            pre_parsed_body,
        )
        .await;

        let modified_bytes_h2: Option<Vec<u8>> = match enforced {
            TunnelEnforcementResult::Unchanged => None,
            TunnelEnforcementResult::Modified(m) => Some(m),
            TunnelEnforcementResult::Blocked {
                status_code,
                reason,
            } => {
                let body = blocked_body(&reason);
                let response = format!(
                    "HTTP/1.1 {status_code} Blocked\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body,
                );
                client
                    .write_all(response.as_bytes())
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                return Ok(());
            }
        };

        let h2_input_orig = modified_bytes_h2.as_deref().unwrap_or(req_bytes);

        // Strip `Accept-Encoding` for LLM hosts so the upstream returns
        // identity-encoded responses. The H1.1 path already does this
        // (`proxy_tls_streams` line 1371) — we mirror it here so the
        // stream-forwarding loop further down (`body.frame().await` →
        // `client.write_all(data)`) sees frame-aligned plain bytes
        // instead of arbitrary gzip-block boundaries.
        //
        // Without this, the H1 client reading the tunnel sees a
        // `Content-Encoding: gzip` header followed by a stream of
        // gzipped bytes that don't align with H2 DATA frame boundaries.
        // Browser/SDK gzip decoders need a full gzip "member" (header +
        // deflate stream + trailer) before they can yield decoded bytes
        // — for SSE, that doesn't happen until the upstream eventually
        // closes the stream. Result: the client's `await reader.read()`
        // hangs indefinitely while the LLM is streaming chunks live.
        // (Repro: streaming chat completion with `Accept-Encoding: gzip`
        // → status 200, `for await body` yields zero chunks for 30+ s;
        // same call with `Accept-Encoding: identity` → first chunk in
        // ~200 ms, completes normally.)
        //
        // The H2 path uses a fresh `is_llm_provider` check rather than
        // re-using `tunnel_memo`, because for the very first request in
        // a tunnel the memo is still `None` (it gets populated by
        // `apply_tunnel_enforcement` we just called above). Re-evaluating
        // here keeps the strip decision aligned with the gating decision.
        let strip_ae_h2 = crate::tool_filter::detect_provider(&host).is_some();
        let h2_input_owned: Option<Vec<u8>> = if strip_ae_h2 {
            strip_accept_encoding(h2_input_orig)
        } else {
            None
        };
        let h2_input = h2_input_owned.as_deref().unwrap_or(h2_input_orig);

        // ── Translate H1.1 → H2 and dispatch ────────────────────────────────
        let h2_req = match h1_to_h2_request(h2_input, "https") {
            Ok(r) => r,
            Err(e) => {
                warn!(host, error = %e, "H2 request translation failed");
                let body = format!("h2 translate error: {e}");
                let response = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                client
                    .write_all(response.as_bytes())
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                return Ok(());
            }
        };

        // Acquire H2 sender — reconnect if the connection was GOAWAY'd.
        let mut sender = match state.http2_pool.acquire(&upstream_addr) {
            Some(slot) => slot.sender,
            None => {
                match build_new_h2_conn(
                    &upstream_addr,
                    &state.h2_connector,
                    Arc::clone(&state.http2_pool),
                    state.upstream_proxy.as_deref(),
                )
                .await
                {
                    Ok(s) => {
                        state.http2_pool.adopt(upstream_addr.clone(), s.clone());
                        s
                    }
                    Err(e) => {
                        return Err(AgentumError::Gateway(format!(
                            "H2 reconnect to {upstream_addr}: {e}"
                        )))
                    }
                }
            }
        };

        let resp = match sender.send_request(h2_req).await {
            Ok(r) => r,
            Err(e) => {
                warn!(host, error = %e, "H2 send_request failed");
                state.http2_pool.invalidate(&upstream_addr);
                return Err(AgentumError::Gateway(format!(
                    "H2 request to {upstream_addr}: {e}"
                )));
            }
        };

        // ── Stream H2 response → H1.1 to client (chunked framing) ─────────
        // Write headers immediately, then stream body frames as they arrive
        // — chunk-encoded so the H1 client knows where the body ends.
        //
        // Why chunked: hyper's H2 client returns body frames as they're
        // received over the wire, but H2's per-stream END_STREAM signal
        // doesn't translate to anything on a plain H1 socket. Without
        // an H1 framing mechanism the client (curl, openai-node, undici,
        // axios) reads bytes forever and `for await body` never resolves.
        // The two valid framings here are `Content-Length: N` (requires
        // buffering, defeats streaming) and `Transfer-Encoding: chunked`
        // (frame-by-frame, what every H1 streaming proxy uses). We pick
        // chunked.
        //
        // Headers we strip on the way through:
        //  * `content-length`  — we don't know the total length, and
        //    forwarding the upstream's value (sometimes wrong, see the
        //    `h2_response_to_h1_bytes` doc on Firecrawl's mismatched
        //    declared length) corrupts framing.
        //  * `transfer-encoding`  — H2 doesn't carry it, but defensive.
        //  * `:`-prefixed pseudo-headers  — H2 only.
        //  * `connection`/`keep-alive`/etc — hop-by-hop per RFC 7230 §6.1.
        {
            let status = resp.status();
            let reason = status.canonical_reason().unwrap_or("OK");
            let headers = resp.headers().clone();

            // Detect SSE (text/event-stream) before consuming the body so
            // we can branch into the LLM streaming filter when appropriate.
            // Some upstreams send `Content-Type: text/event-stream;
            // charset=utf-8` so match by prefix, not equality.
            let is_sse_response = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|s| {
                    s.trim_start()
                        .to_ascii_lowercase()
                        .starts_with("text/event-stream")
                })
                .unwrap_or(false);
            // Bedrock Converse streams use AWS binary framing
            // (`application/vnd.amazon.eventstream`), not text/event-stream
            // (PASS2-BEDROCK-01). Detect it so the H2 filter routes Bedrock to
            // the binary decoder instead of the SSE parser.
            let is_amazon_event_stream = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_ascii_lowercase().contains("vnd.amazon.eventstream"))
                .unwrap_or(false);

            let mut header_buf = format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason);
            for (name, value) in &headers {
                let n = name.as_str();
                if n.starts_with(':') {
                    continue; // skip H2 pseudo-headers
                }
                let lname = n.to_ascii_lowercase();
                if matches!(
                    lname.as_str(),
                    "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "keep-alive"
                        | "proxy-connection"
                        | "te"
                        | "trailer"
                        | "upgrade"
                ) {
                    continue;
                }
                let v = value.to_str().unwrap_or("");
                use std::fmt::Write as _;
                let _ = write!(header_buf, "{}: {}\r\n", n, v);
            }
            header_buf.push_str("Transfer-Encoding: chunked\r\n");
            header_buf.push_str("\r\n");
            client
                .write_all(header_buf.as_bytes())
                .await
                .map_err(|e| AgentumError::Gateway(e.to_string()))?;

            // ── LLM SSE filter integration ──────────────────────────────
            // When the H2 upstream response is text/event-stream from a
            // recognised LLM provider AND the tunnel was authenticated to
            // an agent (so we know the declared_tools list), route the
            // stream through `llm_filter_sse_stream_impl`. The filter
            // parses tool_call SSE events, evaluates them against
            // declared_tools / Cedar, strips disallowed ones, and writes
            // the surviving events back to the client as HTTP/1.1 chunks
            // (it owns the chunked framing including the terminal
            // "0\r\n\r\n"). Without this, H2 LLM responses bypassed the
            // filter entirely — the gap that hid the declared_tools
            // enforcement contract for LibreChat-class web-app agents.
            //
            // Two adapters bridge the impedance mismatch:
            //   * `H2BodyReader`: hyper Incoming → AsyncRead so the
            //     SSE filter (which wants AsyncRead) can read frames.
            //   * The filter writes HTTP/1.1 chunks directly to `client`,
            //     so we don't double-frame.
            let memo_provider = tunnel_memo.as_ref().and_then(|m| m.llm_provider);
            let body = resp.into_body();
            // GR-03 (cloud half): the H2 SSE tool-call filter (declared_tools /
            // Cedar Gates 1+2) defaults ON. Leaving HTTP/2 LLM responses on the
            // legacy verbatim-frame fast path was an ALPN-negotiated bypass of
            // tool-call enforcement, so safe-by-default now wins. The env var is
            // an explicit OPT-OUT (`AGENTUM__H2_LLM_FILTER=0|false|no|off`),
            // retained — env-gated rather than build-time feature-flagged — so an
            // operator can roll back instantly without a rebuild if a streaming
            // regression slips through (e.g. JuspayGrid + claude-sonnet-4-6
            // reasoning_content events). Disabling it warns loudly, once.
            let h2_filter_enabled =
                h2_llm_filter_enabled(std::env::var("AGENTUM__H2_LLM_FILTER").ok().as_deref());
            if !h2_filter_enabled {
                static H2_FILTER_DISABLED_WARNED: std::sync::Once = std::sync::Once::new();
                H2_FILTER_DISABLED_WARNED.call_once(|| {
                    tracing::warn!(
                        "AGENTUM__H2_LLM_FILTER is explicitly disabled — HTTP/2 LLM responses \
                         BYPASS the SSE tool-call filter (declared_tools / Cedar Gates 1+2). \
                         Do not run enforce-mode production with this opt-out set; unset the \
                         variable to restore the safe default."
                    );
                });
            }
            // Route streaming LLM responses through the filter: either a
            // text/event-stream (OpenAI/Anthropic) or a Bedrock Converse binary
            // event-stream. The Bedrock branch only triggers when the provider
            // is BedrockConverse so a stray vnd.amazon.eventstream from another
            // provider doesn't get mis-decoded.
            let is_bedrock_event_stream = is_amazon_event_stream
                && memo_provider == Some(agentum_llm_filter::LlmProvider::BedrockConverse);
            let route_through_filter = h2_filter_enabled
                && (is_sse_response || is_bedrock_event_stream)
                && memo_provider.is_some()
                && tunnel_memo.is_some();

            if route_through_filter {
                let provider = memo_provider.unwrap();
                let memo = tunnel_memo.as_ref().unwrap();
                // Pick up live edits to declared_tools without
                // forcing the agent (or its CONNECT tunnel) to restart.
                let live_declared_tools = refresh_declared_tools(
                    state.enforcer.registry(),
                    &memo.agent_id,
                    &memo.declared_tools,
                )
                .await;
                tracing::info!(
                    host = %host,
                    provider = ?provider,
                    declared_tools_n = live_declared_tools.len(),
                    bedrock_event_stream = is_bedrock_event_stream,
                    "H2 SSE filter: entering — declared_tools enforcement active [MARKER_GATE2_v3]",
                );
                let mut body_reader = H2BodyReader::new(body);
                let filter_start = std::time::Instant::now();
                let result = if is_bedrock_event_stream {
                    llm_filter_bedrock_event_stream_impl(
                        &mut body_reader,
                        &mut client,
                        &memo.agent_id,
                        &memo.session_id,
                        &memo.tenant_id,
                        &live_declared_tools,
                        &memo.trust_level,
                        memo.user.as_ref(),
                        &state,
                        &host,
                    )
                    .await
                } else {
                    llm_filter_sse_stream_impl(
                        &mut body_reader,
                        &mut client,
                        provider,
                        &memo.agent_id,
                        &memo.session_id,
                        &memo.tenant_id,
                        &live_declared_tools,
                        &memo.trust_level,
                        memo.user.as_ref(),
                        &state,
                        &host,
                    )
                    .await
                };
                tracing::info!(
                    host = %host,
                    elapsed_ms = filter_start.elapsed().as_millis() as u64,
                    upstream_bytes_read = body_reader.total_bytes_read(),
                    "H2 SSE filter: exited",
                );
                if let Err(e) = result {
                    warn!(host, error = %e, "H2 SSE filter failed");
                    // Filter may have written partial output. Best we can
                    // do is leave the connection in a closed state — let
                    // the loop exit on the next read failure rather than
                    // try to recover the framing mid-stream.
                }
            } else {
                // Non-LLM or non-SSE response: stream H2 DATA frames as
                // chunked HTTP/1.1 verbatim (the legacy fast path). This
                // is also the path for LLM responses we couldn't identify
                // (no provider, no memo, etc.) — preserves streaming UX
                // when filtering is impossible.
                use http_body_util::BodyExt;
                let mut body = body;
                let mut stream_failed = false;
                while let Some(frame) = body.frame().await {
                    match frame {
                        Ok(frame) => {
                            if let Some(data) = frame.data_ref() {
                                if data.is_empty() {
                                    continue;
                                }
                                // Chunk = "<hex-len>\r\n<data>\r\n"
                                let size_line = format!("{:x}\r\n", data.len());
                                let write_res = async {
                                    client.write_all(size_line.as_bytes()).await?;
                                    client.write_all(data).await?;
                                    client.write_all(b"\r\n").await
                                }
                                .await;
                                if let Err(e) = write_res {
                                    warn!(host, error = %e, "client write failed during stream");
                                    stream_failed = true;
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            warn!(host, error = %e, "H2 body frame error");
                            stream_failed = true;
                            break;
                        }
                    }
                }
                if !stream_failed {
                    // Final chunk: zero-length terminator. Failure here means
                    // the client already closed the socket — log and move on.
                    if let Err(e) = client.write_all(b"0\r\n\r\n").await {
                        warn!(host, error = %e, "final chunk write failed");
                    }
                }
            }
        }

        // Honor Connection: close — pre-computed boolean from parse_request_once.
        if parsed.connection_close {
            return Ok(());
        }
    }
}

// ─── Tunnel enforcement helpers ──────────────────────────────────────────────

/// Result of applying credential resolution + tool filtering on raw request bytes.
enum TunnelEnforcementResult {
    /// Request unchanged — forward original bytes.
    Unchanged,
    /// Request modified — forward these new bytes instead.
    Modified(Vec<u8>),
    /// Request blocked — send error response to client.
    Blocked { status_code: u16, reason: String },
}

/// Extract all HTTP headers from raw H1.1 bytes as `(name, value)` pairs.
fn extract_headers_from_raw(raw: &[u8]) -> Vec<(String, String)> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(raw);

    req.headers
        .iter()
        .filter(|h| !h.name.is_empty())
        .map(|h| {
            (
                h.name.to_string(),
                std::str::from_utf8(h.value).unwrap_or("").to_string(),
            )
        })
        .collect()
}

/// Apply credential resolution and the `force_non_streaming` rewrite to raw
/// HTTP/1.1 request bytes. (R23 §8.1 retired the request-side tool-schema
/// strip; `_agent_id` / `_session_id` fed its audit events.)
///
/// Called from both `proxy_tls_streams` (H1.1) and `proxy_h2_upstream` (H2) to
/// ensure MITM tunnel traffic gets the same enforcement as `handle_http`.
///
/// `body_complete` indicates whether the buffer contains the full request body.
/// The body rewrite is skipped when the body is incomplete (large uploads).
// reason: tunnel enforcement is invoked from both H1 and H2 paths; every parameter
// is a distinct buffer / state / host field needed for the enforcement decision.
// Bundling adds a struct without simplifying either call site.
#[allow(clippy::too_many_arguments)]
async fn apply_tunnel_enforcement(
    req_bytes: &[u8],
    state: &GatewayState,
    host: &str,
    _agent_id: &str,
    _session_id: &str,
    tenant_id: &str,
    body_complete: bool,
    header_end: usize,
    pre_parsed_body: Option<serde_json::Value>,
) -> TunnelEnforcementResult {
    let body_bytes = &req_bytes[header_end..];

    let mut headers_modified = false;
    let mut raw_headers = extract_headers_from_raw(req_bytes);

    // ── Credential placeholder resolution ──────────────────────────
    if let Some(ref vault) = state.vault {
        if crate::credential_resolver::has_placeholders(&raw_headers) {
            // `tenant_id` is the authenticated caller's tenant; it scopes the
            // vault-lease lookup so a tenant cannot resolve another tenant's
            // lease.
            match crate::credential_resolver::resolve_headers(&raw_headers, vault, tenant_id).await
            {
                Ok(resolved) => {
                    for (name, value) in resolved {
                        if let Some(h) = raw_headers
                            .iter_mut()
                            .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                        {
                            h.1 = value;
                            headers_modified = true;
                        }
                    }
                }
                Err(e) => {
                    if state.mode == GatewayMode::Enforce {
                        return TunnelEnforcementResult::Blocked {
                            status_code: 401,
                            reason: format!("credential resolution failed: {e}"),
                        };
                    }
                    warn!(error = %e, "credential resolution failed (observe mode)");
                }
            }
        }
    }

    // ── force_non_streaming ────────────────────────────────────────
    // R23 §8.1: the request-side tool-schema strip is retired (Cedar decides
    // tool calls on the response side, `tool_authz`). The device policy's
    // `force_non_streaming` still rewrites `stream: true` for known LLM hosts.
    let mut new_body: Option<Vec<u8>> = None;

    let force_non_streaming = state
        .device_tool_policy
        .as_ref()
        .is_some_and(|p| p.force_non_streaming);
    if body_complete && force_non_streaming && crate::tool_filter::detect_provider(host).is_some() {
        // Use caller-supplied pre-parsed body when available (avoids a second
        // serde_json::from_slice on the LLM request hot path).
        let body_parsed = pre_parsed_body.or_else(|| serde_json::from_slice(body_bytes).ok());
        if let Some(mut body_json) = body_parsed {
            crate::tool_filter::override_streaming_if_needed(&mut body_json, true);
            if let Ok(serialized) = serde_json::to_vec(&body_json) {
                new_body = Some(serialized);
            }
        }
    }

    if !headers_modified && new_body.is_none() {
        return TunnelEnforcementResult::Unchanged;
    }

    // Rebuild the raw HTTP/1.1 request: request line + modified headers + body.
    let request_line_end = req_bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(req_bytes.len());
    let request_line = &req_bytes[..request_line_end + 1]; // includes \r\n

    let final_body = new_body.as_deref().unwrap_or(body_bytes);

    let mut result = Vec::with_capacity(req_bytes.len() + 128);
    result.extend_from_slice(request_line);

    let mut has_content_length = false;
    for (name, value) in &raw_headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
            if new_body.is_some() {
                // Update Content-Length to match modified body.
                result.extend_from_slice(b"Content-Length: ");
                result.extend_from_slice(final_body.len().to_string().as_bytes());
                result.extend_from_slice(b"\r\n");
                continue;
            }
        }
        result.extend_from_slice(name.as_bytes());
        result.extend_from_slice(b": ");
        result.extend_from_slice(value.as_bytes());
        result.extend_from_slice(b"\r\n");
    }

    // Add Content-Length if body was modified and header was absent.
    if new_body.is_some() && !has_content_length && !final_body.is_empty() {
        result.extend_from_slice(b"Content-Length: ");
        result.extend_from_slice(final_body.len().to_string().as_bytes());
        result.extend_from_slice(b"\r\n");
    }

    result.extend_from_slice(b"\r\n");
    result.extend_from_slice(final_body);

    TunnelEnforcementResult::Modified(result)
}

/// Pipe decrypted traffic between client and upstream, running enforcement on each request.
///
/// Loops over HTTP/1.1 keep-alive requests on the same CONNECT tunnel.
/// Returns `Ok(Some(upstream))` when the upstream connection can be returned to the pool,
/// or `Ok(None)` when it should be discarded (EOF or I/O error on the upstream side).
async fn proxy_tls_streams<S1>(
    mut client: S1,
    mut upstream: PooledStream,
    state: Arc<GatewayState>,
    host: String,
    source_ip: String,
    connect_proxy_auth: Option<String>,
) -> Result<Option<PooledStream>, AgentumError>
where
    S1: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Acquire pooled read buffers once per tunnel — reused across keep-alive requests.
    let mut req_buf = state.buffer_pool.acquire_req();
    if req_buf.len() < REQ_BUF_CAP {
        req_buf.resize(REQ_BUF_CAP, 0);
    }
    let mut resp_buf = state.buffer_pool.acquire_resp();
    if resp_buf.len() < RESP_BUF_CAP {
        resp_buf.resize(RESP_BUF_CAP, 0);
    }

    /// Per-tunnel memoized Allow decision.
    ///
    /// Within a keep-alive tunnel the same agent reuses the same JWT and
    /// typically issues repeated requests to the same (method, path) endpoint.
    /// Caching the Allow result avoids ~600 ns of DashMap lookups (JWT claim
    /// cache + Cedar decision cache) on every subsequent identical request.
    ///
    /// Invalidated when the Authorization header OR (method, path) changes.
    /// Per-tunnel memoized Allow decision.
    ///
    /// Within a keep-alive tunnel the same agent reuses the same JWT and
    /// typically issues repeated requests to the same (method, path) endpoint.
    /// Caching the Allow result avoids ~600 ns of DashMap lookups (JWT claim
    /// cache + Cedar decision cache) on every subsequent identical request.
    ///
    /// `data_classes_cleared` is `Arc<Vec<String>>` so the clone on memo-hit is
    /// a single atomic increment (~5 ns) instead of a Vec copy.
    ///
    /// Invalidated when the Authorization header OR (method, path) changes.
    struct TunnelMemo {
        auth_header: String,
        method: String,
        path: String,
        agent_id: String,
        session_id: String,
        data_classes_cleared: Arc<Vec<String>>,
        /// LLM provider detected from the tunnel's target host + request path.
        llm_provider: Option<agentum_llm_filter::LlmProvider>,
        declared_tools: Arc<Vec<String>>,
        tenant_id: String,
        trust_level: String,
        /// The session's user record, `context.user` of the tool calls.
        user: Option<serde_json::Value>,
    }

    let mut tunnel_memo: Option<TunnelMemo> = None;

    // Loop to handle HTTP/1.1 keep-alive: multiple requests per CONNECT tunnel.
    loop {
        // Read a complete HTTP/1.1 request (headers + body up to buffer capacity).
        // A single read() call is insufficient: TCP is a stream protocol and the
        // OS may deliver headers and body in separate segments.
        // Bounded by TUNNEL_READ_TIMEOUT_SECS — on timeout
        // treat as client close; the upstream connection is still pool-clean
        // (nothing in flight) so return it for reuse.
        let n = match tokio::time::timeout(
            std::time::Duration::from_secs(TUNNEL_READ_TIMEOUT_SECS),
            read_http_message(&mut client, &mut req_buf),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                warn!(
                    timeout_secs = TUNNEL_READ_TIMEOUT_SECS,
                    "tunnel client read timed out; closing tunnel, returning upstream to pool"
                );
                return Ok(Some(upstream));
            }
        };

        if n == 0 {
            return Ok(Some(upstream)); // client closed connection
        }

        let req_bytes = &req_buf[..n];

        // Single httparse pass — extracts method, path, Authorization,
        // User-Agent, and Connection in one header walk.  Replaces the previous
        // 4 separate parse_request_line / extract_header invocations.
        let parsed = parse_request_once(req_bytes);
        let method = parsed.method;
        let path = parsed.path;
        let auth_header = parsed.authorization; // "" if absent

        // Pre-compute header boundary once — shared between llm_provider detection,
        // body_complete check, and apply_tunnel_enforcement.  Eliminates two redundant
        // find_header_end calls on the LLM request hot path.
        let hdr_end = find_header_end(req_bytes).map(|p| p + 4).unwrap_or(n);
        let mut pre_parsed_body: Option<serde_json::Value> = None;

        // Tunnel-level memoization: if (auth, method, path) match the previous
        // request, skip the full enforce pipeline (~600 ns saved per request).
        let data_classes_cleared: Arc<Vec<String>> = 'enforce: {
            if let Some(ref memo) = tunnel_memo {
                // String: PartialEq<str> — no allocation for comparison.
                if memo.auth_header == auth_header && memo.method == method && memo.path == path {
                    // Mirror of the H2 path's memo-hit safety check: an
                    // operator clicking Suspend / Quarantine in the UI
                    // must take effect on already-open tunnels, not just
                    // on subsequent CONNECTs. Cache-only registry hit
                    // (~200 ns moka) makes this essentially free on the
                    // hot path; on status flip the moka invalidation done
                    // by `update_status` forces a DB re-fetch and the
                    // next request through the tunnel is denied.
                    if let Ok(uuid) = uuid::Uuid::parse_str(&memo.agent_id) {
                        if let Ok(agent) = state.enforcer().registry().lookup(&uuid).await {
                            if agent.status != agentum_core::models::agent::AgentStatus::Active {
                                // reason: defensive invalidation — see H1 path.
                                #[allow(unused_assignments)]
                                {
                                    tunnel_memo = None;
                                }
                                if state.mode == GatewayMode::Enforce {
                                    let reason = format!("agent is not active: {}", agent.status);
                                    let body = blocked_body(&reason);
                                    let response = format!(
                                        "HTTP/1.1 403 Blocked\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        body.len(),
                                        body,
                                    );
                                    client
                                        .write_all(response.as_bytes())
                                        .await
                                        .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                                    return Ok(Some(upstream));
                                }
                            } else {
                                break 'enforce Arc::clone(&memo.data_classes_cleared);
                            }
                        } else {
                            break 'enforce Arc::clone(&memo.data_classes_cleared);
                        }
                    } else {
                        break 'enforce Arc::clone(&memo.data_classes_cleared);
                    }
                }
            }

            // Cache miss (or first request) — run the full enforcer pipeline.

            // Shadow detection: fingerprint unauthenticated agents from
            // User-Agent before running the enforcer.  Only fires on cache
            // misses (same cadence as enforce), so the DB cost is amortized.
            if let Some(ua) = parsed.user_agent {
                if let Err(e) = state
                    .shadow
                    .inspect(
                        Some(ua),
                        &source_ip,
                        &host,
                        None, // no x-agent-id header in tunneled requests
                    )
                    .await
                {
                    tracing::debug!(error = %e, "shadow probe error in tunnel");
                }
            }

            // Prefer the CONNECT-level proxy_auth over any inner-request
            // Proxy-Authorization (inner requests rarely carry one inside a
            // CONNECT tunnel).
            let effective_proxy_auth = if parsed.proxy_authorization.is_empty() {
                connect_proxy_auth.clone()
            } else {
                Some(parsed.proxy_authorization.to_string())
            };

            let ctx = crate::enforcer::RequestContext {
                authorization: if auth_header.is_empty() {
                    None
                } else {
                    Some(auth_header.to_string())
                },
                proxy_authorization: effective_proxy_auth,
                user_agent: parsed.user_agent.map(str::to_string),
                body: String::from_utf8_lossy(req_bytes).into_owned(),
                target_host: host.clone(),
                method: method.to_string(),
                path: path.to_string(),
                source_ip: Some(source_ip.clone()),
            };

            let decision = state.enforcer().enforce(&ctx).await;
            match decision {
                crate::enforcer::EnforcerDecision::Deny {
                    reason,
                    status_code,
                    headers,
                } => {
                    // Invalidate memo on any Deny so a subsequent Allow is not
                    // short-circuited by a stale positive.
                    tunnel_memo = None;
                    if state.mode == GatewayMode::Enforce {
                        let body = blocked_body(&reason);
                        let extra = render_extra_headers(&headers);
                        let response = format!(
                            "HTTP/1.1 {status_code} Blocked\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{}",
                            body.len(),
                            body,
                        );
                        client
                            .write_all(response.as_bytes())
                            .await
                            .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                        return Ok(Some(upstream));
                    }
                    warn!(host, reason, "policy deny (observe mode — forwarding)");
                    break 'enforce Arc::new(vec![]);
                }
                crate::enforcer::EnforcerDecision::Allow {
                    agent_id,
                    session_id: sess_id,
                    data_classes_cleared,
                    declared_tools,
                    tenant_id: tid,
                    trust_level: tl,
                    user,
                } => {
                    // Write (src_ip, agent_id) to the eBPF warm-cache on first Allow.
                    state
                        .ebpf_cache
                        .warm(parse_src_ip(&source_ip), &agent_id, 60);
                    // Interception-health observation.
                    state.interception_health.observe(
                        &agent_id,
                        &source_ip,
                        crate::interception_health::TrafficMode::HttpsProxy,
                    );
                    // Detect LLM provider from path (cheap hint).
                    // Parse body once here and store in pre_parsed_body so
                    // apply_tunnel_enforcement can reuse it — no second from_slice.
                    let llm_provider =
                        agentum_llm_filter::detect_provider(&host, path).and_then(|hint| {
                            let body =
                                serde_json::from_slice::<serde_json::Value>(&req_bytes[hdr_end..])
                                    .ok();
                            let provider = body
                                .as_ref()
                                .and_then(|b| agentum_llm_filter::confirm_llm_request(hint, b));
                            pre_parsed_body = body;
                            provider
                        });
                    let cleared = Arc::new(data_classes_cleared);
                    tunnel_memo = Some(TunnelMemo {
                        auth_header: auth_header.to_string(),
                        method: method.to_string(),
                        path: path.to_string(),
                        agent_id,
                        session_id: sess_id,
                        data_classes_cleared: Arc::clone(&cleared),
                        llm_provider,
                        declared_tools: Arc::new(declared_tools),
                        tenant_id: tid,
                        trust_level: tl,
                        user,
                    });
                    break 'enforce cleared;
                }
            }
        };

        // ── Request-side DLP (GR-02) ─────────────────────────────────────
        // Runs on EVERY request through the tunnel — including memo-hit
        // keep-alive repeats, which previously skipped scanning entirely
        // (the scans lived inside the memo-miss Allow arm only). Identity
        // comes from tunnel_memo, which is Some on both the Allow and
        // memo-hit paths; it is None only on the observe-mode Deny
        // pass-through, which was never scanned before either. The 403 carries
        // Connection: close and we return the (clean, unforwarded) upstream to
        // the pool — exactly mirroring the policy-deny arm above.
        if let Some(ref memo) = tunnel_memo {
            if let Some(p) = memo.llm_provider {
                let outcome = run_request_dlp_scans(
                    p,
                    &req_bytes[hdr_end..],
                    &state,
                    &memo.agent_id,
                    &memo.session_id,
                    &memo.tenant_id,
                    &host,
                );
                if let Some(resp) = dlp_enforcement_response(state.mode, &outcome) {
                    if let agentum_mitm_core::body_filter::DlpOutcome::Block {
                        severity,
                        reason,
                        ..
                    } = &outcome
                    {
                        warn!(
                            host,
                            severity = ?severity,
                            reason = reason.as_str(),
                            "request DLP block: short-circuiting (H1 tunnel)"
                        );
                    }
                    client
                        .write_all(resp.as_bytes())
                        .await
                        .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                    return Ok(Some(upstream));
                }
                if let agentum_mitm_core::body_filter::DlpOutcome::Block {
                    severity, reason, ..
                } = &outcome
                {
                    warn!(
                        host,
                        severity = ?severity,
                        reason = reason.as_str(),
                        "request DLP block (observe mode — forwarding)"
                    );
                }
            }
        }

        // ── Log request details ─────────────────────────────────────────────
        tracing::info!(
            host,
            method,
            path,
            content_length = parse_content_length_bytes(req_bytes),
            llm_provider = ?tunnel_memo.as_ref().and_then(|m| m.llm_provider),
            "request intercepted"
        );

        // ── Request-side enforcement: credential resolution + tool schema filtering ──
        // Only runs when the request body was fully buffered (body_complete).
        // For oversize bodies the enforcement is skipped; we still forward and
        // rely on the response-side filter for safety.
        // hdr_end pre-computed above — no second find_header_end call needed.
        let enf_body_declared = parse_content_length_bytes(req_bytes);
        let enf_body_buffered = n.saturating_sub(hdr_end);
        let body_complete = enf_body_declared > 0 && enf_body_declared <= enf_body_buffered;

        let enforced = apply_tunnel_enforcement(
            req_bytes,
            &state,
            &host,
            tunnel_memo
                .as_ref()
                .map(|m| m.agent_id.as_str())
                .unwrap_or(""),
            tunnel_memo
                .as_ref()
                .map(|m| m.session_id.as_str())
                .unwrap_or(""),
            tunnel_memo
                .as_ref()
                .map(|m| m.tenant_id.as_str())
                .unwrap_or(""),
            body_complete,
            hdr_end,
            pre_parsed_body,
        )
        .await;

        let modified_bytes: Option<Vec<u8>> = match enforced {
            TunnelEnforcementResult::Unchanged => None,
            TunnelEnforcementResult::Modified(m) => Some(m),
            TunnelEnforcementResult::Blocked {
                status_code,
                reason,
            } => {
                let body = blocked_body(&reason);
                let response = format!(
                    "HTTP/1.1 {status_code} Blocked\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body,
                );
                client
                    .write_all(response.as_bytes())
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                return Ok(Some(upstream));
            }
        };

        let after_enforcement = modified_bytes.as_deref().unwrap_or(req_bytes);

        // Forward request to upstream.
        // When an LLM provider is detected, strip Accept-Encoding to prevent
        // the upstream from returning gzip/brotli content that would bypass
        // all content inspection (PII scan, tool-call filtering).  The agent's
        // HTTP client will still work — it just won't receive compressed responses.
        let forwarded_req = if tunnel_memo.as_ref().and_then(|m| m.llm_provider).is_some() {
            strip_accept_encoding(after_enforcement)
        } else {
            None
        };

        // Forward request to upstream (enforcement-modified + encoding-stripped).
        let fwd_bytes = forwarded_req.as_deref().unwrap_or(after_enforcement);

        // ── Optional diagnostic: upstream request shape ────────────────────
        // Gated on AGENTUM__GATEWAY_DUMP_UPSTREAM_REQUESTS=1|true. Logs only
        // method, path, and header NAMES — never values, never body. Intended
        // for diagnosing H1↔H2 translation issues (e.g. upstream 308 loops)
        // without leaking auth tokens or prompts. Off by default; cheap when
        // off (single env-var lookup short-circuits the format work).
        if upstream_dump_enabled() {
            log_upstream_request_shape(&host, fwd_bytes);
        }

        upstream
            .write_all(fwd_bytes)
            .await
            .map_err(|e| AgentumError::Gateway(e.to_string()))?;

        // Stream any remaining request body bytes to upstream.
        //
        // Three cases:
        //   1. Content-Length present + body > buffer: pipe the exact remainder
        //   2. Transfer-Encoding: chunked (no CL): pipe until chunked terminator
        //   3. No body: nothing to do
        //
        // Note: we compute these from the *original* `req_bytes`, not
        // `after_enforcement`.  Enforcement may have rewritten the body in-memory
        // but the client socket still holds the original remainder.
        let header_end = hdr_end;
        let body_declared = enf_body_declared;
        let body_buffered = enf_body_buffered;
        let is_chunked = {
            let hdr_section = std::str::from_utf8(&req_bytes[..header_end]).unwrap_or("");
            hdr_section.lines().any(|l| {
                l.to_ascii_lowercase().starts_with("transfer-encoding:")
                    && l.to_ascii_lowercase().contains("chunked")
            })
        };

        if body_declared > body_buffered {
            // Known Content-Length — pipe the exact remaining byte count
            let remaining = (body_declared - body_buffered) as u64;
            tokio::io::copy(&mut (&mut client).take(remaining), &mut upstream)
                .await
                .map_err(|e| AgentumError::Gateway(e.to_string()))?;
        } else if is_chunked {
            // Chunked encoding — read chunks from client until "0\r\n\r\n"
            // terminator, forwarding each chunk to upstream immediately.
            let mut chunk_buf = vec![0u8; 8192];
            loop {
                let nr = client
                    .read(&mut chunk_buf)
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                if nr == 0 {
                    break;
                }
                upstream
                    .write_all(&chunk_buf[..nr])
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                // Check for chunked terminator "0\r\n\r\n"
                if nr >= 5 && &chunk_buf[nr - 5..nr] == b"0\r\n\r\n" {
                    break;
                }
                // Also check if the terminator spans the last two reads
                if nr >= 3 && &chunk_buf[nr - 3..nr] == b"\r\n\r\n" {
                    break;
                }
            }
        }

        // ── WebSocket upgrade handling ─────────────────────────────────────
        // If the client requested a WebSocket upgrade, check the upstream response.
        // On 101 Switching Protocols, switch from HTTP request-response mode to
        // bidirectional WebSocket frame relay with tool-call inspection.
        let is_ws_upgrade = parsed
            .upgrade
            .map(|u| u.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false);

        if is_ws_upgrade {
            // Read just the response headers (101 has no body).
            // Bounded by TUNNEL_READ_TIMEOUT_SECS — on
            // timeout the upstream is mid-handshake and unsafe to pool.
            let m = match tokio::time::timeout(
                std::time::Duration::from_secs(TUNNEL_READ_TIMEOUT_SECS),
                read_http_message(&mut upstream, &mut resp_buf),
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => {
                    warn!(
                        timeout_secs = TUNNEL_READ_TIMEOUT_SECS,
                        "WS upgrade upstream read timed out; dropping connection"
                    );
                    return Ok(None);
                }
            };
            if m == 0 {
                return Ok(None);
            }
            let resp_bytes = &resp_buf[..m];
            let resp_str = String::from_utf8_lossy(resp_bytes);

            // Check for "101 Switching Protocols"
            if resp_str.contains("101") {
                // Forward the 101 response to the client.
                client
                    .write_all(resp_bytes)
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;

                tracing::info!(
                    host = %host,
                    "WebSocket upgrade accepted — switching to frame relay with tool-call inspection"
                );

                // Extract identity for audit events.
                let ws_agent_id = tunnel_memo
                    .as_ref()
                    .map(|m| m.agent_id.clone())
                    .unwrap_or_default();
                let ws_session_id = tunnel_memo
                    .as_ref()
                    .map(|m| m.session_id.clone())
                    .unwrap_or_default();
                let ws_tenant_id = tunnel_memo
                    .as_ref()
                    .map(|m| m.tenant_id.clone())
                    .unwrap_or_default();

                // Relay WebSocket frames bidirectionally with tool-call inspection.
                ws_relay(
                    client,
                    upstream,
                    Arc::clone(&state),
                    host,
                    WsRelayIds {
                        agent_id: ws_agent_id,
                        session_id: ws_session_id,
                        tenant_id: ws_tenant_id,
                        source_ip: source_ip.clone(),
                    },
                )
                .await?;

                return Ok(None); // connection consumed by WebSocket
            }

            // Not a 101 — upstream rejected the upgrade. Forward response and
            // continue in the HTTP loop (client may retry or close).
            client
                .write_all(resp_bytes)
                .await
                .map_err(|e| AgentumError::Gateway(e.to_string()))?;

            let conn_close = resp_str.to_ascii_lowercase().contains("connection: close");
            if conn_close {
                return Ok(Some(upstream));
            }
            continue;
        }

        // Read complete upstream response (headers + body up to buffer capacity).
        // Same framing requirement as the request: one read() call is not enough.
        // Bounded by TUNNEL_READ_TIMEOUT_SECS — on timeout
        // the upstream is mid-response, do not return it to the pool.
        let m = match tokio::time::timeout(
            std::time::Duration::from_secs(TUNNEL_READ_TIMEOUT_SECS),
            read_http_message(&mut upstream, &mut resp_buf),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                warn!(
                    timeout_secs = TUNNEL_READ_TIMEOUT_SECS,
                    "upstream response read timed out; dropping connection"
                );
                return Ok(None);
            }
        };

        if m == 0 {
            return Ok(None); // upstream closed — don't return to pool
        }

        let resp_bytes = &resp_buf[..m];
        let resp_str = String::from_utf8_lossy(resp_bytes);

        // ── Log response details ────────────────────────────────────────────
        {
            // Extract status code from response
            let status_line = resp_str.lines().next().unwrap_or("");
            let content_type = resp_str
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
                .unwrap_or("");
            let resp_content_length = parse_content_length_bytes(resp_bytes);
            let is_streaming = content_type.contains("text/event-stream")
                || (resp_content_length == 0 && content_type.contains("application"));
            tracing::info!(
                host,
                status = status_line,
                content_type,
                content_length = resp_content_length,
                streaming = is_streaming,
                body_buffered =
                    m.saturating_sub(find_header_end(resp_bytes).map(|p| p + 4).unwrap_or(m)),
                "response intercepted"
            );
        }

        // Scan response body for PII the agent is not cleared to receive.
        // Skip entirely for binary content types — they can never contain text PII.
        let did_redact = if !is_binary_content_type(&resp_str) {
            let scan = state.classifier.scan(&resp_str, &data_classes_cleared[..]);
            if scan.should_redact && state.mode == GatewayMode::Enforce {
                // Extract identity from `tunnel_memo` (already
                // populated by the upstream EnforcerDecision::Allow at this
                // point — see `tunnel_memo = Some(TunnelMemo { ... })`).
                // Was: empty agent_id/session_id/tenant_id (caught by
                // FlightRecorder defense + attributed to SYSTEM tenant).
                let memo_agent = tunnel_memo
                    .as_ref()
                    .map(|m| m.agent_id.clone())
                    .unwrap_or_default();
                let memo_session = tunnel_memo
                    .as_ref()
                    .map(|m| m.session_id.clone())
                    .unwrap_or_default();
                let memo_tenant = tunnel_memo
                    .as_ref()
                    .map(|m| m.tenant_id.clone())
                    .unwrap_or_default();
                state.recorder.emit_blocking(AuditEvent {
                    event_type: AuditEventType::DataRedacted,
                    agent_id: memo_agent.clone(),
                    session_id: memo_session,
                    tenant_id: memo_tenant,
                    actor: if memo_agent.is_empty() {
                        source_ip.clone()
                    } else {
                        memo_agent
                    },
                    resource: host.clone(),
                    outcome: "redacted".to_string(),
                    source_ip: Some(source_ip.clone()),
                    detail: serde_json::json!({
                        "classes": scan.redaction_fields,
                        "phase": "response",
                        "source_ip": source_ip,
                    }),
                    ..AuditEvent::default()
                });
                let redacted = state.classifier.redact(&resp_str, &scan.redaction_fields);
                client
                    .write_all(redacted.as_bytes())
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                true
            } else {
                false
            }
        } else {
            false
        };

        // ── LLM tool call filter (non-streaming responses) ────────────────────
        // If this is an LLM API response (Anthropic/OpenAI), parse tool calls
        // and strip any that are not in the agent's declared_tools.
        let did_llm_rewrite = if !did_redact {
            let memo_provider = tunnel_memo.as_ref().and_then(|m| m.llm_provider);
            if let (Some(provider), Some(memo)) = (memo_provider, tunnel_memo.as_ref()) {
                let resp_header_end_llm = find_header_end(resp_bytes).map(|p| p + 4).unwrap_or(m);
                let body_slice = &resp_bytes[resp_header_end_llm..];
                let headers_bytes = &resp_bytes[..resp_header_end_llm];
                let live_declared_tools = refresh_declared_tools(
                    state.enforcer.registry(),
                    &memo.agent_id,
                    &memo.declared_tools,
                )
                .await;
                llm_filter_non_streaming_body(
                    provider,
                    body_slice,
                    headers_bytes,
                    &mut client,
                    &memo.agent_id,
                    &memo.session_id,
                    &memo.tenant_id,
                    &live_declared_tools,
                    &memo.trust_level,
                    memo.user.as_ref(),
                    &state,
                    &host,
                )
                .await
                .map_err(|e| AgentumError::Gateway(e.to_string()))?
            } else {
                false
            }
        } else {
            false
        };

        if !did_redact && !did_llm_rewrite {
            client
                .write_all(resp_bytes)
                .await
                .map_err(|e| AgentumError::Gateway(e.to_string()))?;
        }

        // Stream any remaining response body that did not fit in the 128 KiB
        // buffer.  Without this, the client receives a truncated response when
        // Content-Length > RESP_BUF_CAP.  Chunked / SSE responses have no
        // Content-Length so we stream until upstream closes the connection.
        let resp_header_end = find_header_end(resp_bytes).map(|p| p + 4).unwrap_or(m);
        let resp_body_declared = parse_content_length_bytes(resp_bytes);
        let resp_body_buffered = m.saturating_sub(resp_header_end);
        if resp_body_declared > 0 && resp_body_declared > resp_body_buffered {
            // Known Content-Length — stream the exact remaining byte count.
            let remaining = (resp_body_declared - resp_body_buffered) as u64;
            tokio::io::copy(&mut (&mut upstream).take(remaining), &mut client)
                .await
                .map_err(|e| AgentumError::Gateway(e.to_string()))?;
        } else if resp_body_declared == 0 {
            // No Content-Length (chunked / SSE) — forward until upstream closes.
            // Some SSE data may have arrived with the headers in the same TCP
            // segment — that's already written to the client above at line 895.
            // Now stream the rest.
            let memo_provider = tunnel_memo.as_ref().and_then(|m| m.llm_provider);
            // Bedrock Converse streaming uses AWS binary framing
            // (`application/vnd.amazon.eventstream`), not text/event-stream, so
            // it must be routed to the Bedrock event-stream decoder — the SSE
            // filter would forward those bytes verbatim and bypass Gate-1/2/3
            // (PASS2-BEDROCK-01).
            let is_amazon_event_stream = resp_str
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
                .map(|l| l.to_ascii_lowercase().contains("vnd.amazon.eventstream"))
                .unwrap_or(false);
            if let (Some(provider), Some(memo)) = (memo_provider, tunnel_memo.as_ref()) {
                let live_declared_tools = refresh_declared_tools(
                    state.enforcer.registry(),
                    &memo.agent_id,
                    &memo.declared_tools,
                )
                .await;
                if is_amazon_event_stream
                    && provider == agentum_llm_filter::LlmProvider::BedrockConverse
                {
                    llm_filter_bedrock_event_stream_impl(
                        &mut upstream,
                        &mut client,
                        &memo.agent_id,
                        &memo.session_id,
                        &memo.tenant_id,
                        &live_declared_tools,
                        &memo.trust_level,
                        memo.user.as_ref(),
                        &state,
                        &host,
                    )
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                } else {
                    llm_filter_sse_stream_impl(
                        &mut upstream,
                        &mut client,
                        provider,
                        &memo.agent_id,
                        &memo.session_id,
                        &memo.tenant_id,
                        &live_declared_tools,
                        &memo.trust_level,
                        memo.user.as_ref(),
                        &state,
                        &host,
                    )
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
                }
            } else {
                tokio::io::copy(&mut upstream, &mut client)
                    .await
                    .map_err(|e| AgentumError::Gateway(e.to_string()))?;
            }
            // Upstream closed — connection cannot be reused.
            return Ok(None);
        }

        // Honor Connection: close — pre-computed boolean from parse_request_once.
        if parsed.connection_close {
            return Ok(Some(upstream));
        }
    }
}

// ─── Plain HTTP handler ───────────────────────────────────────────────────────

/// Handle a plain HTTP request (no TLS).
async fn handle_http(
    req: Request<Incoming>,
    state: Arc<GatewayState>,
    source_ip: String,
) -> Result<Response<BoxBody>, hyper::Error> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let target_host = req.uri().host().unwrap_or("unknown").to_string();
    // Preserve the port from the request URI; default to 80 for plain HTTP.
    let target_port = req.uri().port_u16().unwrap_or(80);
    let authorization = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let proxy_authorization = req
        .headers()
        .get("proxy-authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // Shadow detection
    let agent_id = req
        .headers()
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Err(e) = state
        .shadow
        .inspect(
            user_agent.as_deref(),
            &source_ip,
            &target_host,
            agent_id.as_deref(),
        )
        .await
    {
        warn!("shadow probe error: {e}");
    }

    // Collect request body for enforcement (bounded — see collect_body_limited)
    let (mut parts, body) = req.into_parts();
    let body_bytes = match collect_body_limited(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    let ctx = crate::enforcer::RequestContext {
        authorization,
        proxy_authorization,
        user_agent,
        body: body_str.clone(),
        target_host: target_host.clone(),
        method: method.clone(),
        path: path.clone(),
        source_ip: Some(source_ip.clone()),
    };

    let decision = state.enforcer().enforce(&ctx).await;

    // Also extract `tenant_id` from the Allow decision so we
    // can attribute response-side audit emissions to the correct tenant.
    // Previously the destructure swallowed `tenant_id` via `..`, leading
    // to `forward_http`'s `LlmCall` and `DataRedacted` emits landing with
    // empty tenant_id (caught by the FlightRecorder defense +
    // attributed to SYSTEM tenant — wrong). On the Deny+observe path we
    // still don't have an identity, so we pass empty strings and the
    // FlightRecorder normalize layer attributes to SYSTEM (correct
    // behavior for genuinely-unauthenticated traffic that we let through).
    let (agent_id_for_filter, session_id_for_filter, tenant_id_for_filter, data_classes_cleared) =
        match decision {
            crate::enforcer::EnforcerDecision::Deny {
                reason,
                status_code,
                headers,
            } => {
                if state.mode == GatewayMode::Enforce {
                    return Ok(error_response_with_headers(
                        StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN),
                        &reason,
                        &headers,
                    ));
                }
                warn!(
                    target_host,
                    reason, "policy deny (observe mode — forwarding)"
                );
                (String::new(), String::new(), String::new(), vec![])
            }
            crate::enforcer::EnforcerDecision::Allow {
                agent_id,
                session_id,
                tenant_id,
                data_classes_cleared,
                ..
            } => {
                // Interception-health observation for the
                // absolute-form HTTPS path (axios v1.x with HTTPS_PROXY).
                state.interception_health.observe(
                    &agent_id,
                    &source_ip,
                    crate::interception_health::TrafficMode::HttpsProxy,
                );
                (agent_id, session_id, tenant_id, data_classes_cleared)
            }
        };

    // ── Credential placeholder resolution ──────────────────────────
    // Replace agentum://SECRET/... placeholders with real secrets from vault.
    if let Some(ref vault) = state.vault {
        let header_pairs: Vec<(String, String)> = parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                let v = value.to_str().ok()?;
                Some((name.to_string(), v.to_string()))
            })
            .collect();

        if crate::credential_resolver::has_placeholders(&header_pairs) {
            // tenant_id scopes the vault lease lookup so a
            // tenant cannot resolve another tenant's lease.
            match crate::credential_resolver::resolve_headers(
                &header_pairs,
                vault,
                &tenant_id_for_filter,
            )
            .await
            {
                Ok(resolved) => {
                    for (name, value) in resolved {
                        if let (Ok(header_name), Ok(header_value)) = (
                            hyper::header::HeaderName::from_bytes(name.as_bytes()),
                            hyper::header::HeaderValue::from_str(&value),
                        ) {
                            parts.headers.insert(header_name, header_value);
                        }
                    }
                }
                Err(e) => {
                    if state.mode == GatewayMode::Enforce {
                        return Ok(error_response(
                            StatusCode::UNAUTHORIZED,
                            &format!("credential resolution failed: {e}"),
                        ));
                    }
                    warn!(error = %e, "credential resolution failed (observe mode)");
                }
            }
        }
    }

    // R23 §8.1: the request-side tool-schema strip is retired (Cedar decides
    // tool calls on the response side, `tool_authz`); only the device
    // policy's `force_non_streaming` rewrite stays, for known LLM hosts.
    let mut final_body = body_bytes;
    let force_non_streaming = state
        .device_tool_policy
        .as_ref()
        .is_some_and(|p| p.force_non_streaming);
    if force_non_streaming && crate::tool_filter::detect_provider(&target_host).is_some() {
        if let Ok(mut body_json) = serde_json::from_slice::<serde_json::Value>(&final_body) {
            crate::tool_filter::override_streaming_if_needed(&mut body_json, true);
            final_body = serde_json::to_vec(&body_json)
                .map(|v| v.into())
                .unwrap_or(final_body);
        }
    }

    // Forward the request with the (potentially modified) body
    let req = Request::from_parts(parts, full_body(final_body));
    forward_http(
        req,
        target_host,
        target_port,
        data_classes_cleared,
        agent_id_for_filter,
        session_id_for_filter,
        tenant_id_for_filter,
        state,
        source_ip,
    )
    .await
}

/// Forward a plain HTTP request to the upstream and return the response.
///
/// Takes `agent_id`, `session_id`, `tenant_id` so the
/// response-side `LlmCall` (usage extraction) and `DataRedacted` (PII scan)
/// audit emits carry the authenticated identity instead of falling through
/// to the FlightRecorder empty-tenant defense + landing in SYSTEM.
// reason: forward_http is the per-request hyper service; every parameter is a
// distinct authenticated-identity field threaded into the audit emits. Bundling
// would require constructing a struct on every spawned future for no win.
#[allow(clippy::too_many_arguments)]
async fn forward_http(
    req: Request<BoxBody>,
    target_host: String,
    target_port: u16,
    data_classes_cleared: Vec<String>,
    agent_id: String,
    session_id: String,
    tenant_id: String,
    state: Arc<GatewayState>,
    source_ip: String,
) -> Result<Response<BoxBody>, hyper::Error> {
    let addr = format!("{target_host}:{target_port}");
    // Capture wall-clock start for LlmEnd latency_ms field.
    let llm_start = std::time::Instant::now();

    let stream = match connect_upstream_tcp(&addr, state.upstream_proxy.as_deref()).await {
        Ok(s) => s,
        Err(e) => {
            warn!("upstream connect failed {addr}: {e}");
            // LlmError: upstream TCP/TLS connect failed.
            // Fire-and-forget: the caller is already returning a 502, so
            // blocking the error path with an audit emit wastes ~700–1700 ns.
            {
                let rec = state.recorder.clone();
                let err_msg = e.to_string();
                let sip = source_ip.clone();
                let (aid, sid, tid, res, host) = (
                    agent_id.clone(),
                    session_id.clone(),
                    tenant_id.clone(),
                    target_host.clone(),
                    addr.clone(),
                );
                tokio::spawn(async move {
                    rec.emit(AuditEvent {
                        event_type: AuditEventType::LlmError,
                        agent_id: aid.clone(),
                        session_id: sid,
                        tenant_id: tid,
                        actor: aid,
                        resource: res,
                        outcome: "error".to_string(),
                        source_ip: Some(sip),
                        detail: serde_json::json!({
                            "error_kind": "upstream_connect_failed",
                            "host": host,
                            "message": err_msg,
                        }),
                        ..AuditEvent::default()
                    })
                    .await;
                });
            }
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream unreachable: {e}"),
            ));
        }
    };

    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| {
            warn!("HTTP handshake failed: {e}");
            e
        })?;

    tokio::spawn(conn);

    let resp = sender.send_request(req).await?;
    let (parts, body) = resp.into_parts();
    let body_bytes = match collect_body_limited(body, MAX_RESPONSE_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let body_str = String::from_utf8_lossy(&body_bytes);

    // LlmError: upstream returned HTTP 4xx/5xx.
    // Fire-and-forget: the agent is already receiving an error response, so the
    // audit emit must not add latency to that path.  We capture all fields that
    // would move/borrow before spawning so the main task continues immediately.
    if parts.status.is_client_error() || parts.status.is_server_error() {
        let rec = state.recorder.clone();
        let status_code = parts.status.as_u16();
        let risk_score: f32 = if parts.status.is_server_error() {
            0.6
        } else {
            0.3
        };
        let latency_ms = llm_start.elapsed().as_millis() as u64;
        let sip = source_ip.clone();
        let (aid, sid, tid, res) = (
            agent_id.clone(),
            session_id.clone(),
            tenant_id.clone(),
            target_host.clone(),
        );
        tokio::spawn(async move {
            rec.emit(AuditEvent {
                event_type: AuditEventType::LlmError,
                agent_id: aid.clone(),
                session_id: sid,
                tenant_id: tid,
                actor: aid,
                resource: res,
                outcome: "error".to_string(),
                risk_score,
                source_ip: Some(sip),
                detail: serde_json::json!({
                    "error_kind": "http_error",
                    "status_code": status_code,
                    "latency_ms": latency_ms,
                }),
                ..AuditEvent::default()
            })
            .await;
        });
    }

    // Extract LLM usage from the response for cost tracking.
    // Best-effort: silently skipped for non-LLM responses or missing usage data.
    if let Some(usage) = crate::usage_parser::extract_usage(&body_str) {
        // Compute cost_usd from the pricing book.
        let cost_usd =
            state
                .pricing
                .compute_cost(&usage.model, usage.input_tokens, usage.output_tokens);

        // Optimisation: LlmEnd folded into LlmCall.
        // Emitting two separate events (LlmCall + LlmEnd) doubles the emit
        // cost (~0.7–1.7 µs per call) because each goes through AuditEvent::default()
        // (2× Utc::now()), serde_json::json! allocation, six String clones, and an
        // ArrayQueue CAS.  Instead, latency_ms is merged directly into the LlmCall
        // detail so a single emit covers both usage/cost and wall-clock latency.
        // Downstream consumers can still filter on `event_type = 'llm_call'` and
        // read `detail.latency_ms`; the LlmEnd variant remains defined for SDK-side
        // callers that emit start/end from separate code points (e.g. LangChain hooks).
        state.recorder.emit_blocking(AuditEvent {
            event_type: AuditEventType::LlmCall,
            // Identity from the EnforcerDecision::Allow that
            // gated this request, threaded into forward_http.
            agent_id: agent_id.clone(),
            session_id: session_id.clone(),
            tenant_id: tenant_id.clone(),
            actor: agent_id.clone(),
            resource: target_host.clone(),
            outcome: "usage".to_string(),
            source_ip: Some(source_ip.clone()),
            detail: serde_json::json!({
                // llm_call.v1.json schema + latency field.
                "schema_version": "1.0",
                "model": usage.model,
                "input_tokens": usage.input_tokens,
                "output_tokens": usage.output_tokens,
                "total_tokens": usage.total_tokens,
                "cost_usd": cost_usd,
                "latency_ms": llm_start.elapsed().as_millis() as u64,
            }),
            ..AuditEvent::default()
        });
    }

    // Scan response body for PII the agent is not cleared to receive.
    // Skip entirely for binary content types — they can never contain text PII.
    let content_type = parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !is_binary_mime(content_type) {
        let scan = state.classifier.scan(&body_str, &data_classes_cleared);
        if scan.should_redact && state.mode == GatewayMode::Enforce {
            state.recorder.emit_blocking(AuditEvent {
                event_type: AuditEventType::DataRedacted,
                // Identity threaded from EnforcerDecision::Allow
                // via forward_http. detail.phase distinguishes from request-side
                // DataRedacted emits in enforcer.rs for cross-phase analysis.
                agent_id: agent_id.clone(),
                session_id: session_id.clone(),
                tenant_id: tenant_id.clone(),
                actor: agent_id.clone(),
                resource: target_host.clone(),
                outcome: "redacted".to_string(),
                source_ip: Some(source_ip.clone()),
                detail: serde_json::json!({
                    "classes": scan.redaction_fields,
                    "phase": "response",
                }),
                ..AuditEvent::default()
            });
            let redacted = state.classifier.redact(&body_str, &scan.redaction_fields);
            return Ok(Response::from_parts(
                parts,
                full_body(redacted.into_owned()),
            ));
        }
    }

    Ok(Response::from_parts(parts, full_body(body_bytes)))
}

// ─── HTTPS absolute-form handler ──────────────────────────────────────────────
//
// When a client uses an HTTP forward-proxy via `HTTPS_PROXY` env, most
// libraries (curl, undici, openai-node ≥4 with explicit ProxyAgent, browsers)
// open a `CONNECT host:443` tunnel and then run TLS over it — that path is
// `handle_connect` and was already correct. axios v1.x and a handful of other
// HTTP libraries take the legacy "absolute-URI HTTP request line over plain
// HTTP to the proxy" path instead, sending:
//
//     POST https://api.firecrawl.dev/v2/scrape HTTP/1.1
//     Host: api.firecrawl.dev
//     ...
//
// The previous `handle_http` code parsed `req.uri().port_u16().unwrap_or(80)`
// and used `connect_upstream_tcp` + `hyper::client::conn::http1::handshake`
// directly — which dialed `host:80` over plain TCP. Firecrawl (and any
// HTTPS-only origin) responds 308 → `https://...` to that, producing
// "Maximum number of redirects exceeded" client-side. This handler fixes
// that: ALPN-negotiate over TLS to port 443 (or the URI's explicit port)
// and use H2 or H1.1 to forward, mirroring the CONNECT/MITM ALPN logic.

/// Handle an absolute-form `https://...` request from a client using an HTTP
/// forward-proxy in legacy (non-CONNECT) mode.
///
/// Runs the same enforcement + credential resolution + tool-filter pipeline
/// as `handle_http`, then forwards via `forward_https_absolute` which
/// performs the TLS handshake and selects HTTP/2 or HTTP/1.1 by ALPN.
async fn handle_https_absolute(
    req: Request<Incoming>,
    state: Arc<GatewayState>,
    source_ip: String,
) -> Result<Response<BoxBody>, hyper::Error> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let target_host = req.uri().host().unwrap_or("unknown").to_string();
    // HTTPS default port is 443; honour an explicit `:port` in the URI.
    let target_port = req.uri().port_u16().unwrap_or(443);
    let authorization = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let proxy_authorization = req
        .headers()
        .get("proxy-authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let agent_id_hdr = req
        .headers()
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Err(e) = state
        .shadow
        .inspect(
            user_agent.as_deref(),
            &source_ip,
            &target_host,
            agent_id_hdr.as_deref(),
        )
        .await
    {
        warn!("shadow probe error: {e}");
    }

    // Bounded body collect — see collect_body_limited.
    let (mut parts, body) = req.into_parts();
    let body_bytes = match collect_body_limited(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    let ctx = crate::enforcer::RequestContext {
        authorization,
        proxy_authorization,
        user_agent,
        body: body_str.clone(),
        target_host: target_host.clone(),
        method: method.clone(),
        path: path.clone(),
        source_ip: Some(source_ip.clone()),
    };

    let decision = state.enforcer().enforce(&ctx).await;

    let (agent_id_for_filter, session_id_for_filter, tenant_id_for_filter, data_classes_cleared) =
        match decision {
            crate::enforcer::EnforcerDecision::Deny {
                reason,
                status_code,
                headers,
            } => {
                if state.mode == GatewayMode::Enforce {
                    return Ok(error_response_with_headers(
                        StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN),
                        &reason,
                        &headers,
                    ));
                }
                warn!(
                    target_host,
                    reason, "policy deny (observe mode — forwarding)"
                );
                (String::new(), String::new(), String::new(), vec![])
            }
            crate::enforcer::EnforcerDecision::Allow {
                agent_id,
                session_id,
                tenant_id,
                data_classes_cleared,
                ..
            } => {
                // Interception-health observation for the
                // plain HTTP path.
                state.interception_health.observe(
                    &agent_id,
                    &source_ip,
                    crate::interception_health::TrafficMode::HttpsProxy,
                );
                (agent_id, session_id, tenant_id, data_classes_cleared)
            }
        };

    // Vault placeholder resolution — same `agentum://SECRET/<lease>` machinery
    // the MITM and CONNECT paths use. Customers who put a placeholder in the
    // upstream Authorization (or any header) get the lease resolved here.
    if let Some(ref vault) = state.vault {
        let header_pairs: Vec<(String, String)> = parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                let v = value.to_str().ok()?;
                Some((name.to_string(), v.to_string()))
            })
            .collect();

        if crate::credential_resolver::has_placeholders(&header_pairs) {
            // tenant_id scopes the vault lease lookup so a
            // tenant cannot resolve another tenant's lease.
            match crate::credential_resolver::resolve_headers(
                &header_pairs,
                vault,
                &tenant_id_for_filter,
            )
            .await
            {
                Ok(resolved) => {
                    for (name, value) in resolved {
                        if let (Ok(header_name), Ok(header_value)) = (
                            hyper::header::HeaderName::from_bytes(name.as_bytes()),
                            hyper::header::HeaderValue::from_str(&value),
                        ) {
                            parts.headers.insert(header_name, header_value);
                        }
                    }
                }
                Err(e) => {
                    if state.mode == GatewayMode::Enforce {
                        return Ok(error_response(
                            StatusCode::UNAUTHORIZED,
                            &format!("credential resolution failed: {e}"),
                        ));
                    }
                    warn!(error = %e, "credential resolution failed (observe mode)");
                }
            }
        }
    }

    // R23 §8.1: the request-side tool-schema strip is retired (Cedar decides
    // tool calls on the response side, `tool_authz`); only the device
    // policy's `force_non_streaming` rewrite stays, for known LLM hosts.
    let mut final_body = body_bytes;
    let force_non_streaming = state
        .device_tool_policy
        .as_ref()
        .is_some_and(|p| p.force_non_streaming);
    if force_non_streaming && crate::tool_filter::detect_provider(&target_host).is_some() {
        if let Ok(mut body_json) = serde_json::from_slice::<serde_json::Value>(&final_body) {
            crate::tool_filter::override_streaming_if_needed(&mut body_json, true);
            final_body = serde_json::to_vec(&body_json)
                .map(|v| v.into())
                .unwrap_or(final_body);
        }
    }

    let req = Request::from_parts(parts, full_body(final_body));
    forward_https_absolute(
        req,
        target_host,
        target_port,
        data_classes_cleared,
        agent_id_for_filter,
        session_id_for_filter,
        tenant_id_for_filter,
        state,
    )
    .await
}

/// Forward a prepared request to an HTTPS upstream.
///
/// 1. TCP connect (via `connect_upstream_tcp` — honors `upstream_proxy`).
/// 2. TLS handshake using the H2-capable connector (ALPN ["h2","http/1.1"]).
/// 3. ALPN-detect: H2 if the upstream chose `h2`, otherwise H1.1.
/// 4. Build a fresh `Request<Full<Bytes>>` in origin-form (path+query only)
///    so neither the H1 sender nor the H2 sender accidentally re-emits the
///    proxy's absolute-form request line on the wire.
/// 5. Send + collect the response, run the same audit/PII/usage path the
///    plain-HTTP `forward_http` runs.
// reason: HTTPS variant of forward_http with an extra connector arg; same
// rationale for keeping the parameter list flat.
#[allow(clippy::too_many_arguments)]
async fn forward_https_absolute(
    req: Request<BoxBody>,
    target_host: String,
    target_port: u16,
    data_classes_cleared: Vec<String>,
    agent_id: String,
    session_id: String,
    tenant_id: String,
    state: Arc<GatewayState>,
) -> Result<Response<BoxBody>, hyper::Error> {
    let addr = format!("{target_host}:{target_port}");
    let llm_start = std::time::Instant::now();

    // ── TCP + TLS handshake with ALPN ────────────────────────────────────────
    let tcp = match connect_upstream_tcp(&addr, state.upstream_proxy.as_deref()).await {
        Ok(s) => s,
        Err(e) => {
            warn!(host = %target_host, "upstream TCP connect failed: {e}");
            emit_upstream_connect_error(
                &state,
                &agent_id,
                &session_id,
                &tenant_id,
                &target_host,
                &addr,
                &e.to_string(),
            );
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream unreachable: {e}"),
            ));
        }
    };
    set_upstream_sock_opts(&tcp);

    let server_name = match rustls::pki_types::ServerName::try_from(target_host.clone()) {
        Ok(n) => n,
        Err(e) => {
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                &format!("invalid upstream server name '{target_host}': {e}"),
            ));
        }
    };
    let tls = match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        state.h2_connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            warn!(host = %target_host, "upstream TLS handshake failed: {e}");
            emit_upstream_connect_error(
                &state,
                &agent_id,
                &session_id,
                &tenant_id,
                &target_host,
                &addr,
                &format!("tls: {e}"),
            );
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream TLS failed: {e}"),
            ));
        }
        Err(_) => {
            return Ok(error_response(
                StatusCode::GATEWAY_TIMEOUT,
                &format!("upstream TLS handshake timed out after 15s: {target_host}"),
            ));
        }
    };
    let proto = crate::http2_pool::detect_protocol(&tls);

    // ── Rebuild request in origin-form ───────────────────────────────────────
    // Strip the absolute scheme+authority from the request URI so neither
    // sender emits `POST https://host/path` upstream. Keep all headers; the
    // existing `Host` header (if any) is left intact and the H2 sender turns
    // it into `:authority`.
    // Bounded body collect — see collect_body_limited.
    let (parts, body) = req.into_parts();
    let body_bytes = match collect_body_limited(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    // Build the upstream URI with explicit scheme+authority — required by
    // hyper's H2 sender (it derives `:scheme` and `:authority` from it) and
    // accepted (but ignored on the request line) by hyper's H1 client.
    let upstream_uri = match format!(
        "https://{}{}",
        addr_authority(&target_host, target_port),
        path_and_query
    )
    .parse::<hyper::Uri>()
    {
        Ok(u) => u,
        Err(e) => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                &format!("invalid upstream URI: {e}"),
            ));
        }
    };

    let mut builder = Request::builder()
        .method(parts.method.clone())
        .uri(upstream_uri);
    {
        let hdrs = builder.headers_mut().expect("fresh builder has headers");
        for (name, value) in parts.headers.iter() {
            // Drop hop-by-hop headers and the proxy-only headers. Retain
            // Authorization, Content-Type, Content-Length, User-Agent, etc.
            if is_hop_by_hop(name.as_str())
                || name.as_str().eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            hdrs.append(name.clone(), value.clone());
        }
    }
    let upstream_req = match builder.body(Full::new(body_bytes.clone())) {
        Ok(r) => r,
        Err(e) => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                &format!("upstream request build failed: {e}"),
            ));
        }
    };

    // ── Optional diagnostic dump ─────────────────────────────────────────────
    if upstream_dump_enabled() {
        // Reconstruct a minimal H1-shaped representation of method/path +
        // header names for the dump helper, which expects raw H1 bytes.
        let mut buf: Vec<u8> = Vec::with_capacity(256 + parts.headers.len() * 32);
        buf.extend_from_slice(upstream_req.method().as_str().as_bytes());
        buf.push(b' ');
        buf.extend_from_slice(
            upstream_req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/")
                .as_bytes(),
        );
        buf.extend_from_slice(b" HTTP/1.1\r\n");
        for (name, _value) in upstream_req.headers().iter() {
            buf.extend_from_slice(name.as_str().as_bytes());
            buf.extend_from_slice(b": _\r\n");
        }
        buf.extend_from_slice(b"\r\n");
        log_upstream_request_shape(&target_host, &buf);
        tracing::debug!(
            target: "agentum::gateway::upstream_dump",
            upstream_host = %target_host,
            negotiated = ?proto,
            "https-absolute path: ALPN-negotiated protocol"
        );
    }

    // ── Send request ─────────────────────────────────────────────────────────
    let resp = match proto {
        crate::http2_pool::UpstreamProtocol::H2 => {
            let sender = match crate::http2_pool::build_h2_from_tls(
                &addr,
                tls,
                Arc::clone(&state.http2_pool),
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    warn!(host = %target_host, "H2 handshake failed: {e}");
                    return Ok(error_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("H2 handshake: {e}"),
                    ));
                }
            };
            // Pool the sender for connection reuse on subsequent requests.
            state.http2_pool.adopt(addr.clone(), sender.clone());
            let mut sender = sender;
            match sender.send_request(upstream_req).await {
                Ok(r) => r,
                Err(e) => {
                    warn!(host = %target_host, "H2 send failed: {e}");
                    return Ok(error_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("H2 send: {e}"),
                    ));
                }
            }
        }
        crate::http2_pool::UpstreamProtocol::Http11 => {
            let io = TokioIo::new(tls);
            let (mut sender, conn) =
                match hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io).await {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(host = %target_host, "H1 handshake failed: {e}");
                        return Ok(error_response(
                            StatusCode::BAD_GATEWAY,
                            &format!("H1 handshake: {e}"),
                        ));
                    }
                };
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    tracing::debug!(error = %e, "H1 upstream connection ended");
                }
            });
            match sender.send_request(upstream_req).await {
                Ok(r) => r,
                Err(e) => {
                    warn!(host = %target_host, "H1 send failed: {e}");
                    return Ok(error_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("H1 send: {e}"),
                    ));
                }
            }
        }
    };

    // ── Response audit + PII scan + usage extraction ─────────────────────────
    let (mut resp_parts, resp_body) = resp.into_parts();
    let body_bytes = match collect_body_limited(resp_body, MAX_RESPONSE_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let body_str = String::from_utf8_lossy(&body_bytes);

    // ── H2 → H1 response sanitisation ────────────────────────────────────────
    // Strip headers that mis-frame the H1 response.
    //
    //  * `content-length` — Firecrawl's H2 edge (and a non-trivial slice of
    //    Cloudflare-fronted APIs) declare a `content-length` that does NOT
    //    match the actual H2 DATA-frame total. In H2 the value is
    //    informational (stream END signals the real boundary), but in H1 the
    //    declared value is authoritative for framing. Forwarding the bogus
    //    value lets the client parse N body bytes then look for the next
    //    response, find leftover body bytes that don't start with `HTTP/`,
    //    and emit `HPE_INVALID_CONSTANT` ("Expected HTTP/, RTSP/ or ICE/").
    //    Recomputing from the bytes we actually have is always correct.
    //
    //  * Hop-by-hop headers (RFC 7230 §6.1) plus `transfer-encoding` —
    //    proxies must not propagate these. `transfer-encoding` is doubly
    //    important because it interacts with `content-length` framing.
    {
        let h = &mut resp_parts.headers;
        h.remove(hyper::header::CONTENT_LENGTH);
        h.remove(hyper::header::TRANSFER_ENCODING);
        h.remove(hyper::header::CONNECTION);
        h.remove(hyper::header::UPGRADE);
        h.remove("keep-alive");
        h.remove("proxy-connection");
        h.remove(hyper::header::TE);
        h.remove(hyper::header::TRAILER);
    }

    if resp_parts.status.is_client_error() || resp_parts.status.is_server_error() {
        let rec = state.recorder.clone();
        let status_code = resp_parts.status.as_u16();
        let risk_score: f32 = if resp_parts.status.is_server_error() {
            0.6
        } else {
            0.3
        };
        let latency_ms = llm_start.elapsed().as_millis() as u64;
        let (aid, sid, tid, res) = (
            agent_id.clone(),
            session_id.clone(),
            tenant_id.clone(),
            target_host.clone(),
        );
        tokio::spawn(async move {
            rec.emit(AuditEvent {
                event_type: AuditEventType::LlmError,
                agent_id: aid.clone(),
                session_id: sid,
                tenant_id: tid,
                actor: aid,
                resource: res,
                outcome: "error".to_string(),
                risk_score,
                detail: serde_json::json!({
                    "error_kind": "http_error",
                    "status_code": status_code,
                    "latency_ms": latency_ms,
                }),
                ..AuditEvent::default()
            })
            .await;
        });
    }

    if let Some(usage) = crate::usage_parser::extract_usage(&body_str) {
        let cost_usd =
            state
                .pricing
                .compute_cost(&usage.model, usage.input_tokens, usage.output_tokens);
        state.recorder.emit_blocking(AuditEvent {
            event_type: AuditEventType::LlmCall,
            agent_id: agent_id.clone(),
            session_id: session_id.clone(),
            tenant_id: tenant_id.clone(),
            actor: agent_id.clone(),
            resource: target_host.clone(),
            outcome: "usage".to_string(),
            detail: serde_json::json!({
                "schema_version": "1.0",
                "model": usage.model,
                "input_tokens": usage.input_tokens,
                "output_tokens": usage.output_tokens,
                "total_tokens": usage.total_tokens,
                "cost_usd": cost_usd,
                "latency_ms": llm_start.elapsed().as_millis() as u64,
            }),
            ..AuditEvent::default()
        });
    }

    let content_type = resp_parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !is_binary_mime(content_type) {
        let scan = state.classifier.scan(&body_str, &data_classes_cleared);
        if scan.should_redact && state.mode == GatewayMode::Enforce {
            state.recorder.emit_blocking(AuditEvent {
                event_type: AuditEventType::DataRedacted,
                agent_id: agent_id.clone(),
                session_id: session_id.clone(),
                tenant_id: tenant_id.clone(),
                actor: agent_id.clone(),
                resource: target_host.clone(),
                outcome: "redacted".to_string(),
                detail: serde_json::json!({
                    "classes": scan.redaction_fields,
                    "phase": "response",
                }),
                ..AuditEvent::default()
            });
            let redacted = state.classifier.redact(&body_str, &scan.redaction_fields);
            return Ok(Response::from_parts(
                resp_parts,
                full_body(redacted.into_owned()),
            ));
        }
    }

    Ok(Response::from_parts(resp_parts, full_body(body_bytes)))
}

/// Fire-and-forget audit emit for upstream connect/TLS failures on the
/// HTTPS absolute-form path. Mirrors the same emit pattern in `forward_http`.
fn emit_upstream_connect_error(
    state: &Arc<GatewayState>,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    target_host: &str,
    addr: &str,
    err_msg: &str,
) {
    let rec = state.recorder.clone();
    let (aid, sid, tid, res, host) = (
        agent_id.to_string(),
        session_id.to_string(),
        tenant_id.to_string(),
        target_host.to_string(),
        addr.to_string(),
    );
    let err_msg = err_msg.to_string();
    tokio::spawn(async move {
        rec.emit(AuditEvent {
            event_type: AuditEventType::LlmError,
            agent_id: aid.clone(),
            session_id: sid,
            tenant_id: tid,
            actor: aid,
            resource: res,
            outcome: "error".to_string(),
            detail: serde_json::json!({
                "error_kind": "upstream_connect_failed",
                "host": host,
                "message": err_msg,
            }),
            ..AuditEvent::default()
        })
        .await;
    });
}

/// Authority component for an upstream URI. Includes the port only when it
/// differs from the default 443 — keeps the rebuilt URI canonical so the
/// `:authority` pseudo-header on the H2 path matches what most origins
/// expect.
#[inline]
fn addr_authority(host: &str, port: u16) -> String {
    if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// Hop-by-hop header names that must not be forwarded by a proxy
/// (RFC 7230 §6.1). Plus `host` which we don't need to copy because hyper
/// derives it from the request URI's authority on H1, and from the
/// `:authority` pseudo-header on H2.
#[inline]
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "host"
    )
}

// ─── Pool fill-ahead ─────────────────────────────────────────────────────────

/// After a cold upstream connect (pool was empty), spawn a background task to
/// pre-fill the pool up to `max_idle` capacity.  This amortises TLS handshake
/// cost across the first N requests to the same host rather than paying it
/// N times sequentially.
///
/// Only one fill-ahead task is spawned per cold-connect; if the pool already
/// has connections (another tunnel ran in parallel), the task exits immediately.
fn spawn_upstream_pre_fill(host: String, port: u16, state: Arc<GatewayState>) {
    tokio::spawn(async move {
        let upstream_addr = format!("{host}:{port}");
        let target = state.upstream_pool.max_idle();
        // Fill up to target - 1 because the caller's connection already accounts for one use.
        let need = (target.saturating_sub(1))
            .saturating_sub(state.upstream_pool.idle_count_for(&upstream_addr));

        for _ in 0..need {
            let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
                Ok(n) => n,
                Err(_) => return,
            };
            let tcp =
                match connect_upstream_tcp(&upstream_addr, state.upstream_proxy.as_deref()).await {
                    Ok(s) => s,
                    Err(_) => return, // stop pre-filling on any error
                };
            set_upstream_sock_opts(&tcp);
            match tokio::time::timeout(
                std::time::Duration::from_secs(8),
                state.tls_connector.connect(server_name, tcp),
            )
            .await
            {
                Ok(Ok(stream)) => state.upstream_pool.release(upstream_addr.clone(), stream),
                _ => return,
            }
        }
    });
}

// ─── TLS helpers ─────────────────────────────────────────────────────────────

fn build_server_tls_config(
    cert_pem: &str,
    key_pem: &str,
) -> Result<rustls::ServerConfig, AgentumError> {
    // Ensure a crypto provider is installed (idempotent — ok if already set).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let certs: Vec<rustls::pki_types::CertificateDer> =
        rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .filter_map(|r| r.ok())
            .collect();

    let key = rustls_pemfile::pkcs8_private_keys(&mut key_pem.as_bytes())
        .filter_map(|r| r.ok())
        .next()
        .map(rustls::pki_types::PrivateKeyDer::Pkcs8)
        .ok_or_else(|| AgentumError::Gateway("no private key found in PEM".to_string()))?;

    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| AgentumError::Gateway(format!("TLS server config: {e}")))
}

/// Build a TLS connector backed by system roots.
///
/// Call **once at startup** and store the result in [`GatewayState`].
/// Sharing one instance means the built-in in-memory TLS session store
/// (enabled by default in rustls 0.23) accumulates tickets from real
/// connections, enabling TLS 1.3 session resumption on repeat connects
/// to the same upstream host.
///
/// Two latency optimisations applied here:
///
/// 1. **TLS 1.3 early-data / 0-RTT** (`enable_early_data = true`):
///    After a session is resumed, the client can pipeline application data
///    before receiving the server Finished message (~0.5 RTT saved per
///    resumed connection).  `enable_early_data` is the `ClientConfig` bool;
///    the field `max_early_data_size` lives on `ServerConfig`, not here.
///
/// 2. **Explicit ALPN `http/1.1`**: Without an ALPN extension some reverse
///    proxies attempt an HTTP/2 upgrade via ALPN, which would conflict with
///    the raw `AsyncRead`/`AsyncWrite` tunnel used throughout the proxy.
///    Pinning to `http/1.1` prevents the upgrade and avoids a wasted RTT.
pub fn build_upstream_tls_connector() -> Result<TlsConnector, AgentumError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let root_store = build_root_store()?;
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.enable_early_data = true;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Build the TLS connector used for HTTP/2 upstream connections.
///
/// Unlike [`build_upstream_tls_connector`] which pins ALPN to `http/1.1`,
/// this connector advertises `["h2", "http/1.1"]` so the server can select
/// HTTP/2 via ALPN (RFC 7301).  When the server chooses `h2` the caller must
/// use the hyper HTTP/2 client path; when it chooses `http/1.1` it falls back
/// to the existing H1.1 tunnel.
///
/// # Sharing
///
/// Store one instance in [`GatewayState`] so the built-in rustls TLS session
/// store accumulates tickets and TLS 1.3 resumption fires across connections.
pub fn build_h2_connector() -> Result<TlsConnector, AgentumError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let root_store = build_root_store()?;
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.enable_early_data = true;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Build a TLS root store that trusts both the Mozilla bundle (webpki-roots)
/// and any certificates installed in the OS trust store.
///
/// # Why both?
///
/// In corporate environments, DLP proxies (Zscaler, Netskope, Palo Alto
/// Prisma, Blue Coat) perform TLS inspection by re-signing upstream certs with
/// their own private CA.  IT pushes that CA into the OS trust store on every
/// managed machine.  Without loading the OS store, rustls would reject every
/// re-signed cert with `UnknownIssuer`, breaking all upstream connections.
///
/// Loading `webpki-roots` on top ensures public CAs still work even on
/// machines where IT has not pre-loaded Mozilla roots.
///
/// # Multiple DLPs
///
/// The merge loop handles N corporate CAs naturally — every cert the OS trust
/// store contains is loaded, regardless of how many DLP products installed them.
/// Zscaler CA + Netskope CA + Palo Alto CA all end up in the same `RootCertStore`.
fn build_root_store() -> Result<rustls::RootCertStore, AgentumError> {
    let mut store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    };

    // Load OS trust store — picks up all corporate CA certs installed by DLP
    // products (Zscaler, Netskope, Palo Alto Prisma, Blue Coat, Symantec,
    // Microsoft NCSI, etc.).  Failures are non-fatal: some certs in the OS
    // store may be expired or in an unsupported format.
    match rustls_native_certs::load_native_certs() {
        Ok(certs) => {
            let mut loaded = 0usize;
            let mut skipped = 0usize;
            for cert in certs {
                match store.add(cert) {
                    Ok(_) => loaded += 1,
                    Err(_) => skipped += 1, // malformed or duplicate — skip silently
                }
            }
            if loaded > 0 {
                tracing::debug!(
                    loaded,
                    skipped,
                    "OS trust store loaded (corporate DLP CAs included)"
                );
            }
        }
        Err(e) => {
            // Non-fatal: fall back to Mozilla bundle only.  This happens on
            // fresh VMs, containers without a system trust store, or when the
            // process lacks permission to read /etc/ssl/certs.
            tracing::warn!(
                error = %e,
                "could not load OS trust store — using Mozilla bundle only. \
                 Corporate DLP TLS inspection will cause upstream cert errors."
            );
        }
    }

    Ok(store)
}

// ─── Upstream TCP connect (with optional corporate proxy chaining) ────────────

/// Connect to `upstream_addr` ("host:port"), optionally tunnelling through a
/// corporate HTTP proxy.
///
/// # Direct connect (no upstream proxy)
/// Plain `TcpStream::connect(upstream_addr)` — existing behaviour unchanged.
///
/// # Corporate proxy chain (upstream_proxy set)
///
/// In corporate environments (Zscaler, Palo Alto Prisma, Netskope, etc.) the
/// outbound path looks like:
///
/// ```text
/// Agentum ─[TLS]→ CONNECT api.anthropic.com:443 ─→ Corp proxy ─[TLS inspect]→ Internet
/// ```
///
/// Agentum places its enforcement UPSTREAM of the corporate DLP — both layers
/// see the plaintext.  Agentum enforces tool-call policy; the corp proxy enforces
/// data-loss rules.  There is no conflict because both terminate TLS independently.
///
/// The proxy URL is resolved once from (in priority order):
/// 1. `GatewayState::upstream_proxy`
/// 2. `AGENTUM__UPSTREAM_PROXY` env var
/// 3. `HTTPS_PROXY` / `https_proxy` env vars
pub async fn connect_upstream_tcp(
    upstream_addr: &str,
    upstream_proxy: Option<&str>,
) -> Result<TcpStream, AgentumError> {
    // Resolve proxy URL: explicit config takes priority, then env vars.
    let proxy_url = upstream_proxy
        .map(str::to_string)
        .or_else(|| std::env::var("AGENTUM__UPSTREAM_PROXY").ok())
        .or_else(|| std::env::var("HTTPS_PROXY").ok())
        .or_else(|| std::env::var("https_proxy").ok());

    match proxy_url {
        None => {
            // Direct connect — no corporate proxy in the path.
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                TcpStream::connect(upstream_addr),
            )
            .await
            .map_err(|_| {
                AgentumError::Gateway(format!(
                    "upstream connect timed out after 30s: {upstream_addr}"
                ))
            })?
            .map_err(|e| AgentumError::Gateway(format!("connect to {upstream_addr}: {e}")))
        }

        Some(proxy) => {
            // Corporate proxy chain via HTTP CONNECT tunnelling.
            //
            // 1. TCP connect to the proxy itself.
            // 2. Send `CONNECT upstream_addr HTTP/1.0\r\n\r\n`.
            // 3. Read and verify the `200 Connection established` response.
            // 4. Return the established TCP stream — the caller performs TLS over it.
            let proxy_addr = parse_proxy_addr(&proxy)?;
            let mut proxy_stream = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                TcpStream::connect(&proxy_addr),
            )
            .await
            .map_err(|_| {
                AgentumError::Gateway(format!(
                    "corporate proxy connect timed out after 30s: {proxy_addr}"
                ))
            })?
            .map_err(|e| {
                AgentumError::Gateway(format!("connect to corporate proxy {proxy_addr}: {e}"))
            })?;

            set_upstream_sock_opts(&proxy_stream);

            // Issue CONNECT request to the proxy.
            let connect_req =
                format!("CONNECT {upstream_addr} HTTP/1.0\r\nHost: {upstream_addr}\r\n\r\n");
            proxy_stream
                .write_all(connect_req.as_bytes())
                .await
                .map_err(|e| {
                    AgentumError::Gateway(format!("CONNECT write to proxy {proxy_addr}: {e}"))
                })?;

            // Read the proxy response (status line + headers).
            let mut resp_buf = [0u8; 512];
            let mut n = 0usize;
            loop {
                let read = proxy_stream.read(&mut resp_buf[n..]).await.map_err(|e| {
                    AgentumError::Gateway(format!("read proxy CONNECT response: {e}"))
                })?;
                n += read;
                if read == 0 || n >= resp_buf.len() || {
                    // Check for end of headers (\r\n\r\n or \n\n).
                    let s = std::str::from_utf8(&resp_buf[..n]).unwrap_or("");
                    s.contains("\r\n\r\n") || s.contains("\n\n")
                } {
                    break;
                }
            }

            let resp_str = std::str::from_utf8(&resp_buf[..n]).unwrap_or("");
            if !resp_str.starts_with("HTTP/1.0 200") && !resp_str.starts_with("HTTP/1.1 200") {
                let first_line = resp_str.lines().next().unwrap_or("(empty)");
                return Err(AgentumError::Gateway(format!(
                    "corporate proxy refused CONNECT to {upstream_addr}: {first_line}"
                )));
            }

            tracing::debug!(
                proxy = proxy_addr,
                target = upstream_addr,
                "corporate proxy CONNECT tunnel established"
            );
            Ok(proxy_stream)
        }
    }
}

/// Parse a proxy URL like `http://proxy.corp.example.com:8080` into `"host:port"`.
fn parse_proxy_addr(proxy_url: &str) -> Result<String, AgentumError> {
    // Strip scheme prefix — we only need host:port for the TCP connect.
    let without_scheme = proxy_url
        .strip_prefix("https://")
        .or_else(|| proxy_url.strip_prefix("http://"))
        .unwrap_or(proxy_url);

    // Strip any path component (e.g. http://proxy:8080/pac)
    let host_port = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();

    if host_port.is_empty() {
        return Err(AgentumError::Gateway(format!(
            "could not parse upstream proxy address from: {proxy_url}"
        )));
    }

    // Add default port 8080 if none specified.
    if host_port.contains(':') {
        Ok(host_port.to_string())
    } else {
        Ok(format!("{host_port}:8080"))
    }
}

// ─── Content-type helpers ─────────────────────────────────────────────────────

/// Return true if the MIME type indicates binary content that can never contain
/// text PII — allows the PII scanner to be skipped entirely for such responses.
#[inline]
fn is_binary_mime(content_type: &str) -> bool {
    let ct = content_type.split(';').next().unwrap_or("").trim();
    matches!(
        ct,
        "application/octet-stream"
            | "application/pdf"
            | "application/zip"
            | "application/gzip"
            | "application/x-tar"
            | "application/wasm"
    ) || ct.starts_with("image/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
        || ct.starts_with("font/")
}

/// Scan the raw HTTP response string for a Content-Type header and return
/// true if it indicates binary content. Used in the MITM tunnel path where
/// we handle raw bytes rather than parsed HTTP responses.
#[inline]
fn is_binary_content_type(raw_response: &str) -> bool {
    // Only scan the response headers (before the blank line).
    let header_section = raw_response
        .split("\r\n\r\n")
        .next()
        .or_else(|| raw_response.split("\n\n").next())
        .unwrap_or(raw_response);

    for line in header_section.lines() {
        // split_once + eq_ignore_ascii_case avoids a per-line to_ascii_lowercase()
        // allocation — saves ~10 allocs per scanned response.
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-type") {
                return is_binary_mime(value.trim());
            }
        }
    }
    false
}

// ─── Utility helpers ─────────────────────────────────────────────────────────

/// Set TCP_NODELAY (disable Nagle) and TCP_QUICKACK (Linux only) on an
/// **upstream** socket — i.e., a connection from the gateway to an LLM API.
///
/// TCP_QUICKACK tells the kernel to ACK the upstream's first response segment
/// immediately instead of waiting up to 40 ms for a data segment to piggyback on.
/// On a direct internet path to api.anthropic.com this alone removes ≈40 ms from
/// the time-to-first-token for streaming responses.  The kernel resets the flag
/// after each receive; setting it once is sufficient for the initial ACK that
/// matters most.  No-op on non-Linux.
#[inline]
fn set_upstream_sock_opts(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = stream.as_raw_fd();
        let val: libc::c_int = 1;
        // SAFETY: fd is valid for the lifetime of this call; val is stack-allocated.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Build `{"error":"agentum_blocked","reason":"<escaped>"}` without creating
/// an intermediate `serde_json::Value` — saves one heap allocation compared to
/// `json!({...}).to_string()` on the deny hot path.
#[inline]
fn blocked_body(reason: &str) -> String {
    // serde_json::to_string on a &str produces a JSON string literal with
    // proper escaping of quotes, backslashes, and control chars.
    let escaped = serde_json::to_string(reason).unwrap_or_else(|_| "\"blocked\"".to_string());
    format!("{{\"error\":\"agentum_blocked\",\"reason\":{escaped}}}")
}

fn error_response(status: StatusCode, reason: &str) -> Response<BoxBody> {
    error_response_with_headers(status, reason, &[])
}

/// Like [`error_response`] but attaches extra response headers — used by the
/// HITL-5 advisory-escalation path to carry `X-Agentum-Hitl-Request-Id` (or the
/// `X-Agentum-Deny-Reason: require_hitl_create_failed` failure marker) on the
/// fail-CLOSED 403. Header build errors are skipped individually so a bad value
/// can never drop the deny itself.
fn error_response_with_headers(
    status: StatusCode,
    reason: &str,
    extra_headers: &[(String, String)],
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    for (name, value) in extra_headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(full_body(blocked_body(reason)))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

/// Render extra `(name, value)` response headers into a raw HTTP/1.1 header
/// block (each line `Name: Value\r\n`), for the byte-string deny responses on
/// the H1/H2 tunnel paths. Values containing CR/LF are skipped to prevent
/// header injection.
fn render_extra_headers(extra_headers: &[(String, String)]) -> String {
    let mut out = String::new();
    for (name, value) in extra_headers {
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            continue;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out
}

/// Fold the three request-side DLP outcomes to the worst one.
/// `agentum_dlp::Severity` is `Ord` (Low < Medium < High < Critical).
fn worst_dlp_outcome(
    outcomes: [agentum_mitm_core::body_filter::DlpOutcome; 3],
) -> agentum_mitm_core::body_filter::DlpOutcome {
    use agentum_mitm_core::body_filter::DlpOutcome;
    let mut worst = DlpOutcome::Pass;
    for o in outcomes {
        let replace = match (&worst, &o) {
            (DlpOutcome::Pass, DlpOutcome::Block { .. }) => true,
            (DlpOutcome::Block { severity: w, .. }, DlpOutcome::Block { severity: n, .. }) => n > w,
            _ => false,
        };
        if replace {
            worst = o;
        }
    }
    worst
}

/// GR-02: Some(raw HTTP/1.1 403 response) iff the gateway is in Enforce mode
/// AND the folded outcome is Block. JSON shape mirrors the shield-proxy
/// enforcement at crates/agentum-shield-proxy/src/mitm.rs:177-184
/// ({"error":"dlp_block","severity":...,"reason":...}), with serde_json
/// escaping on the reason value. Returns None under Observe (pass-through;
/// findings were already audited inside the scan functions).
fn dlp_enforcement_response(
    mode: GatewayMode,
    outcome: &agentum_mitm_core::body_filter::DlpOutcome,
) -> Option<String> {
    use agentum_mitm_core::body_filter::DlpOutcome;
    if mode != GatewayMode::Enforce {
        return None;
    }
    let DlpOutcome::Block {
        severity, reason, ..
    } = outcome
    else {
        return None;
    };
    let escaped_reason =
        serde_json::to_string(reason.as_str()).unwrap_or_else(|_| "\"dlp_block\"".to_string());
    let body = format!(
        "{{\"error\":\"dlp_block\",\"severity\":\"{severity:?}\",\"reason\":{escaped_reason}}}"
    );
    Some(format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body,
    ))
}

/// Run the three request-side DLP scans and fold to the worst outcome.
/// Mirrors crates/agentum-shield-proxy/src/mitm.rs:117-190. Audit events for
/// every finding are emitted inside the scan functions regardless of outcome
/// or gateway mode (body_filter.rs:128-136).
fn run_request_dlp_scans(
    provider: agentum_llm_filter::LlmProvider,
    body_slice: &[u8],
    state: &GatewayState,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
) -> agentum_mitm_core::body_filter::DlpOutcome {
    // TODO(eP0c, ENGINE-TELEMETRY-REWORK-2026-06-19): wire the per-tenant
    // `tenant_settings.prompt_capture_mode` (tier-gated + clamped >= redacted)
    // through this sync hot-path scan. R22 already consumes the toggle via the
    // EnforcementBundle (the priority plane); the gateway path needs a cached
    // per-tenant lookup threaded into this sync `run_request_dlp_scans` fn
    // (which has neither async nor a bundle in scope), so it's deferred. Until
    // then honor the safe-by-default always-on redacted floor.
    let capture_mode = agentum_core::tier_limits::PromptCaptureMode::Redacted;
    let o1 = agentum_mitm_core::body_filter::scan_request_prompts(
        provider,
        body_slice,
        state,
        agent_id,
        session_id,
        tenant_id,
        host,
        capture_mode,
        // Cloud gateway has no shield uprobe PID surface.
        None,
    );
    let o2 = agentum_mitm_core::body_filter::scan_request_tool_results(
        provider, body_slice, state, agent_id, session_id, tenant_id, host,
    );
    let o3 = agentum_mitm_core::body_filter::scan_request_tool_call_arguments(
        provider, body_slice, state, agent_id, session_id, tenant_id, host,
        // Cloud gateway has no shield uprobe PID surface.
        None,
    );
    worst_dlp_outcome([o1, o2, o3])
}

/// GR-03 (cloud half): the H2 SSE tool-call filter defaults ON. Unset (or any
/// unrecognized / legacy-enable value like "1"/"true") → enabled.
/// `AGENTUM__H2_LLM_FILTER=0|false|no|off` is the explicit operator opt-out,
/// retained for instant rollback if a streaming regression appears.
fn h2_llm_filter_enabled(raw: Option<&str>) -> bool {
    !matches!(
        raw.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("0") | Some("false") | Some("no") | Some("off")
    )
}

// ─── HTTP framing helpers ─────────────────────────────────────────────────────

/// Find the byte offset of the end of HTTP headers (`\r\n\r\n`).
///
/// Returns the position of the first `\r` in the terminal CRLFCRLF, so callers
/// can compute the inclusive header length as `pos + 4`.  Returns `None` if
/// the double-CRLF terminator has not arrived yet (partial read).
///
/// Uses `memchr::memmem` — a SIMD-accelerated Two-Way substring search
/// Check if a host is known to use WebSocket transport.
///
/// These hosts negotiate H2 via ALPN but actually need H1.1 for WebSocket
/// upgrade. The proxy must force H1.1 for these hosts so the WebSocket
/// upgrade handler in `proxy_tls_streams` can process the connection.
#[inline]
fn is_websocket_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "chatgpt.com" || h.ends_with(".chatgpt.com")
}

/// One-time read of `AGENTUM__GATEWAY_DUMP_UPSTREAM_REQUESTS`. Cached so the
/// hot path is a single relaxed atomic load when disabled.
fn upstream_dump_enabled() -> bool {
    use std::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(2); // 0=off, 1=on, 2=uninit
    let v = CACHE.load(Ordering::Relaxed);
    if v != 2 {
        return v == 1;
    }
    let on = std::env::var("AGENTUM__GATEWAY_DUMP_UPSTREAM_REQUESTS")
        .ok()
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            matches!(t.as_str(), "1" | "true" | "yes" | "on")
        })
        .unwrap_or(false);
    CACHE.store(if on { 1 } else { 0 }, Ordering::Relaxed);
    on
}

/// Emit a tracing event with the upstream request's method, path, and header
/// NAMES (no values, no body). Safe to enable in any environment — values
/// like Authorization, Cookie, or prompt bodies never leave this function.
fn log_upstream_request_shape(host: &str, bytes: &[u8]) {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let (method, path, header_names) = match req.parse(bytes) {
        Ok(_) => {
            let names: Vec<&str> = req.headers.iter().map(|h| h.name).collect();
            (
                req.method.unwrap_or("?"),
                req.path.unwrap_or("?"),
                names.join(","),
            )
        }
        Err(_) => ("?", "?", String::new()),
    };
    tracing::debug!(
        target: "agentum::gateway::upstream_dump",
        upstream_host = %host,
        method = %method,
        path = %path,
        header_names = %header_names,
        request_bytes = bytes.len(),
        "upstream request shape (names only — no values/body)"
    );
}

// ─── WebSocket relay with tool-call inspection ─────────────────────────────

/// Bidirectional WebSocket frame relay between a client and upstream server.
///
/// After an HTTP 101 Switching Protocols upgrade, both sides speak WebSocket.
/// This function reads frames from both directions concurrently:
/// - Client→upstream: forwarded as-is (agent requests)
/// - Upstream→client: inspected for tool_call content, audit events emitted
///
/// WebSocket frame format (RFC 6455 §5.2):
/// ```text
/// Byte 0: FIN(1) + RSV(3) + Opcode(4)
/// Byte 1: MASK(1) + PayloadLen(7)
///   if len==126: 2 more bytes (u16 big-endian)
///   if len==127: 8 more bytes (u64 big-endian)
///   if MASK set: 4 bytes mask key
/// Payload: raw bytes (XOR'd with mask if MASK set)
/// ```
/// Server→client frames are NOT masked. Client→server frames ARE masked.
///
/// Identity context (agent/session/tenant/source-ip) travels as one struct
/// rather than four parallel parameters — both to satisfy clippy's
/// too-many-arguments lint and because every audit emission below uses
/// the full bag together.
pub(crate) struct WsRelayIds {
    pub agent_id: String,
    pub session_id: String,
    pub tenant_id: String,
    pub source_ip: String,
}

async fn ws_relay<C, U>(
    client: C,
    upstream: U,
    state: Arc<GatewayState>,
    host: String,
    ids: WsRelayIds,
) -> Result<(), AgentumError>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let recorder = &state.recorder;
    let mode = state.mode;

    let mut client_buf = vec![0u8; 65536];
    let mut upstream_buf = vec![0u8; 65536];
    // Accumulator for server→client bytes to parse WebSocket frames from.
    let mut ws_accum: Vec<u8> = Vec::new();

    loop {
        tokio::select! {
            // Client→upstream: forward as-is.
            result = client_read.read(&mut client_buf) => {
                match result {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if upstream_write.write_all(&client_buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            // Upstream→client: parse WebSocket frames, inspect text payloads, forward.
            result = upstream_read.read(&mut upstream_buf) => {
                match result {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let data = &upstream_buf[..n];

                        // Accumulate raw bytes and try to parse complete WebSocket frames.
                        ws_accum.extend_from_slice(data);

                        // Extract and inspect complete WebSocket text frames.
                        // Server→client frames are NOT masked (RFC 6455 §5.1).
                        while let Some(frame) = parse_ws_frame(&ws_accum) {
                            // Only inspect text frames (opcode 1) and binary (opcode 2)
                            if frame.opcode == 1 || frame.opcode == 2 {
                                let text_result = if frame.compressed {
                                    // Decompress permessage-deflate (RFC 7692)
                                    inflate_ws_payload(frame.payload)
                                } else {
                                    String::from_utf8(frame.payload.to_vec()).ok()
                                };

                                if let Some(text) = text_result {
                                    let ctx = WsScanCtx {
                                        host: &host,
                                        agent_id: &ids.agent_id,
                                        session_id: &ids.session_id,
                                        tenant_id: &ids.tenant_id,
                                        source_ip: &ids.source_ip,
                                    };
                                    scan_ws_text_for_tool_calls(&text, recorder, &ctx, mode);
                                }
                            }
                            // Consume the parsed frame from the accumulator.
                            ws_accum.drain(..frame.total_len);
                        }

                        // Safety: cap accumulator to prevent unbounded growth
                        // from very large binary frames we can't parse.
                        if ws_accum.len() > 1_048_576 {
                            ws_accum.clear();
                        }

                        // Always forward the raw data to the client.
                        if client_write.write_all(data).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    tracing::debug!(host = %host, "WebSocket relay ended");
    Ok(())
}

// WebSocket frame parsing + permessage-deflate inflate now live in the neutral
// `agentum-mitm-core` crate so the endpoint shield-proxy WS-over-h2 relay shares
// the exact same parser (EP-WS-H2 P1.3). Re-exported here to keep this module's
// call sites unchanged and kill the previous duplication.
use agentum_mitm_core::ws::{inflate_ws_payload, parse_ws_frame};

/// Borrowed identity bag for `scan_ws_text_for_tool_calls`. All fields are
/// references into the owning `ws_relay` frame (no clones, no allocation).
pub(crate) struct WsScanCtx<'a> {
    pub host: &'a str,
    pub agent_id: &'a str,
    pub session_id: &'a str,
    pub tenant_id: &'a str,
    pub source_ip: &'a str,
}

/// Scan a WebSocket text payload for tool-call patterns and emit audit events.
///
/// LLM APIs (OpenAI, Anthropic) send tool calls as JSON objects with fields like
/// `"type": "function_call"`, `"tool_use"`, `"tool_calls"`, or `"function"`.
/// This function does a fast string scan to detect these patterns without
/// parsing the entire JSON (which may be partial or fragmented).
fn scan_ws_text_for_tool_calls(
    text: &str,
    recorder: &agentum_audit::FlightRecorder,
    ctx: &WsScanCtx<'_>,
    mode: GatewayMode,
) {
    // Quick bail if no tool-call patterns are present.
    // Covers: OpenAI Chat Completions, Anthropic, OpenAI Responses API,
    // and chatgpt.com WebSocket envelope format.
    let has_tool_pattern = text.contains("\"tool_calls\"")
        || text.contains("\"tool_use\"")
        || text.contains("\"function_call\"")
        || text.contains("\"type\":\"function\"")
        || text.contains("\"type\": \"function\"")
        || text.contains("\"computer_call\"")
        || text.contains("\"mcp_call\"")
        || text.contains("\"local_shell_call\"")
        || text.contains("\"code_interpreter_call\"")
        || text.contains("\"web_search_call\"");

    if !has_tool_pattern {
        return;
    }

    // Try to extract tool names from the JSON for richer audit events.
    let mut tool_names: Vec<String> = Vec::new();

    // Parse as JSON to extract tool call details.
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(text) {
        extract_tool_names_from_json(&val, &mut tool_names);
    } else {
        // Partial JSON — try to find tool names via regex-like string scanning.
        for pattern in &["\"name\":\"", "\"name\": \""] {
            for segment in text.split(pattern).skip(1) {
                if let Some(end) = segment.find('"') {
                    tool_names.push(segment[..end].to_string());
                }
            }
        }
    }

    if tool_names.is_empty() {
        tool_names.push("unknown_tool".to_string());
    }

    let mode_str = if mode == GatewayMode::Enforce {
        "enforce"
    } else {
        "observe"
    };

    for tool in &tool_names {
        tracing::info!(
            host = %ctx.host,
            agent_id = %ctx.agent_id,
            tool = %tool,
            mode = %mode_str,
            "WebSocket tool call detected"
        );

        recorder.emit_blocking(agentum_core::models::audit::AuditEvent {
            event_type: agentum_core::models::audit::AuditEventType::LlmToolCallAllowed,
            agent_id: ctx.agent_id.to_string(),
            session_id: ctx.session_id.to_string(),
            tenant_id: ctx.tenant_id.to_string(),
            tool: tool.clone(),
            resource: ctx.host.to_string(),
            outcome: "allowed".to_string(),
            source_ip: Some(ctx.source_ip.to_string()),
            detail: serde_json::json!({
                "transport": "websocket",
                "mode": mode_str,
            }),
            ..agentum_core::models::audit::AuditEvent::default()
        });
    }
}

/// Recursively extract tool names from a JSON value.
///
/// Handles multiple LLM API formats:
/// - **OpenAI Chat Completions**: `tool_calls[].function.name`
/// - **OpenAI Responses API / chatgpt.com WebSocket**: objects with
///   `type: "function_call"` and sibling `name` field, or `call_id` +
///   `name` at the same level.  Also covers `computer_call`,
///   `mcp_call`, `local_shell_call`, and other Responses API item types.
/// - **Anthropic**: objects with `type: "tool_use"` and sibling `name`.
/// - **OpenAI legacy**: `function_call.name` (deprecated single-call).
fn extract_tool_names_from_json(val: &serde_json::Value, names: &mut Vec<String>) {
    match val {
        serde_json::Value::Object(map) => {
            // Check for tool_calls array (OpenAI Chat Completions format)
            if let Some(serde_json::Value::Array(calls)) = map.get("tool_calls") {
                for call in calls {
                    if let Some(func) = call.get("function").and_then(|f| f.get("name")) {
                        if let Some(name) = func.as_str() {
                            names.push(name.to_string());
                        }
                    }
                }
            }

            // Check for type-based tool call objects (Anthropic + OpenAI Responses API).
            // Covers: tool_use, function_call, computer_call, mcp_call,
            // local_shell_call, code_interpreter_call, web_search, etc.
            if let Some(type_str) = map.get("type").and_then(|t| t.as_str()) {
                match type_str {
                    // Anthropic tool_use / OpenAI mcp_tool_use
                    "tool_use" | "server_tool_use" | "mcp_tool_use" => {
                        if let Some(name) = map.get("name").and_then(|n| n.as_str()) {
                            names.push(name.to_string());
                        }
                    }
                    // OpenAI Responses API: function_call has a name field
                    "function_call" => {
                        if let Some(name) = map.get("name").and_then(|n| n.as_str()) {
                            names.push(name.to_string());
                        }
                    }
                    // OpenAI Responses API: built-in tools reported by type
                    "computer_call"
                    | "mcp_call"
                    | "local_shell_call"
                    | "code_interpreter_call"
                    | "web_search_call"
                    | "file_search_call"
                    | "image_generation_call" => {
                        // These built-in tools don't have a "name" field —
                        // the type IS the tool name.
                        names.push(type_str.to_string());
                    }
                    _ => {}
                }
            }

            // Check for function_call (OpenAI legacy single-call format)
            if let Some(fc) = map.get("function_call") {
                if let Some(name) = fc.get("name").and_then(|n| n.as_str()) {
                    names.push(name.to_string());
                }
            }

            // Recurse into all values
            for v in map.values() {
                extract_tool_names_from_json(v, names);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                extract_tool_names_from_json(v, names);
            }
        }
        _ => {}
    }
}

/// (AVX2 on x86_64, NEON on ARM64).  4–8× faster than `windows(4).position()`
/// on typical header sizes (200–800 bytes).
///
/// The [`memchr::memmem::Finder`] is constructed once per thread via
/// `thread_local!` + `OnceCell` so needle preprocessing (~10 ns) is paid
/// only on the first call per thread, not per invocation.
fn find_header_end(buf: &[u8]) -> Option<usize> {
    use std::cell::OnceCell;
    thread_local! {
        static FINDER: OnceCell<memchr::memmem::Finder<'static>> = const { OnceCell::new() };
    }
    FINDER.with(|f| {
        f.get_or_init(|| memchr::memmem::Finder::new(b"\r\n\r\n").into_owned())
            .find(buf)
    })
}

/// Parse the `Content-Length` header value from a byte slice that contains
/// complete HTTP headers (i.e. `buf` ends at or after `\r\n\r\n`).
///
/// Returns `0` if the header is absent, malformed, or the request uses
/// Transfer-Encoding (chunked).
///
/// # Algorithm
///
/// Walks header lines with `split(b'\n')` and checks each line prefix with a
/// Remove the `Accept-Encoding` header from a raw HTTP request.
///
/// Returns `Some(rewritten_bytes)` if the header was found and removed,
/// `None` if absent (caller should use the original bytes).
///
/// Prevents the upstream LLM from returning gzip/brotli-compressed responses
/// that would bypass content inspection (PII scan, tool-call filter).
fn strip_accept_encoding(req_bytes: &[u8]) -> Option<Vec<u8>> {
    const HEADER: &[u8] = b"accept-encoding";
    let header_end = find_header_end(req_bytes)?;
    let header_section = &req_bytes[..header_end];

    let mut start = None;
    let mut end = None;
    let mut pos = 0;

    for line in header_section.split(|&b| b == b'\n') {
        let trimmed = if line.ends_with(b"\r") {
            &line[..line.len() - 1]
        } else {
            line
        };

        if let Some(colon_pos) = trimmed.iter().position(|&b| b == b':') {
            let name = &trimmed[..colon_pos];
            if name.len() == HEADER.len()
                && name
                    .iter()
                    .zip(HEADER)
                    .all(|(a, b)| a.to_ascii_lowercase() == *b)
            {
                start = Some(pos);
                end = Some(pos + line.len() + 1); // +1 for \n
                break;
            }
        }
        pos += line.len() + 1;
    }

    let (start, end) = match (start, end) {
        (Some(s), Some(e)) => (s, e.min(req_bytes.len())),
        _ => return None,
    };

    let mut result = Vec::with_capacity(req_bytes.len());
    result.extend_from_slice(&req_bytes[..start]);
    result.extend_from_slice(&req_bytes[end..]);
    Some(result)
}

/// byte-level case-insensitive comparison — no heap allocation, no full httparse
/// invocation.  Average cost: O(headers_size / line_count) — early-exit on first
/// match, which is typically the 2nd–5th header line for well-formed requests.
fn parse_content_length_bytes(headers: &[u8]) -> usize {
    const NAME: &[u8] = b"content-length:";
    const NAME_LEN: usize = NAME.len(); // 15

    for line in headers.split(|&b| b == b'\n') {
        // Strip trailing \r (CRLF lines).
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() <= NAME_LEN {
            continue;
        }
        // Case-insensitive prefix match — byte-level, no allocation.
        if line[..NAME_LEN]
            .iter()
            .zip(NAME)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return std::str::from_utf8(&line[NAME_LEN..])
                .unwrap_or("")
                .trim()
                .parse::<usize>()
                .unwrap_or(0);
        }
    }
    0
}

/// Read a complete HTTP/1.1 message (headers + body) from `stream` into `buf`.
///
/// Loops over `read()` calls until:
/// - The `\r\n\r\n` header terminator is present AND
/// - All `Content-Length` bytes have been received (if declared)
///
/// Returns `Ok(0)` when the peer closed the connection cleanly before sending
/// any bytes.  Returns the number of bytes placed into `buf` on success.
///
/// Look up the live `declared_tools` for an agent from the registry
/// at filter evaluation time so `PUT /api/v1/agents/:id` edits propagate to
/// in-flight CONNECT tunnels without operators having to restart the agent.
///
/// The TunnelMemo's `declared_tools` is captured once at CONNECT time and
/// reused across keep-alive requests; without this re-read, stale values
/// continued to be enforced (or fail-opened) for the entire tunnel lifetime
/// (15 min – several hours, per upstream keep-alive). The registry's moka
/// cache makes the lookup ~200 ns on cache hit, and `update_metadata()`
/// invalidates the cache, so live edits land on the very next request.
///
/// On any failure (UUID parse error, agent not found, db error) we fall back
/// to the cached memo value rather than fail-open the filter.
async fn refresh_declared_tools(
    registry: &agentum_identity::AgentRegistry,
    cached_agent_id: &str,
    cached: &Arc<Vec<String>>,
) -> Arc<Vec<String>> {
    let Ok(uuid) = uuid::Uuid::parse_str(cached_agent_id) else {
        return Arc::clone(cached);
    };
    match registry.lookup(&uuid).await {
        Ok(agent) => Arc::new(agent.declared_tools),
        Err(_) => Arc::clone(cached),
    }
}

/// Hard upper bound on a single HTTP/1.1 message we will buffer in-memory.
/// Large LLM chat-completions requests (full conversation history + 25-30
/// MCP tool schemas) routinely exceed the pooled REQ_BUF_CAP of 64 KiB.
/// 8 MiB covers realistic worst case while still bounding memory per tunnel.
const MAX_HTTP_MSG_BYTES: usize = 8 * 1024 * 1024;

/// # Large messages
/// If `header_end + Content-Length` exceeds `buf.len()`, the buffer is grown
/// (up to [`MAX_HTTP_MSG_BYTES`]) so the *complete* message is returned.
/// Returning a truncated message would corrupt connection framing: the next
/// keep-alive read would see body-continuation bytes and try to parse them
/// as a new request line, producing "invalid method" errors.
async fn read_http_message(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    buf: &mut Vec<u8>,
) -> Result<usize, AgentumError> {
    let mut total = 0;
    // Phase 1: read until we have complete headers (\r\n\r\n).
    let header_end = loop {
        if total == buf.len() {
            if buf.len() >= MAX_HTTP_MSG_BYTES {
                return Ok(total);
            }
            let new_size = (buf.len() * 2).min(MAX_HTTP_MSG_BYTES);
            buf.resize(new_size, 0);
        }
        let n = stream
            .read(&mut buf[total..])
            .await
            .map_err(|e| AgentumError::Gateway(e.to_string()))?;
        if n == 0 {
            return Ok(total); // clean EOF (could be 0 on very first read)
        }
        total += n;
        if let Some(pos) = find_header_end(&buf[..total]) {
            break pos + 4; // inclusive of the \r\n\r\n terminator
        }
    };

    // Phase 2: read remaining body bytes declared by Content-Length.
    let body_len = parse_content_length_bytes(&buf[..header_end]);
    if body_len == 0 {
        return Ok(total);
    }
    let end = header_end + body_len;
    if end > MAX_HTTP_MSG_BYTES {
        // Truly oversized body — refuse rather than corrupt framing.
        return Err(AgentumError::Gateway(format!(
            "HTTP message body too large: {end} bytes exceeds {MAX_HTTP_MSG_BYTES}"
        )));
    }
    if end > buf.len() {
        buf.resize(end, 0);
    }
    while total < end {
        let n = stream
            .read(&mut buf[total..end])
            .await
            .map_err(|e| AgentumError::Gateway(e.to_string()))?;
        if n == 0 {
            break; // upstream/client closed mid-body — return what we have
        }
        total += n;
    }
    Ok(total)
}

/// All request fields the tunnel loop needs, extracted in **one** `httparse` pass.
///
/// Previously the loop called:
///   1. `parse_request_line()`          — httparse invocation
///   2. `extract_header("authorization")` — httparse invocation
///   3. `extract_header("user-agent")`    — httparse invocation (inside RequestContext)
///   4. `extract_header("connection")`    — httparse invocation
///
/// Four httparse parses of the same buffer per request.  `ParsedRequest` folds
/// all four into a single `req.parse()` call with one linear walk of the
/// header array.
///
/// All fields are `&'a str` / `Option<&'a str>` borrowing directly from the
/// raw request bytes — zero heap allocation.
struct ParsedRequest<'a> {
    /// HTTP method ("GET", "POST", …).  Borrowed from httparse's internal parse.
    method: &'a str,
    /// Request path ("/v1/chat/completions", …).
    path: &'a str,
    /// Raw Authorization header value, empty string if absent.
    authorization: &'a str,
    /// Raw Proxy-Authorization header value, empty string if absent.
    proxy_authorization: &'a str,
    /// User-Agent header value, `None` if absent.
    user_agent: Option<&'a str>,
    /// True when the Connection header contains "close" (case-insensitive, multi-value safe).
    /// Pre-computed once from the raw header to avoid repeated split+fold on every request.
    connection_close: bool,
    /// Upgrade header value ("websocket", …), `None` if absent.
    upgrade: Option<&'a str>,
}

/// Parse all fields needed by the tunnel loop in a single `httparse` pass.
///
/// `raw` must be the raw HTTP/1.1 request bytes (headers + optional body).
/// The returned `ParsedRequest` borrows from `raw` — it is valid as long as
/// `raw` is not dropped.
fn parse_request_once(raw: &[u8]) -> ParsedRequest<'_> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    // TooManyHeaders: partial parse still fills what fits — acceptable.
    let _ = req.parse(raw);

    let method = req.method.unwrap_or("GET");
    let path = req.path.unwrap_or("/");

    let mut authorization = "";
    let mut proxy_authorization = "";
    let mut user_agent = None;
    let mut connection_close = false;
    let mut upgrade = None;

    // Single linear walk — early-exit not worth the branch cost for ~4–8 headers.
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("authorization") {
            authorization = std::str::from_utf8(h.value).unwrap_or("").trim();
        } else if h.name.eq_ignore_ascii_case("proxy-authorization") {
            proxy_authorization = std::str::from_utf8(h.value).unwrap_or("").trim();
        } else if h.name.eq_ignore_ascii_case("user-agent") {
            user_agent = std::str::from_utf8(h.value).ok().map(str::trim);
        } else if h.name.eq_ignore_ascii_case("connection") {
            // Pre-compute the boolean to avoid split + eq_ignore_ascii_case on every request.
            connection_close = std::str::from_utf8(h.value)
                .map(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
                .unwrap_or(false);
        } else if h.name.eq_ignore_ascii_case("upgrade") {
            upgrade = std::str::from_utf8(h.value).ok().map(str::trim);
        }
    }

    ParsedRequest {
        method,
        path,
        authorization,
        proxy_authorization,
        user_agent,
        connection_close,
        upgrade,
    }
}

// ─── LLM tool call filter helpers ────────────────────────────────────────────
//
// Gate-1/2/3 body-parsing logic lives in `agentum_mitm_core::body_filter`.
// These thin wrappers supply the cloud-specific Gate-2 closure (Cedar
// policy) while delegating all generic work to the shared crate.

/// The tool-call authorizer of one LLM response (R23 §7), shared by the
/// three response filters below so they decide identically.
///
/// GR-05 / POLR-6 (part 2): the agent's Cedar entity context is resolved
/// ONCE (capabilities / declared_tools / status do not change mid-response)
/// with the same resolver the request-path Gate 2 runs, so capability-gated
/// rules fire on the response side. `device:`-keyed / unregistered
/// principals fail open to `AgentCedarContext::empty()` inside the resolver
/// (ADR-0008). The agent's MCP directory (`mcp_directory`) makes canonical
/// MCP rules act on this plane; the session's user is `context.user`.
async fn gateway_tool_authz(
    state: &GatewayState,
    agent_id: &str,
    tenant_id: &str,
    session_id: &str,
    trust_level: &str,
    user: Option<&serde_json::Value>,
) -> Arc<crate::tool_authz::GatewayToolAuthz> {
    let agent_ctx = crate::enforcer::resolve_agent_cedar_context(
        state.enforcer.registry(),
        agent_id,
        tenant_id,
        None,
    )
    .await
    .unwrap_or_else(|_| agentum_authz::AgentCedarContext::empty());
    let mcp_directory = crate::mcp_directory::McpDirectoryCache::global()
        .get(state.enforcer.registry().pool(), tenant_id, agent_id)
        .await;
    Arc::new(
        crate::tool_authz::GatewayToolAuthz::new(
            Arc::clone(state.enforcer.policy()),
            agent_ctx,
            tenant_id,
            agent_id,
            session_id,
            trust_level,
        )
        .with_mcp_directory(mcp_directory)
        .with_user(user.cloned()),
    )
}

/// Filter tool calls from a non-streaming LLM response (Anthropic or OpenAI).
///
/// Thin wrapper: builds the Cedar Gate-2 closure and delegates to
/// `agentum_mitm_core::body_filter::filter_non_streaming_body`.
// reason: thin wrapper passing through the entire body-filter parameter set.
#[allow(clippy::too_many_arguments)]
async fn llm_filter_non_streaming_body<W: tokio::io::AsyncWrite + Unpin>(
    provider: agentum_llm_filter::LlmProvider,
    body_slice: &[u8],
    headers_bytes: &[u8],
    client: &mut W,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    declared_tools: &[String],
    trust_level: &str,
    user: Option<&serde_json::Value>,
    state: &GatewayState,
    host: &str,
) -> Result<bool, std::io::Error> {
    let authz = gateway_tool_authz(state, agent_id, tenant_id, session_id, trust_level, user).await;
    agentum_mitm_core::body_filter::filter_non_streaming_body(
        provider,
        body_slice,
        headers_bytes,
        client,
        agent_id,
        session_id,
        tenant_id,
        declared_tools,
        trust_level,
        state,
        host,
        authz.non_streaming_gate(),
        None, // eP1d-nonstream: masked tool_sequence out-param (PDP behavior-analytics only)
    )
    .await
}

/// Filter tool calls from an SSE streaming LLM response.
///
/// Thin wrapper: delegates to
/// `agentum_mitm_core::body_filter::filter_sse_stream`.
// reason: thin wrapper passing through the entire stream-filter parameter set.
#[allow(clippy::too_many_arguments)]
async fn llm_filter_sse_stream_impl<R, W>(
    upstream: &mut R,
    client: &mut W,
    provider: agentum_llm_filter::LlmProvider,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    declared_tools: &[String],
    trust_level: &str,
    user: Option<&serde_json::Value>,
    state: &GatewayState,
    host: &str,
) -> Result<(), std::io::Error>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    // Streaming Gate-2: the same authorizer as the non-streaming path,
    // driven synchronously inside the tracker.
    let cedar_check = gateway_tool_authz(state, agent_id, tenant_id, session_id, trust_level, user)
        .await
        .streaming_check();

    agentum_mitm_core::body_filter::filter_sse_stream(
        upstream,
        client,
        provider,
        agent_id,
        session_id,
        tenant_id,
        declared_tools,
        trust_level,
        state,
        host,
        false, // is_chunked: gateway receives complete (non-chunked) SSE from upstream
        true,  // output_chunked: gateway emits Transfer-Encoding: chunked to the client
        Some(cedar_check),
        None, // HITL-GAP-02: was-filtered out-param (PDP-only)
        None, // eP1d: masked tool_sequence out-param (PDP behavior-analytics only)
        None, // eP1e: masked response_messages out-param (PDP behavior-analytics only)
        None, // eP1f: streaming usage out-param (PDP behavior-analytics only)
    )
    .await
}

/// Filter tool calls from a Bedrock Converse binary event-stream response
/// (`application/vnd.amazon.eventstream`). PASS2-BEDROCK-01.
///
/// Thin wrapper around `agentum_mitm_core::body_filter::filter_bedrock_event_stream`
/// that builds the streaming Gate-2 Cedar closure (identical construction to
/// `llm_filter_sse_stream_impl`). The provider is always BedrockConverse here.
// reason: thin wrapper passing through the entire stream-filter parameter set.
#[allow(clippy::too_many_arguments)]
async fn llm_filter_bedrock_event_stream_impl<R, W>(
    upstream: &mut R,
    client: &mut W,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    declared_tools: &[String],
    trust_level: &str,
    user: Option<&serde_json::Value>,
    state: &GatewayState,
    host: &str,
) -> Result<(), std::io::Error>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    // Streaming Gate-2 — mirrors `llm_filter_sse_stream_impl`.
    let cedar_check = gateway_tool_authz(state, agent_id, tenant_id, session_id, trust_level, user)
        .await
        .streaming_check();

    agentum_mitm_core::body_filter::filter_bedrock_event_stream(
        upstream,
        client,
        agent_id,
        session_id,
        tenant_id,
        declared_tools,
        trust_level,
        state,
        host,
        true, // output_chunked: gateway emits Transfer-Encoding: chunked to the client
        Some(cedar_check),
    )
    .await
}

// ─── H2 body → AsyncRead adapter ─────────────────────────────────────────────

/// Bridges a hyper H2 response body (`hyper::body::Incoming`) into a
/// `tokio::io::AsyncRead` stream so the existing SSE LLM filter (which
/// is generic over `AsyncRead`) can consume H2 DATA frames the same way
/// it consumes H1.1 chunked bytes.
///
/// Frames are polled lazily — there is no buffering beyond a single
/// `Bytes` carry-over for when the client's read buffer is smaller than
/// the most recent DATA frame. Backpressure is preserved: if the
/// downstream `client.write_all` is slow, `poll_frame` does not run and
/// the H2 stream's flow-control window naturally throttles upstream.
///
/// Empty frames (which hyper occasionally yields between trailers and
/// END_STREAM) are skipped to avoid emitting zero-length reads, which
/// some `AsyncReadExt::read` implementations interpret as EOF.
struct H2BodyReader {
    body: hyper::body::Incoming,
    /// Carry-over from the last frame when the read buffer was smaller
    /// than the frame payload. Drained before polling the next frame.
    pending: bytes::Bytes,
    /// Diagnostic counter — total bytes successfully delivered through
    /// `poll_read`. Used by the H2 SSE filter integration to log a
    /// post-stream summary that lets operators spot truncation against
    /// the upstream's expected response size.
    total_read: usize,
}

impl H2BodyReader {
    fn new(body: hyper::body::Incoming) -> Self {
        Self {
            body,
            pending: bytes::Bytes::new(),
            total_read: 0,
        }
    }

    fn total_bytes_read(&self) -> usize {
        self.total_read
    }
}

impl tokio::io::AsyncRead for H2BodyReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use http_body::Body as _;
        use std::task::Poll;

        loop {
            // 1) Drain any carry-over bytes from the previous frame first.
            if !self.pending.is_empty() {
                let want = buf.remaining();
                if want == 0 {
                    return Poll::Ready(Ok(()));
                }
                let take = std::cmp::min(want, self.pending.len());
                let chunk = self.pending.split_to(take);
                buf.put_slice(&chunk);
                self.total_read += take;
                return Poll::Ready(Ok(()));
            }

            // 2) Otherwise poll the next frame from the H2 body.
            match std::pin::Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())), // EOF
                Poll::Ready(Some(Ok(frame))) => {
                    // Unwrap into Bytes — non-data frames (trailers) yield
                    // an Err that we deliberately drop and continue past.
                    match frame.into_data() {
                        Ok(data) => {
                            if data.is_empty() {
                                continue;
                            }
                            self.pending = data;
                            // Loop back to drain into `buf`.
                        }
                        Err(_trailers_or_other) => {
                            // Non-data frame — keep polling for the next
                            // DATA frame or EOF.
                            continue;
                        }
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
            }
        }
    }
}

// ─── Helper accessor for the enforcer pipeline ───────────────────────────────

impl GatewayState {
    /// Return a reference to the shared enforcer. No allocations — the pipeline
    /// is constructed once at gateway startup and stored as an Arc field.
    #[inline]
    fn enforcer(&self) -> &crate::enforcer::EnforcerPipeline {
        &self.enforcer
    }

    /// Port this proxy listens on, used for PAC file generation.
    #[inline]
    fn proxy_port(&self) -> u16 {
        self.proxy_listen_port
    }
}

// ─── Startup pre-warming helpers ─────────────────────────────────────────────

/// Pre-build TLS acceptors for a list of known upstream hostnames.
///
/// The first CONNECT to any host requires issuing a local-CA cert and parsing
/// the resulting PEM into a [`rustls::ServerConfig`] (~2–8 ms, CPU-only).
/// After the first time the acceptor is stored in the DashMap cache and all
/// subsequent lookups cost ~200 ns.
///
/// Calling this at gateway startup turns the cold-path cert-build cost into a
/// ~200 ns cache hit for all listed hosts from the very first request.
///
/// Errors for individual hosts are logged and skipped; the function is
/// best-effort and never fails startup.
pub fn pre_warm_tls_acceptors(
    cache: &dashmap::DashMap<String, TlsAcceptor, ahash::RandomState>,
    local_ca: &LocalCa,
    hosts: &[String],
) {
    let mut warmed = 0usize;
    for host in hosts {
        if cache.contains_key(host.as_str()) {
            continue; // already present — skip
        }
        match local_ca.issue_for_host(host) {
            Ok(host_cert) => match build_server_tls_config(&host_cert.cert_pem, &host_cert.key_pem)
            {
                Ok(cfg) => {
                    cache.insert(host.clone(), TlsAcceptor::from(Arc::new(cfg)));
                    warmed += 1;
                }
                Err(e) => {
                    tracing::warn!(host, error = %e, "pre_warm_tls_acceptors: TLS config build failed")
                }
            },
            Err(e) => tracing::warn!(host, error = %e, "pre_warm_tls_acceptors: cert issue failed"),
        }
    }
    tracing::info!(warmed, total = hosts.len(), "TLS acceptor cache pre-warmed");
}

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── GR-02 / GR-03 request-side DLP enforcement + H2 filter default ──────
    // Pure helpers take plain values — no env mutation (no test-order races),
    // no network, no GatewayState construction.

    fn block(sev: agentum_dlp::Severity) -> agentum_mitm_core::body_filter::DlpOutcome {
        agentum_mitm_core::body_filter::DlpOutcome::Block {
            severity: sev,
            kinds: vec!["aws_access_key".to_string()],
            reason: "dlp:prompt:user:0".to_string(),
        }
    }

    #[test]
    fn worst_dlp_outcome_prefers_highest_severity() {
        use agentum_mitm_core::body_filter::DlpOutcome;
        let folded = worst_dlp_outcome([
            DlpOutcome::Pass,
            block(agentum_dlp::Severity::High),
            block(agentum_dlp::Severity::Critical),
        ]);
        assert!(matches!(
            folded,
            DlpOutcome::Block {
                severity: agentum_dlp::Severity::Critical,
                ..
            }
        ));
        // Order-independent: worst wins regardless of position.
        let folded2 = worst_dlp_outcome([
            block(agentum_dlp::Severity::Critical),
            block(agentum_dlp::Severity::Low),
            DlpOutcome::Pass,
        ]);
        assert!(matches!(
            folded2,
            DlpOutcome::Block {
                severity: agentum_dlp::Severity::Critical,
                ..
            }
        ));
    }

    #[test]
    fn worst_dlp_outcome_all_pass_is_pass() {
        use agentum_mitm_core::body_filter::DlpOutcome;
        let folded = worst_dlp_outcome([DlpOutcome::Pass, DlpOutcome::Pass, DlpOutcome::Pass]);
        assert!(matches!(folded, DlpOutcome::Pass));
    }

    #[test]
    fn dlp_enforce_mode_critical_block_yields_403() {
        let resp = dlp_enforcement_response(
            GatewayMode::Enforce,
            &block(agentum_dlp::Severity::Critical),
        )
        .expect("enforce + block must yield a 403 response");
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp.contains("\"error\":\"dlp_block\""));
        assert!(resp.contains("\"severity\":\"Critical\""));
        assert!(resp.contains("Connection: close"));

        // Content-Length header value must equal the body byte length.
        let (headers, body) = resp
            .split_once("\r\n\r\n")
            .expect("response must have a header/body separator");
        let declared_len: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .and_then(|v| v.trim().parse().ok())
            .expect("Content-Length header must be present and numeric");
        assert_eq!(declared_len, body.len());
    }

    #[test]
    fn dlp_observe_mode_block_passes_through() {
        // Observe forwards the request; per-finding audit events are emitted
        // inside scan_request_* regardless of mode (body_filter.rs:128-136),
        // so observe stays fully audited with zero new audit code.
        let resp = dlp_enforcement_response(
            GatewayMode::Observe,
            &block(agentum_dlp::Severity::Critical),
        );
        assert!(resp.is_none());
    }

    #[test]
    fn dlp_enforce_mode_pass_is_none() {
        let resp = dlp_enforcement_response(
            GatewayMode::Enforce,
            &agentum_mitm_core::body_filter::DlpOutcome::Pass,
        );
        assert!(resp.is_none());
    }

    #[test]
    fn dlp_block_reason_is_json_escaped() {
        let outcome = agentum_mitm_core::body_filter::DlpOutcome::Block {
            severity: agentum_dlp::Severity::High,
            kinds: vec!["secret".to_string()],
            reason: r#"contains " and \ chars"#.to_string(),
        };
        let resp = dlp_enforcement_response(GatewayMode::Enforce, &outcome)
            .expect("enforce + block must yield a 403 response");
        let (_, body) = resp
            .split_once("\r\n\r\n")
            .expect("response must have a header/body separator");
        let parsed: serde_json::Value =
            serde_json::from_str(body).expect("403 body must be valid JSON");
        assert_eq!(parsed["error"], "dlp_block");
        assert_eq!(parsed["reason"], r#"contains " and \ chars"#);
    }

    #[test]
    fn h2_llm_filter_default_on() {
        assert!(h2_llm_filter_enabled(None));
    }

    #[test]
    fn h2_llm_filter_explicit_optout() {
        for v in ["0", "false", "FALSE", "no", "off", " Off "] {
            assert!(
                !h2_llm_filter_enabled(Some(v)),
                "{v:?} should disable the filter"
            );
        }
    }

    #[test]
    fn h2_llm_filter_legacy_enable_values_still_on() {
        for v in ["1", "true", "TRUE", "yes", "banana"] {
            assert!(
                h2_llm_filter_enabled(Some(v)),
                "{v:?} should keep the filter on (default-on)"
            );
        }
    }

    // These tests were updated when parse_request_line() + extract_header() were
    // replaced by parse_request_once() (single-pass httparse optimisation).

    #[test]
    fn parse_request_line_extracts_method_and_path() {
        let raw = b"GET /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\n\r\n";
        let p = parse_request_once(raw);
        assert_eq!(p.method, "GET");
        assert_eq!(p.path, "/v1/chat/completions");
    }

    // ── HTTPS absolute-form helpers ────────────────────────────────────
    #[test]
    fn addr_authority_omits_default_port() {
        assert_eq!(
            addr_authority("api.firecrawl.dev", 443),
            "api.firecrawl.dev"
        );
    }

    #[test]
    fn addr_authority_includes_explicit_port() {
        assert_eq!(
            addr_authority("api.firecrawl.dev", 8443),
            "api.firecrawl.dev:8443"
        );
    }

    #[test]
    fn is_hop_by_hop_drops_connection_family() {
        for h in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "host",
        ] {
            assert!(is_hop_by_hop(h), "{h} should be hop-by-hop");
            assert!(is_hop_by_hop(&h.to_uppercase()), "{h} (UPPER) should match");
        }
    }

    #[test]
    fn is_hop_by_hop_keeps_real_headers() {
        for h in [
            "authorization",
            "content-type",
            "content-length",
            "user-agent",
            "accept",
            "x-api-key",
        ] {
            assert!(!is_hop_by_hop(h), "{h} must pass through");
        }
    }

    #[test]
    fn https_absolute_uri_parses_path_and_authority() {
        // Smoke-test: an absolute-form URI like axios sends should expose
        // scheme=https, host, default 443 port (None from URI), and
        // path_and_query.
        let uri: hyper::Uri = "https://api.firecrawl.dev/v2/scrape?x=1".parse().unwrap();
        assert_eq!(uri.scheme_str(), Some("https"));
        assert_eq!(uri.host(), Some("api.firecrawl.dev"));
        assert_eq!(uri.port_u16(), None);
        assert_eq!(
            uri.path_and_query().map(|p| p.as_str()),
            Some("/v2/scrape?x=1")
        );
    }

    #[test]
    fn https_absolute_uri_with_explicit_port_is_respected() {
        let uri: hyper::Uri = "https://example.com:8443/x".parse().unwrap();
        assert_eq!(uri.port_u16(), Some(8443));
    }

    #[test]
    fn parse_request_line_defaults_on_empty() {
        let p = parse_request_once(b"");
        assert_eq!(p.method, "GET");
        assert_eq!(p.path, "/");
    }

    #[test]
    fn extract_header_finds_authorization() {
        let raw = b"POST / HTTP/1.1\r\nAuthorization: Bearer abc.def.ghi\r\nContent-Type: application/json\r\n\r\n";
        let p = parse_request_once(raw);
        assert_eq!(p.authorization, "Bearer abc.def.ghi");
    }

    #[test]
    fn extract_header_returns_none_when_missing() {
        let raw = b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n";
        let p = parse_request_once(raw);
        assert_eq!(p.authorization, "");
    }

    #[test]
    fn gateway_mode_eq() {
        assert_eq!(GatewayMode::Observe, GatewayMode::Observe);
        assert_eq!(GatewayMode::Enforce, GatewayMode::Enforce);
        assert_ne!(GatewayMode::Observe, GatewayMode::Enforce);
    }

    #[test]
    fn build_server_tls_config_with_valid_pem() {
        // Install the ring provider so rustls can function in tests.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca = crate::local_ca::LocalCa::generate().unwrap();
        let host_cert = ca.issue_for_host("api.openai.com").unwrap();
        let config = build_server_tls_config(&host_cert.cert_pem, &host_cert.key_pem);
        assert!(
            config.is_ok(),
            "should build TLS config from valid PEM: {:?}",
            config.err()
        );
    }

    #[test]
    fn pre_warm_tls_acceptors_populates_cache() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca = crate::local_ca::LocalCa::generate().unwrap();
        let cache: dashmap::DashMap<String, TlsAcceptor, ahash::RandomState> =
            dashmap::DashMap::with_hasher(ahash::RandomState::new());
        let hosts = vec![
            "api.openai.com".to_string(),
            "api.anthropic.com".to_string(),
        ];
        pre_warm_tls_acceptors(&cache, &ca, &hosts);
        assert!(
            cache.contains_key("api.openai.com"),
            "openai should be cached"
        );
        assert!(
            cache.contains_key("api.anthropic.com"),
            "anthropic should be cached"
        );
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn pre_warm_tls_acceptors_skips_existing() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca = crate::local_ca::LocalCa::generate().unwrap();
        let cache: dashmap::DashMap<String, TlsAcceptor, ahash::RandomState> =
            dashmap::DashMap::with_hasher(ahash::RandomState::new());
        let hosts = vec!["api.openai.com".to_string()];
        pre_warm_tls_acceptors(&cache, &ca, &hosts);
        // Insert a sentinel to verify the original acceptor is not overwritten
        let first_ptr = cache.get("api.openai.com").map(|v| v.value() as *const _);
        pre_warm_tls_acceptors(&cache, &ca, &hosts); // second call — should skip
        let second_ptr = cache.get("api.openai.com").map(|v| v.value() as *const _);
        assert_eq!(
            first_ptr, second_ptr,
            "existing entry should not be overwritten"
        );
    }

    #[test]
    fn build_upstream_tls_connector_has_early_data_and_alpn() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // build_upstream_tls_connector() should not fail.
        let connector = build_upstream_tls_connector();
        assert!(
            connector.is_ok(),
            "connector build must succeed: {:?}",
            connector.err()
        );
        // We can't directly inspect TlsConnector internals (the ClientConfig is
        // Arc-wrapped and not re-exposed), but successful construction with the
        // new fields validates that rustls accepts both max_early_data_size and
        // alpn_protocols without panicking or returning an error.
    }

    #[test]
    fn build_h2_connector_succeeds() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let connector = build_h2_connector();
        assert!(
            connector.is_ok(),
            "H2 connector build must succeed: {:?}",
            connector.err()
        );
        // The H2 connector is a distinct instance from the H1.1 connector —
        // verify both can be constructed independently without conflict.
        let h1_connector = build_upstream_tls_connector();
        assert!(h1_connector.is_ok());
    }

    #[test]
    fn upstream_protocol_cache_insert_and_lookup() {
        use crate::http2_pool::UpstreamProtocol;
        use ahash::RandomState;
        use dashmap::DashMap;

        let cache: DashMap<String, UpstreamProtocol, RandomState> =
            DashMap::with_hasher(RandomState::new());

        cache.insert("api.openai.com:443".to_string(), UpstreamProtocol::H2);
        cache.insert("legacy.api.com:443".to_string(), UpstreamProtocol::Http11);

        assert_eq!(
            cache.get("api.openai.com:443").as_deref(),
            Some(&UpstreamProtocol::H2)
        );
        assert_eq!(
            cache.get("legacy.api.com:443").as_deref(),
            Some(&UpstreamProtocol::Http11)
        );
        assert!(cache.get("unknown.host:443").is_none());
    }

    #[test]
    fn upstream_protocol_h2_fast_path_cache_check() {
        use crate::http2_pool::UpstreamProtocol;
        use ahash::RandomState;
        use dashmap::DashMap;

        // Simulate the mitm_tunnel fast-path check:
        // if protocol_cache says H2, skip the H1.1 pool lookup.
        let protocol_cache: DashMap<String, UpstreamProtocol, RandomState> =
            DashMap::with_hasher(RandomState::new());
        let upstream_addr = "api.openai.com:443".to_string();

        // Before any entry: should NOT fast-path to H2.
        let should_use_h2 =
            protocol_cache.get(&upstream_addr).as_deref() == Some(&UpstreamProtocol::H2);
        assert!(!should_use_h2, "empty cache must not trigger H2 path");

        // After caching H2 result.
        protocol_cache.insert(upstream_addr.clone(), UpstreamProtocol::H2);
        let should_use_h2 =
            protocol_cache.get(&upstream_addr).as_deref() == Some(&UpstreamProtocol::H2);
        assert!(should_use_h2, "cached H2 entry must trigger H2 path");

        // After overwriting with H1.1 (e.g. server downgrade).
        protocol_cache.insert(upstream_addr.clone(), UpstreamProtocol::Http11);
        let should_use_h2 =
            protocol_cache.get(&upstream_addr).as_deref() == Some(&UpstreamProtocol::H2);
        assert!(!should_use_h2, "H1.1 entry must NOT trigger H2 path");
    }

    #[test]
    fn gateway_state_has_h2_fields_accessible() {
        // Verify GatewayState struct compiles with all H2 fields present.
        // We test the type-level shape without constructing a full state.
        use crate::http2_pool::{Http2Pool, UpstreamProtocol};
        let pool = Http2Pool::new();
        assert_eq!(pool.live_count(), 0);
        assert_eq!(pool.host_count(), 0);

        // Verify UpstreamProtocol is Copy (important — DashMap values must be cheap to clone).
        let proto = UpstreamProtocol::H2;
        let _copy = proto; // if Copy is not impl'd this would move and the next line would fail
        let _copy2 = proto;
        assert_eq!(proto, UpstreamProtocol::H2);
    }

    #[test]
    fn is_binary_mime_detects_image() {
        assert!(is_binary_mime("image/png"));
        assert!(is_binary_mime("image/jpeg"));
        assert!(is_binary_mime("audio/mpeg"));
        assert!(is_binary_mime("video/mp4"));
        assert!(is_binary_mime("application/octet-stream"));
        assert!(is_binary_mime("application/pdf"));
        assert!(is_binary_mime("font/woff2"));
    }

    #[test]
    fn is_binary_mime_does_not_block_text() {
        assert!(!is_binary_mime("text/plain"));
        assert!(!is_binary_mime("application/json"));
        assert!(!is_binary_mime("text/html; charset=utf-8"));
        assert!(!is_binary_mime("application/xml"));
    }

    #[test]
    fn is_binary_content_type_from_raw_response() {
        let raw = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 100\r\n\r\n";
        assert!(is_binary_content_type(raw));
        let raw2 = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        assert!(!is_binary_content_type(raw2));
        let raw3 = "HTTP/1.1 200 OK\r\n\r\n"; // no content-type header
        assert!(!is_binary_content_type(raw3));
    }

    #[test]
    fn find_header_end_locates_double_crlf() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nbody";
        let pos = find_header_end(req).expect("must find \\r\\n\\r\\n");
        // The returned position is the start of \r\n\r\n, so the window is exactly those 4 bytes.
        assert_eq!(&req[pos..pos + 4], b"\r\n\r\n");
        // header_end (inclusive of terminator) == pos + 4 == first byte of "body"
        assert_eq!(pos + 4, req.len() - 4); // "body" is the last 4 bytes
    }

    #[test]
    fn find_header_end_returns_none_for_partial_headers() {
        let partial = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
        assert!(find_header_end(partial).is_none());
    }

    #[test]
    fn parse_content_length_bytes_reads_value() {
        let headers =
            b"POST / HTTP/1.1\r\nContent-Length: 42\r\nContent-Type: application/json\r\n\r\n";
        assert_eq!(parse_content_length_bytes(headers), 42);
    }

    #[test]
    fn parse_content_length_bytes_returns_zero_when_absent() {
        let headers = b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        assert_eq!(parse_content_length_bytes(headers), 0);
    }

    #[tokio::test]
    async fn read_http_message_assembles_complete_request() {
        // Feed an entire GET request through a duplex channel and verify we
        // read all bytes in one call (exercising the header-completion loop).
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer tok\r\n\r\n";
        let (mut a, mut b) = tokio::io::duplex(4096);
        use tokio::io::AsyncWriteExt;
        b.write_all(request).await.unwrap();
        drop(b); // EOF after the message
        let mut buf = vec![0u8; 4096];
        let n = read_http_message(&mut a, &mut buf).await.unwrap();
        assert_eq!(n, request.len());
        assert_eq!(&buf[..n], request.as_ref());
    }

    #[tokio::test]
    async fn read_http_message_reads_body_after_content_length() {
        let body = b"hello world";
        let headers = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len());
        let mut message = headers.as_bytes().to_vec();
        message.extend_from_slice(body);

        let (mut a, mut b) = tokio::io::duplex(4096);
        use tokio::io::AsyncWriteExt;
        b.write_all(&message).await.unwrap();
        drop(b);

        let mut buf = vec![0u8; 4096];
        let n = read_http_message(&mut a, &mut buf).await.unwrap();
        assert_eq!(n, message.len());
        assert_eq!(&buf[..n], message.as_slice());
    }

    #[tokio::test]
    async fn read_http_message_grows_buffer_for_oversized_body() {
        // Regression: a 200 KiB body must not be truncated to the initial
        // 64 KiB buffer cap. Truncation corrupts framing — the next loop
        // iteration would parse body-continuation as a new request line.
        let body = vec![b'x'; 200 * 1024];
        let headers = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len());
        let mut message = headers.as_bytes().to_vec();
        message.extend_from_slice(&body);

        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        use tokio::io::AsyncWriteExt;
        // Spawn writer because duplex(64K) cannot hold the 200KiB message.
        let msg_clone = message.clone();
        let writer = tokio::spawn(async move {
            b.write_all(&msg_clone).await.unwrap();
            drop(b);
        });

        let mut buf = vec![0u8; 65_536]; // matches REQ_BUF_CAP
        let n = read_http_message(&mut a, &mut buf).await.unwrap();
        writer.await.unwrap();
        assert_eq!(n, message.len(), "must read full message including body");
        assert_eq!(&buf[..n], message.as_slice());
    }

    // ─── Corporate proxy addr parser ─────────────────────────────────────────

    #[test]
    fn parse_proxy_addr_http_url() {
        let addr = parse_proxy_addr("http://proxy.corp.example.com:8080").unwrap();
        assert_eq!(addr, "proxy.corp.example.com:8080");
    }

    #[test]
    fn parse_proxy_addr_https_url() {
        let addr = parse_proxy_addr("https://zscaler.corp.local:9480").unwrap();
        assert_eq!(addr, "zscaler.corp.local:9480");
    }

    #[test]
    fn parse_proxy_addr_no_scheme() {
        let addr = parse_proxy_addr("proxy.corp.local:3128").unwrap();
        assert_eq!(addr, "proxy.corp.local:3128");
    }

    #[test]
    fn parse_proxy_addr_adds_default_port() {
        let addr = parse_proxy_addr("http://proxy.corp.local").unwrap();
        assert_eq!(addr, "proxy.corp.local:8080");
    }

    #[test]
    fn parse_proxy_addr_strips_path() {
        let addr = parse_proxy_addr("http://proxy.corp.local:8080/pac").unwrap();
        assert_eq!(addr, "proxy.corp.local:8080");
    }

    #[test]
    fn parse_proxy_addr_empty_fails() {
        assert!(parse_proxy_addr("http://").is_err());
    }

    // ─── OS root store ────────────────────────────────────────────────────────

    #[test]
    fn build_root_store_succeeds_and_has_mozilla_roots() {
        // Must not panic; must contain at least the Mozilla bundle entries.
        let store = build_root_store().expect("build_root_store should not fail");
        // Mozilla bundle has 150+ roots — ensure we loaded them.
        assert!(
            store.len() >= 100,
            "expected ≥100 roots from Mozilla bundle, got {}",
            store.len()
        );
    }

    // ── POLR-6 part 2 / GR-05: response-side tool-strip is capability-aware ──
    //
    // The three response-side LLM filters (`llm_filter_non_streaming_body`,
    // `llm_filter_sse_stream_impl`, `llm_filter_bedrock_event_stream_impl`)
    // drive Cedar through a synchronous `StreamingCedarCheck` closure to decide
    // whether each tool_call in the LLM RESPONSE survives. Before this fix the
    // closure called the capability-BLIND `evaluate()` (empty entities) — a
    // capability-gated `tool:<name>` rule never fired, so the strip was wrong.
    //
    // This test drives the production authorizer the three filters share
    // (`tool_authz::GatewayToolAuthz`: the pre-resolved `AgentCedarContext`,
    // its fingerprint folded into the cache key, `evaluate_with_context_cached`
    // driven with `now_or_never()`) over a capability-gated permit, and proves
    // the strip KEEPS the tool when the agent HAS the capability and STRIPS it
    // (check → false) when the agent LACKS it. No Postgres: the engine runs on
    // an in-memory `MemoryPolicyStore`.
    #[tokio::test]
    async fn response_strip_closure_is_capability_aware() {
        use agentum_authz::PolicyStore;
        use std::collections::HashMap;

        let tenant_id = uuid::Uuid::new_v4().to_string();
        let agent_id = uuid::Uuid::new_v4().to_string();

        // Capability-gated permit: only an agent whose `capabilities` set
        // contains "web_search" may keep `tool:web_fetch` in its response.
        let store = std::sync::Arc::new(agentum_authz::MemoryPolicyStore::new());
        store
            .put_policy(agentum_authz::PolicyPutRequest {
                tenant_id: tenant_id.clone(),
                agent_id: agent_id.clone(),
                cedar_source: r#"permit(principal, action, resource) when { principal.capabilities.contains("web_search") };"#
                    .to_string(),
                author_mode: "operator".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("put_policy");
        let policy = std::sync::Arc::new(
            agentum_authz::PolicyEngine::new(store.clone())
                .await
                .expect("engine"),
        );
        policy
            .reload_tenant(&tenant_id)
            .await
            .expect("reload_tenant");

        // The two agent contexts the response filter would pre-resolve: one
        // carrying the gating capability, one without it.
        let ctx_with_cap = {
            let mut c = agentum_authz::AgentCedarContext::empty();
            c.capabilities
                .insert("web_search".to_string(), serde_json::Value::Bool(true));
            c
        };
        let ctx_without_cap = agentum_authz::AgentCedarContext::empty();
        assert!(
            HashMap::is_empty(&ctx_without_cap.capabilities),
            "the empty-context agent must carry no capabilities",
        );

        // The SAME synchronous check the production stream filters build.
        let build_check = |agent_ctx: agentum_authz::AgentCedarContext| {
            std::sync::Arc::new(crate::tool_authz::GatewayToolAuthz::new(
                policy.clone(),
                agent_ctx,
                &tenant_id,
                &agent_id,
                "sess-1",
                "medium",
            ))
            .streaming_check()
        };

        let keep = build_check(ctx_with_cap);
        let strip = build_check(ctx_without_cap);

        // Agent WITH the capability → response tool_call KEPT (closure allows).
        assert!(
            keep("web_fetch", "{}").allowed,
            "agent WITH web_search must KEEP tool:web_fetch in the response \
             (capability-aware strip) — got strip",
        );
        // Agent WITHOUT the capability → response tool_call STRIPPED. Before the
        // POLR-6 part-2 fix this returned `true` (kept) because the entity set
        // was empty and the capability-gated permit never matched.
        assert!(
            !strip("web_fetch", "{}").allowed,
            "agent WITHOUT web_search must STRIP tool:web_fetch from the response \
             — empty-entity evaluation would have wrongly kept it",
        );
    }
}

// ─── Bench-visible internals ──────────────────────────────────────────────────
//
// Enabled only when building with `--features bench-internals`.
// Not part of the public API — no stability guarantee.

#[cfg(feature = "bench-internals")]
pub mod bench_internals {
    /// SIMD header-end search. See [`super::find_header_end`].
    pub fn find_header_end(buf: &[u8]) -> Option<usize> {
        super::find_header_end(buf)
    }

    /// Byte-scan Content-Length parser. See [`super::parse_content_length_bytes`].
    pub fn parse_content_length_bytes(headers: &[u8]) -> usize {
        super::parse_content_length_bytes(headers)
    }

    /// Single-pass request parser. Returns `(method, path, authorization)`.
    pub fn parse_request_once_fields(raw: &[u8]) -> (&str, &str, &str) {
        let p = super::parse_request_once(raw);
        (p.method, p.path, p.authorization)
    }
}
