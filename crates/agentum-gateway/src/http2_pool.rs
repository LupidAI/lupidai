/// HTTP/2 multiplexed connection pool.
///
/// # Why HTTP/2 changes the pooling model
///
/// HTTP/1.1 requires one TCP+TLS connection per in-flight request (or request
/// pipeline).  HTTP/2 (RFC 7540) multiplexes many concurrent logical *streams*
/// over a single connection, so one TLS connection per upstream host is
/// typically sufficient for dozens of parallel AI API calls.
///
/// This pool stores one [`H2Slot`] per `"host:port"` key.  An `H2Slot` wraps a
/// cloneable [`hyper::client::conn::http2::SendRequest`] handle — cloning it
/// opens a new stream on the *same* connection.
///
/// # Connection lifecycle
///
/// ```text
/// acquire(host) ─── Some(slot) ──► clone SendRequest ──► send_request()
///      │
///      └─── None ──► build_new_h2_conn() ──► adopt(host, sender)
///                         │
///                         └──► tokio::spawn(drive connection to completion)
///                                    │
///                              on GOAWAY/error: invalidate(host)
/// ```
///
/// # Thread safety
///
/// [`DashMap`] provides per-shard locking on the outer map.  Each
/// `Arc<Mutex<Option<H2Slot>>>` is locked only during `adopt` and `invalidate`
/// — `acquire` calls `clone()` on the `SendRequest` which is internally
/// reference-counted and cheap.
use std::sync::{Arc, Mutex};

use ahash::RandomState;
use bytes::Bytes;
use dashmap::DashMap;
use http_body_util::Full;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::TokioExecutor;
use tokio::net::TcpStream;
use tokio_rustls::{client::TlsStream, TlsConnector};
use tracing::{debug, warn};

/// A live HTTP/2 connection handle.
///
/// `SendRequest` is `Clone` and cheap — each clone opens a new H2 stream on
/// the shared underlying connection.  `ready()` must return `Ok(())` before
/// `send_request()` is called; if the connection is at max-streams the caller
/// gets `Poll::Pending` from `poll_ready`.
#[derive(Clone)]
pub struct H2Slot {
    pub sender: SendRequest<Full<Bytes>>,
}

/// Indicates which protocol was negotiated via ALPN for an upstream host.
///
/// Stored in the per-host protocol cache so subsequent connections to the same
/// host skip ALPN detection and go straight to the known path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamProtocol {
    /// Server negotiated HTTP/2 via ALPN `"h2"`.
    H2,
    /// Server negotiated HTTP/1.1 (or ALPN was absent — fall back to H1.1).
    Http11,
}

/// HTTP/2 multiplexed connection pool — one live H2 connection per upstream host.
pub struct Http2Pool {
    /// `"host:port"` → live H2 sender (None = connection gone, needs reconnect).
    slots: DashMap<String, Arc<Mutex<Option<H2Slot>>>, RandomState>,
}

impl Http2Pool {
    /// Create an empty pool.
    pub fn new() -> Self {
        Self {
            slots: DashMap::with_hasher(RandomState::new()),
        }
    }

    /// Try to obtain a cloned [`H2Slot`] for `host_port`.
    ///
    /// Returns `None` if:
    /// - No connection has been established yet for this host.
    /// - The previous connection was invalidated (GOAWAY / error).
    ///
    /// In both `None` cases the caller must open a fresh H2 connection and call
    /// [`adopt`](Self::adopt) to register it.
    pub fn acquire(&self, host_port: &str) -> Option<H2Slot> {
        self.slots
            .get(host_port)
            .and_then(|arc| arc.lock().ok()?.clone())
    }

    /// Register a newly established H2 connection for `host_port`.
    ///
    /// If a connection already exists for this host it is replaced — this can
    /// happen if two tasks race to reconnect; the last writer wins and the
    /// superseded connection will naturally drain and close.
    pub fn adopt(&self, host_port: String, sender: SendRequest<Full<Bytes>>) {
        let slot = H2Slot { sender };
        // Use or_insert_with to get/create the Arc slot, then clone it so the
        // DashMap RefMut drops before we call lock() — avoids E0597 lifetime error.
        let arc = {
            let entry = self
                .slots
                .entry(host_port)
                .or_insert_with(|| Arc::new(Mutex::new(None)));
            entry.value().clone()
        };
        if let Ok(mut guard) = arc.lock() {
            *guard = Some(slot);
        };
    }

    /// Mark the connection for `host_port` as dead (GOAWAY or I/O error).
    ///
    /// Subsequent [`acquire`](Self::acquire) calls will return `None`, causing
    /// the next caller to transparently reconnect.
    pub fn invalidate(&self, host_port: &str) {
        if let Some(arc) = self.slots.get(host_port) {
            if let Ok(mut guard) = arc.lock() {
                *guard = None;
            }
        }
        debug!(host = host_port, "http2_pool: connection invalidated");
    }

    /// Number of live (non-None) H2 connections.
    pub fn live_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|e| e.lock().is_ok_and(|g| g.is_some()))
            .count()
    }

    /// Number of distinct host keys in the pool (including invalidated slots).
    pub fn host_count(&self) -> usize {
        self.slots.len()
    }
}

impl Default for Http2Pool {
    fn default() -> Self {
        Self::new()
    }
}

/// H2 flow-control window sizes for upstream connections.
///
/// The RFC 7540 default (65,535 bytes) causes stalls on AI API responses that
/// are typically 256 KB–4 MB (streaming LLM output).  With default windows a
/// 1 MB response requires ~16 WINDOW_UPDATE round-trips; with 8 MB stream
/// windows it streams in one shot.  Connection window is 2× stream window to
/// cover several concurrent streams without artificial back-pressure.
const H2_INITIAL_STREAM_WINDOW: u32 = 8 * 1024 * 1024; // 8 MB
const H2_INITIAL_CONN_WINDOW: u32 = 16 * 1024 * 1024; // 16 MB

/// Establish a new HTTP/2 connection to `host_port` using `connector`.
///
/// This function:
/// 1. Opens a TCP connection to `addr`.
/// 2. Performs the TLS handshake (ALPN `["h2", "http/1.1"]` must be set on
///    `connector`).
/// 3. Verifies ALPN selected `"h2"` — returns `Err` if it did not.
/// 4. Runs the `hyper::client::conn::http2` handshake.
/// 5. Spawns a background task to drive the connection to completion; when the
///    connection closes (GOAWAY, error, server close) the spawned task calls
///    `pool.invalidate(host_port)` so future acquires reconnect cleanly.
///
/// On success returns a cloneable `SendRequest` ready to send streams.
pub async fn build_new_h2_conn(
    host_port: &str,
    connector: &TlsConnector,
    pool: Arc<Http2Pool>,
    upstream_proxy: Option<&str>,
) -> Result<SendRequest<Full<Bytes>>, String> {
    // ── TCP connect ──────────────────────────────────────────────────────────
    let (host, port_str) = host_port.rsplit_once(':').unwrap_or((host_port, "443"));
    let port: u16 = port_str.parse().unwrap_or(443);
    let addr = format!("{host}:{port}");

    // Route through corporate proxy when configured.
    let tcp = crate::proxy::connect_upstream_tcp(&addr, upstream_proxy)
        .await
        .map_err(|e| format!("TCP connect to {addr}: {e}"))?;

    // ── TLS handshake ────────────────────────────────────────────────────────
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid server name '{host}': {e}"))?;

    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| format!("TLS handshake to {addr} timed out"))?
    .map_err(|e| format!("TLS handshake to {addr} failed: {e}"))?;

    // ── Verify ALPN = "h2" ───────────────────────────────────────────────────
    let alpn = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| b.to_vec())
        .unwrap_or_default();

    if alpn != b"h2" {
        return Err(format!(
            "ALPN mismatch for {addr}: expected 'h2', got '{}'",
            String::from_utf8_lossy(&alpn)
        ));
    }

    // ── HTTP/2 handshake ─────────────────────────────────────────────────────
    let io = hyper_util::rt::TokioIo::new(tls);
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .handshake::<_, Full<Bytes>>(io)
        .await
        .map_err(|e| format!("H2 handshake with {addr} failed: {e}"))?;

    // ── Drive connection in background ───────────────────────────────────────
    let host_port_owned = host_port.to_string();
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            warn!(host = %host_port_owned, error = %e, "H2 connection closed with error");
        } else {
            debug!(host = %host_port_owned, "H2 connection closed gracefully");
        }
        pool.invalidate(&host_port_owned);
    });

    Ok(sender)
}

/// Promote an already-established TLS stream to an HTTP/2 connection.
///
/// This is the "fast path" used when `mitm_tunnel` has already opened a TLS
/// connection to probe the ALPN protocol — we reuse that stream instead of
/// opening a second TCP+TLS connection.
///
/// The function:
/// 1. Runs the hyper HTTP/2 handshake on `tls`.
/// 2. Spawns a background task to drive the connection; on close it calls
///    `pool.invalidate(host_port)` so future acquires reconnect cleanly.
/// 3. Returns a cloneable `SendRequest`.
pub async fn build_h2_from_tls(
    host_port: &str,
    tls: TlsStream<TcpStream>,
    pool: Arc<Http2Pool>,
) -> Result<SendRequest<Full<Bytes>>, String> {
    let io = hyper_util::rt::TokioIo::new(tls);
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .handshake::<_, Full<Bytes>>(io)
        .await
        .map_err(|e| format!("H2 handshake with {host_port} failed: {e}"))?;

    let host_port_owned = host_port.to_string();
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            warn!(host = %host_port_owned, error = %e, "H2 connection closed with error");
        } else {
            debug!(host = %host_port_owned, "H2 connection closed gracefully");
        }
        pool.invalidate(&host_port_owned);
    });

    Ok(sender)
}

/// Read the ALPN protocol that was negotiated on a TLS stream.
///
/// Returns [`UpstreamProtocol::H2`] if ALPN selected `"h2"`, otherwise
/// [`UpstreamProtocol::Http11`] (covers both explicit `"http/1.1"` and absent
/// ALPN extension).
pub fn detect_protocol(tls: &TlsStream<TcpStream>) -> UpstreamProtocol {
    match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") => UpstreamProtocol::H2,
        _ => UpstreamProtocol::Http11,
    }
}

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_pool_is_empty() {
        let pool = Http2Pool::new();
        assert_eq!(pool.live_count(), 0);
        assert_eq!(pool.host_count(), 0);
    }

    #[test]
    fn acquire_on_empty_pool_returns_none() {
        let pool = Http2Pool::new();
        assert!(pool.acquire("api.openai.com:443").is_none());
    }

    #[test]
    fn invalidate_nonexistent_host_is_noop() {
        let pool = Http2Pool::new();
        pool.invalidate("nonexistent.host:443"); // must not panic
        assert_eq!(pool.host_count(), 0);
    }

    #[test]
    fn upstream_protocol_variants_are_distinct() {
        assert_ne!(UpstreamProtocol::H2, UpstreamProtocol::Http11);
        assert_eq!(UpstreamProtocol::H2, UpstreamProtocol::H2);
    }

    #[test]
    fn adopt_and_invalidate_cycle() {
        // We cannot build a real SendRequest without a live server, so we test
        // the slot lifecycle by inspecting host_count / live_count transitions
        // via the internal DashMap state after invalidation.

        let pool = Http2Pool::new();
        // Simulate a slot being added and then invalidated.
        // Insert a None slot directly (mimic post-invalidation state).
        pool.slots
            .insert("api.test.com:443".to_string(), Arc::new(Mutex::new(None)));
        assert_eq!(pool.host_count(), 1);
        assert_eq!(pool.live_count(), 0); // None slot → not live

        // Invalidate — should not panic even when slot is already None.
        pool.invalidate("api.test.com:443");
        assert_eq!(pool.host_count(), 1); // key still present
        assert_eq!(pool.live_count(), 0);
    }

    #[test]
    fn multiple_hosts_tracked_independently() {
        let pool = Http2Pool::new();
        pool.slots
            .insert("api.openai.com:443".to_string(), Arc::new(Mutex::new(None)));
        pool.slots.insert(
            "api.anthropic.com:443".to_string(),
            Arc::new(Mutex::new(None)),
        );
        assert_eq!(pool.host_count(), 2);
        assert_eq!(pool.live_count(), 0);

        pool.invalidate("api.openai.com:443");
        assert_eq!(pool.host_count(), 2); // key for openai still present
    }

    #[test]
    fn default_impl_produces_empty_pool() {
        let pool = Http2Pool::default();
        assert_eq!(pool.host_count(), 0);
    }
}
