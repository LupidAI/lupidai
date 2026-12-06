use std::sync::Arc;

use ahash::RandomState;
use crossbeam_queue::ArrayQueue;
use dashmap::DashMap;
use tokio::net::TcpStream;
use tokio_rustls::{client::TlsStream, TlsConnector};

use crate::http2_pool::{build_h2_from_tls, detect_protocol, Http2Pool, UpstreamProtocol};

/// An idle upstream TLS connection that can be reused for a new tunnel.
pub type PooledStream = TlsStream<TcpStream>;

/// Per-host lock-free connection pool for upstream TLS connections.
///
/// # Why this matters
///
/// Without pooling the gateway opens a fresh TCP connection and performs a
/// full TLS handshake on every CONNECT tunnel (~0.5–2 ms).  With pooling,
/// warm-path tunnels borrow an idle connection in ~1 µs.
///
/// # Data structure
///
/// Previous implementation used `DashMap<String, Mutex<VecDeque<PooledStream>>>`.
/// The inner `Mutex` is a kernel futex — every acquire/release round-trips
/// through the OS scheduler under contention.
///
/// Replaced with `DashMap<String, Arc<ArrayQueue<PooledStream>>>`:
/// - `ArrayQueue` is a lock-free MPMC ring buffer (crossbeam).
/// - `acquire` → single CAS (`pop()`).
/// - `release` → single CAS (`push()`).
/// - No kernel involvement on the hot path.
///
/// Per-host capacity is fixed at `max_idle_per_host` (set once when the entry
/// is created).  `push` silently drops the stream when the queue is full —
/// identical to the old `if q.len() < max` guard.
pub struct UpstreamPool {
    /// `"host:port"` → bounded lock-free queue of idle connections.
    idle: DashMap<String, Arc<ArrayQueue<PooledStream>>, RandomState>,
    max_idle_per_host: usize,
}

impl UpstreamPool {
    /// Create a new pool.  `max_idle_per_host` caps the number of idle
    /// connections retained per upstream host (recommended: 16–32).
    pub fn new(max_idle_per_host: usize) -> Self {
        Self {
            idle: DashMap::with_hasher(RandomState::new()),
            max_idle_per_host,
        }
    }

    /// Take an idle connection for `host_port`.
    ///
    /// Returns `None` if the pool is empty for this host.  A single CAS —
    /// no lock, no syscall.
    pub fn acquire(&self, host_port: &str) -> Option<PooledStream> {
        self.idle.get(host_port)?.pop()
    }

    /// Return a connection to the pool after a successful request/response cycle.
    ///
    /// The connection is silently dropped if the queue is at capacity.
    /// A single CAS — no lock, no syscall.
    pub fn release(&self, host_port: String, stream: PooledStream) {
        let q = self
            .idle
            .entry(host_port)
            .or_insert_with(|| Arc::new(ArrayQueue::new(self.max_idle_per_host)));
        // ArrayQueue::push returns Err(stream) when full — drop silently.
        let _ = q.push(stream);
    }

    /// Number of idle connections for a specific host:port.
    pub fn idle_count_for(&self, host_port: &str) -> usize {
        self.idle.get(host_port).map_or(0, |q| q.len())
    }

    /// Maximum idle connections per host (the cap passed to `new`).
    pub fn max_idle(&self) -> usize {
        self.max_idle_per_host
    }

    /// Total number of idle connections across all hosts (for metrics / tests).
    pub fn idle_count(&self) -> usize {
        self.idle.iter().map(|entry| entry.len()).sum()
    }

    /// Number of distinct upstream hosts with at least one idle connection.
    pub fn host_count(&self) -> usize {
        self.idle.iter().filter(|entry| !entry.is_empty()).count()
    }

    /// Pre-fill pools with idle connections to `hosts` at gateway startup.
    ///
    /// Uses the H2-capable `connector` (ALPN `["h2", "http/1.1"]`) for every
    /// probe so the correct protocol is detected once at startup.
    pub async fn pre_warm(
        self: Arc<Self>,
        connector: Arc<TlsConnector>,
        hosts: &[String],
        protocol_cache: Arc<DashMap<String, UpstreamProtocol, RandomState>>,
        http2_pool: Arc<Http2Pool>,
    ) {
        let fill_count = self.max_idle_per_host.min(2);
        let mut tasks = Vec::with_capacity(hosts.len() * fill_count);

        for host_port in hosts {
            for slot_idx in 0..fill_count {
                let connector = connector.clone();
                let h1_pool = self.clone();
                let host_port = host_port.clone();
                let protocol_cache = protocol_cache.clone();
                let http2_pool = http2_pool.clone();

                tasks.push(tokio::spawn(async move {
                    let (host, port_str) = host_port
                        .rsplit_once(':')
                        .unwrap_or((host_port.as_str(), "443"));
                    let port: u16 = port_str.parse().unwrap_or(443);
                    let addr = format!("{host}:{port}");

                    if slot_idx > 0
                        && protocol_cache.get(&addr).as_deref() == Some(&UpstreamProtocol::H2)
                    {
                        return;
                    }

                    let server_name =
                        match rustls::pki_types::ServerName::try_from(host.to_string()) {
                            Ok(n) => n,
                            Err(e) => {
                                tracing::warn!(host, error = %e, "pre_warm: invalid server name");
                                return;
                            }
                        };

                    let tcp = match tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(addr, error = %e, "pre_warm: TCP connect failed");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(addr, "pre_warm: TCP connect timed out");
                            return;
                        }
                    };

                    let stream = match tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        connector.connect(server_name, tcp),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(addr, error = %e, "pre_warm: TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(addr, "pre_warm: TLS handshake timed out");
                            return;
                        }
                    };

                    let protocol = detect_protocol(&stream);
                    protocol_cache.insert(addr.clone(), protocol);

                    match protocol {
                        UpstreamProtocol::H2 => {
                            match build_h2_from_tls(&addr, stream, http2_pool.clone()).await {
                                Ok(sender) => {
                                    http2_pool.adopt(addr.clone(), sender);
                                    tracing::debug!(host = addr, "pre_warm: H2 connection adopted");
                                }
                                Err(e) => {
                                    tracing::debug!(addr, error = %e, "pre_warm: H2 handshake failed");
                                    protocol_cache.remove(&addr);
                                }
                            }
                        }
                        UpstreamProtocol::Http11 => {
                            h1_pool.release(host_port.clone(), stream);
                            tracing::debug!(host = addr, "pre_warm: H1.1 connection added to pool");
                        }
                    }
                }));
            }
        }

        let results = futures::future::join_all(tasks).await;
        let succeeded = results.iter().filter(|r| r.is_ok()).count();
        tracing::info!(
            warmed = succeeded,
            total = results.len(),
            "upstream pool pre-warm complete"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_pool_is_empty() {
        let pool = UpstreamPool::new(5);
        assert_eq!(pool.idle_count(), 0);
        assert_eq!(pool.host_count(), 0);
    }

    #[test]
    fn acquire_on_empty_pool_returns_none() {
        let pool = UpstreamPool::new(5);
        assert!(pool.acquire("api.openai.com:443").is_none());
    }

    #[test]
    fn pool_capacity_constant() {
        let pool = UpstreamPool::new(2);
        assert_eq!(pool.idle_count(), 0);
        assert_eq!(pool.max_idle(), 2);
    }
}
