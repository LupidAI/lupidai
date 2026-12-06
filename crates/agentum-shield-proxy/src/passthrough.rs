//! Raw TCP splice for the passthrough path.
//!
//! The client's TLS ClientHello was peeked (not consumed) in the
//! listener loop — its bytes are still in the kernel receive buffer,
//! so the first forward carries the unmodified handshake start.
//! Client TLS terminates at the real upstream; Agentum proxy holds no
//! key material for this connection.

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Splice `client` ↔ upstream at `upstream_addr` (`"host:port"` or
/// `"[v6]:port"`). Returns when either side closes. Half-close is
/// propagated correctly by `copy_bidirectional`. The upstream is dialed via
/// [`crate::upstream::dial`], so a configured corporate proxy is honoured
/// (R02); `connect_host` is the client's SNI, used on the CONNECT line.
pub async fn transparent_passthrough(
    client: TcpStream,
    upstream_addr: &str,
    connect_host: Option<&str>,
    connect_timeout: Duration,
) -> std::io::Result<(u64, u64)> {
    let upstream = crate::upstream::dial(upstream_addr, connect_host, connect_timeout).await?;
    splice(client, upstream).await
}

/// Methods allowed for plain-HTTP requests relayed to the corporate proxy.
/// Body-less methods only: a request body is where framing differentials
/// (Content-Length vs Transfer-Encoding) smuggle a second request.
const PLAIN_HTTP_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// Upper bound on a relayed plain-HTTP request head.
const MAX_PLAIN_HEAD: usize = 32 * 1024;

/// Why a plain-HTTP request to the corporate proxy was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PlainHttpRefusal {
    Malformed,
    /// CONNECT (any spelling) or a non-allowlisted method: a tunnel opened
    /// here would bypass inspection, so it must arrive as a real CONNECT
    /// (which the listener MITMs) or not at all.
    Method(String),
    /// Not an absolute-form `http://` target.
    Target,
}

/// Validate one plain-HTTP proxy request head and rewrite it so the proxy
/// closes the connection after the response: `Connection: close` and
/// `Proxy-Connection: close` replace any client value, and hop-by-hop
/// `Keep-Alive` / `Upgrade` are dropped. One request per connection means a
/// client cannot pipeline a CONNECT behind an innocuous GET and get an
/// uninspected tunnel.
pub fn rewrite_plain_http_head(head: &[u8]) -> Result<Vec<u8>, PlainHttpRefusal> {
    let text = std::str::from_utf8(head).map_err(|_| PlainHttpRefusal::Malformed)?;
    // Strict framing: CRLF line endings only. A lone CR or LF inside a line
    // is a classic parser differential (we see one header, the proxy sees a
    // new request line), as are control bytes and obs-fold continuations.
    let body = text
        .strip_suffix("\r\n\r\n")
        .ok_or(PlainHttpRefusal::Malformed)?;
    if body.split("\r\n").any(|l| {
        l.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) || l.starts_with([' ', '\t'])
    }) {
        return Err(PlainHttpRefusal::Malformed);
    }
    let mut lines = body.split("\r\n");
    let request_line = lines.next().ok_or(PlainHttpRefusal::Malformed)?;
    let mut parts = request_line.split(' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None) => (m, t, v),
        _ => return Err(PlainHttpRefusal::Malformed),
    };
    if !PLAIN_HTTP_METHODS.contains(&method) {
        return Err(PlainHttpRefusal::Method(method.chars().take(16).collect()));
    }
    if !target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        return Err(PlainHttpRefusal::Target);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(PlainHttpRefusal::Malformed);
    }
    let mut out = format!("{method} {target} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, _)) = line.split_once(':') else {
            return Err(PlainHttpRefusal::Malformed);
        };
        let n = name;
        let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if n.is_empty() || !n.bytes().all(token) {
            return Err(PlainHttpRefusal::Malformed);
        }
        // No request bodies: refuse any framing header outright.
        if n.eq_ignore_ascii_case("transfer-encoding")
            || (n.eq_ignore_ascii_case("content-length") && line[name.len() + 1..].trim() != "0")
        {
            return Err(PlainHttpRefusal::Method("body".into()));
        }
        if ["connection", "proxy-connection", "keep-alive", "upgrade"]
            .iter()
            .any(|h| n.eq_ignore_ascii_case(h))
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\nProxy-Connection: close\r\n\r\n");
    Ok(out.into_bytes())
}

/// Relay exactly one plain-HTTP request from `client` to the corporate proxy
/// at `proxy_addr` (dialed directly — it IS the proxy). Refused requests get
/// a `403` and the connection is closed.
pub async fn relay_plain_http_once(
    mut client: TcpStream,
    proxy_addr: &str,
    connect_timeout: Duration,
) -> std::io::Result<Result<(u64, u64), PlainHttpRefusal>> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_PLAIN_HEAD {
            return refuse(client, PlainHttpRefusal::Malformed).await;
        }
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(Err(PlainHttpRefusal::Malformed));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = match rewrite_plain_http_head(&buf[..head_end]) {
        Ok(h) => h,
        Err(why) => return refuse(client, why).await,
    };
    let mut upstream = tokio::time::timeout(connect_timeout, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("connect to proxy {proxy_addr} timed out"),
            )
        })??;
    // Bytes the client sent after the head (pipelined requests, a body the
    // head did not declare) are never forwarded: the proxy only ever sees
    // the one validated head, then the response streams back.
    if head_end < buf.len() {
        return refuse(client, PlainHttpRefusal::Malformed).await;
    }
    upstream.write_all(&head).await?;
    upstream.flush().await?;
    let down = tokio::io::copy(&mut upstream, &mut client).await?;
    let _ = client.shutdown().await;
    Ok(Ok((head.len() as u64, down)))
}

async fn refuse(
    mut client: TcpStream,
    why: PlainHttpRefusal,
) -> std::io::Result<Result<(u64, u64), PlainHttpRefusal>> {
    let _ = client
        .write_all(
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\
              Content-Length: 61\r\n\r\nRefused by Agentum: tunnels must use CONNECT to be inspected\n",
        )
        .await;
    let _ = client.shutdown().await;
    Ok(Err(why))
}

async fn splice(client: TcpStream, upstream: TcpStream) -> std::io::Result<(u64, u64)> {
    // SSE-friendly: flush each chunk as it arrives.
    let _ = upstream.set_nodelay(true);
    let _ = client.set_nodelay(true);

    let mut client = client;
    let mut upstream = upstream;
    let (client_to_upstream, upstream_to_client) =
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    let _ = upstream.shutdown().await;
    let _ = client.shutdown().await;
    Ok((client_to_upstream, upstream_to_client))
}

#[cfg(test)]
mod plain_http_tests {
    use super::{rewrite_plain_http_head, PlainHttpRefusal};

    #[test]
    fn forces_close_and_strips_hop_by_hop() {
        assert!(
            rewrite_plain_http_head(b"GET http://x/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n").is_ok()
        );
        let head = b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\nUpgrade: websocket\r\nAccept: */*\r\n\r\n";
        let out = String::from_utf8(rewrite_plain_http_head(head).unwrap()).unwrap();
        assert!(
            out.starts_with("GET http://example.com/x HTTP/1.1\r\n"),
            "{out}"
        );
        assert!(out.contains("Host: example.com\r\n"));
        assert!(out.contains("Accept: */*\r\n"));
        assert!(!out.contains("keep-alive"), "{out}");
        assert!(!out.to_ascii_lowercase().contains("upgrade"), "{out}");
        assert!(out.ends_with("Connection: close\r\nProxy-Connection: close\r\n\r\n"));
    }

    #[test]
    fn refuses_tunnels_and_odd_requests() {
        for head in [
            &b"CONNECT api.openai.com:443 HTTP/1.1\r\n\r\n"[..],
            b"connect api.openai.com:443 HTTP/1.1\r\n\r\n",
            b"\r\nCONNECT api.openai.com:443 HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET https://api.openai.com/ HTTP/1.1\r\n\r\n",
            b"GET http://x/ HTTP/2.0\r\n\r\n",
            b"GET  http://x/ HTTP/1.1\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nBad Header\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nX :y\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nX: a\nCONNECT api.openai.com:443 HTTP/1.1\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nX: a\rb\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nX: a\r\n folded\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nContent-Length: 40\r\n\r\n",
            b"POST http://x/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nHost: x\r\n",
        ] {
            assert!(
                rewrite_plain_http_head(head).is_err(),
                "{:?}",
                String::from_utf8_lossy(head)
            );
        }
        assert_eq!(
            rewrite_plain_http_head(b"CONNECT a:443 HTTP/1.1\r\n\r\n"),
            Err(PlainHttpRefusal::Method("CONNECT".into()))
        );
    }
}
