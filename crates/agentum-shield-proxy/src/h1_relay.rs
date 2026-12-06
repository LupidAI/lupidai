//! One-request-per-connection relay for non-LLM HTTP/1.1 exchanges.
//!
//! The MITM path classifies a connection by its FIRST request. Splicing the
//! rest of a keep-alive connection raw meant any later request on it — e.g.
//! Claude Code's `POST /v1/messages` after a `HEAD /api/hello` warm-up — went
//! upstream uninspected, so tool-call policy never ran (found live with the
//! real Claude Code CLI, 2026-10-06).
//!
//! Instead, a non-LLM request is forwarded with `Connection: close`, exactly
//! one response is relayed back (framing-aware: Content-Length, chunked,
//! close-delimited, or bodyless) with `Connection: close` so the client opens
//! a fresh connection for its next request, and no further client bytes are
//! forwarded. Every request therefore gets classified. A `101 Switching
//! Protocols` response hands back to the caller for a bidirectional tunnel.

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Upper bound on a response head we are willing to buffer.
const MAX_HEAD: usize = 64 * 1024;

/// Upper bound on a chunk-size or trailer line.
const MAX_LINE: usize = 8 * 1024;

/// Upper bound on interim (1xx) responses before the final one.
const MAX_INTERIM: usize = 8;

/// `read_until(b'\n')` that never buffers more than `limit` bytes for one
/// line: a peer streaming an endless line cannot exhaust memory.
async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<usize> {
    let start = buf.len();
    let n = (&mut *r)
        .take(limit as u64 + 1)
        .read_until(b'\n', buf)
        .await?;
    if buf.len() - start > limit || (n > 0 && !buf.ends_with(b"\n") && n as u64 > limit as u64) {
        return Err(bad("line exceeds limit"));
    }
    Ok(n)
}

/// Hop-by-hop headers replaced by `Connection: close`.
const HOP_HEADERS: [&str; 3] = ["connection", "keep-alive", "proxy-connection"];

/// Rewrite an HTTP/1.x message head so it carries `Connection: close`
/// (dropping any `Connection` / `Keep-Alive` / `Proxy-Connection` lines).
/// Body bytes after the head are kept verbatim. Malformed input is returned
/// unchanged.
pub fn force_connection_close(msg: &[u8]) -> Vec<u8> {
    let Some(pos) = msg.windows(4).position(|w| w == b"\r\n\r\n") else {
        return msg.to_vec();
    };
    let Ok(head) = std::str::from_utf8(&msg[..pos]) else {
        return msg.to_vec();
    };
    let mut out = Vec::with_capacity(msg.len() + 32);
    for (i, line) in head.split("\r\n").enumerate() {
        if i > 0 {
            let name = line.split_once(':').map(|(n, _)| n.trim()).unwrap_or("");
            if HOP_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
                continue;
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&msg[pos + 4..]);
    out
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn is_chunked(head: &str) -> bool {
    head.split("\r\n").skip(1).any(|l| {
        l.split_once(':').is_some_and(|(n, v)| {
            n.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    })
}

/// True when `req` (as read by `read_http_message`) holds the complete
/// request: body length matches Content-Length, a chunked body ends with
/// its terminator, or there is no body.
pub fn request_is_complete(req: &[u8]) -> bool {
    let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&req[..pos]);
    let body = &req[pos + 4..];
    if is_chunked(&head) {
        return body.ends_with(b"0\r\n\r\n");
    }
    match header_value(&head, "content-length").map(str::parse::<usize>) {
        Some(Ok(n)) => body.len() == n,
        Some(Err(_)) => false,
        None => body.is_empty(),
    }
}

/// How a non-LLM request must be forwarded.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestShape {
    /// Fully buffered: forward the bytes as read.
    Complete,
    /// Chunked body larger than the buffer: forward the head, then stream
    /// the body through [`relay_chunked`] (which stops at its terminator).
    StreamChunked { head_len: usize },
    /// Malformed or truncated framing: refuse (never splice).
    Invalid,
}

/// Strict request-head validation: CRLF-only lines, no control bytes, no
/// obs-fold, token header names with no whitespace before the colon, at
/// most one all-digit `Content-Length`, `Transfer-Encoding` only as a single
/// `chunked`, and never both. Returns `(content_length, chunked)`.
fn strict_framing(head: &[u8]) -> Option<(Option<u64>, bool)> {
    let text = std::str::from_utf8(head).ok()?;
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let mut cl: Option<u64> = None;
    let mut chunked = false;
    for (i, line) in text.split("\r\n").enumerate() {
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return None;
        }
        if i == 0 {
            if line.split(' ').count() != 3 {
                return None;
            }
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(token) {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if cl.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            cl = Some(value.parse().ok()?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return None;
            }
            chunked = true;
        }
    }
    if chunked && cl.is_some() {
        return None;
    }
    Some((cl, chunked))
}

/// Strict chunk-size line (without its CRLF): 1–16 hex digits, optionally
/// followed by `;extension` with no whitespace, control bytes, CR or LF.
fn strict_chunk_size(line: &[u8]) -> Option<u64> {
    let (size, ext) = match line.iter().position(|&b| b == b';') {
        Some(i) => (&line[..i], Some(&line[i + 1..])),
        None => (line, None),
    };
    if size.is_empty() || size.len() > 16 || !size.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    if let Some(ext) = ext {
        if ext.is_empty() || !ext.iter().all(|b| b.is_ascii_graphic()) {
            return None;
        }
    }
    u64::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()
}

/// Strict trailer line (without its CRLF): `token ":" value`, no obs-fold,
/// no control bytes.
fn strict_trailer(line: &[u8]) -> bool {
    let token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    colon > 0
        && line[..colon].iter().all(token)
        && line[colon + 1..]
            .iter()
            .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Strip a mandatory CRLF terminator; `None` for bare LF / embedded CR or LF.
fn crlf_line(line: &[u8]) -> Option<&[u8]> {
    let inner = line.strip_suffix(b"\r\n")?;
    (!inner.iter().any(|&b| b == b'\r' || b == b'\n')).then_some(inner)
}

/// Exact length of a complete chunked body (chunks + terminator + trailers)
/// at the start of `body`, or `None` when the framing is malformed or
/// incomplete.
pub fn chunked_body_len(body: &[u8]) -> Option<usize> {
    walk_chunked(body, |_| {})
}

/// The payload of a complete chunked body at the start of `body` (chunk
/// data joined; extensions and trailers dropped), read with the same strict
/// rules as [`chunked_body_len`] and [`relay_chunked`], so it is exactly
/// what the upstream receives. `None` when the framing is malformed or the
/// body is not complete in `body`.
pub fn dechunk_exact(body: &[u8]) -> Option<Vec<u8>> {
    let mut payload = Vec::with_capacity(body.len());
    walk_chunked(body, |data| payload.extend_from_slice(data))?;
    Some(payload)
}

/// Walk a complete chunked body at the start of `body`, handing each
/// chunk's data to `on_data`; returns its framed length.
fn walk_chunked(body: &[u8], mut on_data: impl FnMut(&[u8])) -> Option<usize> {
    let mut pos = 0usize;
    let next_line = |pos: usize| -> Option<(&[u8], usize)> {
        let rel = body.get(pos..)?.iter().position(|&b| b == b'\n')?;
        let raw = &body[pos..pos + rel + 1];
        Some((crlf_line(raw)?, pos + rel + 1))
    };
    loop {
        let (line, after) = next_line(pos)?;
        let size = usize::try_from(strict_chunk_size(line)?).ok()?;
        pos = after;
        if size == 0 {
            loop {
                let (t, after) = next_line(pos)?;
                pos = after;
                if t.is_empty() {
                    return Some(pos);
                }
                if !strict_trailer(t) {
                    return None;
                }
            }
        }
        let end = pos.checked_add(size)?;
        on_data(body.get(pos..end)?);
        pos = end;
        if body.get(pos..pos.checked_add(2)?)? != b"\r\n" {
            return None;
        }
        pos += 2;
    }
}

/// True when an LLM-bound request is exactly one well-framed message:
/// strict head, and a body whose framing ends exactly at the buffer's end.
pub fn llm_request_is_exact(req: &[u8]) -> bool {
    let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Some((cl, chunked)) = strict_framing(&req[..pos]) else {
        return false;
    };
    let body = &req[pos + 4..];
    if chunked {
        return chunked_body_len(body) == Some(body.len());
    }
    match cl {
        Some(n) => body.len() as u64 == n,
        None => body.is_empty(),
    }
}

/// Classify a request as read by `read_http_message`.
pub fn request_shape(req: &[u8]) -> RequestShape {
    let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
        return RequestShape::Invalid;
    };
    let Some((cl, chunked)) = strict_framing(&req[..pos]) else {
        return RequestShape::Invalid;
    };
    let body = &req[pos + 4..];
    if chunked {
        // Always re-parse the chunk framing exactly: a buffer that merely
        // ENDS with `0\r\n\r\n` may hide an earlier terminator followed by
        // a smuggled request.
        return RequestShape::StreamChunked { head_len: pos + 4 };
    }
    match cl {
        Some(n) if body.len() as u64 == n => RequestShape::Complete,
        None if body.is_empty() => RequestShape::Complete,
        _ => RequestShape::Invalid,
    }
}

/// Outcome of [`relay_one_response`].
#[derive(Debug, PartialEq, Eq)]
pub enum Relayed {
    /// One complete response was relayed; the connection must now close.
    Done { bytes_down: u64 },
    /// `101 Switching Protocols` was relayed; the caller tunnels the rest.
    Upgraded { bytes_down: u64 },
}

/// Relay exactly one HTTP/1.x response from `upstream` to `client`, adding
/// `Connection: close`. `head_request` marks a HEAD request (no body).
pub async fn relay_one_response<U, C>(
    upstream: &mut U,
    client: &mut C,
    head_request: bool,
) -> std::io::Result<Relayed>
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    let mut up = BufReader::new(upstream);
    // Interim 1xx responses (100 Continue, 103 Early Hints) precede the
    // final one; relay them verbatim and keep reading.
    let mut total = 0u64;
    let mut interim = 0usize;
    loop {
        let head = read_head(&mut up).await?;
        let text = String::from_utf8_lossy(&head).into_owned();
        let status = text
            .split(' ')
            .nth(1)
            .and_then(|s| s.get(..3))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| bad("upstream response has no status code"))?;
        if status == 101 {
            client.write_all(&head).await?;
            total += head.len() as u64;
            // Bytes the upstream already sent after the 101 head belong to
            // the upgraded protocol.
            let buffered = up.buffer().to_vec();
            if !buffered.is_empty() {
                client.write_all(&buffered).await?;
                total += buffered.len() as u64;
            }
            client.flush().await?;
            return Ok(Relayed::Upgraded { bytes_down: total });
        }
        if (100..200).contains(&status) {
            interim += 1;
            if interim > MAX_INTERIM {
                return Err(bad("too many interim responses"));
            }
            client.write_all(&head).await?;
            total += head.len() as u64;
            continue;
        }
        let out_head = force_connection_close(&head);
        client.write_all(&out_head).await?;
        total += out_head.len() as u64;
        let bodyless = head_request || status == 204 || status == 304;
        if !bodyless {
            total += if is_chunked(&text) {
                relay_chunked(&mut up, client).await?
            } else if let Some(cl) = header_value(&text, "content-length") {
                let n: u64 = cl.parse().map_err(|_| bad("bad Content-Length"))?;
                let copied = tokio::io::copy(&mut (&mut up).take(n), client).await?;
                if copied != n {
                    return Err(bad("upstream closed mid-body"));
                }
                copied
            } else {
                tokio::io::copy(&mut up, client).await?
            };
        }
        client.flush().await?;
        return Ok(Relayed::Done { bytes_down: total });
    }
}

async fn read_head<R: AsyncBufReadExt + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    loop {
        let room = MAX_HEAD.saturating_sub(head.len());
        if room == 0 {
            return Err(bad("upstream response head too large"));
        }
        let n = read_line_bounded(r, &mut head, room).await?;
        if n == 0 {
            return Err(bad("upstream closed before a complete response head"));
        }
        if head == b"\r\n" {
            // Tolerate a stray CRLF before the status line.
            head.clear();
            continue;
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

/// Relay one chunked body (RFC 9112 §7.1) from `r` to `w`, stopping exactly
/// after the terminating empty line. Bytes after it are never read.
pub async fn relay_chunked<R, W>(r: &mut R, w: &mut W) -> std::io::Result<u64>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut total = 0u64;
    loop {
        let mut line = Vec::new();
        if read_line_bounded(r, &mut line, MAX_LINE).await? == 0 {
            return Err(bad("peer closed inside a chunked body"));
        }
        let size = crlf_line(&line)
            .and_then(strict_chunk_size)
            .ok_or_else(|| bad("malformed chunk-size line"))?;
        w.write_all(&line).await?;
        total += line.len() as u64;
        if size == 0 {
            // Trailers, then the terminating empty line.
            let mut trailer_bytes = 0usize;
            loop {
                let mut t = Vec::new();
                if read_line_bounded(r, &mut t, MAX_LINE).await? == 0 {
                    return Err(bad("peer closed inside chunked trailers"));
                }
                trailer_bytes += t.len();
                if trailer_bytes > MAX_HEAD {
                    return Err(bad("chunked trailers too large"));
                }
                let inner = crlf_line(&t).ok_or_else(|| bad("malformed trailer line"))?;
                if !inner.is_empty() && !strict_trailer(inner) {
                    return Err(bad("malformed trailer line"));
                }
                w.write_all(&t).await?;
                total += t.len() as u64;
                if inner.is_empty() {
                    return Ok(total);
                }
            }
        }
        // Chunk data, then exactly CRLF.
        let copied = tokio::io::copy(&mut (&mut *r).take(size), w).await?;
        if copied != size {
            return Err(bad("peer closed inside a chunk"));
        }
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(bad("chunk data not followed by CRLF"));
        }
        w.write_all(&crlf).await?;
        total += copied + 2;
    }
}

fn bad(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn force_close_replaces_hop_headers_and_keeps_body() {
        let req = b"POST /x HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 3\r\n\r\nabc";
        let out = String::from_utf8(force_connection_close(req)).unwrap();
        assert_eq!(
            out,
            "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
        );
    }

    #[test]
    fn completeness() {
        assert!(request_is_complete(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert!(request_is_complete(
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"
        ));
        assert!(!request_is_complete(
            b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc"
        ));
        assert!(request_is_complete(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        ));
        assert!(!request_is_complete(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"
        ));
        assert!(!request_is_complete(b"GET / HTTP/1.1\r\nHost: a\r\n"));
    }

    async fn relay(resp: &[u8], head_req: bool) -> (Relayed, String, Vec<u8>) {
        let mut up = resp;
        let mut out: Vec<u8> = Vec::new();
        let r = relay_one_response(&mut up, &mut out, head_req)
            .await
            .unwrap();
        (r, String::from_utf8_lossy(&out).into_owned(), up.to_vec())
    }

    #[tokio::test]
    async fn content_length_response_stops_at_body_end() {
        // A second response pipelined behind the first must NOT be relayed.
        let (r, out, rest) = relay(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhelloHTTP/1.1 200 OK\r\n\r\n",
            false,
        )
        .await;
        assert!(matches!(r, Relayed::Done { .. }));
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        assert!(rest.is_empty() || !out.contains("HTTP/1.1 200 OK\r\n\r\n"));
    }

    #[tokio::test]
    async fn chunked_and_interim_and_bodyless() {
        let (_, out, _) = relay(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nGARBAGE",
            false,
        )
        .await;
        assert!(
            out.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"),
            "{out}"
        );
        assert!(out.ends_with("3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"), "{out}");
        assert!(!out.contains("GARBAGE"));

        let (_, out, _) = relay(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n", true).await;
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\n"
        );

        let (_, out, _) = relay(b"HTTP/1.1 204 No Content\r\n\r\nX", false).await;
        assert_eq!(out, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");

        let (_, out, _) = relay(b"HTTP/1.1 200 OK\r\n\r\nuntil-eof", false).await;
        assert!(out.ends_with("\r\n\r\nuntil-eof"), "{out}");
    }

    #[tokio::test]
    async fn upgrade_hands_back_with_buffered_bytes() {
        let mut up: &[u8] =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi";
        let mut out: Vec<u8> = Vec::new();
        let r = relay_one_response(&mut up, &mut out, false).await.unwrap();
        assert!(matches!(r, Relayed::Upgraded { .. }));
        assert!(out.windows(19).any(|w| w == b"Connection: Upgrade"));
        assert!(out.ends_with(b"\x81\x02hi"));
    }

    #[test]
    fn shapes() {
        assert_eq!(
            request_shape(b"GET / HTTP/1.1\r\n\r\n"),
            RequestShape::Complete
        );
        assert_eq!(
            request_shape(b"GET / HTTP/1.1\r\nContent-Length: abc\r\n\r\n"),
            RequestShape::Invalid
        );
        assert_eq!(
            request_shape(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            RequestShape::Invalid
        );
        assert_eq!(
            request_shape(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab"),
            RequestShape::StreamChunked { head_len: 47 }
        );
        // A "complete-looking" chunked body is still re-parsed.
        assert_eq!(
            request_shape(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /v1/messages HTTP/1.1\r\n\r\n0\r\n\r\n"),
            RequestShape::StreamChunked { head_len: 47 }
        );
        for bad in [
            &b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na"[..],
            b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\na",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nX: a\nContent-Length: 5\r\n\r\n",
            b"GET / HTTP/1.1\r\nX: a\r\n folded\r\n\r\n",
            b"GET /  HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\n\r\nleftover",
        ] {
            assert_eq!(
                request_shape(bad),
                RequestShape::Invalid,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(request_shape(b"GET / HTTP/1.1\r\n"), RequestShape::Invalid);
    }

    #[tokio::test]
    async fn chunked_relay_stops_at_terminator_and_bounds_lines() {
        let mut src =
            BufReader::new(&b"3\r\nabc\r\n0\r\n\r\nPOST /v1/messages HTTP/1.1\r\n\r\n"[..]);
        let mut out = Vec::new();
        relay_chunked(&mut src, &mut out).await.unwrap();
        assert_eq!(out, b"3\r\nabc\r\n0\r\n\r\n");
        let long = vec![b'a'; MAX_LINE + 10];
        let mut src = BufReader::new(&long[..]);
        assert!(relay_chunked(&mut src, &mut Vec::new()).await.is_err());
        let mut endless_head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        endless_head.extend(std::iter::repeat_n(b'x', MAX_HEAD + 10));
        let mut up = &endless_head[..];
        assert!(relay_one_response(&mut up, &mut Vec::new(), false)
            .await
            .is_err());
        let interim = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_INTERIM + 2);
        let mut up = &interim[..];
        assert!(relay_one_response(&mut up, &mut Vec::new(), false)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn chunk_grammar_is_strict() {
        for bad_body in [
            &b"3\nabc\r\n0\r\n\r\n"[..], // bare LF size line
            b"3 \r\nabc\r\n0\r\n\r\n",   // whitespace
            b"0x3\r\nabc\r\n0\r\n\r\n",  // prefix
            b"3\r\nabcXY0\r\n\r\n",      // data not followed by CRLF
            b"3\r\nabc\r\n0\r\nbad trailer\r\n\r\n",
            b"3\r\nabc\r\n0\r\nX: y\n\r\n", // bare LF trailer
            b"3\r\nabc\r\n0\r\n",           // EOF in trailers
            b"10000000000000000\r\n",       // 17 hex digits
        ] {
            let mut src = BufReader::new(bad_body);
            assert!(
                relay_chunked(&mut src, &mut Vec::new()).await.is_err(),
                "{:?}",
                String::from_utf8_lossy(bad_body)
            );
            assert_eq!(
                chunked_body_len(bad_body),
                None,
                "{:?}",
                String::from_utf8_lossy(bad_body)
            );
        }
        let good = b"3;ext=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n";
        let mut out = Vec::new();
        relay_chunked(&mut BufReader::new(&good[..]), &mut out)
            .await
            .unwrap();
        assert_eq!(out, good);
        assert_eq!(chunked_body_len(good), Some(good.len()));
    }

    #[test]
    fn llm_exactness() {
        assert!(llm_request_is_exact(
            b"POST /v1/messages HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"
        ));
        assert!(llm_request_is_exact(
            b"POST /v1/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
        ));
        assert!(!llm_request_is_exact(
            b"POST /v1/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /v1/messages HTTP/1.1\r\n\r\n0\r\n\r\n"
        ));
        assert!(!llm_request_is_exact(
            b"POST /v1/messages HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
        ));
        assert_eq!(
            chunked_body_len(b"3\r\nabc\r\n0\r\nX: y\r\n\r\nrest"),
            Some(19)
        );
    }

    /// R21: the payload the MCP gate inspects is read with the relay's own
    /// strict chunk grammar, and only from a body that is complete.
    #[test]
    fn dechunk_exact_gives_the_payload_of_a_complete_body() {
        assert_eq!(
            dechunk_exact(b"3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n"),
            Some(b"abcde".to_vec())
        );
        assert_eq!(dechunk_exact(b"0\r\n\r\n"), Some(Vec::new()));
        // Bytes after the terminator are not part of the body.
        assert_eq!(
            dechunk_exact(b"3\r\nabc\r\n0\r\n\r\nPOST / HTTP/1.1\r\n\r\n"),
            Some(b"abc".to_vec())
        );
        for not_complete in [
            &b""[..],
            b"3\r\nabc\r\n",          // no terminator yet
            b"3\r\nab",               // inside a chunk
            b"8\r\n{\"a\":0\r\n\r\n", // data that only LOOKS like the terminator
            b"3\r\nabc\r\n0\r\n",     // inside the trailers
            b"3\nabc\r\n0\r\n\r\n",   // bare LF
            b"3\r\nabcXY0\r\n\r\n",   // data not followed by CRLF
        ] {
            assert_eq!(
                dechunk_exact(not_complete),
                None,
                "{:?}",
                String::from_utf8_lossy(not_complete)
            );
        }
    }

    #[tokio::test]
    async fn truncated_bodies_are_errors() {
        let mut up: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        let mut out: Vec<u8> = Vec::new();
        assert!(relay_one_response(&mut up, &mut out, false).await.is_err());
    }
}
