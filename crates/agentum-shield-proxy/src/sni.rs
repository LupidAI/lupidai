//! Minimal TLS ClientHello SNI extractor.
//!
//! `tcp_peek` reads from the kernel receive queue without consuming —
//! the first real read by the downstream reader still sees the full
//! ClientHello. We parse just enough of the record + handshake layout
//! to find the `server_name` extension; unknown fields are skipped by
//! length and ignored. Zero-dependency.
//!
//! C1 (2026-09): OpenSSL 3.5 sends ~1.9 KB ClientHellos (X25519MLKEM768
//! hybrid key share). The old 1024-byte single peek + "whole record must
//! be buffered" parser returned `None` for those, so the caller fell back
//! to the bare IP and the connection was spliced uninspected. We now peek
//! up to a full TLS record (16 KiB + 5-byte header), re-peek until either
//! the SNI is found, the parser says the hello definitively carries no
//! SNI, or a bounded deadline expires, and the parser extracts SNI as soon
//! as the `server_name` extension is fully buffered.

use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::net::TcpStream;

/// Max TLS plaintext record (2^14) + 5-byte record header.
const MAX_PEEK: usize = 16 * 1024 + 5;

/// Upper bound on how long we wait for the ClientHello (or enough of it
/// to contain the SNI) to arrive, across all TCP segments.
const PEEK_DEADLINE: Duration = Duration::from_millis(1000);

/// Pause between re-peeks when the buffered bytes are not yet enough.
const REPEEK_INTERVAL: Duration = Duration::from_millis(5);

/// Outcome of parsing a (possibly partial) ClientHello buffer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SniParse {
    /// `server_name` extension found and fully buffered.
    Found(String),
    /// Buffer is not a TLS ClientHello, or it is complete and carries no
    /// usable SNI. Waiting for more bytes will not change the answer.
    Absent,
    /// The buffer is a plausible ClientHello prefix but ends before the
    /// SNI (or the end of the extension block) — more bytes are needed.
    NeedMore,
}

/// Peek from the TCP stream and try to extract the SNI hostname from the
/// TLS 1.2/1.3 ClientHello. Returns `None` if the peer isn't speaking
/// TLS, doesn't include SNI, or the SNI isn't buffered before the
/// bounded deadline expires. Handles hellos split across TCP segments.
pub async fn peek_tls_sni(stream: &TcpStream) -> Option<String> {
    let deadline = Instant::now() + PEEK_DEADLINE;
    let mut buf = vec![0u8; MAX_PEEK];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        // Wait until at least some bytes are readable (no-op once data is
        // buffered — peek does not clear readiness).
        match tokio::time::timeout(remaining, stream.ready(Interest::READABLE)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => return None,
        }
        let n = match tokio::time::timeout(remaining, stream.peek(&mut buf)).await {
            Ok(Ok(0)) => return None, // EOF
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => return None,
        };
        match parse_client_hello(&buf[..n]) {
            SniParse::Found(s) => return Some(s),
            SniParse::Absent => return None,
            SniParse::NeedMore => {
                if n >= MAX_PEEK {
                    // A whole record is buffered and still inconclusive
                    // (hello spans multiple records) — give up.
                    return None;
                }
                tokio::time::sleep(REPEEK_INTERVAL).await;
            }
        }
    }
}

/// Parse an SNI out of a TLS record byte buffer. Returns `Some` only when
/// the `server_name` extension is fully present in `buf` (the record may
/// be longer than the buffer). `pub(crate)` so tests can feed it bytes.
#[cfg(test)]
pub(crate) fn parse_client_hello_sni(buf: &[u8]) -> Option<String> {
    match parse_client_hello(buf) {
        SniParse::Found(s) => Some(s),
        SniParse::Absent | SniParse::NeedMore => None,
    }
}

fn be16(buf: &[u8], pos: usize) -> Option<usize> {
    let hi = *buf.get(pos)?;
    let lo = *buf.get(pos + 1)?;
    Some(u16::from_be_bytes([hi, lo]) as usize)
}

/// Tri-state ClientHello parser over a possibly-partial buffer.
pub(crate) fn parse_client_hello(buf: &[u8]) -> SniParse {
    use SniParse::{Absent, Found, NeedMore};
    // TLS record header: ContentType(1) + ProtocolVersion(2) + Length(2)
    match buf.first() {
        None => return NeedMore,
        Some(0x16) => {}
        Some(_) => return Absent, // not Handshake
    }
    let Some(record_len) = be16(buf, 3) else {
        return NeedMore;
    };
    let record_end = 5 + record_len;
    // Handshake header: HandshakeType(1) + Length(3)
    match buf.get(5) {
        None => return NeedMore,
        Some(0x01) => {}
        Some(_) => return Absent, // not ClientHello
    }
    // Bound all parsing by the record end (the ClientHello may continue
    // into a following record; we only inspect the first one) and by the
    // bytes we actually have.
    let avail = buf.len().min(record_end);
    let need_more_or_absent = || {
        if buf.len() < record_end {
            NeedMore
        } else {
            Absent
        }
    };
    // Skip: HS type(1) + HS len(3) + version(2) + random(32) = 38
    let mut pos = 5 + 38;
    // session_id
    if avail <= pos {
        return need_more_or_absent();
    }
    let sid_len = buf[pos] as usize;
    pos += 1 + sid_len;
    // cipher_suites
    let Some(cs_len) = (pos + 2 <= avail).then(|| be16(buf, pos)).flatten() else {
        return need_more_or_absent();
    };
    pos += 2 + cs_len;
    // compression_methods
    if avail <= pos {
        return need_more_or_absent();
    }
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    // extensions
    let Some(ext_total) = (pos + 2 <= avail).then(|| be16(buf, pos)).flatten() else {
        return need_more_or_absent();
    };
    pos += 2;
    let ext_end = (pos + ext_total).min(record_end);
    while pos + 4 <= ext_end {
        if pos + 4 > avail {
            return need_more_or_absent();
        }
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if ext_type == 0x00 {
            // server_name: list_len(2) + name_type(1) + name_len(2) + name
            if pos + 5 > avail {
                return need_more_or_absent();
            }
            if buf[pos + 2] != 0 {
                return Absent; // not host_name
            }
            let name_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if pos + 5 + name_len > ext_end {
                return Absent; // malformed: name overruns extensions
            }
            if pos + 5 + name_len > avail {
                return need_more_or_absent();
            }
            return match std::str::from_utf8(&buf[pos + 5..pos + 5 + name_len]) {
                Ok(s) if !s.is_empty() => Found(s.to_owned()),
                _ => Absent,
            };
        }
        pos += ext_len;
    }
    // Walked every extension within the first record without seeing SNI.
    if pos < ext_end && ext_end > avail {
        return need_more_or_absent();
    }
    Absent
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal real ClientHello captured from `openssl s_client
    /// -connect example.com:443` and trimmed. Hex-coded here so the
    /// test doesn't depend on network access.
    fn example_client_hello_with_sni() -> Vec<u8> {
        // Build one synthetically: TLS record + handshake with a
        // single server_name extension carrying "example.com".
        let sni = b"example.com";
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x00u16.to_be_bytes()); // ext_type = server_name
        let name = {
            let mut n = Vec::new();
            n.push(0u8); // name_type = host_name
            n.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            n.extend_from_slice(sni);
            n
        };
        let mut list = Vec::new();
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(&name);
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]); // client_version (TLS 1.2 wire, 1.3 uses ext)
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session_id_len
        hs.extend_from_slice(&0u16.to_be_bytes()); // cipher_suites_len
        hs.push(1); // compression methods len
        hs.push(0); // null compression
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes()); // ext_total
        hs.extend_from_slice(&ext);

        let mut hs_framed = Vec::new();
        hs_framed.push(0x01); // ClientHello
        let l = hs.len();
        hs_framed.push((l >> 16) as u8);
        hs_framed.push((l >> 8) as u8);
        hs_framed.push(l as u8);
        hs_framed.extend_from_slice(&hs);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // record version
        record.extend_from_slice(&(hs_framed.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs_framed);
        record
    }

    #[test]
    fn extracts_sni_from_synthesized_hello() {
        let bytes = example_client_hello_with_sni();
        assert_eq!(
            parse_client_hello_sni(&bytes).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn returns_none_on_non_tls() {
        assert!(parse_client_hello_sni(b"GET / HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn returns_none_on_truncated_record() {
        let full = example_client_hello_with_sni();
        assert!(parse_client_hello_sni(&full[..20]).is_none());
    }

    /// C1 regression: a realistic ~1.9 KB OpenSSL-3.5-style ClientHello
    /// (X25519MLKEM768 hybrid key_share = 1216-byte ML-KEM share + 32-byte
    /// X25519 share, plus padding). `sni_first` places server_name before
    /// the key_share; otherwise after it.
    fn large_client_hello(sni: &str, sni_first: bool) -> Vec<u8> {
        fn ext(ty: u16, body: &[u8]) -> Vec<u8> {
            let mut e = Vec::new();
            e.extend_from_slice(&ty.to_be_bytes());
            e.extend_from_slice(&(body.len() as u16).to_be_bytes());
            e.extend_from_slice(body);
            e
        }
        let sni_ext = {
            let mut name = vec![0u8];
            name.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            name.extend_from_slice(sni.as_bytes());
            let mut list = (name.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&name);
            ext(0x0000, &list)
        };
        let key_share_ext = {
            // X25519MLKEM768 (0x11ec): 1184 (ML-KEM-768 ek) + 32 (X25519)
            let mut shares = Vec::new();
            shares.extend_from_slice(&0x11ecu16.to_be_bytes());
            shares.extend_from_slice(&1216u16.to_be_bytes());
            shares.extend(std::iter::repeat_n(0xab, 1216));
            shares.extend_from_slice(&0x001du16.to_be_bytes());
            shares.extend_from_slice(&32u16.to_be_bytes());
            shares.extend(std::iter::repeat_n(0xcd, 32));
            let mut body = (shares.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(&shares);
            ext(0x0033, &body)
        };
        let supported_versions = ext(0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
        let groups = ext(0x000a, &[0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17]);
        let padding = ext(0x0015, &[0u8; 400]);

        let mut exts = Vec::new();
        if sni_first {
            exts.extend_from_slice(&sni_ext);
        }
        exts.extend_from_slice(&supported_versions);
        exts.extend_from_slice(&groups);
        exts.extend_from_slice(&key_share_ext);
        exts.extend_from_slice(&padding);
        if !sni_first {
            exts.extend_from_slice(&sni_ext);
        }

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0x11u8; 32]); // random
        hs.push(32); // session_id_len (TLS 1.3 compat mode)
        hs.extend_from_slice(&[0x22u8; 32]);
        let suites: [u8; 62] = [0x13; 62]; // 31 cipher suites
        hs.extend_from_slice(&(suites.len() as u16).to_be_bytes());
        hs.extend_from_slice(&suites);
        hs.push(1);
        hs.push(0);
        hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs.extend_from_slice(&exts);

        let mut framed = vec![
            0x01,
            (hs.len() >> 16) as u8,
            (hs.len() >> 8) as u8,
            hs.len() as u8,
        ];
        framed.extend_from_slice(&hs);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(framed.len() as u16).to_be_bytes());
        record.extend_from_slice(&framed);
        record
    }

    #[test]
    fn large_hello_is_realistic_size() {
        let b = large_client_hello("api.anthropic.com", false);
        assert!(b.len() > 1800 && b.len() < 2200, "len={}", b.len());
    }

    #[test]
    fn extracts_sni_from_large_hello_sni_after_key_share() {
        let b = large_client_hello("api.anthropic.com", false);
        assert_eq!(
            parse_client_hello_sni(&b).as_deref(),
            Some("api.anthropic.com")
        );
    }

    #[test]
    fn extracts_sni_from_large_hello_sni_before_key_share() {
        let b = large_client_hello("api.anthropic.com", true);
        assert_eq!(
            parse_client_hello_sni(&b).as_deref(),
            Some("api.anthropic.com")
        );
    }

    #[test]
    fn extracts_sni_from_partial_buffer_when_sni_is_early() {
        // Record is ~1.9 KB, but only the first 1024 bytes are buffered;
        // SNI sits before the key_share so it is fully inside the prefix.
        let b = large_client_hello("api.anthropic.com", true);
        assert_eq!(
            parse_client_hello_sni(&b[..1024]).as_deref(),
            Some("api.anthropic.com")
        );
    }

    #[test]
    fn partial_buffer_before_sni_needs_more() {
        let b = large_client_hello("api.anthropic.com", false);
        assert_eq!(parse_client_hello(&b[..1024]), SniParse::NeedMore);
        assert_eq!(parse_client_hello(&b[..3]), SniParse::NeedMore);
    }

    #[test]
    fn complete_hello_without_sni_is_absent() {
        let mut b = large_client_hello("x", false);
        // Rewrite the SNI ext type to an unknown one (0xfafa).
        let sni_off = b.len() - (2 + 2 + 2 + 1 + 2 + 1);
        assert_eq!(&b[sni_off..sni_off + 2], &[0x00, 0x00]);
        b[sni_off] = 0xfa;
        b[sni_off + 1] = 0xfa;
        assert_eq!(parse_client_hello(&b), SniParse::Absent);
    }

    /// C1: the ClientHello arrives in two TCP segments with a delay in
    /// between; the first peek sees only a prefix that ends before SNI.
    #[tokio::test]
    async fn peek_handles_hello_split_across_segments() {
        use tokio::io::AsyncWriteExt;
        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind: {e}"),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("addr: {e}"),
        };
        let hello = large_client_hello("api.anthropic.com", false);
        let client = tokio::spawn(async move {
            let mut c = match tokio::net::TcpStream::connect(addr).await {
                Ok(c) => c,
                Err(e) => panic!("connect: {e}"),
            };
            c.set_nodelay(true).ok();
            let _ = c.write_all(&hello[..700]).await;
            let _ = c.flush().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = c.write_all(&hello[700..]).await;
            let _ = c.flush().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
        let (server, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => panic!("accept: {e}"),
        };
        let sni = peek_tls_sni(&server).await;
        assert_eq!(sni.as_deref(), Some("api.anthropic.com"));
        // Peek must not consume: the full hello is still readable.
        let mut all = vec![0u8; 4096];
        let n = match server.try_read(&mut all) {
            Ok(n) => n,
            Err(e) => panic!("read: {e}"),
        };
        assert!(n >= 1800, "peek consumed bytes? n={n}");
        let _ = client.await;
    }
}
