//! End-to-end integration test for the raw TCP splice.
//!
//! Two loopback listeners act as (a) the proxy's entry socket and (b)
//! the upstream. A client writes bytes to the proxy; the proxy calls
//! `transparent_passthrough` targeting the upstream; the upstream
//! echoes what it receives. We assert round-trip integrity in both
//! directions. No TLS involvement — the splice treats bytes opaquely.

use std::time::Duration;

use agentum_shield_proxy::transparent_passthrough;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn bidirectional_splice_preserves_bytes_in_both_directions() {
    // Upstream echo server: reads everything, writes it back.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = upstream.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        tokio::io::copy(&mut r, &mut w).await.ok();
    });

    // Proxy entry: accepts one connection and splices to upstream.
    let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let entry_addr = entry.local_addr().unwrap();
    let upstream_str = upstream_addr.to_string();
    tokio::spawn(async move {
        let (client, _) = entry.accept().await.unwrap();
        transparent_passthrough(client, &upstream_str, None, Duration::from_secs(3))
            .await
            .ok();
    });

    // Client: connect, send, read back.
    let mut client = TcpStream::connect(entry_addr).await.unwrap();
    let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nsome-body-bytes-here";
    client.write_all(payload).await.unwrap();
    client.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload, "splice preserved bytes exactly");
}

#[tokio::test]
async fn splice_reports_byte_counts() {
    // Upstream accepts, reads a fixed amount, writes a bigger response.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_str = upstream_addr.to_string();
    tokio::spawn(async move {
        let (mut s, _) = upstream.accept().await.unwrap();
        let mut buf = vec![0u8; 16];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&[b'x'; 64]).await.unwrap();
        s.shutdown().await.ok();
    });

    let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let entry_addr = entry.local_addr().unwrap();
    let (counts_tx, counts_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (client, _) = entry.accept().await.unwrap();
        let res = transparent_passthrough(client, &upstream_str, None, Duration::from_secs(3))
            .await
            .unwrap();
        let _ = counts_tx.send(res);
    });

    let mut client = TcpStream::connect(entry_addr).await.unwrap();
    client.write_all(&[b'a'; 16]).await.unwrap();
    // Half-close the write side so the proxy's client→upstream copy
    // can reach EOF. Without this, copy_bidirectional waits forever
    // for more data from the client (the write half is still open),
    // deadlocking against the client's read_to_end below.
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), 64);

    let (c2u, u2c) = counts_rx.await.unwrap();
    assert_eq!(c2u, 16);
    assert_eq!(u2c, 64);
}

#[tokio::test]
async fn connect_timeout_is_returned_as_error() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // A routable but non-listening port: RFC 5737 TEST-NET-1 address is
    // non-routable on most networks, so connect stalls past our timeout.
    let unreachable = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80);

    let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let entry_addr = entry.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = TcpStream::connect(entry_addr).await;
    });
    let (client, _) = entry.accept().await.unwrap();

    let start = std::time::Instant::now();
    let err = transparent_passthrough(client, &unreachable.to_string(), None, Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "returned promptly"
    );
    // Accept either explicit Timeout or a connect-refused depending on
    // routing — both are "passthrough connect failed," which is the
    // contract.
    let k = err.kind();
    assert!(
        matches!(
            k,
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::Other
        ),
        "unexpected error kind: {k:?}"
    );
}
