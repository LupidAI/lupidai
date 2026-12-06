//! Listener address resolution + multi-socket bind (N10).
//!
//! The shield-proxy only ever receives *locally-originated* traffic: the
//! nft/iptables REDIRECT rule rewrites the destination of an outbound
//! connection to the loopback address of the interface it arrived on, and
//! explicit `HTTPS_PROXY` clients dial loopback directly. A wildcard
//! (`[::]`) listener therefore exposes the proxy to the LAN for no
//! functional gain. The replacement is one loopback socket per address
//! family: IPv4 clients arrive as `127.0.0.1`, IPv6 clients as `::1`.
//!
//! `AGENTUM__SHIELD_PROXY_LISTEN` is a comma-separated list of socket
//! addresses. Unset/empty → [`DEFAULT_LISTEN`]. Every entry must parse;
//! one bad entry rejects the whole list (fail loud at startup rather than
//! silently listening on a subset the operator did not intend).
//!
//! Binding is tolerant of a *partially* IPv6-less host: if `[::1]:P`
//! fails to bind (IPv6 disabled via sysctl / kernel cmdline) we WARN and
//! continue with whatever did bind. Only when *every* address fails do we
//! error out — a proxy with zero listeners is a black hole.

use std::net::SocketAddr;

use tokio::net::TcpListener;
use tracing::warn;

/// Effective default when `AGENTUM__SHIELD_PROXY_LISTEN` is unset.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:7073,[::1]:7073";

/// Environment variable consulted by [`listen_addrs_from_env`].
pub const LISTEN_ENV: &str = "AGENTUM__SHIELD_PROXY_LISTEN";

#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    /// One entry of the comma-separated list did not parse as a socket addr.
    #[error("{LISTEN_ENV}: entry {index} ({entry:?}) is not a socket addr: {source}")]
    Parse {
        index: usize,
        entry: String,
        #[source]
        source: std::net::AddrParseError,
    },
    /// The list was non-empty text but contained only separators/whitespace.
    #[error("{LISTEN_ENV}: no socket addrs in {raw:?}")]
    Empty { raw: String },
    /// Not a single address could be bound.
    #[error("could not bind any listener: {0}")]
    NoListener(String),
}

/// Parse a comma-separated list of socket addrs. `None` or an
/// all-whitespace string yields the [`DEFAULT_LISTEN`] pair. Whitespace
/// around entries is ignored; empty segments (e.g. trailing comma) are
/// skipped. Duplicate entries are collapsed so a double bind never
/// self-conflicts.
pub fn parse_listen_addrs(raw: Option<&str>) -> Result<Vec<SocketAddr>, ListenError> {
    let raw = match raw.map(str::trim) {
        None | Some("") => DEFAULT_LISTEN,
        Some(s) => s,
    };
    let mut out: Vec<SocketAddr> = Vec::new();
    for (index, entry) in raw.split(',').enumerate() {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let addr: SocketAddr = entry.parse().map_err(|source| ListenError::Parse {
            index,
            entry: entry.to_string(),
            source,
        })?;
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    if out.is_empty() {
        return Err(ListenError::Empty {
            raw: raw.to_string(),
        });
    }
    Ok(out)
}

/// [`parse_listen_addrs`] over the process environment.
pub fn listen_addrs_from_env() -> Result<Vec<SocketAddr>, ListenError> {
    let raw = std::env::var(LISTEN_ENV).ok();
    parse_listen_addrs(raw.as_deref())
}

/// Bind every address in `addrs`. Individual bind failures are logged at
/// WARN (the common case: `[::1]` on a host with IPv6 disabled) and
/// skipped; the call only errors when nothing bound at all. The returned
/// listeners are in the same order as the addresses that succeeded.
pub async fn bind_all(addrs: &[SocketAddr]) -> Result<Vec<TcpListener>, ListenError> {
    let mut listeners = Vec::with_capacity(addrs.len());
    let mut failures = Vec::new();
    for addr in addrs {
        match TcpListener::bind(addr).await {
            Ok(l) => listeners.push(l),
            Err(e) => {
                let hint = if addr.is_ipv6() {
                    " (IPv6 disabled on this host? continuing without it)"
                } else {
                    ""
                };
                warn!(listen = %addr, error = %e, "bind failed{hint}");
                failures.push(format!("{addr}: {e}"));
            }
        }
    }
    if listeners.is_empty() {
        return Err(ListenError::NoListener(failures.join("; ")));
    }
    Ok(listeners)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn unset_yields_loopback_pair_default() {
        let addrs = parse_listen_addrs(None).unwrap();
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7073),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7073),
            ]
        );
    }

    #[test]
    fn empty_and_whitespace_yield_default() {
        assert_eq!(
            parse_listen_addrs(Some("")).unwrap(),
            parse_listen_addrs(None).unwrap()
        );
        assert_eq!(
            parse_listen_addrs(Some("   ")).unwrap(),
            parse_listen_addrs(None).unwrap()
        );
    }

    #[test]
    fn spaces_around_entries_and_trailing_comma_are_tolerated() {
        let addrs = parse_listen_addrs(Some(" 127.0.0.1:9000 , [::1]:9001 ,")).unwrap();
        assert_eq!(
            addrs,
            vec![
                "127.0.0.1:9000".parse::<SocketAddr>().unwrap(),
                "[::1]:9001".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn duplicates_are_collapsed() {
        let addrs = parse_listen_addrs(Some("127.0.0.1:7073,127.0.0.1:7073")).unwrap();
        assert_eq!(addrs.len(), 1);
    }

    #[test]
    fn single_entry_still_works() {
        let addrs = parse_listen_addrs(Some("127.0.0.1:7073")).unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:7073".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn one_bad_entry_rejects_whole_list() {
        let err = parse_listen_addrs(Some("127.0.0.1:7073,not-an-addr,[::1]:7073"))
            .expect_err("bad entry must error");
        match err {
            ListenError::Parse { index, entry, .. } => {
                assert_eq!(index, 1);
                assert_eq!(entry, "not-an-addr");
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn missing_port_is_rejected() {
        assert!(matches!(
            parse_listen_addrs(Some("127.0.0.1")),
            Err(ListenError::Parse { .. })
        ));
    }

    #[test]
    fn only_separators_is_empty_error() {
        assert!(matches!(
            parse_listen_addrs(Some(",, ,")),
            Err(ListenError::Empty { .. })
        ));
    }

    /// Bind two ephemeral loopback listeners (one per family) and prove a
    /// TCP connect to each is accepted. If the host has IPv6 disabled the
    /// v6 bind is skipped by `bind_all` (WARN) and we assert on whatever
    /// bound — mirroring production tolerance.
    #[tokio::test]
    async fn bind_all_accepts_on_every_bound_loopback_family() {
        let addrs = parse_listen_addrs(Some("127.0.0.1:0,[::1]:0")).unwrap();
        let listeners = bind_all(&addrs)
            .await
            .expect("at least v4 loopback must bind");
        assert!(!listeners.is_empty());
        for listener in listeners {
            let bound = listener.local_addr().unwrap();
            assert!(bound.ip().is_loopback(), "bound {bound} is not loopback");
            assert_ne!(bound.port(), 0);
            let accept = tokio::spawn(async move { listener.accept().await.map(|(_, p)| p) });
            let client = tokio::net::TcpStream::connect(bound)
                .await
                .unwrap_or_else(|e| panic!("connect to {bound}: {e}"));
            let peer = accept.await.unwrap().unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(
                peer.is_ipv6(),
                bound.is_ipv6(),
                "family must match: {bound}"
            );
        }
    }

    /// An unbindable address (port 1 on loopback requires CAP_NET_BIND_SERVICE
    /// on most hosts — but to be deterministic use an address that is never
    /// routable for bind: a non-local IP) alongside a good one → good one
    /// bound, no error.
    #[tokio::test]
    async fn bind_all_tolerates_partial_failure() {
        let addrs = vec![
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            // 192.0.2.0/24 is TEST-NET-1: never assigned to a local interface.
            "192.0.2.1:0".parse::<SocketAddr>().unwrap(),
        ];
        let listeners = bind_all(&addrs).await.expect("v4 loopback bound");
        assert_eq!(listeners.len(), 1);
        assert!(listeners[0].local_addr().unwrap().ip().is_loopback());
    }

    #[tokio::test]
    async fn bind_all_errors_when_nothing_binds() {
        let addrs = vec!["192.0.2.1:0".parse::<SocketAddr>().unwrap()];
        assert!(matches!(
            bind_all(&addrs).await,
            Err(ListenError::NoListener(_))
        ));
    }
}
