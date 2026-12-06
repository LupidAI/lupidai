//! Upstream dialing, optionally through a corporate egress proxy (R02).
//!
//! Corporate networks commonly block direct egress on 443 and require every
//! outbound HTTPS connection to go through an explicit proxy
//! (`HTTPS_PROXY=http://proxy.corp:8080`). shield-proxy terminates the
//! client's TLS and then has to reach the real upstream itself, so it must be
//! able to tunnel through that proxy with an HTTP `CONNECT`.
//!
//! Configuration (read once at startup by [`init_from_env`]):
//!
//! * `AGENTUM__UPSTREAM_PROXY` — `http://[user:pass@]host:port` (or bare
//!   `host:port`). Unset or empty means "dial upstreams directly".
//!   `https://` proxy URLs (TLS to the proxy itself) are rejected loudly.
//! * `AGENTUM__UPSTREAM_NO_PROXY`, falling back to `NO_PROXY` / `no_proxy` —
//!   comma-separated hosts that bypass the proxy. Entries may be an exact
//!   host, a domain suffix (`.corp.example` or `corp.example`, both match
//!   subdomains), an IP, a CIDR, or `*` (disables the proxy). Loopback is
//!   always direct.
//!
//! When the client itself spoke `CONNECT` to the corporate proxy (its
//! traffic was redirected to us by the `--redirect-dest` netfilter rule), the
//! client's `Proxy-Authorization` header is relayed on our own CONNECT via the
//! [`CLIENT_PROXY_AUTH`] task-local, so per-user Basic / single-leg Negotiate
//! credentials keep working. Credentials embedded in the proxy URL win.

use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine as _;
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Default timeout for a single upstream connect (direct, or to the proxy
/// plus the CONNECT exchange).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on the proxy's CONNECT response header block.
const MAX_CONNECT_RESPONSE: usize = 8 * 1024;

tokio::task_local! {
    /// `Proxy-Authorization` value the client sent on its own CONNECT, if it
    /// was talking to the corporate proxy. One slot per connection task,
    /// opened in `main.rs::accept_loop` and filled by [`set_client_proxy_auth`].
    pub static CLIENT_PROXY_AUTH: std::cell::RefCell<Option<String>>;
}

/// Configuration errors. Fatal at startup: an operator who configured a
/// proxy wants it used, and silently dialing direct would either fail every
/// request or leak traffic around the corporate egress controls.
#[derive(Debug, thiserror::Error)]
pub enum UpstreamProxyError {
    #[error("invalid AGENTUM__UPSTREAM_PROXY {url:?}: {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("proxy already initialised")]
    AlreadyInitialised,
}

/// A parsed corporate proxy.
#[derive(Debug, Clone)]
pub struct UpstreamProxy {
    host: String,
    port: u16,
    /// Pre-encoded `Basic <b64>` from URL userinfo.
    basic_auth: Option<String>,
    no_proxy: NoProxy,
}

impl UpstreamProxy {
    /// Parse a proxy URL plus a NO_PROXY list.
    pub fn parse(raw: &str, no_proxy: &str) -> Result<Self, UpstreamProxyError> {
        let invalid = |reason: &str| UpstreamProxyError::InvalidUrl {
            url: redact(raw),
            reason: reason.to_string(),
        };
        let trimmed = raw.trim();
        let with_scheme = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("http://{trimmed}")
        };
        let url = url::Url::parse(&with_scheme).map_err(|e| invalid(&e.to_string()))?;
        if url.scheme() != "http" {
            return Err(invalid(
                "only http:// proxies are supported (CONNECT over plain TCP)",
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| invalid("missing host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = url.port().unwrap_or(8080);
        let basic_auth = if url.username().is_empty() {
            None
        } else {
            let user = percent_decode(url.username());
            let pass = percent_decode(url.password().unwrap_or(""));
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            Some(format!("Basic {token}"))
        };
        Ok(Self {
            host,
            port,
            basic_auth,
            no_proxy: NoProxy::parse(no_proxy),
        })
    }

    /// `host:port` of the proxy, IPv6 bracketed.
    pub fn addr(&self) -> String {
        format_hostport(&self.host, self.port)
    }

    /// True when `target_host` must be dialed directly.
    pub fn bypasses(&self, target_host: &str) -> bool {
        self.no_proxy.matches(target_host)
    }

    /// True when `ip:port` is this proxy's endpoint. Used to recognise
    /// connections that were redirected to us on their way to the proxy.
    pub async fn is_endpoint(&self, ip: &str, port: u16) -> bool {
        if port != self.port {
            return false;
        }
        let Ok(ip) = ip.trim_matches(['[', ']']).parse::<IpAddr>() else {
            return false;
        };
        if let Ok(own) = self.host.parse::<IpAddr>() {
            return own == ip;
        }
        match tokio::net::lookup_host((self.host.as_str(), self.port)).await {
            Ok(addrs) => addrs.map(|a: SocketAddr| a.ip()).any(|a| a == ip),
            Err(_) => false,
        }
    }
}

/// Parsed NO_PROXY list.
#[derive(Debug, Clone, Default)]
pub struct NoProxy {
    all: bool,
    nets: Vec<IpNet>,
    ips: Vec<IpAddr>,
    /// Lowercased, without a leading dot.
    domains: Vec<String>,
}

impl NoProxy {
    pub fn parse(list: &str) -> Self {
        let mut np = NoProxy::default();
        for raw in list.split(',') {
            let entry = raw.trim().to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                np.all = true;
                continue;
            }
            if let Ok(net) = entry.parse::<IpNet>() {
                np.nets.push(net);
                continue;
            }
            let bare = entry.trim_matches(['[', ']']);
            if let Ok(ip) = bare.parse::<IpAddr>() {
                np.ips.push(ip);
                continue;
            }
            // Drop an optional :port suffix on host entries.
            let host = match bare.rsplit_once(':') {
                Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
                _ => bare,
            };
            np.domains.push(
                host.trim_start_matches("*.")
                    .trim_start_matches('.')
                    .to_string(),
            );
        }
        np
    }

    pub fn matches(&self, target_host: &str) -> bool {
        if self.all {
            return true;
        }
        let host = target_host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host == "localhost" || host.ends_with(".localhost") {
            return true;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return ip.is_loopback()
                || self.ips.contains(&ip)
                || self.nets.iter().any(|n| n.contains(&ip));
        }
        self.domains
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
    }
}

static PROXY: OnceLock<Option<UpstreamProxy>> = OnceLock::new();

/// Read the proxy configuration from the environment and install it for
/// [`dial`]. Returns the active proxy (if any) for startup logging.
pub fn init_from_env() -> Result<Option<UpstreamProxy>, UpstreamProxyError> {
    let raw = std::env::var("AGENTUM__UPSTREAM_PROXY").unwrap_or_default();
    let no_proxy = ["AGENTUM__UPSTREAM_NO_PROXY", "NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_default();
    let proxy = if raw.trim().is_empty() {
        None
    } else {
        Some(UpstreamProxy::parse(&raw, &no_proxy)?)
    };
    PROXY
        .set(proxy.clone())
        .map_err(|_| UpstreamProxyError::AlreadyInitialised)?;
    Ok(proxy)
}

/// Record the client's CONNECT `Proxy-Authorization` for this connection
/// task. A no-op outside a [`CLIENT_PROXY_AUTH`] scope.
pub fn set_client_proxy_auth(value: Option<String>) {
    let _ = CLIENT_PROXY_AUTH.try_with(|c| *c.borrow_mut() = value);
}

/// The proxy installed by [`init_from_env`], if any.
pub fn configured() -> Option<&'static UpstreamProxy> {
    PROXY.get().and_then(Option::as_ref)
}

/// Dial `upstream_addr` (`ip:port` / `[v6]:port`), through the configured
/// proxy unless the target bypasses it. `connect_host` is the hostname to put
/// on the CONNECT line (the client's SNI when it is a hostname — corporate
/// proxies apply their URL policy by name); `None` uses `upstream_addr`.
pub async fn dial(
    upstream_addr: &str,
    connect_host: Option<&str>,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let client_auth = CLIENT_PROXY_AUTH
        .try_with(|c| c.borrow().clone())
        .ok()
        .flatten();
    dial_with(
        configured(),
        upstream_addr,
        connect_host,
        client_auth.as_deref(),
        timeout,
    )
    .await
}

/// [`dial`] with explicit configuration (unit-testable).
pub async fn dial_with(
    proxy: Option<&UpstreamProxy>,
    upstream_addr: &str,
    connect_host: Option<&str>,
    client_auth: Option<&str>,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let (addr_host, port) = split_hostport(upstream_addr)?;
    // The SNI is client-controlled: only a strict DNS name may reach the
    // CONNECT line (no CRLF / spaces / header injection); anything else
    // falls back to the resolved address.
    let target_host = connect_host
        .filter(|h| is_dns_name(h) && h.parse::<IpAddr>().is_err())
        .unwrap_or(addr_host);
    let client_auth = client_auth.filter(|a| is_header_value(a));
    let proxy = proxy.filter(|p| !p.bypasses(target_host) && !p.bypasses(addr_host));
    let fut = async {
        match proxy {
            None => {
                let s = TcpStream::connect(upstream_addr).await?;
                let _ = s.set_nodelay(true);
                Ok(s)
            }
            Some(p) => {
                let auth = p.basic_auth.as_deref().or(client_auth);
                connect_via(p, &format_hostport(target_host, port), auth).await
            }
        }
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            match proxy {
                Some(p) => format!(
                    "upstream connect to {upstream_addr} via proxy {} timed out",
                    p.addr()
                ),
                None => format!("upstream connect to {upstream_addr} timed out"),
            },
        )
    })?
}

async fn connect_via(
    proxy: &UpstreamProxy,
    target: &str,
    auth: Option<&str>,
) -> std::io::Result<TcpStream> {
    let proxy_addr = proxy.addr();
    let mut s = TcpStream::connect(&proxy_addr).await.map_err(|e| {
        std::io::Error::new(e.kind(), format!("connect to proxy {proxy_addr}: {e}"))
    })?;
    let _ = s.set_nodelay(true);
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(a) = auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(a);
        req.push_str("\r\n");
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    s.write_all(req.as_bytes()).await?;

    // Read byte-wise up to the end of headers so no tunnel bytes are
    // consumed (proxies do not send any before the client's ClientHello,
    // but correctness should not depend on that).
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_CONNECT_RESPONSE {
            return Err(proxy_err(&proxy_addr, "CONNECT response header too large"));
        }
        if s.read(&mut byte).await? == 0 {
            return Err(proxy_err(&proxy_addr, "proxy closed during CONNECT"));
        }
        head.push(byte[0]);
    }
    let status_line = head
        .split(|&b| b == b'\n')
        .next()
        .map(|l| String::from_utf8_lossy(l).trim().to_string())
        .unwrap_or_default();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    match code {
        Some(c) if (200..300).contains(&c) && status_line.starts_with("HTTP/1.") => Ok(s),
        Some(407) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "proxy {proxy_addr} requires authentication (407) for CONNECT {target}; \
                 put credentials in AGENTUM__UPSTREAM_PROXY or allow-list this device"
            ),
        )),
        _ => Err(proxy_err(
            &proxy_addr,
            &format!("CONNECT {target} refused: {status_line:?}"),
        )),
    }
}

/// Strict DNS hostname: 1–253 chars, labels of `[A-Za-z0-9_-]` (1–63),
/// dot-separated. Rejects anything that could break the CONNECT line.
pub fn is_dns_name(h: &str) -> bool {
    let h = h.strip_suffix('.').unwrap_or(h);
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A header value safe to relay: visible ASCII and spaces only.
fn is_header_value(v: &str) -> bool {
    !v.is_empty() && v.len() <= 8192 && v.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

fn proxy_err(proxy: &str, msg: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        format!("proxy {proxy}: {msg}"),
    )
}

/// `host:port` with IPv6 literals bracketed.
pub fn format_hostport(host: &str, port: u16) -> String {
    let h = host.trim_matches(['[', ']']);
    if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

fn split_hostport(addr: &str) -> std::io::Result<(&str, u16)> {
    let bad = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("upstream address without port: {addr}"),
        )
    };
    let (h, p) = addr.rsplit_once(':').ok_or_else(bad)?;
    let port = p.parse::<u16>().map_err(|_| bad())?;
    Ok((h.trim_matches(['[', ']']), port))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strip userinfo for logs and errors.
pub fn redact(raw: &str) -> String {
    match raw.rsplit_once('@') {
        Some((before, after)) => match before.split_once("://") {
            Some((scheme, _)) => format!("{scheme}://***@{after}"),
            None => format!("***@{after}"),
        },
        None => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_bare_and_scheme_urls() {
        let p = UpstreamProxy::parse("proxy.corp:3128", "").unwrap();
        assert_eq!(p.addr(), "proxy.corp:3128");
        assert!(p.basic_auth.is_none());
        let p = UpstreamProxy::parse("http://u%40x:p%3Aw@10.0.0.5:8080/", "").unwrap();
        assert_eq!(p.addr(), "10.0.0.5:8080");
        let expected = base64::engine::general_purpose::STANDARD.encode("u@x:p:w");
        assert_eq!(
            p.basic_auth.as_deref(),
            Some(format!("Basic {expected}").as_str())
        );
        let p = UpstreamProxy::parse("http://[fd00::1]:3128", "").unwrap();
        assert_eq!(p.addr(), "[fd00::1]:3128");
        let p = UpstreamProxy::parse("http://proxy.corp", "").unwrap();
        assert_eq!(p.addr(), "proxy.corp:8080");
    }

    #[test]
    fn rejects_https_proxy_and_redacts_credentials() {
        let e = UpstreamProxy::parse("https://user:secret@proxy:443", "").unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("only http://"), "{msg}");
        assert!(!msg.contains("secret"), "{msg}");
        assert!(UpstreamProxy::parse("http://", "").is_err());
    }

    #[test]
    fn no_proxy_matching() {
        let np = NoProxy::parse(
            " .corp.example, intranet ,10.0.0.0/8, 192.168.1.7, [fd00::2], api.local:8443 ",
        );
        assert!(np.matches("git.corp.example"));
        assert!(np.matches("corp.example"));
        assert!(!np.matches("evilcorp.example"));
        assert!(np.matches("intranet"));
        assert!(np.matches("wiki.intranet"));
        assert!(np.matches("10.20.30.40"));
        assert!(np.matches("192.168.1.7"));
        assert!(!np.matches("192.168.1.8"));
        assert!(np.matches("[fd00::2]"));
        assert!(np.matches("api.local"));
        assert!(!np.matches("api.anthropic.com"));
        // Loopback is always direct, even with an empty list.
        let empty = NoProxy::parse("");
        assert!(empty.matches("127.0.0.1"));
        assert!(empty.matches("::1"));
        assert!(empty.matches("localhost"));
        assert!(!empty.matches("api.openai.com"));
        assert!(NoProxy::parse("*").matches("anything.example"));
    }

    /// Fake corporate proxy: records the CONNECT head, answers with `reply`,
    /// then echoes tunnel bytes.
    async fn fake_proxy(reply: &'static str) -> (SocketAddr, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if s.read(&mut b).await.unwrap() == 0 {
                    break;
                }
                head.push(b[0]);
            }
            s.write_all(reply.as_bytes()).await.unwrap();
            let mut buf = [0u8; 5];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
            String::from_utf8(head).unwrap()
        });
        (addr, h)
    }

    #[tokio::test]
    async fn connect_tunnel_uses_sni_host_and_auth() {
        let (addr, h) = fake_proxy("HTTP/1.1 200 Connection established\r\n\r\n").await;
        let p = UpstreamProxy::parse(&format!("http://svc:pw@{addr}"), "").unwrap();
        let mut s = dial_with(
            Some(&p),
            "203.0.113.9:443",
            Some("api.anthropic.com"),
            Some("Negotiate ignored-because-url-creds-win"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");
        let head = h.await.unwrap();
        assert!(
            head.starts_with("CONNECT api.anthropic.com:443 HTTP/1.1\r\n"),
            "{head}"
        );
        let expected = base64::engine::general_purpose::STANDARD.encode("svc:pw");
        assert!(
            head.contains(&format!("Proxy-Authorization: Basic {expected}")),
            "{head}"
        );
    }

    #[tokio::test]
    async fn client_auth_is_relayed_when_url_has_none() {
        let (addr, h) = fake_proxy("HTTP/1.0 200 OK\r\nVia: squid\r\n\r\n").await;
        let p = UpstreamProxy::parse(&format!("{addr}"), "").unwrap();
        let s = dial_with(
            Some(&p),
            "[2001:db8::5]:443",
            None,
            Some("Basic dXNlcjpwdw=="),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        // Close the tunnel so the fake proxy's echo read returns.
        drop(s);
        let head = h.await.unwrap();
        assert!(
            head.starts_with("CONNECT [2001:db8::5]:443 HTTP/1.1"),
            "{head}"
        );
        assert!(
            head.contains("Proxy-Authorization: Basic dXNlcjpwdw=="),
            "{head}"
        );
    }

    #[test]
    fn dns_name_validation() {
        assert!(is_dns_name("api.anthropic.com"));
        assert!(is_dns_name("my_host-1.corp."));
        assert!(!is_dns_name("evil.com\r\nX-Injected: 1"));
        assert!(!is_dns_name("a b"));
        assert!(!is_dns_name(""));
        assert!(!is_dns_name(&"a".repeat(64)));
        assert!(!is_header_value("Basic x\r\nX: y"));
        assert!(is_header_value("Negotiate YII="));
    }

    #[tokio::test]
    async fn injected_sni_never_reaches_the_connect_line() {
        let (addr, h) = fake_proxy("HTTP/1.1 200 OK\r\n\r\n").await;
        let p = UpstreamProxy::parse(&format!("{addr}"), "").unwrap();
        let s = dial_with(
            Some(&p),
            "203.0.113.9:443",
            Some("x.com\r\nX-Evil: 1"),
            Some("Basic a\r\nX-Evil: 2"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        drop(s);
        let head = h.await.unwrap();
        assert!(
            head.starts_with("CONNECT 203.0.113.9:443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(!head.contains("X-Evil"), "{head}");
        assert!(!head.contains("Proxy-Authorization"), "{head}");
    }

    #[tokio::test]
    async fn proxy_407_and_403_are_errors() {
        let (addr, _h) = fake_proxy("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await;
        let p = UpstreamProxy::parse(&format!("{addr}"), "").unwrap();
        let e = dial_with(
            Some(&p),
            "1.2.3.4:443",
            Some("x.example"),
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        let (addr, _h) = fake_proxy("HTTP/1.1 403 Forbidden\r\n\r\n").await;
        let p = UpstreamProxy::parse(&format!("{addr}"), "").unwrap();
        let e = dial_with(Some(&p), "1.2.3.4:443", None, None, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("403"), "{e}");
    }

    #[tokio::test]
    async fn no_proxy_target_and_no_config_dial_directly() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { while l.accept().await.is_ok() {} });
        // Proxy pointing at a dead port: a direct dial must not touch it.
        let p = UpstreamProxy::parse("127.0.0.1:1", "").unwrap();
        dial_with(
            Some(&p),
            &addr.to_string(),
            None,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        dial_with(
            None,
            &addr.to_string(),
            Some("api.openai.com"),
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn endpoint_matching() {
        let p = UpstreamProxy::parse("http://10.1.2.3:3128", "").unwrap();
        assert!(p.is_endpoint("10.1.2.3", 3128).await);
        assert!(!p.is_endpoint("10.1.2.3", 443).await);
        assert!(!p.is_endpoint("10.1.2.4", 3128).await);
        let p = UpstreamProxy::parse("http://localhost:3128", "").unwrap();
        assert!(p.is_endpoint("127.0.0.1", 3128).await || p.is_endpoint("::1", 3128).await);
    }
}
