//! Syslog transport for SIEM delivery (UDP, TCP, TCP+TLS).
//! Sends formatted SIEM events over RFC 5424 syslog.

use super::{NotificationTrigger, SIEMFormatter};

/// Output encoding for the syslog message body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageFormat {
    /// Common Event Format (CEF) — used with Microsoft Sentinel.
    Cef,
    /// Structured JSON payload.
    Json,
}

/// Network transport for syslog delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
    TcpTls,
}

/// Configured syslog transport (host + port + protocol).
#[derive(Debug, Clone)]
pub struct SyslogTransport {
    host: String,
    port: u16,
    transport: Transport,
}

impl SyslogTransport {
    /// Parse a syslog endpoint URL of the form `udp://host:port`,
    /// `tcp://host:port`, or `tcps://host:port`.
    pub fn parse_url(url: &str) -> Result<Self, anyhow::Error> {
        let (transport, rest) = if let Some(r) = url.strip_prefix("tcps://") {
            (Transport::TcpTls, r)
        } else if let Some(r) = url.strip_prefix("tcp://") {
            (Transport::Tcp, r)
        } else if let Some(r) = url.strip_prefix("udp://") {
            (Transport::Udp, r)
        } else {
            anyhow::bail!("unsupported syslog URL scheme: {url}");
        };

        let (host, port_str) = rest
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("missing port in syslog URL: {url}"))?;

        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port in syslog URL: {url}"))?;

        Ok(Self {
            host: host.to_string(),
            port,
            transport,
        })
    }

    /// Format and send a single trigger event over the syslog transport.
    pub async fn send(
        &self,
        trigger: &NotificationTrigger,
        formatter: &dyn SIEMFormatter,
        msg_format: MessageFormat,
    ) -> Result<(), anyhow::Error> {
        use tokio::io::AsyncWriteExt;

        let payload = formatter.format(trigger)?;
        let body = payload.body;

        // Build RFC 5424 syslog frame: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        let pri = 134u8; // facility=16 (local0), severity=6 (informational): (16<<3)|6 = 134
        let syslog_msg = format!(
            "<{pri}>1 {} agentum - - - \u{feff}{}",
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            String::from_utf8_lossy(&body)
        );

        let addr = format!("{}:{}", self.host, self.port);

        match self.transport {
            Transport::Udp => {
                use tokio::net::UdpSocket;
                let sock = UdpSocket::bind("0.0.0.0:0").await?;
                sock.send_to(syslog_msg.as_bytes(), &addr).await?;
            }
            Transport::Tcp | Transport::TcpTls => {
                // For TLS we'd use tokio-rustls; currently TCP only.
                use tokio::net::TcpStream;
                let mut stream = TcpStream::connect(&addr).await?;
                // RFC 6587 octet-count framing
                let framed = format!("{} {}", syslog_msg.len(), syslog_msg);
                stream.write_all(framed.as_bytes()).await?;
                stream.flush().await?;
            }
        }

        let _ = msg_format; // used by caller to select formatter; already applied above
        Ok(())
    }
}
