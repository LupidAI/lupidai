/// Configuration for routing agent HTTP traffic through the Agentum gateway.
///
/// Path B adoption: agents that cannot be modified can have their traffic
/// routed through the gateway via HTTP proxy settings. The gateway then
/// intercepts HTTPS, evaluates policy, and forwards the decrypted request
/// to the real upstream.
///
/// Usage:
/// ```rust,ignore
/// let proxy = ProxyConfig::new("http://localhost:7070");
/// let client = proxy.build_reqwest_client().unwrap();
/// // All requests made with this client are routed through the Agentum gateway
/// ```
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// URL of the Agentum gateway proxy (e.g. `http://127.0.0.1:7070`).
    pub gateway_url: String,
    /// Optional JWT to inject as `Authorization: Bearer` on proxied requests.
    pub jwt: Option<String>,
}

impl ProxyConfig {
    pub fn new(gateway_url: impl Into<String>) -> Self {
        Self {
            gateway_url: gateway_url.into(),
            jwt: None,
        }
    }

    pub fn with_jwt(mut self, jwt: impl Into<String>) -> Self {
        self.jwt = Some(jwt.into());
        self
    }

    /// Build a `reqwest::Client` pre-configured to use the Agentum gateway as
    /// an HTTP/HTTPS proxy. All requests made with this client flow through
    /// the gateway enforcer pipeline.
    pub fn build_reqwest_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        let proxy = reqwest::Proxy::all(&self.gateway_url)?;

        let mut builder = reqwest::Client::builder().proxy(proxy);

        if let Some(jwt) = &self.jwt {
            let mut headers = reqwest::header::HeaderMap::new();
            if let Ok(val) = format!("Bearer {jwt}").parse() {
                headers.insert(reqwest::header::AUTHORIZATION, val);
            }
            builder = builder.default_headers(headers);
        }

        builder.build()
    }

    /// Return the gateway URL this config points at.
    pub fn gateway_url(&self) -> &str {
        &self.gateway_url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_sets_gateway_url() {
        let cfg = ProxyConfig::new("http://127.0.0.1:7070");
        assert_eq!(cfg.gateway_url(), "http://127.0.0.1:7070");
        assert!(cfg.jwt.is_none());
    }

    #[test]
    fn with_jwt_sets_token() {
        let cfg = ProxyConfig::new("http://127.0.0.1:7070").with_jwt("my.jwt.token");
        assert_eq!(cfg.jwt.as_deref(), Some("my.jwt.token"));
    }

    #[test]
    fn build_reqwest_client_succeeds() {
        let cfg = ProxyConfig::new("http://127.0.0.1:7070").with_jwt("test.jwt");
        let result = cfg.build_reqwest_client();
        assert!(result.is_ok(), "client build should succeed");
    }
}
