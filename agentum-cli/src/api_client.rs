//! Thin HTTP client wrapper that injects auth headers on every request.
//!
//! All API calls in CLI commands MUST go through this client (or the typed
//! `AgentumClient` from `agentum-sdk`) — never through a bare `reqwest::Client`.

use anyhow::{bail, Result};

/// HTTP client wrapper that injects `Authorization: Bearer <token>` and/or
/// `X-API-Key: <key>` on every request. Prepends `/api/v1/` to every path.
#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
    api_key: Option<String>,
}

impl ApiClient {
    pub fn new(base: &str, token: Option<&str>, api_key: Option<&str>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base: base.trim_end_matches('/').to_string(),
            token: token.map(str::to_owned),
            api_key: api_key.map(str::to_owned),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1/{}", self.base, path.trim_start_matches('/'))
    }

    fn apply_auth(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(key) = &self.api_key {
            req = req.header("X-API-Key", key.as_str());
        }
        if let Some(tok) = &self.token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        req
    }

    pub fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.apply_auth(self.http.get(self.url(path)))
    }

    pub fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.apply_auth(self.http.post(self.url(path)))
    }

    pub fn put(&self, path: &str) -> reqwest::RequestBuilder {
        self.apply_auth(self.http.put(self.url(path)))
    }

    pub fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.apply_auth(self.http.delete(self.url(path)))
    }

    /// Send a request and deserialize the JSON response.
    /// Returns an error on non-2xx status.
    pub async fn send_json(&self, req: reqwest::RequestBuilder) -> Result<serde_json::Value> {
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("HTTP {status}: {body}");
        }
        let json = resp.json::<serde_json::Value>().await?;
        Ok(json)
    }

    /// Build an authenticated GET request for a fully-qualified URL (used for SSE streams).
    pub fn build_get_request(&self, full_url: &str) -> reqwest::RequestBuilder {
        self.apply_auth(self.http.get(full_url))
    }

    /// Return the base URL this client is targeting.
    pub fn base_url(&self) -> &str {
        &self.base
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    async fn spawn_test_server(
        status: u16,
        reason: &str,
        body: &str,
    ) -> (String, oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = body.to_string();
        let reason = reason.to_string();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(), body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn get_injects_bearer_token() {
        let (base, rx) = spawn_test_server(200, "OK", "{}").await;
        let api = ApiClient::new(&base, Some("tok123"), None);
        let _ = api.send_json(api.get("test")).await;
        let req = rx.await.unwrap();
        let lower = req.to_ascii_lowercase();
        assert!(
            lower.contains("authorization: bearer tok123"),
            "missing bearer: {lower}"
        );
    }

    #[tokio::test]
    async fn get_injects_api_key() {
        let (base, rx) = spawn_test_server(200, "OK", "{}").await;
        let api = ApiClient::new(&base, None, Some("sk-test"));
        let _ = api.send_json(api.get("test")).await;
        let req = rx.await.unwrap();
        let lower = req.to_ascii_lowercase();
        assert!(
            lower.contains("x-api-key: sk-test"),
            "missing api-key: {lower}"
        );
    }

    #[tokio::test]
    async fn both_headers_sent_together() {
        let (base, rx) = spawn_test_server(200, "OK", "{}").await;
        let api = ApiClient::new(&base, Some("tok"), Some("key"));
        let _ = api.send_json(api.get("test")).await;
        let req = rx.await.unwrap();
        let lower = req.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer tok"));
        assert!(lower.contains("x-api-key: key"));
    }

    #[tokio::test]
    async fn send_json_errors_on_non_200() {
        let (base, _rx) = spawn_test_server(403, "Forbidden", r#"{"error":"denied"}"#).await;
        let api = ApiClient::new(&base, None, None);
        let err = api.send_json(api.get("test")).await.unwrap_err();
        assert!(
            err.to_string().contains("403"),
            "expected 403 in error: {err}"
        );
    }

    #[tokio::test]
    async fn url_prepends_api_v1() {
        let (base, rx) = spawn_test_server(200, "OK", "{}").await;
        let api = ApiClient::new(&base, None, None);
        let _ = api.send_json(api.get("agents")).await;
        let req = rx.await.unwrap();
        assert!(
            req.starts_with("GET /api/v1/agents HTTP/1.1"),
            "unexpected: {req}"
        );
    }
}
