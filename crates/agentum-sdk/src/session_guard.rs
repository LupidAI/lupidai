use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::client::AgentumClient;

/// RAII session guard — starts a session on creation, ends it on drop.
///
/// When dropped from within a Tokio async task (the typical usage), the guard
/// automatically schedules session cleanup via the active runtime. Call
/// [`.end().await`](SessionGuard::end) explicitly if you need to handle the
/// error returned by the server-side teardown call.
///
/// Agents wrap their entire work in a `SessionGuard` to ensure cleanup.
pub struct SessionGuard {
    /// Management client (shared Arc — never mutated with the session JWT).
    client: Arc<AgentumClient>,
    /// Isolated session-scoped client, pre-authenticated with `self.jwt`.
    /// Used by convenience methods so callers don't need to build one manually.
    session_client: AgentumClient,
    /// The agent ID this session belongs to.
    pub agent_id: String,
    pub session_id: String,
    /// The session JWT issued at session start.
    ///
    /// **This field is stale after [`end`](SessionGuard::end) is called.**
    /// Do not use it to authenticate further requests once the session has ended.
    pub jwt: String,
    /// Set to `true` the first time `end()` succeeds so that the `Drop`
    /// impl does not attempt a redundant network call.
    ended: AtomicBool,
}

impl SessionGuard {
    /// Start a session for the given agent.
    ///
    /// The caller's `Arc<AgentumClient>` is **not** mutated — `set_token` is
    /// intentionally omitted here. Setting the token on a shared `Arc` would
    /// create a race when two guards are created from the same client
    /// concurrently. Instead, `SessionGuard` keeps an internal isolated
    /// `session_client` (pre-authenticated with the session JWT) used by the
    /// convenience methods [`is_allowed`](SessionGuard::is_allowed) and
    /// [`ingest_audit_event`](SessionGuard::ingest_audit_event).
    ///
    /// If you need direct access to the authenticated client, use
    /// `guard.session_client()`.
    pub async fn new(
        client: Arc<AgentumClient>,
        agent_id: &str,
    ) -> Result<Self, agentum_core::AgentumError> {
        let session = client.start_session(agent_id).await?;
        let session_client = AgentumClient::new(client.base_url()).with_token(&session.jwt);
        Ok(Self {
            client,
            session_client,
            agent_id: agent_id.to_string(),
            session_id: session.session_id,
            jwt: session.jwt,
            ended: AtomicBool::new(false),
        })
    }

    /// Return a reference to the session-scoped client.
    ///
    /// This client is pre-authenticated with the session JWT and isolated from
    /// the management `Arc<AgentumClient>` used to create the guard.
    pub fn session_client(&self) -> &AgentumClient {
        &self.session_client
    }

    /// Return `true` if Cedar policy allows `action` on `resource` for this
    /// session's agent. The `agent_id` is injected automatically.
    pub async fn is_allowed(
        &self,
        action: &str,
        resource: &str,
    ) -> Result<bool, agentum_core::AgentumError> {
        self.session_client
            .is_allowed(&self.agent_id, action, resource)
            .await
    }

    /// Ingest a custom audit event, automatically tagging it with this
    /// session's `agent_id` and `session_id`. Best-effort — never returns an
    /// error.
    pub async fn ingest_audit_event(&self, event_type: &str, details: Option<&str>) {
        self.session_client
            .ingest_audit_event(&self.agent_id, &self.session_id, event_type, details)
            .await;
    }

    /// Explicitly end the session.
    ///
    /// After this returns `Ok`, the session JWT stored in `self.jwt` is stale
    /// and must not be used for further authenticated requests.
    ///
    /// This method is idempotent: a second call is a no-op (returns `Ok`
    /// immediately) so that the `Drop` impl does not issue a redundant network
    /// request when the caller has already called `end()` explicitly.
    pub async fn end(&self) -> Result<(), agentum_core::AgentumError> {
        if self.ended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.client.end_session(&self.session_id).await
    }
}

impl Drop for SessionGuard {
    /// Best-effort session cleanup on drop.
    ///
    /// When `drop` runs on a Tokio task thread (the normal case for async code),
    /// `Handle::try_current()` succeeds and the cleanup is scheduled as a
    /// background task on the active runtime. If the guard is dropped in a
    /// purely synchronous context with no Tokio runtime, the call is skipped
    /// and no cleanup occurs — call `.end().await` explicitly in that case.
    ///
    /// Note: the spawned cleanup task is fire-and-forget; any server-side error
    /// from `end_session` is silently ignored. Call `.end().await` explicitly
    /// when you need the error.
    fn drop(&mut self) {
        // Skip the network call when end() has already been called explicitly.
        if self.ended.load(Ordering::Acquire) {
            return;
        }
        // try_current() is called on the current thread — which IS a Tokio
        // worker thread in normal async code — so this succeeds in practice.
        // Spawning a bare OS thread first (the previous implementation) broke
        // this because the new thread had no runtime context, causing
        // try_current() to always return Err and sessions to silently leak.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let client = self.client.clone();
            let session_id = self.session_id.clone();
            handle.spawn(async move {
                let _ = client.end_session(&session_id).await;
            });
        }
        // No Tokio runtime on this thread — skip cleanup silently.
        // Call `.end().await` explicitly to guarantee teardown.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_guard(base_url: &str, session_id: &str, jwt: &str, ended: bool) -> SessionGuard {
        let client = Arc::new(AgentumClient::new(base_url));
        let session_client = AgentumClient::new(base_url).with_token(jwt);
        SessionGuard {
            client,
            session_client,
            agent_id: "ag-test".to_string(),
            session_id: session_id.to_string(),
            jwt: jwt.to_string(),
            ended: AtomicBool::new(ended),
        }
    }

    #[test]
    fn session_guard_has_fields() {
        let guard = make_guard(
            "http://localhost:7071",
            "sess-123",
            "header.payload.sig",
            false,
        );
        assert_eq!(guard.session_id, "sess-123");
        assert_eq!(guard.agent_id, "ag-test");
        assert!(!guard.jwt.is_empty());
        assert!(!guard.ended.load(Ordering::Acquire));
    }

    #[test]
    fn ended_flag_starts_false_and_is_set_after_swap() {
        let guard = make_guard("http://localhost:7071", "sess-idem", "some.jwt", false);
        assert!(!guard.ended.load(Ordering::Acquire));
        let was_ended = guard.ended.swap(true, Ordering::AcqRel);
        assert!(!was_ended, "first swap should report not-yet-ended");
        let was_ended_again = guard.ended.swap(true, Ordering::AcqRel);
        assert!(was_ended_again, "second swap should report already-ended");
    }

    #[test]
    fn drop_skips_network_when_already_ended() {
        let guard = make_guard("http://localhost:7071", "sess-done", "stale.jwt", true);
        drop(guard); // must not attempt a second end_session call
    }

    #[test]
    fn session_client_carries_session_jwt() {
        let guard = make_guard(
            "http://localhost:7071",
            "sess-1",
            "session.jwt.value",
            false,
        );
        assert_eq!(
            guard.session_client().get_token().as_deref(),
            Some("session.jwt.value")
        );
    }

    #[tokio::test]
    async fn is_allowed_injects_agent_id_automatically() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        let body = r#"{"outcome":"Allow","rule_id":null,"reason":null}"#;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<String>();
        let response_body = body.to_string();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response_body.len(), response_body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let base_url = format!("http://{addr}");
        let guard = make_guard(&base_url, "sess-1", "session.jwt", false);
        let allowed = guard
            .is_allowed("http.get", "https://example.com")
            .await
            .unwrap();
        assert!(allowed);

        let request = rx.await.unwrap();
        // agent_id must be the one stored on the guard, not passed explicitly
        assert!(request.contains(r#""agent_id":"ag-test""#));
        assert!(request.contains(r#""action":"http.get""#));
    }

    #[tokio::test]
    async fn ingest_audit_event_injects_agent_and_session_ids() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let resp = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
            socket.write_all(resp).await.unwrap();
        });

        let base_url = format!("http://{addr}");
        let guard = make_guard(&base_url, "sess-audit", "session.jwt", false);
        guard.ingest_audit_event("tool_call", Some("details")).await;

        let request = rx.await.unwrap();
        assert!(request.contains(r#""agent_id":"ag-test""#));
        assert!(request.contains(r#""session_id":"sess-audit""#));
        assert!(request.contains(r#""event_type":"tool_call""#));
    }

    /// Regression test for the broken Drop implementation.
    ///
    /// Previously, Drop spawned a new OS thread and called
    /// `Handle::try_current()` from it. That thread had no Tokio context, so
    /// `try_current()` always returned `Err` and no cleanup was ever scheduled.
    ///
    /// Now, `try_current()` is called directly inside `drop()` on the current
    /// Tokio worker thread, where it succeeds, and `spawn()` schedules cleanup.
    #[tokio::test]
    async fn drop_fires_end_session_when_dropped_from_tokio_context() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        // Minimal test server that accepts one request and records it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<String>();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let response =
                b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response).await.unwrap();
        });

        let client = Arc::new(AgentumClient::new(format!("http://{addr}")));
        {
            let base_url = client.base_url().to_string();
            let session_client = AgentumClient::new(&base_url).with_token("drop.jwt");
            let guard = SessionGuard {
                client,
                session_client,
                agent_id: "ag-drop".to_string(),
                session_id: "sess-drop-rt".to_string(),
                jwt: "drop.jwt".to_string(),
                ended: AtomicBool::new(false),
            };
            drop(guard); // Drop on a Tokio thread — cleanup must be scheduled.
        }

        // Yield to the scheduler so the spawned cleanup task can run.
        tokio::task::yield_now().await;

        let request = rx.await.expect("Drop did not send the end_session request");
        assert!(
            request.starts_with("POST /api/v1/sessions/sess-drop-rt/end HTTP/1.1"),
            "unexpected request line: {request}"
        );
    }
}
