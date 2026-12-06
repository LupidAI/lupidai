use std::task::{Context, Poll};

use http::{Request, Response};
use tower::{Layer, Service};

/// Tower middleware layer that transparently injects Agentum identity headers
/// into every outbound HTTP request from the agent.
///
/// Usage: wrap any Tower-compatible HTTP client (hyper, reqwest-tower, etc.)
/// with `AgentumLayer` so that all requests are automatically authenticated.
///
/// ```rust,ignore
/// let client = tower::ServiceBuilder::new()
///     .layer(AgentumLayer::new("agent-id", "sess-id", "jwt", Some("cap-token")))
///     .service(inner_client);
/// ```
#[derive(Clone)]
pub struct AgentumLayer {
    agent_id: String,
    session_id: String,
    jwt: String,
    cap_token: Option<String>,
}

impl AgentumLayer {
    pub fn new(
        agent_id: impl Into<String>,
        session_id: impl Into<String>,
        jwt: impl Into<String>,
        cap_token: Option<String>,
    ) -> Self {
        Self {
            agent_id: agent_id.into(),
            session_id: session_id.into(),
            jwt: jwt.into(),
            cap_token,
        }
    }
}

impl<S> Layer<S> for AgentumLayer {
    type Service = AgentumMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AgentumMiddleware {
            inner,
            agent_id: self.agent_id.clone(),
            session_id: self.session_id.clone(),
            jwt: self.jwt.clone(),
            cap_token: self.cap_token.clone(),
        }
    }
}

/// The service produced by [`AgentumLayer`].
#[derive(Clone)]
pub struct AgentumMiddleware<S> {
    inner: S,
    agent_id: String,
    session_id: String,
    jwt: String,
    cap_token: Option<String>,
}

impl<S, ReqBody, RespBody> Service<Request<ReqBody>> for AgentumMiddleware<S>
where
    S: Service<Request<ReqBody>, Response = Response<RespBody>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let headers = req.headers_mut();

        // Standard Bearer authentication
        if let Ok(val) = format!("Bearer {}", self.jwt).parse() {
            headers.insert(http::header::AUTHORIZATION, val);
        }

        // Agentum identity headers — picked up by the gateway enforcer
        if let Ok(val) = self.agent_id.parse() {
            headers.insert("x-agentum-agent-id", val);
        }
        if let Ok(val) = self.session_id.parse() {
            headers.insert("x-agentum-session-id", val);
        }
        if let Some(cap) = &self.cap_token {
            if let Ok(val) = cap.parse() {
                headers.insert("x-agentum-capability-token", val);
            }
        }

        self.inner.call(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Request, Response};
    use std::convert::Infallible;
    use std::future::{ready, Ready};
    use tower::Service;

    /// Captures the request headers for inspection in tests.
    #[derive(Clone)]
    struct CaptureService;

    impl<B> Service<Request<B>> for CaptureService {
        type Response = Response<()>;
        type Error = Infallible;
        type Future = Ready<Result<Self::Response, Infallible>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<B>) -> Self::Future {
            let mut resp = Response::new(());
            *resp.headers_mut() = req.headers().clone();
            ready(Ok(resp))
        }
    }

    fn call_sync<S, B>(svc: &mut S, req: Request<B>) -> S::Response
    where
        S: Service<Request<B>>,
        S::Future: std::future::Future<Output = Result<S::Response, S::Error>>,
        S::Error: std::fmt::Debug,
    {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(svc.call(req))
            .expect("service call failed")
    }

    #[test]
    fn injects_authorization_and_identity_headers() {
        let layer = AgentumLayer::new("agent-abc", "sess-xyz", "header.payload.sig", None);
        let mut svc = layer.layer(CaptureService);

        let req = Request::builder()
            .uri("https://api.openai.com/v1/chat/completions")
            .body(())
            .unwrap();
        let result = call_sync(&mut svc, req);

        let auth = result
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(auth, "Bearer header.payload.sig");

        let agent = result
            .headers()
            .get("x-agentum-agent-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(agent, "agent-abc");
    }

    #[test]
    fn injects_capability_token_when_present() {
        let layer = AgentumLayer::new(
            "agent-xyz",
            "sess-001",
            "jwt.tok",
            Some("cap.token.value".to_string()),
        );
        let mut svc = layer.layer(CaptureService);

        let req = Request::builder()
            .uri("https://api.stripe.com/v1/charges")
            .body(())
            .unwrap();
        let result = call_sync(&mut svc, req);

        let cap = result
            .headers()
            .get("x-agentum-capability-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(cap, "cap.token.value");
    }

    #[test]
    fn session_id_header_is_injected() {
        let layer = AgentumLayer::new("agent-1", "session-999", "t.o.k", None);
        let mut svc = layer.layer(CaptureService);
        let req = Request::builder()
            .uri("https://example.com")
            .body(())
            .unwrap();
        let result = call_sync(&mut svc, req);
        let sess = result
            .headers()
            .get("x-agentum-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(sess, "session-999");
    }
}
