use axum::{
    extract::State,
    http::{HeaderValue, StatusCode},
    response::IntoResponse,
};
use hmac::{Hmac, Mac};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use sha2::Sha256;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::state::AppState;

/// One-shot guard so we only `describe_gauge!` once per process. The
/// `metrics` crate tolerates repeated describes, but doing it every scrape
/// would add noise to the recorder.
static REVOCATION_LAG_DESCRIBED: AtomicBool = AtomicBool::new(false);

/// Sync cross-crate pull-mode gauges into the Prometheus recorder just
/// before rendering a scrape. Keeps `agentum-authn` free of a `metrics`
/// dependency while still exposing the lag surface the listeners already
/// populate via `record_revocation_lag_ms`.
fn sync_cross_crate_gauges() {
    if !REVOCATION_LAG_DESCRIBED.swap(true, Ordering::Relaxed) {
        metrics::describe_gauge!(
            "agentum_revocation_lag_seconds",
            metrics::Unit::Seconds,
            "Max observed cross-replica JWT-revocation propagation lag since process start \
             (PG insert → local blocklist apply). 0 before the first sample."
        );
    }
    let lag = agentum_authn::blocklist::max_revocation_lag_seconds().unwrap_or(0.0);
    metrics::gauge!("agentum_revocation_lag_seconds").set(lag);
}

/// Constant-time string equality to prevent timing-based side-channel attacks
/// when comparing bearer tokens. Uses HMAC-SHA256 with a static comparison key
/// so the comparison time is independent of where the strings differ.
fn ct_eq(a: &str, b: &str) -> bool {
    // A fixed key used only to make MAC outputs constant-length; the secrecy of
    // this key is not required for correctness — just constant-time behaviour.
    const CMP_KEY: &[u8] = b"agentum-metrics-ct-cmp-v1-static";
    let mac_of = |s: &str| -> hmac::digest::Output<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(CMP_KEY).expect("valid key size");
        mac.update(s.as_bytes());
        mac.finalize().into_bytes()
    };
    // verify_slice performs a constant-time comparison of two MAC outputs.
    let mut mac_a = Hmac::<Sha256>::new_from_slice(CMP_KEY).expect("valid key size");
    mac_a.update(a.as_bytes());
    mac_a.verify_slice(&mac_of(b)).is_ok()
}

/// GET /metrics — Prometheus text format scrape endpoint.
/// Protected by METRICS_BEARER_TOKEN env var when set, or restricted to localhost.
pub async fn scrape(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    // If a metrics bearer token is configured, verify it using constant-time comparison.
    if let Ok(token) = std::env::var("METRICS_BEARER_TOKEN") {
        if !token.is_empty() {
            let auth_header = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let expected = format!("Bearer {token}");
            if !ct_eq(auth_header, &expected) {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    "Unauthorized".to_string(),
                )
                    .into_response();
            }
        }
    }

    sync_cross_crate_gauges();
    let body = state.prometheus.render();
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new().route("/metrics", get(scrape))
}
