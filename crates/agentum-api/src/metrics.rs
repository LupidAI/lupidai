use axum::{extract::Request, middleware::Next, response::IntoResponse};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use once_cell::sync::OnceCell;
use std::time::Instant;

static PROMETHEUS_HANDLE: OnceCell<PrometheusHandle> = OnceCell::new();

/// Initialize the Prometheus metrics recorder and return a handle for scraping.
/// Safe to call multiple times — installs the global recorder exactly once.
pub fn init_prometheus() -> PrometheusHandle {
    PROMETHEUS_HANDLE
        .get_or_init(|| {
            PrometheusBuilder::new()
                .install_recorder()
                .expect("failed to install Prometheus recorder")
        })
        .clone()
}

/// Axum middleware that records per-route request latency and counts.
///
/// Labels use the matched route template (e.g. `/agents/:id`) so cardinality
/// stays bounded regardless of how many agents exist.
pub async fn latency_middleware(req: Request, next: Next) -> impl IntoResponse {
    // Extract the route template BEFORE consuming the request. Falls back to
    // the raw path if no route matched (e.g. 404s).
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|mp| mp.as_str().to_owned())
        .unwrap_or_else(|| req.uri().path().to_owned());
    let method = req.method().as_str().to_owned();

    let start = Instant::now();
    let response = next.run(req).await;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    let status = response.status().as_u16().to_string();

    // Request latency histogram — enables p50/p95/p99 queries in Prometheus/Grafana
    metrics::histogram!(
        "agentum_request_duration_ms",
        "route"  => route.clone(),
        "method" => method.clone(),
    )
    .record(elapsed_ms);

    // Total request counter — one per (route, method, status) triplet
    metrics::counter!(
        "agentum_requests_total",
        "route"  => route,
        "method" => method,
        "status" => status,
    )
    .increment(1);

    response
}

/// Increment a named counter by 1.
pub fn inc_counter(name: &'static str) {
    metrics::counter!(name).increment(1);
}

/// Record a histogram observation (e.g., latency in milliseconds).
pub fn record_histogram(name: &'static str, value: f64) {
    metrics::histogram!(name).record(value);
}

/// Set an absolute gauge value.
pub fn set_gauge(name: &'static str, value: f64) {
    metrics::gauge!(name).set(value);
}
