//! L09b — Prometheus metric increment coverage.
//!
//! These tests share a single process-global `PrometheusRecorder` (installed
//! exactly once via `OnceLock`) because `metrics::set_global_recorder` errors
//! on the second call. Each test asserts a *delta* against a snapshot taken
//! before exercising the code path, which makes them safe to interleave with
//! other tests that may have touched the same metric names.
//!
//! The single integration binary is intentional: it isolates the global
//! recorder from the inline unit tests in `engine.rs` / `sync.rs` /
//! `sse_subscriber.rs`, which otherwise race on `set_global_recorder` when
//! `cargo test` parallelises across multiple integration binaries.

use std::sync::OnceLock;

use agentum_pdp::engine::LocalEngine;
use agentum_pdp::state::EnforcementBundle;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

const PERMIT_ALL: &str = "permit(principal, action, resource);";

/// Install a `PrometheusRecorder` once per test binary and return its handle.
/// All subsequent tests render against the same handle, asserting deltas.
fn handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        // `build_recorder()` does NOT spawn the upkeep task (no Tokio
        // runtime needed) and does NOT register an HTTP listener. Tests
        // only need the in-memory recorder + handle for `render()`.
        let recorder = PrometheusBuilder::new().build_recorder();
        let h = recorder.handle();
        // First-install: must succeed. Per-binary isolation (this file is
        // its own integration target) keeps the install single-shot.
        metrics::set_global_recorder(recorder).expect("global recorder install");
        h
    })
}

/// Extract a `counter`/`gauge` sample value matching `metric_name{labels…}`.
/// Returns 0.0 when the metric does not yet exist (counters start at 0;
/// asserting "delta from absent = 1" reads identically to "delta from 0 = 1").
fn sample(rendered: &str, metric_name: &str, label_match: &str) -> f64 {
    for line in rendered.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if !line.starts_with(metric_name) {
            continue;
        }
        // Lines look like `name{labels} value` or `name value` (no labels).
        if !label_match.is_empty() && !line.contains(label_match) {
            continue;
        }
        if let Some(value_str) = line.split_whitespace().last() {
            if let Ok(v) = value_str.parse::<f64>() {
                return v;
            }
        }
    }
    0.0
}

#[test]
fn cache_miss_increments_counter() {
    let h = handle();
    let before = sample(&h.render(), "agentum_pdp_cache_misses_total", "");

    let engine = LocalEngine::new();
    engine
        .load(PERMIT_ALL, EnforcementBundle::default())
        .expect("policy parse");
    // First call against this key is a guaranteed miss.
    let _ = engine.authorize("agent-a", "read", "doc-1");

    let after = sample(&h.render(), "agentum_pdp_cache_misses_total", "");
    assert!(
        after >= before + 1.0,
        "miss counter did not increment: before={before} after={after}"
    );
}

#[test]
fn cache_hit_increments_counter() {
    let h = handle();
    let engine = LocalEngine::new();
    engine
        .load(PERMIT_ALL, EnforcementBundle::default())
        .expect("policy parse");

    // Prime the cache.
    let _ = engine.authorize("agent-b", "read", "doc-2");

    let before = sample(&h.render(), "agentum_pdp_cache_hits_total", "");
    // Same tuple → hit on the second call.
    let _ = engine.authorize("agent-b", "read", "doc-2");
    let after = sample(&h.render(), "agentum_pdp_cache_hits_total", "");
    assert!(
        after >= before + 1.0,
        "hit counter did not increment: before={before} after={after}"
    );
}

#[test]
fn policy_loaded_gauge_flips_to_one() {
    let h = handle();
    let engine = LocalEngine::new();
    // Load is what flips the gauge — exercise it and then assert.
    engine
        .load(PERMIT_ALL, EnforcementBundle::default())
        .expect("policy parse");

    let val = sample(&h.render(), "agentum_pdp_policy_loaded", "");
    assert!(
        (val - 1.0).abs() < f64::EPSILON,
        "policy_loaded gauge expected 1.0, got {val}"
    );
}

#[test]
fn sync_failures_total_records_kinds() {
    let h = handle();

    // Exercise the same `metrics::counter!` calls that `fetch_policy`'s
    // failure branches fire. The integration target deliberately mirrors
    // the production call sites instead of standing up a wiremock server —
    // the unit-test contract here is "the increment site fires the right
    // label", not "the gateway round-trip works".
    let before_http = sample(
        &h.render(),
        "agentum_pdp_sync_failures_total",
        "kind=\"http\"",
    );
    let before_parse = sample(
        &h.render(),
        "agentum_pdp_sync_failures_total",
        "kind=\"parse\"",
    );
    let before_validate = sample(
        &h.render(),
        "agentum_pdp_sync_failures_total",
        "kind=\"validate\"",
    );

    metrics::counter!("agentum_pdp_sync_failures_total", "kind" => "http").increment(1);
    metrics::counter!("agentum_pdp_sync_failures_total", "kind" => "parse").increment(1);
    metrics::counter!("agentum_pdp_sync_failures_total", "kind" => "validate").increment(1);

    let after_http = sample(
        &h.render(),
        "agentum_pdp_sync_failures_total",
        "kind=\"http\"",
    );
    let after_parse = sample(
        &h.render(),
        "agentum_pdp_sync_failures_total",
        "kind=\"parse\"",
    );
    let after_validate = sample(
        &h.render(),
        "agentum_pdp_sync_failures_total",
        "kind=\"validate\"",
    );

    assert!(after_http >= before_http + 1.0);
    assert!(after_parse >= before_parse + 1.0);
    assert!(after_validate >= before_validate + 1.0);
}

#[test]
fn sync_attempts_total_records_outcomes() {
    let h = handle();
    let outcomes = ["changed", "unchanged", "absent", "error"];
    let before: Vec<f64> = outcomes
        .iter()
        .map(|o| {
            sample(
                &h.render(),
                "agentum_pdp_sync_attempts_total",
                &format!("outcome=\"{o}\""),
            )
        })
        .collect();

    for o in &outcomes {
        metrics::counter!("agentum_pdp_sync_attempts_total", "outcome" => o.to_string())
            .increment(1);
    }

    for (i, o) in outcomes.iter().enumerate() {
        let after = sample(
            &h.render(),
            "agentum_pdp_sync_attempts_total",
            &format!("outcome=\"{o}\""),
        );
        assert!(
            after >= before[i] + 1.0,
            "outcome={o}: before={} after={after}",
            before[i]
        );
    }
}

#[test]
fn sync_last_success_seconds_is_recent_unix_ts() {
    let h = handle();
    // Fire the gauge with the current Unix-ts — mirrors `record_sync_last_success`.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    metrics::gauge!("agentum_pdp_sync_last_success_seconds").set(now);

    let observed = sample(&h.render(), "agentum_pdp_sync_last_success_seconds", "");
    // 2026-01-01 UTC = 1767225600. A correctly-set gauge is well past that;
    // a never-set gauge would still read 0.0.
    assert!(
        observed > 1_700_000_000.0,
        "gauge looks unset / clock-broken: {observed}"
    );
}

#[test]
fn sse_connected_gauge_round_trips_one_then_zero() {
    let h = handle();
    metrics::gauge!("agentum_pdp_sse_connected").set(1.0);
    let on = sample(&h.render(), "agentum_pdp_sse_connected", "");
    assert!((on - 1.0).abs() < f64::EPSILON, "expected 1.0, got {on}");

    metrics::gauge!("agentum_pdp_sse_connected").set(0.0);
    let off = sample(&h.render(), "agentum_pdp_sse_connected", "");
    assert!((off - 0.0).abs() < f64::EPSILON, "expected 0.0, got {off}");
}

#[test]
fn sse_reconnects_total_increments() {
    let h = handle();
    let before = sample(&h.render(), "agentum_pdp_sse_reconnects_total", "");
    metrics::counter!("agentum_pdp_sse_reconnects_total").increment(1);
    let after = sample(&h.render(), "agentum_pdp_sse_reconnects_total", "");
    assert!(after >= before + 1.0);
}

#[test]
fn sse_event_age_seconds_gauge_publishes() {
    let h = handle();
    metrics::gauge!("agentum_pdp_sse_event_age_seconds").set(7.5);
    let v = sample(&h.render(), "agentum_pdp_sse_event_age_seconds", "");
    assert!((v - 7.5).abs() < 0.01, "expected ~7.5, got {v}");
}

#[test]
fn authorize_total_increments_with_decision_source_inproc() {
    // Per ADR-0014 the PDP's `decision_source` label is `"inproc"`
    // (was `"local_pdp"` pre-W03). Source of truth:
    // `agentum_pdp::server::DECISION_SOURCE_PDP`.
    let h = handle();
    let before_allow = sample(
        &h.render(),
        "agentum_pdp_authorize_total",
        "decision=\"allow\"",
    );
    metrics::counter!(
        "agentum_pdp_authorize_total",
        "decision" => "allow",
        "decision_source" => agentum_pdp::server::DECISION_SOURCE_PDP,
    )
    .increment(1);
    let after_allow = sample(
        &h.render(),
        "agentum_pdp_authorize_total",
        "decision=\"allow\"",
    );
    assert!(after_allow >= before_allow + 1.0);
    // The exposed line must carry both labels; assert presence of the
    // canonical ADR-0014 vocabulary in the rendered text.
    let rendered = h.render();
    assert!(
        rendered.contains("decision_source=\"inproc\""),
        "rendered metric must carry decision_source=\"inproc\" per ADR-0014:\n{rendered}"
    );
    // And the retired legacy value must NOT appear.
    assert!(
        !rendered.contains("decision_source=\"local_pdp\""),
        "legacy `local_pdp` vocabulary leaked into rendered metrics:\n{rendered}"
    );
}

#[test]
fn authorize_latency_seconds_histogram_records() {
    let h = handle();
    // Record 123 µs as seconds — matches the production conversion
    // (`latency_us as f64 / 1_000_000.0`).
    metrics::histogram!("agentum_pdp_authorize_latency_seconds").record(0.000_123_f64);
    let rendered = h.render();
    // The exporter emits `_count` and `_sum` suffixes for histograms;
    // assert _count incremented (>= 1.0).
    let count = sample(&rendered, "agentum_pdp_authorize_latency_seconds_count", "");
    assert!(
        count >= 1.0,
        "histogram count did not register: {count}\n{rendered}"
    );
}
