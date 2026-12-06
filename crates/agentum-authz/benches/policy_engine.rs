//! Criterion benchmarks for the Cedar `PolicyEngine` hot path.
//!
//! These benchmarks establish a quantitative baseline for the policy engine
//! so subsequent changes (the Cedar version bump, future changes that
//! touch the hot path) can be regression-tested with a number, not a vibe.
//!
//! ## Cases
//!
//! - `cache_hit` — `evaluate()` against a pre-populated cache. Today's target
//!   is ~300 ns: lock-free epoch read + 5-tuple key comparison + clone of an
//!   `AuthzDecision`.
//! - `cache_miss_run_cedar` — `evaluate()` after `invalidate_cache()`. Forces
//!   the slow path: triple recording + Cedar `is_authorized` + cache write.
//!   Today's target is 0.3–1 ms.
//! - `reload_inline_50_policies` — full reload via `load_inline` of a
//!   50-policy bundle. Hot install path; expected <50 ms.
//! - `advice_parse` — `HitlAdvice::from_advice` over a vec of typical advice
//!   directives. Surfaces the cost of advice parsing on every Cedar decision.
//!
//! ## Running
//!
//! ```bash
//! cargo bench -p agentum-authz
//! # or, when targeting just one bench:
//! cargo bench -p agentum-authz cache_hit
//! ```
//!
//! Numbers vary by host. Record results into `crates/agentum-authz/BENCHMARKS.md`
//! after each significant change so future PRs have a clear comparison point.

use std::hint::black_box;

use agentum_authz::{AuthzRequest, HitlAdvice, PolicyEngine};
use agentum_core::SYSTEM_TENANT_ID_STR;
use criterion::{criterion_group, criterion_main, Criterion};

/// Build a fresh `PolicyEngine` backed by an empty in-memory `PolicyStore`.
/// The engine starts with an empty PolicySet (deny-all) until `load_inline`
/// is called.
///
/// The filesystem backend was removed, so the bench now uses
/// `PolicyEngine::with_memory_store()` which is async — callers wrap the
/// setup in `Runtime::block_on(...)` because criterion benches are sync.
fn empty_engine(rt: &tokio::runtime::Runtime) -> PolicyEngine {
    rt.block_on(PolicyEngine::with_memory_store())
        .expect("engine init")
}

const PERMIT_SRC: &str = r#"permit(principal == Agentum::Agent::"a", action == Agentum::Action::"http.get", resource is Agentum::Resource);"#;

/// Build a 50-policy bundle whose IDs are stable so two reloads produce
/// identical content hashes (good for warm-up determinism).
fn fifty_policies_src() -> String {
    let mut s = String::with_capacity(50 * 200);
    for i in 0..50 {
        s.push_str(&format!(
            "@id(\"p{i}\")\npermit(principal == Agentum::Agent::\"a{i}\", action == Agentum::Action::\"http.get\", resource is Agentum::Resource);\n",
        ));
    }
    s
}

fn bench_cache_hit(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let engine = empty_engine(&rt);
    rt.block_on(engine.load_inline(PERMIT_SRC)).unwrap();

    // Warm: insert exactly one entry under (tenant, agent, action, resource, ctx_hash=0).
    let req = AuthzRequest {
        tenant_id: SYSTEM_TENANT_ID_STR,
        agent_id: "a",
        action: "http.get",
        resource: "r",
        context: serde_json::json!({}),
        context_hash: 0,
        dimensions: std::collections::BTreeMap::new(),
    };
    rt.block_on(engine.evaluate(&req));

    c.bench_function("cache_hit", |b| {
        b.iter(|| {
            // Fast-path probe — same path the SDK middleware uses on every
            // pre-evaluate cache check.
            let d = engine.check_cached(
                black_box(SYSTEM_TENANT_ID_STR),
                black_box("a"),
                black_box("http.get"),
                black_box("r"),
                black_box(0u64),
            );
            black_box(d);
        });
    });
}

fn bench_cache_miss_run_cedar(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let engine = empty_engine(&rt);
    rt.block_on(engine.load_inline(PERMIT_SRC)).unwrap();

    let req = AuthzRequest {
        tenant_id: SYSTEM_TENANT_ID_STR,
        agent_id: "a",
        action: "http.get",
        resource: "r",
        context: serde_json::json!({}),
        context_hash: 0,
        dimensions: std::collections::BTreeMap::new(),
    };

    c.bench_function("cache_miss_run_cedar", |b| {
        b.iter(|| {
            // Invalidate before each iteration so every call goes through the
            // full Cedar evaluation path (entity construction + is_authorized
            // + advice collection + cache insert).
            engine.invalidate_cache();
            let d = rt.block_on(engine.evaluate(black_box(&req)));
            black_box(d);
        });
    });
}

fn bench_reload_inline_50_policies(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let engine = empty_engine(&rt);
    let src = fifty_policies_src();

    c.bench_function("reload_inline_50_policies", |b| {
        b.iter(|| {
            // Each iteration installs the same 50-policy set. SHA-256
            // hashing happens here; this is the bench that catches regressions
            // in the install boundary.
            rt.block_on(engine.load_inline(black_box(&src))).unwrap();
        });
    });
}

fn bench_advice_parse(c: &mut Criterion) {
    let advice: Vec<String> = vec![
        "require_hitl".to_string(),
        "require_hitl:approvals=2,timeout=600".to_string(),
        "require_hitl:approvals=1".to_string(),
        "require_hitl:timeout=900".to_string(),
    ];
    c.bench_function("advice_parse", |b| {
        b.iter(|| {
            let parsed = HitlAdvice::from_advice(black_box(&advice));
            black_box(parsed);
        });
    });
}

criterion_group!(
    benches,
    bench_cache_hit,
    bench_cache_miss_run_cedar,
    bench_reload_inline_50_policies,
    bench_advice_parse
);
criterion_main!(benches);
