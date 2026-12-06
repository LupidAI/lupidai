use std::collections::HashMap;

use agentum_pdp::engine::LocalEngine;
use agentum_pdp::state::EnforcementBundle;
use criterion::{black_box, criterion_group, criterion_main, Criterion};

const PERMIT_ALL: &str = r#"permit(principal, action, resource);"#;

/// ~50-rule realistic Cedar policy (mix of permit/forbid, capability gates,
/// @advice("require_hitl:…") annotations). Loaded once at bench startup; the
/// fixture lives alongside this file so the harness stays readable.
const REALISTIC_POLICY: &str = include_str!("fixtures/realistic_policy.cedar");

/// Build an enforcement bundle whose `capabilities` map satisfies the
/// gated rules in `realistic_policy.cedar`. Without these, every
/// capability-gated rule short-circuits to a Cedar evaluation error and
/// the bench would mostly measure the unguarded subset. Mirrors the test
/// helper at `crates/agentum-pdp/src/engine.rs:1144`.
fn bundle_for_realistic_policy(agent_id: &str) -> EnforcementBundle {
    let mut caps: HashMap<String, serde_json::Value> = HashMap::new();
    // Permit-side gates evaluated as `== true`.
    for k in [
        "web_read",
        "web_post",
        "web_search",
        "file_read",
        "db_read",
        "mcp_read",
        "calendar_read",
        "email_read",
        "chat_read",
        "ticket_read",
        "crm_read",
        "analytics_read",
        "docs_read",
    ] {
        caps.insert(k.to_string(), serde_json::Value::Bool(true));
    }
    // Forbid-side gates evaluated as `== false` (these are the "non-admin"
    // capability flags — present and false so the gate matches).
    for k in [
        "web_destructive",
        "db_destructive",
        "file_admin",
        "git_admin",
        "k8s_admin",
        "cloud_admin",
    ] {
        caps.insert(k.to_string(), serde_json::Value::Bool(false));
    }
    EnforcementBundle {
        agent_id: agent_id.to_string(),
        capabilities: caps,
        ..EnforcementBundle::default()
    }
}

fn bench_cache_hit(c: &mut Criterion) {
    let engine = LocalEngine::new();
    engine
        .load(PERMIT_ALL, EnforcementBundle::default())
        .unwrap();
    // Warm the cache
    engine.authorize("agent-1", "http.get", "resource-1");

    c.bench_function("authorize_cache_hit", |b| {
        b.iter(|| {
            engine.authorize(
                black_box("agent-1"),
                black_box("http.get"),
                black_box("resource-1"),
            )
        })
    });
}

fn bench_cache_miss(c: &mut Criterion) {
    let engine = LocalEngine::new();
    engine
        .load(PERMIT_ALL, EnforcementBundle::default())
        .unwrap();
    let mut counter: u64 = 0;

    c.bench_function("authorize_cache_miss", |b| {
        b.iter(|| {
            counter += 1;
            // Always unique — guarantees cache miss
            engine.authorize(
                black_box("agent-1"),
                black_box("http.get"),
                black_box(&format!("resource-{counter}")),
            )
        })
    });
}

fn bench_policy_load(c: &mut Criterion) {
    let engine = LocalEngine::new();
    // Alternate two different policies to force actual loads
    let policies = [
        r#"permit(principal, action, resource);"#,
        r#"permit(principal == Agentum::Agent::"test", action, resource);"#,
    ];
    let mut i = 0usize;

    c.bench_function("policy_load", |b| {
        b.iter(|| {
            let _ = engine.load(black_box(policies[i % 2]), EnforcementBundle::default());
            i += 1;
        })
    });
}

/// Cache-miss path with a ~50-rule realistic policy (mix of advice-tagged and
/// capability-gated rules). Each iteration uses a unique resource id so the
/// decision cache never hits. Pair this with `authorize_cache_miss` to see how
/// per-rule evaluation cost scales from 1 rule → ~50 rules.
fn bench_cache_miss_realistic(c: &mut Criterion) {
    let engine = LocalEngine::new();
    engine
        .load(REALISTIC_POLICY, bundle_for_realistic_policy("agent-1"))
        .expect("realistic_policy.cedar must load");
    let mut counter: u64 = 0;

    c.bench_function("authorize_cache_miss_realistic_50_rules", |b| {
        b.iter(|| {
            counter += 1;
            // `http.post` matches one of the permit rules under the populated
            // capability bundle. Resource is unique per-iter to force a miss.
            engine.authorize(
                black_box("agent-1"),
                black_box("http.post"),
                black_box(&format!("resource-{counter}")),
            )
        })
    });
}

/// R23 Verification 5: schema validation adds at most 100 ms to a load of
/// the shipped `sre-agent.cedar`. Two texts alternate (a comment differs) so
/// every iteration is a real load; `off` vs `warn` isolates the validation.
fn bench_policy_load_validation(c: &mut Criterion) {
    const SRE_AGENT: &str =
        include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent.cedar");
    let base = SRE_AGENT.replace("<AGENT_ID>", "96342a40-ed6c-459c-97b8-881cf7ab663b");
    let texts = [format!("{base}\n// a\n"), format!("{base}\n// b\n")];
    let mut group = c.benchmark_group("policy_load_sre_agent");
    group.sample_size(20);
    for mode in ["off", "warn"] {
        let engine = LocalEngine::new();
        let mut i = 0usize;
        group.bench_function(format!("validation_{mode}"), |b| {
            b.iter(|| {
                let bundle = EnforcementBundle {
                    policy_validation: Some(mode.to_string()),
                    ..EnforcementBundle::default()
                };
                let loaded = engine.load(black_box(&texts[i % 2]), bundle);
                i += 1;
                loaded
            })
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_cache_hit,
    bench_cache_miss,
    bench_policy_load,
    bench_cache_miss_realistic,
    bench_policy_load_validation
);
criterion_main!(benches);
