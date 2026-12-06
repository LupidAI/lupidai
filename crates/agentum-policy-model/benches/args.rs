//! R23 Verification 5: projecting the arguments of a 4 KiB object must take
//! at most 60 µs (`cargo bench -p agentum-policy-model --bench args`).
use std::hint::black_box;

use agentum_policy_model::args::project;
use agentum_policy_model::descriptor::DescriptorSet;
use agentum_policy_model::mask::PrefixSecretDetector;
use criterion::{criterion_group, criterion_main, Criterion};
use serde_json::{json, Map, Value};

/// A 4 KiB argument object of mixed shape: a path, short and long strings,
/// numbers, a flag, an array of strings and a nested record.
fn object_4k() -> Value {
    let mut m = Map::new();
    m.insert(
        "file_path".into(),
        json!("/srv/app/config/production/settings.yaml"),
    );
    m.insert("timeout".into(), json!(120));
    m.insert("dry_run".into(), json!(false));
    m.insert("tags".into(), json!(["ops", "sre", "nightly", "eu-west-1"]));
    m.insert(
        "options".into(),
        json!({ "retries": 3, "mode": "strict", "owner": { "team": "sre", "pager": "on-call" } }),
    );
    let mut i = 0;
    loop {
        let len = serde_json::to_vec(&Value::Object(m.clone())).map_or(0, |b| b.len());
        if len >= 4096 {
            break;
        }
        let pad = (4096 - len).clamp(1, 300);
        m.insert(
            format!("note_{i:02}"),
            json!(
                "lorem ipsum dolor sit amet ".repeat(12)[..pad.saturating_sub(16).max(1)]
                    .to_string()
            ),
        );
        i += 1;
    }
    Value::Object(m)
}

fn bench_args(c: &mut Criterion) {
    let raw = object_4k();
    let bytes = serde_json::to_vec(&raw).map_or(0, |b| b.len());
    assert!(
        (4096..4096 + 400).contains(&bytes),
        "object is {bytes} bytes"
    );
    let write = DescriptorSet::builtin().resolve("Write", None);
    c.bench_function("args_project_4k_untyped", |b| {
        b.iter(|| project(black_box(&raw), None, &PrefixSecretDetector))
    });
    c.bench_function("args_project_4k_write_descriptor", |b| {
        b.iter(|| project(black_box(&raw), write, &PrefixSecretDetector))
    });
}

criterion_group!(benches, bench_args);
criterion_main!(benches);
