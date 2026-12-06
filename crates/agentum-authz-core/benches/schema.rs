//! R23 Verification 5: validating the shipped `sre-agent.cedar` against the
//! schema (the save path) must take at most 50 ms (`cargo bench -p
//! agentum-authz-core --bench schema`).
use std::hint::black_box;

use agentum_authz_core::schema::{validate_with, SchemaOverlay, ValidateOptions};
use criterion::{criterion_group, criterion_main, Criterion};

const SRE_AGENT: &str = include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent.cedar");

fn bench_schema(c: &mut Criterion) {
    let policy = SRE_AGENT.replace("<AGENT_ID>", "96342a40-ed6c-459c-97b8-881cf7ab663b");
    let overlay = SchemaOverlay::default();
    let options = ValidateOptions::default();
    let diags = validate_with(&policy, &overlay, &options).expect("validator");
    assert!(
        diags.is_empty(),
        "the shipped policy validates clean: {diags:#?}"
    );
    let mut group = c.benchmark_group("schema");
    group.sample_size(20);
    group.bench_function("validate_sre_agent_cedar", |b| {
        b.iter(|| validate_with(black_box(&policy), &overlay, &options))
    });
    // Where the time goes: Cedar's own strict validation of the same set
    // against the checked-in generated schema, and parsing that schema.
    const SCHEMA: &str = include_str!("../../agentum-policy-model/schema/agentum.cedarschema");
    group.bench_function("cedar_schema_parse", |b| {
        b.iter(|| {
            black_box(cedar_policy::Schema::from_cedarschema_str(black_box(
                SCHEMA,
            )))
            .is_ok()
        })
    });
    if let Ok((schema, _)) = cedar_policy::Schema::from_cedarschema_str(SCHEMA) {
        let validator = cedar_policy::Validator::new(schema);
        let set: cedar_policy::PolicySet = policy.parse().expect("parses");
        group.bench_function("cedar_validate_only", |b| {
            b.iter(|| validator.validate(black_box(&set), cedar_policy::ValidationMode::Strict))
        });
    }
    group.finish();
}

criterion_group!(benches, bench_schema);
criterion_main!(benches);
