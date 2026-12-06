//! Integration test — load the canonical 5-dimension example manifest and
//! prove the full pipeline (field-name aliases, validator, derived-template
//! parser) works end-to-end on the arch-spec example.

use agentum_identity_schema::{AgentSchema, DerivedOp, Segment, Source};

const ACME_V3: &str = include_str!("fixtures/acme_v3.yaml");

#[test]
fn acme_v3_manifest_parses_and_validates() {
    let schema = AgentSchema::parse(ACME_V3).expect("acme_v3 must parse and validate");

    // Structural facts.
    assert_eq!(schema.version, 3);
    assert_eq!(schema.dimensions.len(), 5);
    assert_eq!(schema.scoping_dimension.as_deref(), Some("account_id"));

    // `account_id` is the scoping dimension.
    let account = schema
        .dimensions
        .iter()
        .find(|d| d.name == "account_id")
        .expect("account_id dim exists");
    assert!(account.scoping, "account_id must be flagged scoping");

    // `user_class` is sourced from the `classify_user` enrichment.
    let user_class = schema
        .dimensions
        .iter()
        .find(|d| d.name == "user_class")
        .expect("user_class dim exists");
    match &user_class.source {
        Source::Enrichment { enrichment_ref } => {
            assert_eq!(enrichment_ref, "classify_user");
        }
        other => panic!("user_class must be enrichment-sourced, got {other:?}"),
    }
    assert!(schema.enrichments.contains_key("classify_user"));

    // `environment` is derived with a 2-op pipeline: regex_extract then default.
    let environment = schema
        .dimensions
        .iter()
        .find(|d| d.name == "environment")
        .expect("environment dim exists");
    let template = match &environment.source {
        Source::Derived { template, .. } => template.clone(),
        other => panic!("environment must be derived, got {other:?}"),
    };
    let parsed = agentum_identity_schema::DerivedTemplate::parse(&template)
        .expect("derived template must parse");
    assert_eq!(parsed.segments.len(), 1);
    let Segment::Placeholder(ph) = &parsed.segments[0] else {
        panic!("expected a single placeholder");
    };
    assert_eq!(ph.name, "bot_id");
    assert_eq!(ph.ops.len(), 2);
    assert!(matches!(ph.ops[0], DerivedOp::RegexExtract(_)));
    assert!(matches!(ph.ops[1], DerivedOp::Default(ref s) if s == "prod"));
}
