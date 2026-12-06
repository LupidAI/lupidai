//! Integration tests for provider host recognition.
//!
//! Covers patterns that depend on the public API of the crate
//! (`is_llm_domain`, `generate_pac`). Inline unit tests in `src/lib.rs`
//! exercise the matcher's branches in detail; these tests assert the
//! *recognition* contract — given a real-world provider URL, the crate
//! classifies the host as LLM traffic.
//!
//! Added in PRE-S2-12 (AWS Bedrock) so the endpoint plane and the
//! MITM body filter both recognise Bedrock runtime traffic. The crate
//! does not return a typed `Provider` enum — recognition is a single
//! `bool`, and provider classification happens downstream in
//! `agentum_llm_filter::provider` (path-based) or
//! `tool_filter::detect_provider` (host-based). These tests therefore
//! assert the `bool` that the rest of the pipeline keys off of.

use agentum_llm_domains::{generate_pac, is_llm_domain};

// ── AWS Bedrock ─────────────────────────────────────────────────────

#[test]
fn bedrock_us_east_1_is_llm() {
    // InvokeModel target host
    assert!(is_llm_domain("bedrock-runtime.us-east-1.amazonaws.com"));
}

#[test]
fn bedrock_eu_west_1_is_llm() {
    // Converse target host (regional)
    assert!(is_llm_domain("bedrock-runtime.eu-west-1.amazonaws.com"));
}

#[test]
fn bedrock_us_west_2_is_llm() {
    // ConverseStream target host
    assert!(is_llm_domain("bedrock-runtime.us-west-2.amazonaws.com"));
}

#[test]
fn bedrock_ap_northeast_1_is_llm() {
    // Cross-region inference target
    assert!(is_llm_domain(
        "bedrock-runtime.ap-northeast-1.amazonaws.com"
    ));
}

#[test]
fn bedrock_is_case_insensitive() {
    assert!(is_llm_domain("BEDROCK-RUNTIME.US-EAST-1.AMAZONAWS.COM"));
    assert!(is_llm_domain("Bedrock-Runtime.Us-East-1.Amazonaws.Com"));
}

#[test]
fn bedrock_without_region_is_not_llm() {
    // The pattern requires a non-empty middle segment (the region).
    // A bare `bedrock-runtime.amazonaws.com` is not a real AWS host
    // and must not match the region-pinned pattern.
    assert!(!is_llm_domain("bedrock-runtime.amazonaws.com"));
}

#[test]
fn bedrock_lookalike_is_not_llm() {
    // Hosts that merely mention "bedrock-runtime" elsewhere must not match.
    assert!(!is_llm_domain(
        "bedrock-runtime.us-east-1.amazonaws.com.evil.com"
    ));
    assert!(!is_llm_domain(
        "evil.bedrock-runtime.us-east-1.amazonaws.com"
    ));
    assert!(!is_llm_domain(
        "not-bedrock-runtime.us-east-1.amazonaws.com"
    ));
}

#[test]
fn other_amazonaws_services_are_not_llm() {
    // The pattern must NOT degrade into a bare `.amazonaws.com` match.
    assert!(!is_llm_domain("s3.amazonaws.com"));
    assert!(!is_llm_domain("ec2.us-east-1.amazonaws.com"));
    assert!(!is_llm_domain("dynamodb.us-east-1.amazonaws.com"));
    assert!(!is_llm_domain("lambda.us-east-1.amazonaws.com"));
}

// ── OpenAI-compatible + aggregator providers (OPEN-26) ──────────────

#[test]
fn groq_is_llm() {
    assert!(is_llm_domain("api.groq.com"));
}

#[test]
fn mistral_is_llm() {
    assert!(is_llm_domain("api.mistral.ai"));
}

#[test]
fn together_is_llm() {
    assert!(is_llm_domain("api.together.xyz"));
}

#[test]
fn fireworks_is_llm() {
    assert!(is_llm_domain("api.fireworks.ai"));
}

#[test]
fn openrouter_is_llm() {
    assert!(is_llm_domain("openrouter.ai"));
}

#[test]
fn cohere_is_llm() {
    assert!(is_llm_domain("api.cohere.com"));
}

#[test]
fn cohere_subdomain_suffix_match() {
    // Future Cohere API subdomains should also match via the `.cohere.com` suffix.
    assert!(is_llm_domain("inference.cohere.com"));
}

// ── PAC generation covers Bedrock ──────────────────────────────────

#[test]
fn pac_contains_bedrock_region_pattern() {
    let pac = generate_pac(7070);
    // PAC uses `shExpMatch` with `*` in the middle of the FQDN.
    assert!(
        pac.contains("bedrock-runtime.*.amazonaws.com"),
        "PAC missing Bedrock region-wildcard pattern; got:\n{pac}"
    );
}
