//! Per-tenant tamper-evident hash chain helpers for `revision_events`.
//!
//! Two primitives:
//!   * [`canonicalize`] — deterministic byte serialisation of an event
//!     tuple `(event_type, revision_id, seq, occurred_at, actor, detail)`
//!     into UTF-8 sorted-keys JSON (no insignificant whitespace).
//!   * [`compute_row_hash`] — `SHA-256(prev_hash || canonical_event_bytes)`.
//!
//! Both functions are pure; they live outside the DAO so they can be
//! exercised in unit tests without a database, and so external chain
//! verifiers (`lupid revision verify`) can re-derive the row hash from
//! the stored fields.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Genesis `prev_hash` — 32 zero bytes. Used as the prior-hash input
/// for the first event in a tenant's chain.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Compute `row_hash = SHA-256(prev_hash || canonical_event_bytes)`.
///
/// The output is exactly 32 bytes, matching the DB-layer
/// `CHECK (octet_length(row_hash) = 32)` constraint in migration 138.
pub fn compute_row_hash(prev_hash: &[u8; 32], canonical: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev_hash);
    h.update(canonical);
    h.finalize().into()
}

/// Deterministic event canonicalisation: sorted-keys JSON, no insignificant whitespace.
///
/// Implementation note: we build the envelope as a `BTreeMap<&'static str, Value>` and serialise via `serde_json::to_vec(&map)`, NOT via `serde_json::Map<String, Value>` + `Value::Object`. `cedar-policy-core` (transitive workspace dep) enables `serde_json/preserve_order`, which flips `serde_json::Map` from BTreeMap-backed to insertion-ordered. A `BTreeMap` is unconditionally alphabetic.
///
/// Nested objects inside `detail` arrive as `serde_json::Value::Object` and ARE affected by `preserve_order`. Callers that hash-anchor on nested details must sort their own keys before passing the `Value` in.
///
/// Timestamps render via [`SecondsFormat::Nanos`] with a trailing `Z`, not `chrono`'s default `to_rfc3339()` (which preserves the source offset and can serialise the same instant to different bytes). The chain MUST be UTC-anchored to stay byte-deterministic across operator clocks; callers pass UTC `DateTime<Utc>` values directly (per the column type).
pub fn canonicalize(
    event_type: &str,
    revision_id: Uuid,
    seq: i64,
    occurred_at: DateTime<Utc>,
    actor: Option<Uuid>,
    detail: &Value,
) -> Vec<u8> {
    let mut map: std::collections::BTreeMap<&'static str, Value> =
        std::collections::BTreeMap::new();
    map.insert("event_type", Value::String(event_type.into()));
    map.insert("revision_id", Value::String(revision_id.to_string()));
    map.insert("seq", Value::Number(seq.into()));
    map.insert(
        "occurred_at",
        Value::String(occurred_at.to_rfc3339_opts(SecondsFormat::Nanos, true)),
    );
    map.insert(
        "actor",
        match actor {
            Some(a) => Value::String(a.to_string()),
            None => Value::Null,
        },
    );
    map.insert("detail", detail.clone());

    // Documented exception per `.claude/rules/rust.md` §1:
    // `serde_json::to_vec` over an in-memory `BTreeMap` is infallible —
    // only the writer's IO can fail, and `Vec<u8>` doesn't do IO.
    // Mirrors the precedent at `crates/agentum-authz/src/policy.rs:28`
    // for compile-time-valid statics.
    serde_json::to_vec(&map).expect("canonical JSON serialise: in-memory BTreeMap is infallible")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Stable test inputs reused across cases so determinism failures
    /// surface as ordering / formatting bugs rather than fixture drift.
    fn fixture_inputs() -> (Uuid, DateTime<Utc>, Uuid) {
        let revision_id =
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").expect("static UUID parses");
        let occurred_at = DateTime::parse_from_rfc3339("2026-05-30T12:34:56.789012345Z")
            .expect("static RFC3339 parses")
            .with_timezone(&Utc);
        let actor =
            Uuid::parse_str("22222222-2222-2222-2222-222222222222").expect("static UUID parses");
        (revision_id, occurred_at, actor)
    }

    #[test]
    fn canonical_bytes_are_deterministic() {
        // 1000 iterations with the same inputs must yield byte-identical
        // output. Catches any accidental nondeterminism (HashMap
        // iteration order, non-UTC timestamp drift, etc.) that would
        // poison the chain.
        let (revision_id, occurred_at, actor) = fixture_inputs();
        let detail = json!({
            "z_last": "z",
            "a_first": 1,
            "nested": {"b": 2, "a": 1},
            "list": [3, 2, 1],
        });

        let baseline = canonicalize(
            "RevisionApplied",
            revision_id,
            42,
            occurred_at,
            Some(actor),
            &detail,
        );

        for i in 0..1000 {
            let again = canonicalize(
                "RevisionApplied",
                revision_id,
                42,
                occurred_at,
                Some(actor),
                &detail,
            );
            assert_eq!(again, baseline, "iteration {i} drifted from baseline");
        }
    }

    #[test]
    fn canonical_keys_are_sorted() {
        // serde_json::Map is BTreeMap-backed (no preserve_order). The
        // top-level keys MUST come out alphabetically so an external
        // verifier in a different language can reproduce the bytes.
        let (revision_id, occurred_at, actor) = fixture_inputs();
        let bytes = canonicalize("X", revision_id, 1, occurred_at, Some(actor), &json!({}));
        let text = std::str::from_utf8(&bytes).expect("utf-8");
        // Expected order: actor, detail, event_type, occurred_at, revision_id, seq.
        let actor_pos = text.find("\"actor\"").expect("actor present");
        let detail_pos = text.find("\"detail\"").expect("detail present");
        let event_type_pos = text.find("\"event_type\"").expect("event_type present");
        let occurred_at_pos = text.find("\"occurred_at\"").expect("occurred_at present");
        let revision_id_pos = text.find("\"revision_id\"").expect("revision_id present");
        let seq_pos = text.find("\"seq\"").expect("seq present");
        assert!(actor_pos < detail_pos);
        assert!(detail_pos < event_type_pos);
        assert!(event_type_pos < occurred_at_pos);
        assert!(occurred_at_pos < revision_id_pos);
        assert!(revision_id_pos < seq_pos);
    }

    #[test]
    fn canonical_null_actor_is_explicit() {
        // Missing actor must serialise as JSON `null`, not absent — the
        // chain semantics include "actor was not recorded" as a
        // first-class fact.
        let (revision_id, occurred_at, _actor) = fixture_inputs();
        let bytes = canonicalize(
            "SystemTransition",
            revision_id,
            7,
            occurred_at,
            None,
            &json!({}),
        );
        let text = std::str::from_utf8(&bytes).expect("utf-8");
        assert!(text.contains("\"actor\":null"));
    }

    #[test]
    fn compute_row_hash_links_prev() {
        // Two distinct prev_hash values over the same canonical bytes
        // must produce two distinct row hashes (otherwise the chain is
        // forgeable).
        let canonical = b"{\"event_type\":\"x\"}";
        let h1 = compute_row_hash(&GENESIS_HASH, canonical);
        let mut other_prev = [0u8; 32];
        other_prev[0] = 1;
        let h2 = compute_row_hash(&other_prev, canonical);
        assert_ne!(h1, h2);
        assert_eq!(h1.len(), 32);
        assert_eq!(h2.len(), 32);
    }

    #[test]
    fn compute_row_hash_known_vector() {
        // SHA-256 of (32 zero bytes || b"") is the well-known empty-
        // suffix hash of the 32-byte zero vector. Pinning a known
        // vector means a future refactor to the underlying hash crate
        // (or a wrong-length prev_hash bug) is caught immediately.
        let h = compute_row_hash(&GENESIS_HASH, b"");
        // SHA-256(32 zero bytes) = 66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
        let expected = [
            0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f,
            0x8e, 0x20, 0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d,
            0x0d, 0x5f, 0x29, 0x25,
        ];
        assert_eq!(h, expected);
    }
}
