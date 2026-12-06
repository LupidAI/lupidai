//! Pure helpers for the `actor:p_<uuid>` pseudonym ID format.
//!
//! S2-A03 introduces a stable, opaque way to reference a human (or
//! service account) without embedding their PII in the
//! `revision_events` hash chain. The pseudonym ID is the only thing
//! that lives in chained rows; the mapping to actual PII (OIDC
//! subject, email, display name) lives in the `actor_pseudonyms`
//! table, encrypted under the KMS root key.
//!
//! This module is intentionally PII-free: all helpers here operate on
//! [`Uuid`] only. The DAO (`dao::actor_pseudonyms`) owns the
//! encryption boundary.
//!
//! See `.claude/plan/issues/S2-A03-actor-pseudonyms.md`.

use uuid::Uuid;

/// String prefix marking an opaque actor pseudonym. The full ID is
/// `actor:p_<uuid-simple-hex>`.
pub const PSEUDONYM_PREFIX: &str = "actor:p_";

/// Decrypted snapshot of one row in `actor_pseudonyms`.
///
/// Fields are `Option` so that a tombstoned row (Article 17 erased)
/// can still be returned in shape — `erased == true` with all PII
/// fields `None`. Callers display "[erased actor:p_<id>]" in that
/// case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedActor {
    pub pseudonym_id: Uuid,
    /// OIDC subject (e.g. `auth0|abc123`). `None` only when the row is
    /// tombstoned.
    pub oidc_subject: Option<String>,
    /// Optional at insert time (CI service accounts have no email).
    /// `None` after erasure, or when never populated.
    pub email: Option<String>,
    /// Optional at insert time. `None` after erasure or when never
    /// populated.
    pub display_name: Option<String>,
    /// True when the row has been erased per GDPR Article 17. The row
    /// itself still exists so that historical chain rows still resolve
    /// to a shape; only the PII columns have been NULLed out.
    pub erased: bool,
}

/// Format a UUID as the canonical pseudonym ID string.
///
/// Uses [`Uuid::simple`] (hex with no hyphens) so the resulting form is
/// `actor:p_<32-hex-chars>`. The simple form is stable across all
/// `uuid` crate versions.
pub fn format_pseudonym_id(uuid: Uuid) -> String {
    format!("{}{}", PSEUDONYM_PREFIX, uuid.simple())
}

/// Parse a pseudonym ID back into its UUID, or `None` if the input
/// doesn't match the expected shape (`actor:p_<valid-uuid>`).
///
/// Accepts both the canonical simple form emitted by
/// [`format_pseudonym_id`] and any hyphenated form parseable by
/// [`Uuid::parse_str`] — the parse step doesn't enforce a specific
/// rendering, only that the remaining substring is a valid UUID.
pub fn parse_pseudonym_id(s: &str) -> Option<Uuid> {
    s.strip_prefix(PSEUDONYM_PREFIX)
        .and_then(|h| Uuid::parse_str(h).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_parse_roundtrip() {
        let u = Uuid::new_v4();
        let s = format_pseudonym_id(u);
        assert!(s.starts_with(PSEUDONYM_PREFIX));
        assert_eq!(parse_pseudonym_id(&s), Some(u));
    }

    #[test]
    fn format_uses_simple_hex_no_hyphens() {
        let u = Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(
            format_pseudonym_id(u),
            "actor:p_00112233445566778899aabbccddeeff"
        );
    }

    #[test]
    fn parse_accepts_hyphenated_form() {
        // The parser delegates to Uuid::parse_str which accepts both
        // hyphenated and simple forms. Belt + braces test.
        let u = Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(
            parse_pseudonym_id("actor:p_00112233-4455-6677-8899-aabbccddeeff"),
            Some(u)
        );
    }

    #[test]
    fn parse_rejects_malformed() {
        assert_eq!(parse_pseudonym_id("actor:p_NOT_A_UUID"), None);
        assert_eq!(parse_pseudonym_id("actor:NOT_A_UUID"), None);
        assert_eq!(parse_pseudonym_id(""), None);
        assert_eq!(parse_pseudonym_id("actor:p_"), None);
    }

    #[test]
    fn parse_rejects_missing_prefix() {
        let u = Uuid::new_v4();
        // Bare UUID without the `actor:p_` prefix → None.
        assert_eq!(parse_pseudonym_id(&u.simple().to_string()), None);
    }

    #[test]
    fn parse_rejects_wrong_prefix() {
        let u = Uuid::new_v4();
        let mangled = format!("agent:p_{}", u.simple());
        assert_eq!(parse_pseudonym_id(&mangled), None);
    }
}
