//! Operator HMAC header signer (AUTH-A).
//!
//! Single source of truth for the `X-Agentum-Operator` header value, shared by
//! every signer plane (the PDP puller / R22 HITL client, the cloud gateway HITL
//! escalation client) against the one verifier in
//! `agentum_api::middleware::auth::verify_operator_header`.
//!
//! Wire format: `<email>|<role>|<tenant_id>|<window>.<hmac_hex>` where the
//! window rotates every 5 minutes (`unix_timestamp / 300`). The tenant_id is
//! inside the HMAC payload so the signature is cryptographically bound to the
//! tenant scope. **Do not change the wire format here** — the verifier accepts
//! the current window and the previous window (clock-skew tolerance); any format
//! change is a coordinated signer↔verifier change, not a local edit.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Compute the `X-Agentum-Operator` header value.
///
/// Format: `<email>|<role>|<tenant_id>|<window>.<hmac_hex>`
///
/// The window rotates every 5 minutes (`unix_timestamp / 300`), matching the
/// verification window expected by the central API middleware.
#[must_use]
pub fn build_operator_header(
    email: &str,
    role: &str,
    tenant_id: &str,
    secret_bytes: &[u8],
) -> String {
    let window = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;

    let payload = format!("{email}|{role}|{tenant_id}|{window}");

    // HMAC-SHA256 key construction accepts any byte length; the secret is
    // validated to be 32 bytes at startup (config layer). If construction were
    // to fail we return a payload with an empty signature rather than panic —
    // the central verifier rejects it, which is the correct fail-CLOSED
    // behavior. (No `expect()` in non-test code; matches workspace rules.)
    let mut mac = match <HmacSha256 as Mac>::new_from_slice(secret_bytes) {
        Ok(m) => m,
        Err(_) => return format!("{payload}."),
    };
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());

    format!("{payload}.{hmac_hex}")
}

/// VAULT-V5: operator header with a nonce + timestamp BOUND INTO the HMAC
/// payload: `<email>|<role>|<tenant_id>|<window>|<nonce>|<ts_secs>.<hmac_hex>`.
///
/// Because the nonce and timestamp are inside the signed payload, a captured
/// header cannot be reused with an attacker-forged fresh nonce — that is what
/// actually closes the ~10-minute captured-header replay window on plaintext-
/// returning routes (`/vault/resolve`). A separate, *unsigned* nonce header
/// would not: the attacker would simply mint their own. `ts_secs` is unix
/// seconds; `nonce` is a UUID. The verifier
/// (`agentum_api::middleware::auth::verify_operator_header`) accepts BOTH this
/// 6-field form and the legacy 4-field form (HMAC always covers the whole
/// payload, so the change is additive); only routes that opt in require it.
#[must_use]
pub fn build_operator_header_with_freshness(
    email: &str,
    role: &str,
    tenant_id: &str,
    secret_bytes: &[u8],
    nonce: &str,
    ts_secs: i64,
) -> String {
    let window = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;

    let payload = format!("{email}|{role}|{tenant_id}|{window}|{nonce}|{ts_secs}");

    let mut mac = match <HmacSha256 as Mac>::new_from_slice(secret_bytes) {
        Ok(m) => m,
        Err(_) => return format!("{payload}."),
    };
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());

    format!("{payload}.{hmac_hex}")
}

/// Reserved role string for the service-principal credential (PDPC-B2).
///
/// Service pullers (PDP bundle/manifest puller, R22) assert this role; the
/// central verifier (`agentum_api::middleware::auth::verify_service_header`)
/// rejects any other role on the service plane, and rejects this role on the
/// operator plane. The two planes also use cryptographically-distinct secrets
/// (`AGENTUM_SERVICE_SECRET_HEX` vs `AGENTUM_OPERATOR_SECRET_HEX`).
pub const SERVICE_ROLE: &str = "service";

/// Synthetic email/principal stamped into the service header payload. Carries
/// no human identity — the service credential is a machine principal.
pub const SERVICE_PRINCIPAL: &str = "service";

/// Compute the service-principal `X-Agentum-Operator` header value (PDPC-B2).
///
/// Same wire format as [`build_operator_header`]
/// (`<email>|<role>|<tenant_id>|<window>.<hmac_hex>`) but the role is pinned to
/// [`SERVICE_ROLE`] and the HMAC MUST be keyed with the dedicated service
/// secret (`AGENTUM_SERVICE_SECRET_HEX`) — never the operator secret. Keeping
/// the wire format identical lets the verifier share the parse/window logic;
/// the secret + role separation is what prevents a service credential from
/// being replayed as an operator credential (and vice-versa).
#[must_use]
pub fn build_service_header(secret_bytes: &[u8], tenant_id: &str) -> String {
    build_operator_header(SERVICE_PRINCIPAL, SERVICE_ROLE, tenant_id, secret_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_secret() -> Vec<u8> {
        vec![0xABu8; 32]
    }

    /// Inline HMAC-SHA256 verification mirroring the central middleware logic,
    /// used here only to prove the signer's self-consistency. The real
    /// signer↔verifier cross-crate proof lives in `agentum-api` (it imports
    /// this `build_operator_header` and feeds it to the actual
    /// `verify_operator_header`).
    fn verify_header(header: &str, secret: &[u8]) -> bool {
        let dot = match header.rfind('.') {
            Some(d) => d,
            None => return false,
        };
        let payload = &header[..dot];
        let provided = &header[dot + 1..];
        let mut mac = match <HmacSha256 as Mac>::new_from_slice(secret) {
            Ok(m) => m,
            Err(_) => return false,
        };
        mac.update(payload.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        expected == provided
    }

    #[test]
    fn header_shape_is_payload_dot_hmac() {
        let header =
            build_operator_header("user@example.com", "admin", "tenant-uuid", &test_secret());
        // payload has 3 pipes (email|role|tenant|window) then a `.` + 64 hex.
        let (payload, hmac) = header.rsplit_once('.').expect("header has a dot");
        assert_eq!(payload.matches('|').count(), 3);
        assert_eq!(hmac.len(), 64, "hmac-sha256 hex is 64 chars");
        assert!(hmac.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn signer_self_verifies() {
        let secret = test_secret();
        let header = build_operator_header("user@example.com", "admin", "tenant-uuid", &secret);
        assert!(verify_header(&header, &secret));
    }

    #[test]
    fn wrong_secret_fails() {
        let header = build_operator_header("a@b.com", "viewer", "t1", &test_secret());
        assert!(!verify_header(&header, &[0x01u8; 32]));
    }

    #[test]
    fn service_header_pins_service_role() {
        // PDPC-B2: the service header always carries the reserved role.
        let header = build_service_header(&test_secret(), "tenant-uuid");
        assert!(
            header.starts_with("service|service|tenant-uuid|"),
            "service header prefix drifted: {header}"
        );
        // Self-verifies under the same secret.
        assert!(verify_header(&header, &test_secret()));
    }

    #[test]
    fn service_header_distinct_from_operator_under_same_secret() {
        // Same secret, same tenant — but the role differs, so the HMAC payloads
        // (and therefore signatures) differ. This is what makes a service
        // credential non-replayable as an operator credential.
        let secret = test_secret();
        let svc = build_service_header(&secret, "t1");
        let op = build_operator_header("service", "admin", "t1", &secret);
        assert_ne!(svc, op);
    }

    #[test]
    fn freshness_header_is_six_fields_and_self_verifies() {
        // VAULT-V5: payload is email|role|tenant|window|nonce|ts (5 pipes),
        // the nonce+ts are inside the signed payload, and it self-verifies.
        let secret = test_secret();
        let header = build_operator_header_with_freshness(
            "r22@svc",
            "operator",
            "tenant-uuid",
            &secret,
            "11111111-1111-1111-1111-111111111111",
            1_700_000_000,
        );
        let (payload, hmac) = header.rsplit_once('.').expect("header has a dot");
        assert_eq!(payload.matches('|').count(), 5, "6-field freshness payload");
        assert!(payload.ends_with("|11111111-1111-1111-1111-111111111111|1700000000"));
        assert_eq!(hmac.len(), 64);
        assert!(
            verify_header(&header, &secret),
            "freshness header self-verifies"
        );
    }

    #[test]
    fn known_vector_payload_prefix() {
        // Lock the payload portion (everything before the `.`) against the
        // documented wire format so a future edit that drifts the layout is
        // caught. The window component varies with wall-clock, so we assert the
        // stable prefix only.
        let header = build_operator_header("a@b.com", "operator", "t-1", &test_secret());
        assert!(
            header.starts_with("a@b.com|operator|t-1|"),
            "payload prefix drifted: {header}"
        );
    }
}
