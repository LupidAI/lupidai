//! CAPSTONE-WEBAUTHN — pure WebAuthn ceremony engine for client-attested
//! revision approval.
//!
//! This module owns the cryptographic ceremony surface and is **stateless
//! and pool-free** — it never touches Postgres. It wraps the maintained
//! [`webauthn_rs`] library:
//!
//!   * Registration ([`WebauthnEngine::start_registration`] /
//!     [`WebauthnEngine::finish_registration`]) enrolls an authenticator.
//!   * Authentication ([`WebauthnEngine::start_authentication`] /
//!     [`WebauthnEngine::finish_authentication`]) proves possession of an
//!     enrolled authenticator at approve time.
//!
//! The DAO ([`crate::dao::webauthn_credentials`]) persists the enrolled
//! credentials + the short-lived ceremony state; the API handler
//! (`agentum-api::routes::webauthn`) wires HTTP + the approve gate. This
//! split keeps the verification math in one auditable place and lets the
//! library do the heavy lifting (challenge / origin / rpId pinning, COSE
//! parsing, UP/UV flag checks, signature verification, sign-count surfacing)
//! rather than hand-rolling it.
//!
//! ## Challenge binding to the revision
//!
//! `webauthn-rs` generates its own random challenge per authentication
//! ceremony (we cannot override it). Revision binding is therefore enforced
//! at the storage layer: the begin handler stores the ceremony row keyed by
//! `(ceremony_id, revision_id)`, and the approve handler consumes that exact
//! row (single-use `DELETE ... RETURNING`) and asserts it was minted for the
//! revision being approved. The library's own stored-challenge replay check
//! (it verifies the asserted `clientDataJSON.challenge` equals the challenge
//! it minted) plus the single-use ceremony row together guarantee an
//! assertion for revision A can never approve revision B. The auditable
//! `detail.webauthn.asserted_challenge_b64` records
//! `base64url(SHA-256(canonical_bytes))` so the binding is independently
//! inspectable.

use base64::Engine as _;
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn,
    WebauthnBuilder,
};

use crate::error::RevisionError;

/// Process-wide RP configuration for the WebAuthn relying party.
///
/// The RP id is the *effective domain* of the console origin (e.g.
/// `localhost`, `console.example.com`); the origin is the full browser
/// origin (scheme + host + optional port). These are deployment config,
/// not per-request — see the env vars documented on the API `AppState`.
#[derive(Debug, Clone)]
pub struct WebauthnRpConfig {
    pub rp_id: String,
    pub rp_origin: String,
    pub rp_name: String,
}

impl WebauthnRpConfig {
    /// Dev defaults: the console runs on `http://localhost:3000`, so the
    /// effective domain is `localhost`. Production MUST override these via
    /// env (`AGENTUM_WEBAUTHN_RP_ID` / `_RP_ORIGIN` / `_RP_NAME`) to match
    /// the real console origin behind the BFF.
    pub fn dev_default() -> Self {
        Self {
            rp_id: "localhost".to_string(),
            rp_origin: "http://localhost:3000".to_string(),
            rp_name: "Lupid".to_string(),
        }
    }
}

/// Stateless ceremony engine. Cheap to clone (the inner [`Webauthn`] is
/// `Arc`-friendly; callers typically wrap a single instance in an `Arc` on
/// `AppState`).
pub struct WebauthnEngine {
    inner: Webauthn,
    rp_id: String,
    rp_origin: String,
}

impl WebauthnEngine {
    /// Build the engine from RP config. Fails (typed) when the RP id is not
    /// a registrable suffix of the origin, or the origin is not a valid URL
    /// — both are operator misconfigurations that must surface loudly rather
    /// than silently degrade `client_attested` into a server-signed path.
    pub fn new(cfg: &WebauthnRpConfig) -> Result<Self, RevisionError> {
        let origin = Url::parse(&cfg.rp_origin).map_err(|e| {
            RevisionError::Webauthn(format!(
                "AGENTUM_WEBAUTHN_RP_ORIGIN ({:?}) is not a valid URL: {e}",
                cfg.rp_origin
            ))
        })?;
        let builder = WebauthnBuilder::new(&cfg.rp_id, &origin)
            .map_err(|e| {
                RevisionError::Webauthn(format!(
                    "WebAuthn RP misconfigured (rp_id {:?} vs origin {:?}): {e}",
                    cfg.rp_id, cfg.rp_origin
                ))
            })?
            .rp_name(&cfg.rp_name);
        let inner = builder.build().map_err(|e| {
            RevisionError::Webauthn(format!("WebAuthn relying party build failed: {e}"))
        })?;
        Ok(Self {
            inner,
            rp_id: cfg.rp_id.clone(),
            rp_origin: cfg.rp_origin.clone(),
        })
    }

    /// Effective RP id (for the auditable `detail`).
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Configured RP origin (for the auditable `detail`).
    pub fn rp_origin(&self) -> &str {
        &self.rp_origin
    }

    /// Begin a registration ceremony. `user_unique_id` is a stable per-
    /// operator UUID (we derive it deterministically from
    /// `(tenant_id, operator_subject)` so re-enrollment lands on the same
    /// user handle). `exclude_credentials` is the operator's already-enrolled
    /// credential ids so the authenticator refuses a duplicate.
    ///
    /// Returns the creation options to hand the browser plus the in-progress
    /// state the caller MUST persist and replay into
    /// [`Self::finish_registration`].
    pub fn start_registration(
        &self,
        user_unique_id: Uuid,
        user_name: &str,
        user_display_name: &str,
        exclude_credentials: Option<Vec<webauthn_rs::prelude::CredentialID>>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), RevisionError> {
        self.inner
            .start_passkey_registration(
                user_unique_id,
                user_name,
                user_display_name,
                exclude_credentials,
            )
            .map_err(|e| RevisionError::Webauthn(format!("start_passkey_registration: {e}")))
    }

    /// Finish a registration ceremony: verify the attestation response
    /// against the persisted state and return the durable [`Passkey`].
    pub fn finish_registration(
        &self,
        reg: &RegisterPublicKeyCredential,
        state: &PasskeyRegistration,
    ) -> Result<Passkey, RevisionError> {
        self.inner
            .finish_passkey_registration(reg, state)
            .map_err(|e| RevisionError::Webauthn(format!("finish_passkey_registration: {e}")))
    }

    /// Begin an authentication (assertion) ceremony over the operator's
    /// enrolled passkeys. Returns the request options for the browser plus
    /// the in-progress state the caller MUST persist and replay into
    /// [`Self::finish_authentication`].
    pub fn start_authentication(
        &self,
        creds: &[Passkey],
    ) -> Result<(RequestChallengeResponse, PasskeyAuthentication), RevisionError> {
        self.inner
            .start_passkey_authentication(creds)
            .map_err(|e| RevisionError::Webauthn(format!("start_passkey_authentication: {e}")))
    }

    /// Finish an authentication ceremony. The library verifies the asserted
    /// `clientDataJSON.type`/challenge/origin, the `authenticatorData`
    /// rpIdHash + UP/UV flags, and the signature against the stored COSE key.
    /// Returns the authentication result (carries the asserted counter, the
    /// matched credential id, and the user-verification flag).
    pub fn finish_authentication(
        &self,
        cred: &PublicKeyCredential,
        state: &PasskeyAuthentication,
    ) -> Result<webauthn_rs::prelude::AuthenticationResult, RevisionError> {
        self.inner
            .finish_passkey_authentication(cred, state)
            .map_err(|e| RevisionError::Webauthn(format!("finish_passkey_authentication: {e}")))
    }
}

/// Columns broken out of a freshly-registered [`Passkey`] for the
/// `webauthn_credentials` row.
///
/// `credential_json` is the library's round-trip source of truth; the rest
/// are derived projections kept for indexing / human inspection.
pub struct EnrolledCredentialColumns {
    /// Raw authenticator-issued credential id bytes.
    pub credential_id: Vec<u8>,
    /// Serialised COSE public key bytes.
    pub cose_public_key: Vec<u8>,
    /// Full serialised `Passkey` (JSON) — the round-trip source of truth.
    pub credential_json: serde_json::Value,
}

/// Project the broken-out columns + the canonical `credential_json` from a
/// freshly-registered [`Passkey`]. Pure (no I/O).
pub fn enrolled_columns(passkey: &Passkey) -> Result<EnrolledCredentialColumns, RevisionError> {
    let credential_id = passkey.cred_id().as_ref().to_vec();
    let cose_public_key = serde_json::to_vec(passkey.get_public_key()).map_err(|e| {
        RevisionError::Webauthn(format!("serialising registered COSE public key: {e}"))
    })?;
    let credential_json = serde_json::to_value(passkey)
        .map_err(|e| RevisionError::Webauthn(format!("serialising registered Passkey: {e}")))?;
    Ok(EnrolledCredentialColumns {
        credential_id,
        cose_public_key,
        credential_json,
    })
}

/// Deserialize a stored `credential_json` value back into a [`Passkey`].
pub fn passkey_from_json(value: &serde_json::Value) -> Result<Passkey, RevisionError> {
    serde_json::from_value(value.clone()).map_err(|e| {
        RevisionError::Webauthn(format!("stored credential_json is not a Passkey: {e}"))
    })
}

/// Derive a stable per-operator WebAuthn user-handle UUID from
/// `(tenant_id, operator_subject)` so re-enrollment reuses the same handle.
/// UUIDv5 over the tenant namespace keeps it deterministic without storing
/// the mapping.
pub fn operator_user_handle(tenant_id: Uuid, operator_subject: &str) -> Uuid {
    Uuid::new_v5(&tenant_id, operator_subject.as_bytes())
}

/// `base64url`-encode (no padding) the SHA-256 of the canonical bytes. This
/// is the value the auditable `detail.webauthn.asserted_challenge_b64`
/// records — the binding between the assertion and the exact revision.
pub fn canonical_bytes_challenge_b64(canonical_bytes: &[u8]) -> String {
    let digest = Sha256::digest(canonical_bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_builds_with_dev_defaults() {
        let cfg = WebauthnRpConfig::dev_default();
        let engine = WebauthnEngine::new(&cfg).expect("dev-default RP config must build");
        assert_eq!(engine.rp_id(), "localhost");
        assert_eq!(engine.rp_origin(), "http://localhost:3000");
    }

    #[test]
    fn engine_rejects_rp_id_not_suffix_of_origin() {
        // rp_id `evil.com` is not a registrable suffix of `localhost:3000`.
        let cfg = WebauthnRpConfig {
            rp_id: "evil.com".to_string(),
            rp_origin: "http://localhost:3000".to_string(),
            rp_name: "Lupid".to_string(),
        };
        assert!(matches!(
            WebauthnEngine::new(&cfg),
            Err(RevisionError::Webauthn(_))
        ));
    }

    #[test]
    fn engine_rejects_malformed_origin() {
        let cfg = WebauthnRpConfig {
            rp_id: "localhost".to_string(),
            rp_origin: "not a url".to_string(),
            rp_name: "Lupid".to_string(),
        };
        assert!(matches!(
            WebauthnEngine::new(&cfg),
            Err(RevisionError::Webauthn(_))
        ));
    }

    #[test]
    fn user_handle_is_stable_and_scoped() {
        let t1 = Uuid::new_v4();
        let t2 = Uuid::new_v4();
        let a = operator_user_handle(t1, "alice@example.com");
        let b = operator_user_handle(t1, "alice@example.com");
        let c = operator_user_handle(t1, "bob@example.com");
        let d = operator_user_handle(t2, "alice@example.com");
        assert_eq!(a, b, "same (tenant, subject) → same handle");
        assert_ne!(a, c, "different subject → different handle");
        assert_ne!(a, d, "different tenant → different handle");
    }

    #[test]
    fn challenge_b64_is_sha256_url_safe_no_pad() {
        // SHA-256("") = e3b0c442...; url-safe-no-pad of those 32 bytes.
        let got = canonical_bytes_challenge_b64(b"");
        // 32-byte digest → 43 base64url chars (no padding).
        assert_eq!(got.len(), 43);
        assert!(!got.contains('='));
        // Deterministic.
        assert_eq!(got, canonical_bytes_challenge_b64(b""));
        assert_ne!(got, canonical_bytes_challenge_b64(b"x"));
    }
}
