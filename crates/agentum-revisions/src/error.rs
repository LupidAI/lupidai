//! Crate-level error type.
//!
//! Per the workspace error convention: one `thiserror::Error` enum per
//! crate, wrapped at the API boundary by
//! `agentum_core::error::AgentumError` (not done here — the wrapper edge
//! lives in whichever caller — gateway / API — eventually consumes this
//! crate).

use agentum_core::AgentumError;
use uuid::Uuid;

/// Errors raised by the `agent_revisions` DAO.
#[derive(Debug, thiserror::Error)]
pub enum RevisionError {
    /// A `sqlx` error bubbled up from the pool. Used for transport, encode,
    /// decode, and unique-violation paths — callers that need to disambiguate
    /// (e.g. the `is_live` partial-unique-index collision) should match on
    /// `.as_database_error().and_then(|e| e.code())` against `"23505"`.
    #[error("sqlx: {0}")]
    Sqlx(#[from] sqlx::Error),

    /// PII encrypt/decrypt failure surfaced by the `encryption` module
    /// (AES-256-GCM tag mismatch, wrong key, truncated ciphertext,
    /// or non-UTF-8 plaintext after decrypt).
    #[error("encryption: {0}")]
    Encryption(String),

    /// CAS state transition lost the race. `UPDATE … WHERE state = $from`
    /// affected zero rows: either the revision doesn't exist or it has
    /// already moved on. Callers surface this as a 409 Conflict.
    #[error("state transition conflict: revision {revision_id} not in state '{from}' (cannot move to '{to}')")]
    StateTransitionConflict {
        revision_id: Uuid,
        from: String,
        to: String,
    },

    /// Tried to flip a second row to `is_live = TRUE` for the same
    /// `(tenant_id, agent_id)`. Surfaced separately from the generic Sqlx
    /// variant so the apply step can map it to its own typed failure mode.
    #[error("mid-air collision: another live revision already exists for tenant {tenant_id} / agent {agent_id}")]
    LiveCollision { tenant_id: Uuid, agent_id: Uuid },

    /// Tried to `create()` a second active approval key for the same
    /// tenant. The partial unique index `approval_keys_active_idx`
    /// surfaces this as a `23505` unique-violation; the DAO classifies
    /// it into this typed variant so the API boundary can map it
    /// directly to HTTP 409 / `AgentumError::Conflict`.
    #[error("tenant {tenant_id} already has an active approval key — use rotate() to swap")]
    TenantAlreadyHasActiveApprovalKey { tenant_id: Uuid },

    /// Catch-all for orchestrator-level failures (project lookup
    /// miss, malformed threshold-role value, apply-step propagation).
    /// API boundary maps to HTTP 500 / `AgentumError::Internal`.
    #[error("internal: {0}")]
    Internal(String),

    /// CAPSTONE-WEBAUTHN — a WebAuthn ceremony (registration or assertion)
    /// failed verification: bad attestation, challenge / origin / rpId
    /// mismatch, user-verification not satisfied, malformed credential JSON,
    /// or a missing enrolled credential. The library surfaces the precise
    /// reason in the message. The API boundary maps this to HTTP 401 / 422
    /// (never a server-signed fallback). Carries no key material.
    #[error("webauthn ceremony failed: {0}")]
    Webauthn(String),

    /// CAPSTONE-WEBAUTHN — the asserting authenticator's signature counter
    /// did not advance past the stored value (with a non-zero counter). Per
    /// the WebAuthn spec §sctn-verifying-assertion this signals a cloned
    /// authenticator; the verifier rejects it (HTTP 401) and the caller
    /// emits a security audit event.
    #[error(
        "webauthn sign-count regression on credential {credential_pk}: \
         asserted {asserted} <= stored {stored} (possible cloned authenticator)"
    )]
    WebauthnSignCountRegression {
        credential_pk: Uuid,
        stored: i64,
        asserted: i64,
    },
}

/// Convenience alias used throughout the crate.
pub type RevisionResult<T> = Result<T, RevisionError>;

/// Lift an [`AgentumError`] surfaced by `encryption::{encrypt,decrypt}_pii`
/// into the crate's own error type. We map every variant onto
/// `RevisionError::Encryption(...)` because the only `AgentumError` shape
/// that flows through this boundary today is `EncryptionError(_)`
/// (the cipher helpers don't produce any other kind). A non-encryption
/// variant slipping through still surfaces as a typed `Encryption(msg)`
/// rather than panicking; the caller sees the formatted Display text.
impl From<AgentumError> for RevisionError {
    fn from(err: AgentumError) -> Self {
        RevisionError::Encryption(err.to_string())
    }
}
