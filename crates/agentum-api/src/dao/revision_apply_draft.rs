//! C3-FIX-3 (F-50): encrypted apply-draft store for queued revisions.
//!
//! Several console-edit `diff_class`es deliberately omit the secret-bearing
//! body (webhook URLs, API keys, oauth client secrets, credential ciphertext,
//! add-on config) from the on-chain `(diff_class, diff_payload)` revision
//! envelope so the approver UI never renders a secret. On the two-person
//! (queued) path the proposing handler's in-memory `ApplyStep` is gone by the
//! time an approver signs off, so the queued-apply replay had nothing to
//! re-execute. This DAO persists the FULL replay context (a per-class
//! `ReplaySpec`) as an AES-GCM ciphertext keyed by `revision_id`, written at
//! propose time on the queued path only.
//!
//! At apply time `replay_console_edit` reads it back, decrypts with
//! AAD = `revision_id`, deserializes the per-class spec, reconstructs the SAME
//! fast-path `ApplyStep`, and runs its `.apply()` — guaranteeing zero SQL
//! drift between the fast path and the replay.

use agentum_core::AgentumError;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

/// AAD binds the ciphertext to the revision it belongs to, so a row swapped
/// across revisions surfaces as an AEAD failure rather than a silent
/// cross-revision replay.
fn aad_for_revision(revision_id: Uuid) -> String {
    format!("revision_apply_draft:{revision_id}")
}

/// Persist the encrypted replay spec for a queued revision. Idempotent: a
/// re-propose of the same revision is an `ON CONFLICT DO NOTHING` no-op (the
/// first ciphertext stands). The plaintext `spec` MUST already be the full
/// JSON the replay needs (including secrets); this fn encrypts it before it
/// touches the DB.
pub async fn insert_draft(
    pool: &sqlx::PgPool,
    encryptor: &CredentialEncryptor,
    tenant_id: Uuid,
    revision_id: Uuid,
    diff_class: &str,
    spec: &serde_json::Value,
) -> Result<(), AgentumError> {
    let plaintext = serde_json::to_vec(spec).map_err(AgentumError::Serialization)?;
    let ciphertext = encryptor
        .encrypt_with_aad(&plaintext, aad_for_revision(revision_id).as_bytes())
        .map_err(|e| AgentumError::EncryptionError(e.to_string()))?;
    sqlx::query(
        "INSERT INTO revision_apply_drafts \
         (revision_id, tenant_id, diff_class, payload_ciphertext) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (revision_id) DO NOTHING",
    )
    .bind(revision_id)
    .bind(tenant_id)
    .bind(diff_class)
    .bind(&ciphertext)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(())
}

/// Read + decrypt the replay spec for a revision. Returns `Ok(None)` when no
/// draft row exists (e.g. a fast-path applied revision that never queued, or a
/// `diff_class` whose payload carries no secrets and is replayed directly from
/// the on-chain `diff_payload`).
pub async fn load_draft(
    pool: &sqlx::PgPool,
    encryptor: &CredentialEncryptor,
    revision_id: Uuid,
) -> Result<Option<serde_json::Value>, AgentumError> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT payload_ciphertext FROM revision_apply_drafts WHERE revision_id = $1",
    )
    .bind(revision_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    let Some((ciphertext,)) = row else {
        return Ok(None);
    };
    let plaintext = encryptor
        .decrypt_with_aad(&ciphertext, aad_for_revision(revision_id).as_bytes())
        .map_err(|e| AgentumError::EncryptionError(e.to_string()))?;
    let spec: serde_json::Value =
        serde_json::from_slice(&plaintext).map_err(AgentumError::Serialization)?;
    Ok(Some(spec))
}
