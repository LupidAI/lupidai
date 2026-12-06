//! Ed25519 signing / verification wrapper over [`crate::dao::approval_keys`].
//!
//! The two entry points are:
//!
//! * [`sign`] — resolve `key_id` (which must be the tenant's currently
//!   active key — callers obtain it via
//!   [`crate::dao::approval_keys::PgApprovalKeysDao::get_active_for_tenant`]),
//!   decrypt the wrapped private key via [`crate::encryption::PiiCipher`],
//!   sign the canonical bytes, zeroize the plaintext seed, return the
//!   detached signature.
//! * [`verify`] — resolve `key_id`, refuse if revoked, otherwise verify
//!   the signature against the public key. Retired keys still verify
//!   the signatures they previously produced.
//!
//! ## Plaintext hygiene
//!
//! The decrypted private-key seed is only ever held inside the
//! [`SignerHandle`] guard, which zeroes the buffer on drop. The
//! `ed25519_dalek::SigningKey` itself implements `ZeroizeOnDrop`, so
//! the inner copy is scrubbed too.
//!
//! ## What this module does NOT do
//!
//! * No batch signing. The MVP-1 surface signs one canonical blob at a
//!   time. Batch verification can be added later when the verifier needs
//!   it.
//! * No streaming. Canonical bytes are passed in as a slice.
//! * No PEM / PKCS#8 surface — the wrapper deals in raw 32-byte seeds
//!   (the same shape the DAO stores).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::dao::approval_keys::{KeyStatus, PgApprovalKeysDao, StoredApprovalKey};
use crate::error::RevisionError;

/// Failure modes of [`verify`]. Split out from [`RevisionError`] so a
/// caller doing batch verify can match on the precise reason a
/// particular signature was rejected without losing the wrap of other
/// (legitimate transport) errors.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// `key_id` did not resolve to any row in `approval_keys`.
    #[error("verify: key {0} not found")]
    KeyNotFound(Uuid),

    /// The key exists but is revoked. Even if the signature is
    /// arithmetically valid, the verifier MUST refuse — that is the
    /// whole point of revocation. Retired keys (`KeyStatus::Retired`)
    /// are NOT rejected here.
    #[error("verify: key {0} has been revoked")]
    KeyRevoked(Uuid),

    /// Ed25519 signature did not validate against the stored public
    /// key. The most common cause is tampered canonical bytes; a
    /// less-common cause is signing under a different key than
    /// `key_id` claims.
    #[error("verify: signature did not validate against key {key_id}")]
    BadSignature {
        key_id: Uuid,
        #[source]
        source: ed25519_dalek::SignatureError,
    },

    /// The stored public-key bytes themselves are malformed (wrong
    /// curve point, etc.). A row that hits this is corrupt and should
    /// be revoked + replaced.
    #[error("verify: stored public key for {key_id} is invalid: {source}")]
    InvalidStoredKey {
        key_id: Uuid,
        #[source]
        source: RevisionError,
    },

    /// Transport-level failure surfaced from the DAO (pool error,
    /// decode error, etc.). Distinguished from cryptographic failure
    /// so callers don't bury a "DB is down" under "signature invalid".
    #[error("verify: lookup failed: {0}")]
    Lookup(#[from] RevisionError),
}

/// Sign `canonical_bytes` with the private key referenced by `key_id`.
///
/// Returns the detached Ed25519 signature. The caller stores it
/// alongside the canonical bytes; verification later passes both back
/// into [`verify`].
///
/// Notes:
/// * The DAO row's KMS-wrapped private key is decrypted into a
///   short-lived seed buffer; the buffer is zeroed before this function
///   returns regardless of success/failure (see [`SignerHandle::drop`]).
/// * No staleness check happens here. Callers that need "this key must
///   still be active at sign time" should call
///   [`crate::dao::approval_keys::PgApprovalKeysDao::get_active_for_tenant`]
///   and pass its `key_id` directly.
pub async fn sign(
    dao: &PgApprovalKeysDao,
    key_id: Uuid,
    canonical_bytes: &[u8],
) -> Result<Signature, RevisionError> {
    let row = dao.get_by_id(key_id).await?.ok_or_else(|| {
        RevisionError::Encryption(format!("approval key {key_id} not found for signing"))
    })?;
    // Active or retired — both can sign in principle, but the caller
    // is expected to resolve the active key first. Revoked we refuse.
    if row.status() == KeyStatus::Revoked {
        return Err(RevisionError::Encryption(format!(
            "approval key {key_id} is revoked; refusing to sign"
        )));
    }

    let encrypted = fetch_encrypted_private_key(dao, key_id).await?;
    let handle = SignerHandle::open(dao, &encrypted)?;
    let signature = handle.sign(canonical_bytes);
    Ok(signature)
}

/// Verify `signature` against `canonical_bytes` using the public key
/// stored on `key_id`'s row.
///
/// Returns `Ok(())` on success. Failures:
/// * Revoked key → [`VerifyError::KeyRevoked`] (even if the signature
///   would otherwise validate — this is the point of revocation).
/// * Retired key → still verifies (retired ≠ revoked).
/// * Tampered bytes / wrong key → [`VerifyError::BadSignature`].
/// * Missing row → [`VerifyError::KeyNotFound`].
pub async fn verify(
    dao: &PgApprovalKeysDao,
    key_id: Uuid,
    signature: &Signature,
    canonical_bytes: &[u8],
) -> Result<(), VerifyError> {
    let row = dao.get_by_id(key_id).await?;
    let row = row.ok_or(VerifyError::KeyNotFound(key_id))?;

    if row.status() == KeyStatus::Revoked {
        return Err(VerifyError::KeyRevoked(key_id));
    }

    let verifying = row
        .verifying_key()
        .map_err(|source| VerifyError::InvalidStoredKey { key_id, source })?;
    verifying
        .verify(canonical_bytes, signature)
        .map_err(|source| VerifyError::BadSignature { key_id, source })?;
    Ok(())
}

/// Read the encrypted-private-key column for `key_id`. Kept private so
/// the public surface only ever returns sanitized [`StoredApprovalKey`]
/// rows; the encrypted bytes are needed inside this module only.
async fn fetch_encrypted_private_key(
    dao: &PgApprovalKeysDao,
    key_id: Uuid,
) -> Result<Vec<u8>, RevisionError> {
    let row: (Vec<u8>,) =
        sqlx::query_as("SELECT encrypted_private_key FROM approval_keys WHERE key_id = $1")
            .bind(key_id)
            .fetch_one(dao.pool())
            .await?;
    Ok(row.0)
}

/// In-memory bundle holding the decrypted seed + reconstructed
/// `SigningKey`. The seed copy here is zeroed when this handle drops;
/// the `SigningKey` is scrubbed by its own `ZeroizeOnDrop` impl.
struct SignerHandle {
    seed: [u8; 32],
    signing: SigningKey,
}

impl SignerHandle {
    fn open(dao: &PgApprovalKeysDao, encrypted: &[u8]) -> Result<Self, RevisionError> {
        let plaintext = dao.cipher().decrypt(encrypted)?;
        if plaintext.len() != 32 {
            // Mutable copy so we can scrub before returning the error.
            let mut owned = plaintext;
            owned.zeroize();
            return Err(RevisionError::Encryption(format!(
                "decrypted approval-key seed has length {} (expected 32)",
                owned.len()
            )));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&plaintext);
        // Scrub the heap buffer before dropping it.
        let mut owned = plaintext;
        owned.zeroize();
        let signing = SigningKey::from_bytes(&seed);
        Ok(Self { seed, signing })
    }

    fn sign(&self, canonical_bytes: &[u8]) -> Signature {
        self.signing.sign(canonical_bytes)
    }
}

impl Drop for SignerHandle {
    fn drop(&mut self) {
        self.seed.zeroize();
        // `self.signing` zeroes itself via `ZeroizeOnDrop`.
    }
}

/// Reference assertion that [`StoredApprovalKey`] stays the shape the
/// signing path expects. Compile-time check; no runtime cost.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<StoredApprovalKey>();
};

#[cfg(test)]
mod tests {
    //! Inline tests for the sign/verify round-trip + revocation +
    //! retirement-versus-revocation semantics. Live Postgres required.

    use super::*;
    use crate::encryption::PiiCipher;
    use agentum_identity::kms::LocalKmsProvider;
    use sqlx::postgres::PgPoolOptions;
    use sqlx::PgPool;
    use std::sync::Arc;

    async fn try_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .ok()
    }

    async fn build_dao(pool: PgPool) -> PgApprovalKeysDao {
        let hex = hex::encode([0xCDu8; 32]);
        let kms = LocalKmsProvider::new(hex);
        let cipher = PiiCipher::from_kms(&kms).await.expect("kms ok");
        PgApprovalKeysDao::new(pool, Arc::new(cipher))
    }

    async fn cleanup(pool: &PgPool, tenant_id: Uuid) {
        let _ = sqlx::query("DELETE FROM approval_keys WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn sign_verify_roundtrip() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let key = dao.create(tenant_id).await.expect("seed key ok");
        let payload = b"canonical-approval-decision-bytes";
        let sig = sign(&dao, key.key_id, payload).await.expect("sign ok");
        verify(&dao, key.key_id, &sig, payload)
            .await
            .expect("verify ok");

        // Tamper with payload — must fail.
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0xFF;
        let err = verify(&dao, key.key_id, &sig, &tampered)
            .await
            .expect_err("tampered payload must fail verify");
        assert!(
            matches!(err, VerifyError::BadSignature { .. }),
            "expected BadSignature, got {err:?}"
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn signature_against_revoked_key_fails_verify() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let key = dao.create(tenant_id).await.expect("seed key ok");
        let payload = b"will-be-orphaned-by-revocation";
        let sig = sign(&dao, key.key_id, payload).await.expect("sign ok");

        // Revoke after signing.
        dao.revoke(key.key_id, "compromise drill")
            .await
            .expect("revoke ok");

        let err = verify(&dao, key.key_id, &sig, payload)
            .await
            .expect_err("revoked key must refuse verify");
        match err {
            VerifyError::KeyRevoked(id) => assert_eq!(id, key.key_id),
            other => panic!("expected KeyRevoked, got {other:?}"),
        }

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn signature_against_retired_key_succeeds_verify() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        // Sign under the first key, then rotate. The first key becomes
        // retired (rotated_at set) but its historical signatures must
        // still verify.
        let original = dao.create(tenant_id).await.expect("seed key ok");
        let payload = b"signed-while-active-still-valid-after-rotate";
        let sig = sign(&dao, original.key_id, payload).await.expect("sign ok");

        let _new_active = dao.rotate(tenant_id).await.expect("rotate ok");
        let retired = dao
            .get_by_id(original.key_id)
            .await
            .expect("get ok")
            .expect("retired row present");
        assert_eq!(retired.status(), KeyStatus::Retired);

        verify(&dao, original.key_id, &sig, payload)
            .await
            .expect("retired-key signature must still verify");

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn missing_key_id_surfaces_key_not_found() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let dao = build_dao(pool).await;
        let unknown = Uuid::new_v4();
        // Build any signature shape (60 zero bytes is rejected as
        // invalid, so synthesize one from a throwaway keypair).
        let stray_seed = [7u8; 32];
        let stray_key = SigningKey::from_bytes(&stray_seed);
        let sig = stray_key.sign(b"anything");
        let err = verify(&dao, unknown, &sig, b"anything")
            .await
            .expect_err("unknown key must fail");
        match err {
            VerifyError::KeyNotFound(id) => assert_eq!(id, unknown),
            other => panic!("expected KeyNotFound, got {other:?}"),
        }
    }
}
