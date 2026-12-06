//! Typed DAO over the `approval_keys` Postgres table (migration 140).
//!
//! Per-tenant Ed25519 keypairs for signing approval decisions. Key
//! material lifecycle:
//!
//! * [`PgApprovalKeysDao::create`] — mint a fresh keypair, encrypt the
//!   private key under the resolved KMS root, insert. Fails with
//!   [`RevisionError::TenantAlreadyHasActiveApprovalKey`] if the
//!   tenant already has an active key (the partial unique index
//!   `approval_keys_active_idx` is the source of truth).
//! * [`PgApprovalKeysDao::rotate`] — atomic swap inside a single
//!   transaction: `SELECT … FOR UPDATE` on the current active row,
//!   stamp `rotated_at` on it, INSERT a new active row. Idempotent
//!   when no active key exists (creates one).
//! * [`PgApprovalKeysDao::revoke`] — flip `revoked_at`. Idempotent on
//!   an already-revoked row (no-op).
//! * [`PgApprovalKeysDao::get_active_for_tenant`] — single active key,
//!   used by the signing helper in [`crate::signing`].
//! * [`PgApprovalKeysDao::get_by_id`] / [`PgApprovalKeysDao::list_for_tenant_with_status`]
//!   — used by the verifier path to walk both active + retired keys.
//!
//! ## What this DAO does NOT do
//!
//! * No FK validation on `kms_key_id` — free-text reference to the
//!   customer KMS, validated by the encrypt/decrypt helpers.
//! * No audit emit on rotate/revoke.
//! * No HSM integration, no key escrow — explicitly out of scope.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::encryption::PiiCipher;
use crate::error::{RevisionError, RevisionResult};

/// Postgres `SQLSTATE` for unique-violation. Used to map a second
/// concurrent `create()` into [`RevisionError::TenantAlreadyHasActiveApprovalKey`]
/// rather than a generic Sqlx error.
const PG_UNIQUE_VIOLATION: &str = "23505";

/// Length (bytes) of an Ed25519 secret seed. The `ed25519_dalek::SigningKey`
/// is constructed from this exact-size buffer.
const ED25519_SEED_LEN: usize = 32;

/// Status of an approval key. Verification rules:
/// * `Active` and `Retired` keys still verify their previously-produced
///   signatures.
/// * `Revoked` keys fail verification (`VerifyError::KeyRevoked` in
///   [`crate::signing::verify`]).
///
/// Precedence on a row that has both `rotated_at` and `revoked_at` set:
/// [`KeyStatus::Revoked`] wins — once compromised, the key is treated
/// as never-trustworthy regardless of when it was retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// `rotated_at IS NULL AND revoked_at IS NULL`. At most one per tenant.
    Active,
    /// `rotated_at IS NOT NULL AND revoked_at IS NULL`. Retired keys still
    /// verify historical signatures; new signs choose the active key.
    Retired,
    /// `revoked_at IS NOT NULL`. Compromised — verification of any
    /// signature produced by this key fails.
    Revoked,
}

/// In-memory shape of a row in `approval_keys`.
///
/// The encrypted private key is intentionally NOT exposed on this struct.
/// The signing path resolves it on-demand inside [`crate::signing::sign`]
/// and zeroizes the plaintext after use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredApprovalKey {
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub public_key: [u8; 32],
    pub kms_key_id: String,
    pub created_at: DateTime<Utc>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl StoredApprovalKey {
    /// Compute the current status from the row's nullable timestamps.
    pub fn status(&self) -> KeyStatus {
        if self.revoked_at.is_some() {
            KeyStatus::Revoked
        } else if self.rotated_at.is_some() {
            KeyStatus::Retired
        } else {
            KeyStatus::Active
        }
    }

    /// Build a `VerifyingKey` from the stored 32-byte public-key bytes.
    pub(crate) fn verifying_key(&self) -> Result<VerifyingKey, RevisionError> {
        VerifyingKey::from_bytes(&self.public_key).map_err(|e| {
            RevisionError::Encryption(format!("approval_keys row has invalid public key: {e}"))
        })
    }
}

/// DAO handle. Holds a shared `PiiCipher` so signing/verifying can
/// unwrap the encrypted private key without re-resolving the KMS root.
#[derive(Clone)]
pub struct PgApprovalKeysDao {
    pool: PgPool,
    cipher: Arc<PiiCipher>,
}

impl PgApprovalKeysDao {
    /// Construct a new DAO. `cipher` is the [`PiiCipher`] resolved at
    /// startup from the configured KMS provider — the same handle used
    /// by `ActorPseudonymsDao`.
    pub fn new(pool: PgPool, cipher: Arc<PiiCipher>) -> Self {
        Self { pool, cipher }
    }

    /// Borrow the underlying pool — useful for tests that need to
    /// inspect the table directly.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Borrow the cipher — used by the signing helper to decrypt the
    /// private key without exposing it on the row struct.
    pub(crate) fn cipher(&self) -> &PiiCipher {
        &self.cipher
    }

    /// Generate a fresh Ed25519 keypair, encrypt the private seed, and
    /// insert a new active row.
    ///
    /// On a partial-unique-index collision (another active key already
    /// exists for this tenant) returns
    /// [`RevisionError::TenantAlreadyHasActiveApprovalKey`]. Callers
    /// that want to swap keys atomically must use [`Self::rotate`].
    pub async fn create(&self, tenant_id: Uuid) -> RevisionResult<StoredApprovalKey> {
        let (signing, verifying, mut seed) = generate_keypair();
        // `signing` owns the seed copy internally; zero ours as soon
        // as we have the ciphertext. The `ed25519_dalek::SigningKey`
        // implements `Zeroize`/`ZeroizeOnDrop`, so the in-crate copy
        // is scrubbed when it drops at end of scope.
        let encrypted_private_key = self.cipher.encrypt(&seed)?;
        seed.zeroize();
        // Drop the SigningKey explicitly so its Zeroize impl runs
        // before we keep going (defense in depth — Rust would drop it
        // at end of scope anyway).
        drop(signing);

        let key_id = Uuid::new_v4();
        let public_key_bytes: [u8; 32] = verifying.to_bytes();

        let result = sqlx::query(
            "INSERT INTO approval_keys (\
                key_id, tenant_id, public_key, encrypted_private_key, kms_key_id\
             ) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(key_id)
        .bind(tenant_id)
        .bind(public_key_bytes.as_slice())
        .bind(&encrypted_private_key)
        .bind(self.cipher.key_id())
        .execute(&self.pool)
        .await;

        match result {
            Ok(_) => {}
            Err(e) => return Err(classify_insert_error(e, tenant_id)),
        }

        // Fetch back to read the server-side `created_at`.
        self.get_by_id(key_id).await?.ok_or_else(|| {
            RevisionError::Encryption("approval_keys row vanished between INSERT and SELECT".into())
        })
    }

    /// Returns the single active key for a tenant, or `None` if the
    /// tenant has never been provisioned (or its only key has been
    /// rotated/revoked).
    pub async fn get_active_for_tenant(
        &self,
        tenant_id: Uuid,
    ) -> RevisionResult<Option<StoredApprovalKey>> {
        let row = sqlx::query_as::<_, ApprovalKeyRow>(
            "SELECT key_id, tenant_id, public_key, kms_key_id, \
                    created_at, rotated_at, revoked_at \
             FROM approval_keys \
             WHERE tenant_id = $1 AND rotated_at IS NULL AND revoked_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(StoredApprovalKey::try_from).transpose()
    }

    /// Return the tenant's active key, minting one on demand if the
    /// tenant has never been provisioned (or its only key was
    /// rotated/revoked).
    ///
    /// This is the fast-path self-approval provisioning seam (S2-A05):
    /// an Owner/Admin self-approving a console edit must leave a signed,
    /// Ed25519-attested decision row (POLR-3). A fresh tenant — or any
    /// tenant whose key has not been minted through the admin tooling —
    /// would otherwise have no key to sign under, hard-failing every
    /// fast-path edit. Mirroring the documented "in production the
    /// fast-path key provisioning would have run" intent, we mint a key
    /// the first time it is needed.
    ///
    /// Race-safe: when two concurrent self-approvals both observe "no
    /// active key", the loser's INSERT hits the partial unique index and
    /// we re-read the winner's row instead of erroring. The strict
    /// `/revisions/:id/approve` ceremony does NOT use this — that path
    /// keeps requiring an explicitly-provisioned key.
    pub async fn ensure_active_for_tenant(
        &self,
        tenant_id: Uuid,
    ) -> RevisionResult<StoredApprovalKey> {
        if let Some(existing) = self.get_active_for_tenant(tenant_id).await? {
            return Ok(existing);
        }
        match self.create(tenant_id).await {
            Ok(key) => Ok(key),
            // A concurrent self-approval won the mint race. Re-read its
            // active row rather than surfacing the collision.
            Err(RevisionError::TenantAlreadyHasActiveApprovalKey { .. }) => {
                self.get_active_for_tenant(tenant_id).await?.ok_or_else(|| {
                    RevisionError::Encryption(
                        "approval_keys active row vanished after mint race".into(),
                    )
                })
            }
            Err(other) => Err(other),
        }
    }

    /// Fetch a single row by its UUID. Returns `None` for missing rows.
    pub async fn get_by_id(&self, key_id: Uuid) -> RevisionResult<Option<StoredApprovalKey>> {
        let row = sqlx::query_as::<_, ApprovalKeyRow>(
            "SELECT key_id, tenant_id, public_key, kms_key_id, \
                    created_at, rotated_at, revoked_at \
             FROM approval_keys \
             WHERE key_id = $1",
        )
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(StoredApprovalKey::try_from).transpose()
    }

    /// Atomic rotation:
    /// 1. Open a transaction.
    /// 2. `SELECT … FOR UPDATE` the current active row (locks it so
    ///    concurrent rotates serialize).
    /// 3. If one exists, stamp `rotated_at = NOW()` on it.
    /// 4. Mint a fresh keypair, INSERT it as the new active row.
    /// 5. Commit.
    ///
    /// Idempotent semantics: if no active row exists, this still mints
    /// a new active key (same outcome as [`Self::create`] on a
    /// fresh-tenant DB).
    pub async fn rotate(&self, tenant_id: Uuid) -> RevisionResult<StoredApprovalKey> {
        let mut tx = self.pool.begin().await?;

        // Lock the current active row, if any. The partial unique index
        // ensures at most one match. `FOR UPDATE` serializes concurrent
        // rotators on the same tenant — without it two callers could
        // both see "no active row exists" and both try to INSERT.
        let current: Option<(Uuid,)> = sqlx::query_as(
            "SELECT key_id \
             FROM approval_keys \
             WHERE tenant_id = $1 AND rotated_at IS NULL AND revoked_at IS NULL \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((old_key_id,)) = current {
            sqlx::query(
                "UPDATE approval_keys \
                 SET rotated_at = NOW() \
                 WHERE key_id = $1 AND rotated_at IS NULL",
            )
            .bind(old_key_id)
            .execute(&mut *tx)
            .await?;
        }

        // Mint the replacement keypair.
        let (signing, verifying, mut seed) = generate_keypair();
        let encrypted_private_key = self.cipher.encrypt(&seed)?;
        seed.zeroize();
        drop(signing);

        let new_key_id = Uuid::new_v4();
        let public_key_bytes: [u8; 32] = verifying.to_bytes();

        let insert_result = sqlx::query(
            "INSERT INTO approval_keys (\
                key_id, tenant_id, public_key, encrypted_private_key, kms_key_id\
             ) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(new_key_id)
        .bind(tenant_id)
        .bind(public_key_bytes.as_slice())
        .bind(&encrypted_private_key)
        .bind(self.cipher.key_id())
        .execute(&mut *tx)
        .await;

        if let Err(e) = insert_result {
            // The transaction will roll back on drop; surface the error.
            return Err(classify_insert_error(e, tenant_id));
        }

        // Read back inside the same transaction so the returned row
        // reflects the just-committed state.
        let inserted: ApprovalKeyRow = sqlx::query_as(
            "SELECT key_id, tenant_id, public_key, kms_key_id, \
                    created_at, rotated_at, revoked_at \
             FROM approval_keys \
             WHERE key_id = $1",
        )
        .bind(new_key_id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;

        StoredApprovalKey::try_from(inserted)
    }

    /// Mark a key as revoked. Idempotent on an already-revoked row.
    ///
    /// The `_reason` parameter is part of the public API now so callers
    /// (incident-response tooling, future audit-emit follow-ups) don't
    /// have to change shape later. The reason string is not persisted
    /// at MVP-1.
    pub async fn revoke(&self, key_id: Uuid, _reason: &str) -> RevisionResult<()> {
        sqlx::query(
            "UPDATE approval_keys \
             SET revoked_at = NOW() \
             WHERE key_id = $1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// List every key for a tenant alongside its current status.
    /// Used by the verifier to walk both active + retired keys.
    pub async fn list_for_tenant_with_status(
        &self,
        tenant_id: Uuid,
    ) -> RevisionResult<Vec<(StoredApprovalKey, KeyStatus)>> {
        let rows = sqlx::query_as::<_, ApprovalKeyRow>(
            "SELECT key_id, tenant_id, public_key, kms_key_id, \
                    created_at, rotated_at, revoked_at \
             FROM approval_keys \
             WHERE tenant_id = $1 \
             ORDER BY created_at DESC",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                let key = StoredApprovalKey::try_from(r)?;
                let status = key.status();
                Ok((key, status))
            })
            .collect()
    }
}

/// `FromRow` shape mirroring the SELECT list above. Kept private so the
/// public surface stays in [`StoredApprovalKey`]'s shape.
#[derive(sqlx::FromRow)]
struct ApprovalKeyRow {
    key_id: Uuid,
    tenant_id: Uuid,
    public_key: Vec<u8>,
    kms_key_id: String,
    created_at: DateTime<Utc>,
    rotated_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

impl TryFrom<ApprovalKeyRow> for StoredApprovalKey {
    type Error = RevisionError;

    fn try_from(r: ApprovalKeyRow) -> Result<Self, Self::Error> {
        let public_key: [u8; 32] = r.public_key.as_slice().try_into().map_err(|_| {
            RevisionError::Encryption(format!(
                "approval_keys row {} has public_key of length {} (expected 32)",
                r.key_id,
                r.public_key.len()
            ))
        })?;
        Ok(StoredApprovalKey {
            key_id: r.key_id,
            tenant_id: r.tenant_id,
            public_key,
            kms_key_id: r.kms_key_id,
            created_at: r.created_at,
            rotated_at: r.rotated_at,
            revoked_at: r.revoked_at,
        })
    }
}

/// Map an `sqlx::Error` from an INSERT into the typed [`RevisionError`].
///
/// A `23505` against `approval_keys_active_idx` means another caller
/// won the race to create the active key. Both the `create` and
/// `rotate` paths route their INSERTs through this classifier.
fn classify_insert_error(err: sqlx::Error, tenant_id: Uuid) -> RevisionError {
    if let Some(db_err) = err.as_database_error() {
        if db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION) {
            return RevisionError::TenantAlreadyHasActiveApprovalKey { tenant_id };
        }
    }
    RevisionError::Sqlx(err)
}

/// Generate a fresh Ed25519 keypair from `OsRng`.
///
/// Returns `(SigningKey, VerifyingKey, seed_copy)`. The caller is
/// responsible for encrypting `seed_copy` and immediately zeroing it.
/// The returned `SigningKey` is itself zeroized on drop (per
/// `ed25519_dalek`'s `ZeroizeOnDrop` impl), so the in-crate
/// reconstruction path doesn't leak across `await` points.
fn generate_keypair() -> (SigningKey, VerifyingKey, [u8; ED25519_SEED_LEN]) {
    let mut seed = [0u8; ED25519_SEED_LEN];
    OsRng.fill_bytes(&mut seed);
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    (signing, verifying, seed)
}

#[cfg(test)]
mod tests {
    //! Inline tests.
    //!
    //! Each test requires a live Postgres reachable via `DATABASE_URL`
    //! with migration 140 applied. When the env var is unset or the
    //! server is unreachable, each test skips with a log line per
    //! `.claude/rules/tests.md`.

    use super::*;
    use agentum_identity::kms::LocalKmsProvider;
    use sqlx::postgres::PgPoolOptions;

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
        let hex = hex::encode([0x99u8; 32]);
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
    async fn create_minus_existing_active_succeeds() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let key = dao.create(tenant_id).await.expect("first create ok");
        assert_eq!(key.tenant_id, tenant_id);
        assert_eq!(key.status(), KeyStatus::Active);
        assert!(key.rotated_at.is_none());
        assert!(key.revoked_at.is_none());
        assert_eq!(key.public_key.len(), 32);
        assert_eq!(key.kms_key_id, "local-aes-gcm");

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn create_when_active_exists_returns_conflict() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        dao.create(tenant_id).await.expect("first create ok");
        let err = dao
            .create(tenant_id)
            .await
            .expect_err("second create must conflict");
        match err {
            RevisionError::TenantAlreadyHasActiveApprovalKey { tenant_id: t } => {
                assert_eq!(t, tenant_id);
            }
            other => panic!("expected TenantAlreadyHasActiveApprovalKey, got {other:?}"),
        }

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn rotate_succeeds_when_active_exists() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let original = dao.create(tenant_id).await.expect("seed key ok");
        let rotated = dao.rotate(tenant_id).await.expect("rotate ok");
        assert_ne!(original.key_id, rotated.key_id, "must be a new row");
        assert_eq!(rotated.status(), KeyStatus::Active);

        let old = dao
            .get_by_id(original.key_id)
            .await
            .expect("get ok")
            .expect("old row still present");
        assert!(old.rotated_at.is_some(), "old key must be marked retired");
        assert_eq!(old.status(), KeyStatus::Retired);

        // After rotation get_active_for_tenant returns the new key.
        let active = dao
            .get_active_for_tenant(tenant_id)
            .await
            .expect("query ok")
            .expect("active present");
        assert_eq!(active.key_id, rotated.key_id);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn rotate_when_no_active_key_creates_one() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        // No prior key — rotate must idempotently produce the first one.
        let key = dao.rotate(tenant_id).await.expect("rotate-as-create ok");
        assert_eq!(key.status(), KeyStatus::Active);

        let active = dao
            .get_active_for_tenant(tenant_id)
            .await
            .expect("query ok")
            .expect("active present");
        assert_eq!(active.key_id, key.key_id);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn revoke_sets_revoked_at() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let key = dao.create(tenant_id).await.expect("create ok");
        dao.revoke(key.key_id, "incident-2026-05-30")
            .await
            .expect("revoke ok");

        let r = dao
            .get_by_id(key.key_id)
            .await
            .expect("get ok")
            .expect("present");
        assert!(r.revoked_at.is_some(), "revoked_at must be stamped");
        assert_eq!(r.status(), KeyStatus::Revoked);

        // Idempotent — re-revoking is a no-op and does not error.
        dao.revoke(key.key_id, "duplicate call")
            .await
            .expect("idempotent revoke ok");

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn revoked_key_is_not_listed_as_active() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let key = dao.create(tenant_id).await.expect("create ok");
        dao.revoke(key.key_id, "compromise")
            .await
            .expect("revoke ok");

        let active = dao
            .get_active_for_tenant(tenant_id)
            .await
            .expect("query ok");
        assert!(
            active.is_none(),
            "revoked key must not surface as the tenant's active key"
        );

        // Listing with status must include the revoked row.
        let all = dao
            .list_for_tenant_with_status(tenant_id)
            .await
            .expect("list ok");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].1, KeyStatus::Revoked);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn partial_unique_index_blocks_two_active() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let _dao = build_dao(pool.clone()).await;

        // Insert two raw rows that are both "active" (rotated_at/revoked_at
        // both NULL). The partial unique index must reject the second.
        let key_a = Uuid::new_v4();
        let key_b = Uuid::new_v4();
        let pk_a = [0u8; 32];
        let pk_b = [1u8; 32];

        sqlx::query(
            "INSERT INTO approval_keys (\
                key_id, tenant_id, public_key, encrypted_private_key, kms_key_id\
             ) VALUES ($1, $2, $3, $4, 'local-aes-gcm')",
        )
        .bind(key_a)
        .bind(tenant_id)
        .bind(pk_a.as_slice())
        .bind(vec![0u8; 60])
        .execute(&pool)
        .await
        .expect("first raw insert ok");

        let err = sqlx::query(
            "INSERT INTO approval_keys (\
                key_id, tenant_id, public_key, encrypted_private_key, kms_key_id\
             ) VALUES ($1, $2, $3, $4, 'local-aes-gcm')",
        )
        .bind(key_b)
        .bind(tenant_id)
        .bind(pk_b.as_slice())
        .bind(vec![0u8; 60])
        .execute(&pool)
        .await
        .expect_err("second raw insert must violate partial unique");

        let db_err = err
            .as_database_error()
            .expect("must be a database error variant");
        assert_eq!(
            db_err.code().as_deref(),
            Some(PG_UNIQUE_VIOLATION),
            "expected SQLSTATE 23505 unique-violation"
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn list_orders_newest_first_and_classifies_each_row() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let _first = dao.create(tenant_id).await.expect("seed ok");
        let _second = dao.rotate(tenant_id).await.expect("rotate ok");
        let third = dao.rotate(tenant_id).await.expect("rotate again ok");

        let all = dao
            .list_for_tenant_with_status(tenant_id)
            .await
            .expect("list ok");
        assert_eq!(all.len(), 3, "three rows total");
        // Newest first per `created_at DESC` index.
        assert_eq!(all[0].0.key_id, third.key_id);
        assert_eq!(all[0].1, KeyStatus::Active);
        assert_eq!(all[1].1, KeyStatus::Retired);
        assert_eq!(all[2].1, KeyStatus::Retired);

        cleanup(&pool, tenant_id).await;
    }
}
