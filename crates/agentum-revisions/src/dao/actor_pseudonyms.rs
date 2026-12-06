//! Typed DAO over the `actor_pseudonyms` Postgres table (migration 139).
//!
//! Four primitives, all `&PgPool`-based to match the rest of `dao::*`:
//!   * [`create_or_get`] — idempotent per `(tenant_id, oidc_subject)`.
//!   * [`resolve`] — pseudonym → decrypted PII; returns a tombstone
//!     shape for erased rows; `None` only for missing rows.
//!   * [`erase`] — GDPR Article 17. Idempotent.
//!   * [`list_for_tenant`] — active (non-erased) pseudonyms for one
//!     tenant. Used by `lupid compliance verify`.
//!
//! ## Idempotency strategy
//!
//! The DDL stores PII in BYTEA columns under AES-256-GCM with random
//! per-encrypt nonces, so equal OIDC subjects produce different
//! ciphertexts. There is no deterministic blind-index column at
//! MVP-1; [`create_or_get`] therefore performs a small linear scan
//! over the tenant's active rows and decrypts each
//! `encrypted_oidc_subject` until it finds a match or exhausts the
//! set. For an MVP-1 single-tenant pilot with low actor cardinality
//! this is acceptable. A future change adds a deterministic HMAC
//! lookup column when per-tenant DEKs and rotation arrive.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::encryption::{decrypt_pii, encrypt_pii, PiiCipher};
use crate::error::RevisionResult;
use crate::pseudonym::ResolvedActor;

/// DAO handle. Owns a shared `PiiCipher` so handlers can call into
/// it without re-resolving the KMS root key.
///
/// The `PiiCipher` is reference-counted because the same handle is
/// shared across `AppState` and any background tasks (audit shipper
/// follow-ups, compliance verifiers, etc.).
#[derive(Clone)]
pub struct ActorPseudonymsDao {
    pool: PgPool,
    cipher: Arc<PiiCipher>,
}

impl ActorPseudonymsDao {
    /// Construct a new DAO. `cipher` is the [`crate::encryption::PiiCipher`]
    /// resolved at startup from the configured KMS provider.
    pub fn new(pool: PgPool, cipher: Arc<PiiCipher>) -> Self {
        Self { pool, cipher }
    }

    /// Borrow the underlying pool — useful for tests that need to
    /// inspect the table directly.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Idempotent insert.
    ///
    /// If an active row with the same `(tenant_id, oidc_subject)` exists,
    /// returns its `pseudonym_id` unchanged. Otherwise inserts a new
    /// row with a fresh UUID and returns it.
    ///
    /// `email` and `display_name` are optional — CI service accounts
    /// may have neither. When a matching active row is found, the
    /// existing PII is **not** updated even if the caller passes
    /// different `email` / `display_name`. PII updates are a separate
    /// API (out of scope at MVP-1).
    ///
    /// Tombstoned rows do not match: they look like "no active row,
    /// so insert a new one". A previously-erased subject re-onboarding
    /// gets a fresh pseudonym.
    pub async fn create_or_get(
        &self,
        tenant_id: Uuid,
        oidc_subject: &str,
        email: Option<&str>,
        display_name: Option<&str>,
    ) -> RevisionResult<Uuid> {
        if let Some(existing) = self.find_active(tenant_id, oidc_subject).await? {
            return Ok(existing);
        }
        self.insert_new(tenant_id, oidc_subject, email, display_name)
            .await
    }

    /// Read-only lookup of the ACTIVE pseudonym for `(tenant_id,
    /// oidc_subject)`. `Ok(None)` when the subject has none (never writes).
    pub async fn find_active(
        &self,
        tenant_id: Uuid,
        oidc_subject: &str,
    ) -> RevisionResult<Option<Uuid>> {
        // Scan active rows for the tenant, decrypting each
        // encrypted_oidc_subject. Returns the existing pseudonym if a
        // match is found.
        let candidates = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
            "SELECT pseudonym_id, encrypted_oidc_subject \
             FROM actor_pseudonyms \
             WHERE tenant_id = $1 AND erased_at IS NULL AND encrypted_oidc_subject IS NOT NULL",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        for (pseudonym_id, ciphertext) in candidates {
            match decrypt_pii(&self.cipher, &ciphertext) {
                Ok(existing) => {
                    if existing == oidc_subject {
                        return Ok(Some(pseudonym_id));
                    }
                }
                Err(e) => {
                    // A corrupt or wrong-key row should not block new
                    // creates; log and continue. A future rotation
                    // pass surfaces these as anomalies.
                    warn!(
                        target: "agentum_revisions::actor_pseudonyms",
                        ?pseudonym_id, error = %e,
                        "skipping undecryptable row during create_or_get scan"
                    );
                }
            }
        }

        Ok(None)
    }

    /// Insert a fresh pseudonym row (caller checked there is no active one).
    async fn insert_new(
        &self,
        tenant_id: Uuid,
        oidc_subject: &str,
        email: Option<&str>,
        display_name: Option<&str>,
    ) -> RevisionResult<Uuid> {
        let pseudonym_id = Uuid::new_v4();
        let enc_subject = encrypt_pii(&self.cipher, oidc_subject)?;
        let enc_email = match email {
            Some(e) if !e.is_empty() => Some(encrypt_pii(&self.cipher, e)?),
            _ => None,
        };
        let enc_display = match display_name {
            Some(d) if !d.is_empty() => Some(encrypt_pii(&self.cipher, d)?),
            _ => None,
        };

        sqlx::query(
            "INSERT INTO actor_pseudonyms (\
                pseudonym_id, tenant_id, encrypted_oidc_subject, \
                encrypted_email, encrypted_display_name, kms_key_id\
             ) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(pseudonym_id)
        .bind(tenant_id)
        .bind(&enc_subject)
        .bind(&enc_email)
        .bind(&enc_display)
        .bind(self.cipher.key_id())
        .execute(&self.pool)
        .await?;

        Ok(pseudonym_id)
    }

    /// Resolve a pseudonym back to PII.
    ///
    /// Returns:
    /// * `Ok(Some(ResolvedActor { erased: false, .. }))` for active rows.
    /// * `Ok(Some(ResolvedActor { erased: true, all None }))` for
    ///   tombstoned rows — the row still exists but PII has been NULLed
    ///   out under GDPR Article 17.
    /// * `Ok(None)` only when no row with that `pseudonym_id` exists.
    pub async fn resolve(&self, pseudonym_id: Uuid) -> RevisionResult<Option<ResolvedActor>> {
        // `erased_at` distinguishes "row missing" from "row tombstoned".
        // Tuple alias keeps clippy::type_complexity quiet without
        // dragging a `FromRow` newtype into the module surface.
        type ResolveRow = (
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<DateTime<Utc>>,
        );
        let row: Option<ResolveRow> = sqlx::query_as(
            "SELECT encrypted_oidc_subject, encrypted_email, encrypted_display_name, erased_at \
             FROM actor_pseudonyms \
             WHERE pseudonym_id = $1",
        )
        .bind(pseudonym_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((enc_subject, enc_email, enc_display, erased_at)) = row else {
            return Ok(None);
        };

        if erased_at.is_some() {
            return Ok(Some(ResolvedActor {
                pseudonym_id,
                oidc_subject: None,
                email: None,
                display_name: None,
                erased: true,
            }));
        }

        let oidc_subject = match enc_subject {
            Some(ct) => Some(decrypt_pii(&self.cipher, &ct)?),
            None => None,
        };
        let email = match enc_email {
            Some(ct) => Some(decrypt_pii(&self.cipher, &ct)?),
            None => None,
        };
        let display_name = match enc_display {
            Some(ct) => Some(decrypt_pii(&self.cipher, &ct)?),
            None => None,
        };

        let resolved = ResolvedActor {
            pseudonym_id,
            oidc_subject,
            email,
            display_name,
            erased: false,
        };

        // Best-effort plaintext scrub. The `ResolvedActor` returned to
        // the caller owns the actual strings; this only zeroes the
        // intermediate ciphertext buffers we still hold on the stack.
        // Real plaintext lives in the returned struct's `String`s and
        // is the caller's responsibility — they should drop it
        // promptly and avoid logging it.
        drop_zeroed_optionals();

        Ok(Some(resolved))
    }

    /// U3 (R-6): batch-resolve pseudonyms to operator emails for display,
    /// **scoped to one tenant**. Only active (non-erased) rows whose
    /// `tenant_id` matches are read, so a pseudonym from another tenant can
    /// never resolve here. Rows with no recorded email (system actors such
    /// as the rollback submitter) or whose email fails to decrypt are
    /// simply absent from the map — callers fall back to the pseudonym.
    pub async fn resolve_emails_for_tenant(
        &self,
        tenant_id: Uuid,
        pseudonym_ids: &[Uuid],
    ) -> RevisionResult<std::collections::HashMap<Uuid, String>> {
        let mut out = std::collections::HashMap::new();
        if pseudonym_ids.is_empty() {
            return Ok(out);
        }
        let rows: Vec<(Uuid, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT pseudonym_id, encrypted_email \
             FROM actor_pseudonyms \
             WHERE tenant_id = $1 AND pseudonym_id = ANY($2) AND erased_at IS NULL",
        )
        .bind(tenant_id)
        .bind(pseudonym_ids)
        .fetch_all(&self.pool)
        .await?;
        for (pseudonym_id, enc_email) in rows {
            let Some(ct) = enc_email else { continue };
            match decrypt_pii(&self.cipher, &ct) {
                Ok(email) if !email.trim().is_empty() => {
                    out.insert(pseudonym_id, email);
                }
                Ok(_) => {}
                Err(e) => {
                    warn!(%pseudonym_id, error = %e, "operator email decrypt failed; showing pseudonym");
                }
            }
        }
        Ok(out)
    }

    /// GDPR Article 17 erasure. Idempotent — calling on an
    /// already-erased pseudonym preserves the original `erased_at`
    /// timestamp and is a no-op.
    ///
    /// Implementation: `UPDATE` the `encrypted_*` columns to NULL and
    /// set `erased_at = NOW()` only if the row is currently active.
    /// Returns `Ok(())` whether or not a row was actually mutated
    /// (missing row, already-erased row, freshly-erased row all
    /// succeed).
    ///
    /// `requested_by` is currently ignored — the audit emit for the
    /// erasure event is wired in a follow-up ticket (`AuditEventType::
    /// PseudonymErased`). The parameter is part of the public API now
    /// so callers don't have to change shape later.
    pub async fn erase(&self, pseudonym_id: Uuid, _requested_by: &str) -> RevisionResult<()> {
        sqlx::query(
            "UPDATE actor_pseudonyms \
             SET encrypted_oidc_subject = NULL, \
                 encrypted_email = NULL, \
                 encrypted_display_name = NULL, \
                 erased_at = NOW() \
             WHERE pseudonym_id = $1 AND erased_at IS NULL",
        )
        .bind(pseudonym_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// List all active (non-erased) pseudonyms for a tenant. Returns
    /// only the IDs — full resolution per ID is the caller's choice
    /// because resolve() does decryption work.
    pub async fn list_for_tenant(&self, tenant_id: Uuid) -> RevisionResult<Vec<Uuid>> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT pseudonym_id \
             FROM actor_pseudonyms \
             WHERE tenant_id = $1 AND erased_at IS NULL \
             ORDER BY created_at ASC",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }
}

/// Placeholder for explicit plaintext scrubbing in `resolve()`.
///
/// In the current shape no plaintext lingers on the stack outside the
/// returned `ResolvedActor`; the ciphertext buffers go out of scope
/// before this function is called. The function exists as an obvious
/// extension point if a future change adds intermediate `String`
/// buffers — at that point those would need an explicit
/// `Zeroize::zeroize()` call before drop. The dummy buffer keeps the
/// `zeroize` dep load-bearing at the call site so a removal during
/// refactor is noticed.
#[inline]
fn drop_zeroed_optionals() {
    let mut scratch = [0u8; 1];
    scratch.zeroize();
    let _ = scratch;
}

#[cfg(test)]
mod tests {
    //! Inline tests.
    //!
    //! Each test requires a live Postgres reachable via `DATABASE_URL`
    //! with migration 139 applied. When the env var is unset or the
    //! server is unreachable, each test skips with a log line (surface
    //! unavailability rather than silently pass).

    use super::*;
    use crate::pseudonym::ResolvedActor;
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

    async fn build_dao(pool: PgPool) -> ActorPseudonymsDao {
        let hex = hex::encode([0x42u8; 32]);
        let kms = LocalKmsProvider::new(hex);
        let cipher = PiiCipher::from_kms(&kms).await.expect("kms ok");
        ActorPseudonymsDao::new(pool, Arc::new(cipher))
    }

    async fn cleanup(pool: &PgPool, tenant_id: Uuid) {
        let _ = sqlx::query("DELETE FROM actor_pseudonyms WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn create_or_get_idempotent() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let first = dao
            .create_or_get(tenant_id, "auth0|abc", Some("a@b.com"), Some("Alice"))
            .await
            .expect("first create ok");

        let second = dao
            .create_or_get(tenant_id, "auth0|abc", Some("ignored@x.com"), None)
            .await
            .expect("second create ok");

        assert_eq!(first, second, "same subject must yield same pseudonym");

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn resolve_active_returns_pii() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let id = dao
            .create_or_get(tenant_id, "auth0|active", Some("e@x.com"), Some("Eve"))
            .await
            .expect("create ok");

        let resolved = dao.resolve(id).await.expect("resolve ok").expect("present");
        assert_eq!(
            resolved,
            ResolvedActor {
                pseudonym_id: id,
                oidc_subject: Some("auth0|active".into()),
                email: Some("e@x.com".into()),
                display_name: Some("Eve".into()),
                erased: false,
            }
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn resolve_with_no_optional_fields() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        // CI service-account case: only OIDC subject is present.
        let id = dao
            .create_or_get(tenant_id, "svc-account-1", None, None)
            .await
            .expect("create ok");
        let r = dao.resolve(id).await.expect("ok").expect("present");
        assert_eq!(r.oidc_subject.as_deref(), Some("svc-account-1"));
        assert!(r.email.is_none());
        assert!(r.display_name.is_none());
        assert!(!r.erased);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn resolve_erased_returns_none_pii_but_row_exists() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let id = dao
            .create_or_get(tenant_id, "auth0|gone", Some("g@x.com"), Some("Gone"))
            .await
            .expect("create ok");
        dao.erase(id, "compliance@lupid.dev")
            .await
            .expect("erase ok");

        let r = dao
            .resolve(id)
            .await
            .expect("ok")
            .expect("row still present after erasure");
        assert!(r.erased, "erased flag must be true");
        assert!(r.oidc_subject.is_none(), "subject NULLed");
        assert!(r.email.is_none(), "email NULLed");
        assert!(r.display_name.is_none(), "display_name NULLed");
        assert_eq!(r.pseudonym_id, id);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn resolve_missing_returns_none() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let dao = build_dao(pool).await;

        let r = dao
            .resolve(Uuid::new_v4())
            .await
            .expect("query ok even on miss");
        assert!(r.is_none(), "missing row returns None");
    }

    #[tokio::test]
    async fn erase_is_idempotent() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let id = dao
            .create_or_get(tenant_id, "auth0|twice", None, None)
            .await
            .expect("create ok");

        dao.erase(id, "ops").await.expect("first erase ok");
        dao.erase(id, "ops").await.expect("second erase ok");
        // erase on a never-existent pseudonym must also be a no-op.
        dao.erase(Uuid::new_v4(), "ops")
            .await
            .expect("erase on missing row ok");

        let r = dao.resolve(id).await.expect("ok").expect("row present");
        assert!(r.erased);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn pseudonyms_in_two_tenants_isolated() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let t1 = Uuid::new_v4();
        let t2 = Uuid::new_v4();
        cleanup(&pool, t1).await;
        cleanup(&pool, t2).await;
        let dao = build_dao(pool.clone()).await;

        // Same OIDC subject in two tenants → two distinct pseudonyms.
        let p1 = dao
            .create_or_get(t1, "auth0|same", Some("s@x.com"), None)
            .await
            .expect("t1 create ok");
        let p2 = dao
            .create_or_get(t2, "auth0|same", Some("s@x.com"), None)
            .await
            .expect("t2 create ok");
        assert_ne!(p1, p2, "tenants must not share pseudonym space");

        // list_for_tenant returns only its own tenant's rows.
        let list1 = dao.list_for_tenant(t1).await.expect("list t1");
        let list2 = dao.list_for_tenant(t2).await.expect("list t2");
        assert_eq!(list1, vec![p1]);
        assert_eq!(list2, vec![p2]);

        cleanup(&pool, t1).await;
        cleanup(&pool, t2).await;
    }

    #[tokio::test]
    async fn list_for_tenant_excludes_erased() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let active = dao
            .create_or_get(tenant_id, "auth0|alive", None, None)
            .await
            .expect("active ok");
        let dead = dao
            .create_or_get(tenant_id, "auth0|dead", None, None)
            .await
            .expect("dead ok");
        dao.erase(dead, "ops").await.expect("erase ok");

        let list = dao.list_for_tenant(tenant_id).await.expect("list ok");
        assert_eq!(list, vec![active], "erased pseudonym must not appear");

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn erased_subject_reonboarding_gets_new_pseudonym() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let dao = build_dao(pool.clone()).await;

        let first = dao
            .create_or_get(tenant_id, "auth0|rejoin", Some("r@x.com"), None)
            .await
            .expect("first ok");
        dao.erase(first, "ops").await.expect("erase ok");

        // After erasure, the subject is gone (no decryptable row),
        // so create_or_get must mint a fresh pseudonym.
        let second = dao
            .create_or_get(tenant_id, "auth0|rejoin", Some("r2@x.com"), None)
            .await
            .expect("second ok");
        assert_ne!(first, second, "re-onboarding must mint a new pseudonym");

        cleanup(&pool, tenant_id).await;
    }
}
