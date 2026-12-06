//! CAPSTONE-WEBAUTHN — typed DAO over the `webauthn_credentials` (migration
//! 188) and `webauthn_ceremony_states` (migration 189) Postgres tables.
//!
//! Mirrors the `PgApprovalKeysDao` shape: a `PgPool`-backed handle (the
//! `workspaces_pg_pool`, Postgres-typed so `Uuid` / `BYTEA` / `JSONB` bind
//! natively — the AnyPool `Uuid`-bind limitation does not apply here, same
//! as the sibling revision DAOs). No KMS / cipher is held: enrolled
//! credentials carry only public-key material + counters, never secrets.
//!
//! Lifecycle:
//!   * Ceremony rows are written at begin and consumed (single-use) at
//!     finish via `DELETE ... RETURNING`. Expired rows are rejected.
//!   * Credential rows are inserted at registration-finish, listed for the
//!     settings UI + the assertion `allowCredentials` build, and the
//!     `sign_count` / `last_used_at` columns are bumped on every successful
//!     assertion.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{RevisionError, RevisionResult};

/// Postgres `SQLSTATE` for unique-violation — surfaced when a credential id
/// is already enrolled in the tenant (the `webauthn_credentials_tenant_cred_idx`
/// unique index).
const PG_UNIQUE_VIOLATION: &str = "23505";

/// Default TTL for a ceremony challenge. WebAuthn ceremonies are
/// interactive (a user tapping a key), so a few minutes is generous;
/// single-use consumption is the primary replay guard.
const CEREMONY_TTL: Duration = Duration::minutes(5);

/// Ceremony kinds. The DB CHECK pins these wire strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    Registration,
    Assertion,
}

impl CeremonyKind {
    pub fn as_db_str(self) -> &'static str {
        match self {
            CeremonyKind::Registration => "registration",
            CeremonyKind::Assertion => "assertion",
        }
    }
}

/// An enrolled credential row (public projection — no secret material).
#[derive(Debug, Clone)]
pub struct StoredWebauthnCredential {
    pub credential_pk: Uuid,
    pub tenant_id: Uuid,
    pub operator_subject: String,
    pub credential_id: Vec<u8>,
    pub sign_count: i64,
    pub label: Option<String>,
    pub credential_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// A consumed ceremony-state row.
#[derive(Debug, Clone)]
pub struct ConsumedCeremony {
    pub ceremony_id: Uuid,
    pub tenant_id: Uuid,
    pub operator_subject: String,
    pub ceremony_kind: String,
    pub revision_id: Option<Uuid>,
    pub state_json: serde_json::Value,
}

#[derive(sqlx::FromRow)]
struct WebauthnCredentialRow {
    credential_pk: Uuid,
    tenant_id: Uuid,
    operator_subject: String,
    credential_id: Vec<u8>,
    sign_count: i64,
    label: Option<String>,
    credential_json: serde_json::Value,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

impl From<WebauthnCredentialRow> for StoredWebauthnCredential {
    fn from(r: WebauthnCredentialRow) -> Self {
        Self {
            credential_pk: r.credential_pk,
            tenant_id: r.tenant_id,
            operator_subject: r.operator_subject,
            credential_id: r.credential_id,
            sign_count: r.sign_count,
            label: r.label,
            credential_json: r.credential_json,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
            revoked_at: r.revoked_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct CeremonyRow {
    ceremony_id: Uuid,
    tenant_id: Uuid,
    operator_subject: String,
    ceremony_kind: String,
    revision_id: Option<Uuid>,
    state_json: serde_json::Value,
}

impl From<CeremonyRow> for ConsumedCeremony {
    fn from(r: CeremonyRow) -> Self {
        Self {
            ceremony_id: r.ceremony_id,
            tenant_id: r.tenant_id,
            operator_subject: r.operator_subject,
            ceremony_kind: r.ceremony_kind,
            revision_id: r.revision_id,
            state_json: r.state_json,
        }
    }
}

/// Columns required to insert a freshly-enrolled credential.
pub struct NewWebauthnCredential {
    pub tenant_id: Uuid,
    pub operator_subject: String,
    pub credential_id: Vec<u8>,
    pub cose_public_key: Vec<u8>,
    pub sign_count: i64,
    pub aaguid: Option<Vec<u8>>,
    pub transports: Option<Vec<String>>,
    pub credential_json: serde_json::Value,
    pub label: Option<String>,
}

/// DAO handle over the two WebAuthn tables. `Clone` is cheap (`PgPool` is an
/// `Arc` internally).
#[derive(Clone)]
pub struct PgWebauthnDao {
    pool: PgPool,
}

impl PgWebauthnDao {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    // ── Ceremony state (begin/finish bridge) ──────────────────────────

    /// Persist an in-progress ceremony. `state_json` is the serialised
    /// `PasskeyRegistration` / `PasskeyAuthentication`. Returns the
    /// generated `ceremony_id` the browser echoes back at finish.
    pub async fn insert_ceremony(
        &self,
        tenant_id: Uuid,
        operator_subject: &str,
        kind: CeremonyKind,
        revision_id: Option<Uuid>,
        state_json: &serde_json::Value,
    ) -> RevisionResult<Uuid> {
        let ceremony_id = Uuid::new_v4();
        let expires_at = Utc::now() + CEREMONY_TTL;
        sqlx::query(
            "INSERT INTO webauthn_ceremony_states (\
                ceremony_id, tenant_id, operator_subject, ceremony_kind, \
                revision_id, state_json, expires_at\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(ceremony_id)
        .bind(tenant_id)
        .bind(operator_subject)
        .bind(kind.as_db_str())
        .bind(revision_id)
        .bind(state_json)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(ceremony_id)
    }

    /// Consume a ceremony row (single-use): `DELETE ... RETURNING` so the
    /// challenge can never be replayed. Returns `None` when the row is
    /// absent (already consumed / never existed) OR expired — both surface
    /// to the caller as a rejected ceremony. The row is scoped to the
    /// caller's `(tenant_id, operator_subject)` so one operator cannot
    /// consume another's ceremony.
    pub async fn consume_ceremony(
        &self,
        ceremony_id: Uuid,
        tenant_id: Uuid,
        operator_subject: &str,
        kind: CeremonyKind,
    ) -> RevisionResult<Option<ConsumedCeremony>> {
        let row: Option<CeremonyRow> = sqlx::query_as(
            "DELETE FROM webauthn_ceremony_states \
             WHERE ceremony_id = $1 AND tenant_id = $2 AND operator_subject = $3 \
               AND ceremony_kind = $4 AND expires_at > NOW() \
             RETURNING ceremony_id, tenant_id, operator_subject, ceremony_kind, \
                       revision_id, state_json",
        )
        .bind(ceremony_id)
        .bind(tenant_id)
        .bind(operator_subject)
        .bind(kind.as_db_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(ConsumedCeremony::from))
    }

    /// Best-effort sweep of expired ceremony rows. Non-fatal housekeeping;
    /// the single-use consume path already rejects expired rows.
    pub async fn purge_expired_ceremonies(&self) -> RevisionResult<u64> {
        let res = sqlx::query("DELETE FROM webauthn_ceremony_states WHERE expires_at <= NOW()")
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    // ── Credentials ───────────────────────────────────────────────────

    /// Insert a freshly-enrolled credential. Maps a unique-violation
    /// (credential already enrolled in this tenant) onto a typed
    /// `Webauthn` error so the handler returns 409 rather than 500.
    pub async fn insert_credential(
        &self,
        new: &NewWebauthnCredential,
    ) -> RevisionResult<StoredWebauthnCredential> {
        let credential_pk = Uuid::new_v4();
        let result = sqlx::query(
            "INSERT INTO webauthn_credentials (\
                credential_pk, tenant_id, operator_subject, credential_id, \
                cose_public_key, sign_count, aaguid, transports, credential_json, label\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(credential_pk)
        .bind(new.tenant_id)
        .bind(&new.operator_subject)
        .bind(&new.credential_id)
        .bind(&new.cose_public_key)
        .bind(new.sign_count)
        .bind(new.aaguid.as_deref())
        .bind(new.transports.as_deref())
        .bind(&new.credential_json)
        .bind(new.label.as_deref())
        .execute(&self.pool)
        .await;

        if let Err(e) = result {
            if let Some(db_err) = e.as_database_error() {
                if db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION) {
                    return Err(RevisionError::Webauthn(
                        "this authenticator is already enrolled in the tenant".to_string(),
                    ));
                }
            }
            return Err(RevisionError::Sqlx(e));
        }

        self.get_credential_by_pk(new.tenant_id, credential_pk)
            .await?
            .ok_or_else(|| {
                RevisionError::Internal(
                    "webauthn_credentials row vanished between INSERT and SELECT".to_string(),
                )
            })
    }

    /// All non-revoked credentials for an operator. Used both for the
    /// settings list and to build the assertion `allowCredentials` /
    /// `start_passkey_authentication` input.
    pub async fn list_active_for_operator(
        &self,
        tenant_id: Uuid,
        operator_subject: &str,
    ) -> RevisionResult<Vec<StoredWebauthnCredential>> {
        let rows: Vec<WebauthnCredentialRow> = sqlx::query_as(
            "SELECT credential_pk, tenant_id, operator_subject, credential_id, \
                    sign_count, label, credential_json, created_at, last_used_at, revoked_at \
             FROM webauthn_credentials \
             WHERE tenant_id = $1 AND operator_subject = $2 AND revoked_at IS NULL \
             ORDER BY created_at ASC",
        )
        .bind(tenant_id)
        .bind(operator_subject)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(StoredWebauthnCredential::from)
            .collect())
    }

    /// Resolve a single credential by surrogate PK, scoped to a tenant.
    pub async fn get_credential_by_pk(
        &self,
        tenant_id: Uuid,
        credential_pk: Uuid,
    ) -> RevisionResult<Option<StoredWebauthnCredential>> {
        let row: Option<WebauthnCredentialRow> = sqlx::query_as(
            "SELECT credential_pk, tenant_id, operator_subject, credential_id, \
                    sign_count, label, credential_json, created_at, last_used_at, revoked_at \
             FROM webauthn_credentials \
             WHERE tenant_id = $1 AND credential_pk = $2",
        )
        .bind(tenant_id)
        .bind(credential_pk)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(StoredWebauthnCredential::from))
    }

    /// Resolve a non-revoked credential by raw authenticator credential id,
    /// scoped to `(tenant_id, operator_subject)`. This is the SoD-bound
    /// lookup the approve gate uses: an assertion can only match a
    /// credential owned by the asserting operator.
    pub async fn get_active_by_credential_id(
        &self,
        tenant_id: Uuid,
        operator_subject: &str,
        credential_id: &[u8],
    ) -> RevisionResult<Option<StoredWebauthnCredential>> {
        let row: Option<WebauthnCredentialRow> = sqlx::query_as(
            "SELECT credential_pk, tenant_id, operator_subject, credential_id, \
                    sign_count, label, credential_json, created_at, last_used_at, revoked_at \
             FROM webauthn_credentials \
             WHERE tenant_id = $1 AND operator_subject = $2 \
               AND credential_id = $3 AND revoked_at IS NULL",
        )
        .bind(tenant_id)
        .bind(operator_subject)
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(StoredWebauthnCredential::from))
    }

    /// Atomically bump `sign_count` (and stamp `last_used_at`) after a
    /// successful assertion. The `WHERE sign_count = $expected_old` guard
    /// makes the bump a compare-and-set so two concurrent assertions cannot
    /// both pass the regression check on the same starting counter — the
    /// loser sees `Ok(false)` and the caller rejects. Also refreshes
    /// `credential_json` so the library's round-trip source of truth tracks
    /// any backup-state/counter change webauthn-rs applied.
    pub async fn bump_sign_count(
        &self,
        credential_pk: Uuid,
        expected_old: i64,
        new_count: i64,
        credential_json: &serde_json::Value,
    ) -> RevisionResult<bool> {
        let res = sqlx::query(
            "UPDATE webauthn_credentials \
             SET sign_count = $1, credential_json = $2, last_used_at = NOW() \
             WHERE credential_pk = $3 AND sign_count = $4 AND revoked_at IS NULL",
        )
        .bind(new_count)
        .bind(credential_json)
        .bind(credential_pk)
        .bind(expected_old)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Revoke (soft-disable) a credential. Idempotent: a second call on an
    /// already-revoked row is a no-op (returns `false`). Scoped to the
    /// tenant so a caller cannot revoke another tenant's credential.
    pub async fn revoke_credential(
        &self,
        tenant_id: Uuid,
        credential_pk: Uuid,
    ) -> RevisionResult<bool> {
        let res = sqlx::query(
            "UPDATE webauthn_credentials SET revoked_at = NOW() \
             WHERE tenant_id = $1 AND credential_pk = $2 AND revoked_at IS NULL",
        )
        .bind(tenant_id)
        .bind(credential_pk)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceremony_kind_round_trips() {
        assert_eq!(CeremonyKind::Registration.as_db_str(), "registration");
        assert_eq!(CeremonyKind::Assertion.as_db_str(), "assertion");
    }

    // DB-backed behaviour (insert/consume/bump/revoke) is exercised by the
    // live-Postgres integration test, which skips cleanly when DATABASE_URL
    // is unset — mirroring the `approval_keys` DAO test discipline.
}
