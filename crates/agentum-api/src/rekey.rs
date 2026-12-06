//! Startup rekey migration.
//!
//! Earlier, the root `CredentialEncryptor` emitted ciphertexts without AAD
//! (`base64(nonce || ciphertext)`). Now every encrypt site binds to a
//! column-specific AAD and emits `v2:base64(...)`. Legacy rows keep working
//! via the decrypt-with-aad fallback, but an attacker who can write the DB
//! can still swap legacy blobs across columns undetected.
//!
//! This task walks every encrypted column once at startup and re-encrypts
//! any v1 row under its column-bound AAD. Once every row is `v2:`-prefixed
//! the swap-detection DoD holds unconditionally.
//!
//! The task is idempotent and safe to run on every startup:
//! - It short-circuits on rows already prefixed `v2:`.
//! - It decrypts with `decrypt_with_aad` (v1 path ignores AAD) before
//!   re-encrypting under the correct AAD.
//! - It logs `{table, migrated, skipped, failed}` counts per batch.
//!
//! Disable with `rekey_on_startup: false` in config.

use std::sync::Arc;

use agentum_audit::aad_for_tenant_dek;
use agentum_core::AgentumError;
use agentum_identity::{aad_for_agent_private_key, CredentialEncryptor};
use agentum_mcp::{aad_for_mcp_column, AadColumn};
use sqlx::{AnyPool, Row};

use crate::routes::siem::aad_for_siem_auth;
use crate::routes::vault::aad_for_vault_credential;

/// Per-table count of rows re-encrypted during a single startup pass.
#[derive(Debug, Default, Clone)]
pub struct RekeyReport {
    pub agents_private_key: usize,
    pub mcp_api_key: usize,
    pub mcp_oauth_client_secret: usize,
    pub mcp_oauth_access_token: usize,
    pub tenant_audit_dek: usize,
    pub siem_auth_token: usize,
    pub credentials: usize,
    pub failures: usize,
}

impl RekeyReport {
    pub fn total(&self) -> usize {
        self.agents_private_key
            + self.mcp_api_key
            + self.mcp_oauth_client_secret
            + self.mcp_oauth_access_token
            + self.tenant_audit_dek
            + self.siem_auth_token
            + self.credentials
    }
}

/// Walk every encrypted column, convert any pre-3.2 v1 blob into v2 with
/// column-bound AAD. Safe to call on every startup; a v2 row short-circuits.
///
/// Errors from individual rows (missing column, decrypt failure on a
/// corrupted blob) are logged + counted in `failures` rather than
/// propagated — a single unreadable blob must not block startup.
pub async fn run_rekey_migration(
    pool: &AnyPool,
    encryptor: &CredentialEncryptor,
) -> Result<RekeyReport, AgentumError> {
    let mut report = RekeyReport::default();

    rekey_agents(pool, encryptor, &mut report).await;
    rekey_mcp_servers(pool, encryptor, &mut report).await;
    rekey_tenant_audit_keys(pool, encryptor, &mut report).await;
    rekey_siem_config(pool, encryptor, &mut report).await;
    rekey_credentials(pool, encryptor, &mut report).await;

    tracing::info!(
        agents = report.agents_private_key,
        mcp_api_key = report.mcp_api_key,
        mcp_oauth_secret = report.mcp_oauth_client_secret,
        mcp_oauth_token = report.mcp_oauth_access_token,
        audit_dek = report.tenant_audit_dek,
        siem_auth = report.siem_auth_token,
        credentials = report.credentials,
        failures = report.failures,
        "rekey migration finished"
    );
    Ok(report)
}

async fn rekey_agents(pool: &AnyPool, encryptor: &CredentialEncryptor, report: &mut RekeyReport) {
    let rows = match sqlx::query(
        "SELECT agent_id, private_key_enc FROM agents WHERE COALESCE(private_key_enc,'') != ''",
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "rekey: agents scan skipped");
            return;
        }
    };

    for row in rows {
        let Ok(agent_id) = row.try_get::<String, _>("agent_id") else {
            report.failures += 1;
            continue;
        };
        let Ok(enc) = row.try_get::<String, _>("private_key_enc") else {
            report.failures += 1;
            continue;
        };
        if CredentialEncryptor::is_v2_ciphertext(&enc) {
            continue;
        }
        let aad = aad_for_agent_private_key(&agent_id);
        let new_enc = match re_encrypt(encryptor, &enc, aad.as_bytes()) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, agent_id = %agent_id, "rekey: agent private key failed");
                report.failures += 1;
                continue;
            }
        };
        match sqlx::query("UPDATE agents SET private_key_enc = $1 WHERE agent_id = $2")
            .bind(&new_enc)
            .bind(&agent_id)
            .execute(pool)
            .await
        {
            Ok(_) => report.agents_private_key += 1,
            Err(e) => {
                tracing::warn!(error = %e, agent_id = %agent_id, "rekey: agent UPDATE failed");
                report.failures += 1;
            }
        }
    }
}

async fn rekey_mcp_servers(
    pool: &AnyPool,
    encryptor: &CredentialEncryptor,
    report: &mut RekeyReport,
) {
    let rows = match sqlx::query(
        "SELECT server_id, \
                COALESCE(api_key_enc,'') AS api_key_enc, \
                COALESCE(oauth_client_secret_enc,'') AS oauth_client_secret_enc, \
                COALESCE(oauth_access_token_enc,'') AS oauth_access_token_enc \
         FROM mcp_servers",
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "rekey: mcp_servers scan skipped");
            return;
        }
    };

    for row in rows {
        let Ok(server_id) = row.try_get::<String, _>("server_id") else {
            report.failures += 1;
            continue;
        };
        if let Ok(enc) = row.try_get::<String, _>("api_key_enc") {
            if !enc.is_empty() && !CredentialEncryptor::is_v2_ciphertext(&enc) {
                let aad = aad_for_mcp_column(&server_id, AadColumn::ApiKey);
                if let Ok(new_enc) = re_encrypt(encryptor, &enc, aad.as_bytes()) {
                    if sqlx::query("UPDATE mcp_servers SET api_key_enc = $1 WHERE server_id = $2")
                        .bind(&new_enc)
                        .bind(&server_id)
                        .execute(pool)
                        .await
                        .is_ok()
                    {
                        report.mcp_api_key += 1;
                    } else {
                        report.failures += 1;
                    }
                } else {
                    report.failures += 1;
                }
            }
        }
        if let Ok(enc) = row.try_get::<String, _>("oauth_client_secret_enc") {
            if !enc.is_empty() && !CredentialEncryptor::is_v2_ciphertext(&enc) {
                let aad = aad_for_mcp_column(&server_id, AadColumn::OauthClientSecret);
                if let Ok(new_enc) = re_encrypt(encryptor, &enc, aad.as_bytes()) {
                    if sqlx::query(
                        "UPDATE mcp_servers SET oauth_client_secret_enc = $1 WHERE server_id = $2",
                    )
                    .bind(&new_enc)
                    .bind(&server_id)
                    .execute(pool)
                    .await
                    .is_ok()
                    {
                        report.mcp_oauth_client_secret += 1;
                    } else {
                        report.failures += 1;
                    }
                } else {
                    report.failures += 1;
                }
            }
        }
        if let Ok(enc) = row.try_get::<String, _>("oauth_access_token_enc") {
            if !enc.is_empty() && !CredentialEncryptor::is_v2_ciphertext(&enc) {
                let aad = aad_for_mcp_column(&server_id, AadColumn::OauthAccessToken);
                if let Ok(new_enc) = re_encrypt(encryptor, &enc, aad.as_bytes()) {
                    if sqlx::query(
                        "UPDATE mcp_servers SET oauth_access_token_enc = $1 WHERE server_id = $2",
                    )
                    .bind(&new_enc)
                    .bind(&server_id)
                    .execute(pool)
                    .await
                    .is_ok()
                    {
                        report.mcp_oauth_access_token += 1;
                    } else {
                        report.failures += 1;
                    }
                } else {
                    report.failures += 1;
                }
            }
        }
    }
}

async fn rekey_tenant_audit_keys(
    pool: &AnyPool,
    encryptor: &CredentialEncryptor,
    report: &mut RekeyReport,
) {
    let rows = match sqlx::query("SELECT tenant_id, dek_enc FROM tenant_audit_keys")
        .fetch_all(pool)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "rekey: tenant_audit_keys scan skipped");
            return;
        }
    };

    for row in rows {
        let Ok(tenant_id) = row.try_get::<String, _>("tenant_id") else {
            report.failures += 1;
            continue;
        };
        let Ok(enc) = row.try_get::<String, _>("dek_enc") else {
            report.failures += 1;
            continue;
        };
        if CredentialEncryptor::is_v2_ciphertext(&enc) {
            continue;
        }
        let aad = aad_for_tenant_dek(&tenant_id);
        let new_enc = match re_encrypt(encryptor, &enc, aad.as_bytes()) {
            Ok(v) => v,
            Err(_) => {
                report.failures += 1;
                continue;
            }
        };
        if sqlx::query("UPDATE tenant_audit_keys SET dek_enc = $1 WHERE tenant_id = $2")
            .bind(&new_enc)
            .bind(&tenant_id)
            .execute(pool)
            .await
            .is_ok()
        {
            report.tenant_audit_dek += 1;
        } else {
            report.failures += 1;
        }
    }
}

async fn rekey_siem_config(
    pool: &AnyPool,
    encryptor: &CredentialEncryptor,
    report: &mut RekeyReport,
) {
    let rows = match sqlx::query(
        "SELECT tenant_id, auth_token_encrypted FROM siem_config \
         WHERE COALESCE(auth_token_encrypted,'') != ''",
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "rekey: siem_config scan skipped");
            return;
        }
    };

    for row in rows {
        let Ok(tenant_id) = row.try_get::<String, _>("tenant_id") else {
            report.failures += 1;
            continue;
        };
        let Ok(enc) = row.try_get::<String, _>("auth_token_encrypted") else {
            report.failures += 1;
            continue;
        };
        if CredentialEncryptor::is_v2_ciphertext(&enc) {
            continue;
        }
        let aad = aad_for_siem_auth(&tenant_id);
        let new_enc = match re_encrypt(encryptor, &enc, aad.as_bytes()) {
            Ok(v) => v,
            Err(_) => {
                report.failures += 1;
                continue;
            }
        };
        if sqlx::query("UPDATE siem_config SET auth_token_encrypted = $1 WHERE tenant_id = $2")
            .bind(&new_enc)
            .bind(&tenant_id)
            .execute(pool)
            .await
            .is_ok()
        {
            report.siem_auth_token += 1;
        } else {
            report.failures += 1;
        }
    }
}

async fn rekey_credentials(
    pool: &AnyPool,
    encryptor: &CredentialEncryptor,
    report: &mut RekeyReport,
) {
    let rows = match sqlx::query(
        "SELECT cred_id, agent_id, service_name, encrypted_value FROM credentials \
         WHERE COALESCE(encrypted_value,'') != ''",
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "rekey: credentials scan skipped");
            return;
        }
    };

    for row in rows {
        let Ok(cred_id) = row.try_get::<String, _>("cred_id") else {
            report.failures += 1;
            continue;
        };
        let Ok(agent_id) = row.try_get::<String, _>("agent_id") else {
            report.failures += 1;
            continue;
        };
        let Ok(service_name) = row.try_get::<String, _>("service_name") else {
            report.failures += 1;
            continue;
        };
        let Ok(enc) = row.try_get::<String, _>("encrypted_value") else {
            report.failures += 1;
            continue;
        };
        if CredentialEncryptor::is_v2_ciphertext(&enc) {
            continue;
        }
        let aad = aad_for_vault_credential(&agent_id, &service_name);
        let new_enc = match re_encrypt(encryptor, &enc, aad.as_bytes()) {
            Ok(v) => v,
            Err(_) => {
                report.failures += 1;
                continue;
            }
        };
        if sqlx::query("UPDATE credentials SET encrypted_value = $1 WHERE cred_id = $2")
            .bind(&new_enc)
            .bind(&cred_id)
            .execute(pool)
            .await
            .is_ok()
        {
            report.credentials += 1;
        } else {
            report.failures += 1;
        }
    }
}

/// Decrypt v1 blob (AAD ignored by decrypt_with_aad on legacy path) then
/// re-encrypt under the supplied AAD.
fn re_encrypt(
    encryptor: &CredentialEncryptor,
    ciphertext: &str,
    aad: &[u8],
) -> Result<String, AgentumError> {
    let plaintext = encryptor.decrypt_with_aad(ciphertext, aad)?;
    encryptor.encrypt_with_aad(&plaintext, aad)
}

/// Spawn the rekey pass as a background task so a long migration doesn't
/// block `listen`. Fire-and-forget; re-runs on the next startup are cheap
/// (already-migrated rows short-circuit via the `v2:` prefix check).
pub fn spawn_rekey_migration(pool: AnyPool, encryptor: Arc<CredentialEncryptor>) {
    tokio::spawn(async move {
        match run_rekey_migration(&pool, &encryptor).await {
            Ok(report) => tracing::info!(
                migrated = report.total(),
                failures = report.failures,
                "rekey migration complete"
            ),
            Err(e) => tracing::warn!(error = %e, "rekey migration errored"),
        }
    });
}

// Integration-style tests live in `agentum-api/src/lib.rs::tests::rekey_*`
// (they need the PG-backed test harness to exercise the `mcp_servers` /
// `tenant_audit_keys` / `siem_config` / `credentials` table shapes).
