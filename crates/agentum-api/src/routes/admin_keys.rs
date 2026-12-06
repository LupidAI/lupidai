//! Runtime management of API keys.
//!
//! # Overview
//! SuperAdmins mint API keys via `POST /api/v1/admin/api-keys`. The plaintext
//! key is returned **exactly once** in the response and never persisted —
//! only the Argon2 PHC hash is stored. Subsequent authentication checks
//! iterate active rows, Argon2-verify the incoming `X-API-Key` header, and
//! cache the result in a process-local LRU (see `middleware::auth`).
//!
//! # Access rules
//! All endpoints require at least the `Admin` role. Tenant Admins may manage
//! keys within **their own tenant only** — listing, minting, rotating, and
//! revoking are all filtered by `op.tenant_id`. SuperAdmins retain
//! cross-tenant access through the `OperatorRole` ordering
//! (`SuperAdmin >= Admin`) plus an explicit `is_super_admin()` bypass on the
//! tenant check. To prevent privilege escalation, a non-SuperAdmin cannot
//! mint a key with a higher role than their own: an Admin can create
//! `admin`/`operator`/`viewer` keys, never `superadmin` keys.
//! Cross-tenant reads return 404 (not 403) so tenant-admins cannot enumerate
//! keys in foreign tenants.
//!
//! Permission gates resolve a key's grants from `role_grants` by the key's
//! **email**, so the email is part of the privilege: a key may only be issued
//! (minted or rotated) for the caller's own email, a service identity holding
//! no grants, or — for agent-scoped keys, which `scope_access` confines to
//! their agent's runtime actions — another operator's email when the caller is
//! tenant Admin+ or already holds those actions. Never for an operator ranked
//! above the caller. Revoke and rotate refuse keys ranked above the caller
//! (the higher of the key's role and its owner's operator role). Agent-scoped
//! and `read_only` keys cannot mint, rotate or revoke keys.
//!
//! # Plaintext key format
//! `ak_` prefix + 43 URL-safe base64 characters (256 bits of entropy). The
//! prefix lets `grep` and log scrubbers easily identify leaked secrets.

use std::sync::Arc;

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
    Argon2,
};
use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
};
use agentum_core::AgentumError;

// ─── Request / response types ────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub email: String,
    pub role: String,
    /// Tenant the key is scoped to. Defaults to the caller's tenant when omitted.
    pub tenant_id: Option<String>,
    /// Bind this key to a specific agent. Requests for other agents will be rejected.
    pub agent_scope: Option<String>,
    /// Key expiration as RFC 3339 timestamp. After this time, the key returns 401.
    pub expires_at: Option<String>,
    /// JSON array of CIDR strings (e.g. `["10.0.0.0/8"]`). Requests from
    /// IPs outside these networks are rejected with 401.
    pub ip_allow_cidrs: Option<Vec<String>>,
    /// Feature restrictions (e.g. `["read_only"]`).
    ///
    /// `scope_features: ["read_only"]` is enforced by
    /// `reject_read_only_for_mutation(&op)` (403) at the entry of mutation
    /// handlers: API-key management (this module), operator management, tenant
    /// settings / user tiers / prompt capture, tenant webhooks and
    /// classifications, approval keys, push principals and customer tiers all
    /// call it, alongside `reject_scoped_key` (agent-scoped keys are also
    /// refused centrally by `scope_access::require_tenant_action` and confined
    /// to their own agent by `require_action`). GET handlers still pass — a
    /// read-only key remains able to read. Other feature flags remain
    /// forward-compatible (interpretation is route-specific).
    pub scope_features: Option<Vec<String>>,
    /// Stable human-readable identifier used by `admin.bootstrap()` for
    /// idempotent re-runs. Unique per tenant while the key is active
    /// (migration 042). `None` when the key is not managed by bootstrap.
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RotateApiKeyRequest {
    /// Grace period in seconds during which both old and new keys authenticate.
    /// Defaults to 86400 (24 hours) when omitted.
    pub grace_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub tenant_id: String,
    pub email: String,
    pub role: String,
    pub created_by: Option<String>,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub agent_scope: Option<String>,
    pub expires_at: Option<String>,
    pub ip_allow_cidrs: Option<String>,
    pub scope_features: Option<String>,
    pub rotated_to_id: Option<String>,
    pub grace_until: Option<String>,
    pub label: Option<String>,
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Generate a fresh 256-bit API key with an `ak_` prefix. URL-safe base64
/// (no padding) keeps the result header-safe and easily recognisable in logs.
///
/// Exposed `pub(crate)` so `routes::launcher::mint_enrol_token`
/// can mint launcher-purpose tokens through the same code path (same
/// prefix, same entropy, same alphabet) rather than reinventing it.
pub(crate) fn generate_plaintext_key() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    // Manual URL-safe base64 without padding — avoids pulling in another crate
    // just for a 32-byte encode. Table is the standard URL alphabet (RFC 4648).
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(43);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes.iter() {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            let idx = ((buf >> bits) & 0x3F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (6 - bits)) & 0x3F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    format!("ak_{out}")
}

/// Exposed `pub(crate)` so `routes::launcher::mint_enrol_token`
/// hashes the launcher token through the same Argon2 settings used by
/// every other api_keys row. Keeps the verifier in `middleware::auth`
/// uniform across purposes.
pub(crate) fn argon2_hash(plaintext: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ApiError(AgentumError::Config(format!("argon2 hash failed: {e}"))))
}

fn validate_email(email: &str) -> Result<String, ApiError> {
    let e = email.trim().to_lowercase();
    if e.is_empty() || !e.contains('@') {
        return Err(ApiError(AgentumError::Config("invalid email".into())));
    }
    if e.len() > 200 {
        return Err(ApiError(AgentumError::Config(
            "email must not exceed 200 characters".into(),
        )));
    }
    Ok(e)
}

fn validate_role(role: &str) -> Result<&'static str, ApiError> {
    match role {
        "viewer" => Ok("viewer"),
        "operator" => Ok("operator"),
        "admin" => Ok("admin"),
        "owner" => Ok("owner"),
        "superadmin" => Ok("superadmin"),
        _ => Err(ApiError(AgentumError::Config(
            "role must be one of: viewer, operator, admin, owner, superadmin".into(),
        ))),
    }
}

// ─── Key-authority guards ────────────────────────────────────────────────────
//
// An API key authenticates as `(email, role, tenant, agent_scope)`. Permission
// gates (`scope_access::require_action` & co.) resolve the caller's grants
// from `role_grants` BY EMAIL, so the email a key is minted for decides whose
// grants it carries. These guards stop a caller from minting (or rotating
// into their own hands) a key whose effective permissions exceed their own.

/// Upper bound for `RotateApiKeyRequest::grace_seconds` (one year). Keeps the
/// `u64 → i64` conversion and the `DateTime + Duration` addition in range —
/// `chrono::Duration::seconds` panics on out-of-range input.
const MAX_ROTATE_GRACE_SECONDS: u64 = 365 * 24 * 60 * 60;

/// Whose permissions a key minted for a given email would carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyEmailAuthority {
    /// The caller's own email (or a platform SuperAdmin caller): the key
    /// carries at most the caller's own grants.
    Caller,
    /// An email holding no `role_grants` in the tenant (a service identity):
    /// the key's authority is its own role, which is clamped to the caller's.
    NoGrants,
    /// An email holding `role_grants` in the tenant (directly or through a
    /// group): the key would act with that operator's grants.
    HasGrants,
}

/// What to do with a mint/rotate given the email's [`KeyEmailAuthority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyEmailDecision {
    Allow,
    /// Agent-scoped key for a grant-holding email, minted by a caller below
    /// tenant Admin: allowed only when the caller holds every action the
    /// confined key would carry on the agent's project.
    NeedsAgentSubsetCheck,
    Deny(String),
}

/// Pure decision table for a key minted (or rotated) for `email`.
///
/// * Own email / platform SuperAdmin / service identity → allow.
/// * Another operator's email, tenant-wide key → deny: the key would carry
///   that operator's grants (e.g. a WorkspaceOwner grant on a workspace the
///   caller is fenced out of).
/// * Another operator's email, agent-scoped key → the key is confined by
///   `scope_access::confine_actions_to_agent_key` to the agent-runtime action
///   subset on that agent's project. A tenant Admin+ already administers every
///   agent in the tenant (bridged agent routes), so allow; anyone else needs
///   the subset check.
pub(crate) fn key_email_decision(
    authority: KeyEmailAuthority,
    agent_scoped: bool,
    caller: &OperatorIdentity,
    email: &str,
) -> KeyEmailDecision {
    match authority {
        KeyEmailAuthority::Caller | KeyEmailAuthority::NoGrants => KeyEmailDecision::Allow,
        KeyEmailAuthority::HasGrants if !agent_scoped => KeyEmailDecision::Deny(format!(
            "cannot issue a tenant-wide api key for {email}: it holds role grants and the key \
             would act with that operator's permissions; use your own email or a service \
             identity with no grants"
        )),
        KeyEmailAuthority::HasGrants if caller.role >= OperatorRole::Admin => {
            KeyEmailDecision::Allow
        }
        KeyEmailAuthority::HasGrants => KeyEmailDecision::NeedsAgentSubsetCheck,
    }
}

/// `true` when a credential of rank `target` may be managed by `caller`:
/// nobody acts on a credential or operator ranked above themselves.
pub(crate) fn caller_outranks_or_equals(caller: &OperatorRole, target: &OperatorRole) -> bool {
    caller >= target
}

/// Roles (`operators.role`) held by `email` in `tenant_id`, plus any platform
/// `superadmin` row for that email (those live in the system tenant).
async fn operator_roles_for_email(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    email: &str,
) -> Result<Vec<String>, ApiError> {
    let roles: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT role FROM operators \
         WHERE LOWER(email) = $1 AND (tenant_id = $2 OR role = 'superadmin')",
    )
    .bind(email.trim().to_lowercase())
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(roles)
}

/// 403 unless every operator role attached to `email` is at or below the
/// caller's rank. Unknown role strings fail closed.
fn ensure_email_not_outranking(
    caller: &OperatorIdentity,
    email: &str,
    roles: &[String],
) -> Result<(), ApiError> {
    for r in roles {
        match OperatorRole::from_str(r) {
            Some(rank) if caller_outranks_or_equals(&caller.role, &rank) => {}
            _ => {
                return Err(ApiError(AgentumError::PermissionDenied(format!(
                    "{email} belongs to an operator whose role ({r}) outranks yours ({})",
                    caller.role.as_str()
                ))))
            }
        }
    }
    Ok(())
}

/// Count the live `role_grants` rows `email` holds in `tenant_id`, directly or
/// through a group — the same grantee arms `scope_access::fetch_grants` reads.
async fn grant_count_for_email(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    email: &str,
) -> Result<i64, ApiError> {
    let n: i64 = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM role_grants rg \
         WHERE rg.tenant_id = $1 \
           AND (rg.expires_at IS NULL OR rg.expires_at > NOW()) \
           AND ( \
             (rg.grantee_kind = 'operator' AND LOWER(rg.grantee_id) = $2) \
             OR ( \
               rg.grantee_kind = 'group' \
               AND rg.grantee_id IN ( \
                 SELECT gm.group_id::text FROM group_memberships gm \
                 WHERE LOWER(gm.operator_email) = $2 \
               ) \
             ) \
           )",
    )
    .bind(tenant_id)
    .bind(email.trim().to_lowercase())
    .fetch_one(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(n)
}

/// Classify whose permissions a key for `email` in `tenant_id` would carry.
/// Fails with 403 when `email` belongs to an operator ranked above the caller
/// (an owner's or superadmin's email can only be used by that rank).
pub(crate) async fn classify_key_email(
    pool: &sqlx::AnyPool,
    caller: &OperatorIdentity,
    tenant_id: &str,
    email: &str,
) -> Result<KeyEmailAuthority, ApiError> {
    let email_lc = email.trim().to_lowercase();
    if caller.role.is_super_admin() || email_lc == caller.email.trim().to_lowercase() {
        return Ok(KeyEmailAuthority::Caller);
    }
    let roles = operator_roles_for_email(pool, tenant_id, &email_lc).await?;
    ensure_email_not_outranking(caller, &email_lc, &roles)?;
    if grant_count_for_email(pool, tenant_id, &email_lc).await? > 0 {
        Ok(KeyEmailAuthority::HasGrants)
    } else {
        Ok(KeyEmailAuthority::NoGrants)
    }
}

/// Refuse to issue a key (mint or rotate) whose email would give the caller
/// permissions they don't hold. See [`key_email_decision`] for the rules.
///
/// `agent_scope` is the key's agent binding (`None` for tenant-wide and
/// launcher keys). Exposed `pub(crate)` so other key-issuing paths (e.g.
/// `admin_bootstrap`) can apply the same rule.
pub(crate) async fn ensure_key_email_within_caller_authority(
    state: &AppState,
    caller: &OperatorIdentity,
    tenant_id: &str,
    email: &str,
    agent_scope: Option<&str>,
) -> Result<(), ApiError> {
    let authority = classify_key_email(&state.pool, caller, tenant_id, email).await?;
    match key_email_decision(authority, agent_scope.is_some(), caller, email) {
        KeyEmailDecision::Allow => Ok(()),
        KeyEmailDecision::Deny(msg) => Err(ApiError(AgentumError::PermissionDenied(msg))),
        KeyEmailDecision::NeedsAgentSubsetCheck => {
            let agent = agent_scope.unwrap_or_default();
            ensure_caller_covers_agent_key(state, caller, tenant_id, email, agent).await
        }
    }
}

/// For an agent-scoped key carrying another operator's email: the caller must
/// already hold every action that key would carry on the agent's project
/// (`scope_access::AGENT_SCOPED_KEY_ACTIONS` ∩ the email's grants there).
async fn ensure_caller_covers_agent_key(
    state: &AppState,
    caller: &OperatorIdentity,
    tenant_id: &str,
    email: &str,
    agent_id: &str,
) -> Result<(), ApiError> {
    use crate::middleware::scope_access::{
        effective_actions, effective_actions_for_op, ResourceRef, AGENT_SCOPED_KEY_ACTIONS,
    };
    let scope = state
        .agent_resolver
        .resolve(agent_id)
        .await
        .map_err(AgentumError::Database)?
        .filter(|s| s.tenant_id == tenant_id)
        .ok_or_else(|| {
            ApiError(AgentumError::PermissionDenied(format!(
                "agent {agent_id} has no project binding in this tenant; cannot issue a key \
                 for {email}"
            )))
        })?;
    let resource = ResourceRef::Project {
        tenant_id: tenant_id.to_string(),
        workspace_id: scope.workspace_id,
        project_id: scope.project_id,
        cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
            &state.workspaces_pg_pool,
            scope.workspace_id,
            tenant_id,
        )
        .await,
    };
    let target = effective_actions(&state.pool, email, tenant_id, &resource)
        .await
        .map_err(ApiError)?;
    let mine = effective_actions_for_op(state, caller, &resource)
        .await
        .map_err(ApiError)?;
    let missing: Vec<_> = target
        .iter()
        .filter(|a| AGENT_SCOPED_KEY_ACTIONS.contains(a) && !mine.contains(a))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(ApiError(AgentumError::PermissionDenied(format!(
            "cannot issue an agent key for {email}: it would carry {missing:?} on project {}, \
             which you do not hold",
            scope.project_id
        ))))
    }
}

/// 403 unless the caller may manage (revoke / rotate) a key of `key_role`
/// whose email belongs to operators with `owner_roles`: a key is ranked by
/// the higher of its own role and its owner's operator role.
fn ensure_may_manage_key(
    caller: &OperatorIdentity,
    key_id: &str,
    key_role: &str,
    owner_roles: &[String],
) -> Result<(), ApiError> {
    let key_rank = OperatorRole::from_str(key_role).ok_or_else(|| {
        ApiError(AgentumError::PermissionDenied(format!(
            "api_key {key_id} has an unrecognised role '{key_role}'"
        )))
    })?;
    if !caller_outranks_or_equals(&caller.role, &key_rank) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "cannot manage a {} key: caller has {} role",
            key_rank.as_str(),
            caller.role.as_str()
        ))));
    }
    for r in owner_roles {
        match OperatorRole::from_str(r) {
            Some(rank) if caller_outranks_or_equals(&caller.role, &rank) => {}
            _ => {
                return Err(ApiError(AgentumError::PermissionDenied(format!(
                    "cannot manage api_key {key_id}: it belongs to an operator whose role ({r}) \
                     outranks yours ({})",
                    caller.role.as_str()
                ))))
            }
        }
    }
    Ok(())
}

// ─── Internal helpers (mint-row extraction) ──────────────────────────────────

/// Outcome of `mint_api_key_row`. Mirrors the JSON response that
/// `create_api_key` builds — fields callers may need to embed in their own
/// response payloads.
///
/// `plaintext` is exposed **exactly once** by the mint operation and is
/// never read back from the database afterwards; callers MUST surface it
/// immediately in the HTTP response or discard.
pub(crate) struct MintedApiKey {
    pub key_id: String,
    pub plaintext: String,
    pub label: Option<String>,
    pub agent_scope: Option<String>,
    /// RFC 3339 string, exactly the value that gets returned in the
    /// `expires_at` field of the JSON response. `None` when the key is
    /// long-lived.
    pub expires_at: Option<String>,
}

/// Parse an optional RFC 3339 string into `Option<DateTime<Utc>>`, applying
/// the "must be in the future" constraint. Empty / `None` inputs return
/// `Ok(None)`. Used by both `create_api_key` and `register_agent`'s scoped-
/// key path so the validation is identical at every site.
pub(crate) fn parse_optional_expires_at(
    raw: Option<&str>,
) -> Result<Option<DateTime<Utc>>, ApiError> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    let Some(s) = trimmed else { return Ok(None) };
    let parsed: DateTime<Utc> = s.parse().map_err(|_| {
        ApiError(AgentumError::Config(
            "expires_at must be a valid RFC 3339 timestamp".into(),
        ))
    })?;
    if parsed <= Utc::now() {
        return Err(ApiError(AgentumError::Config(
            "expires_at must be in the future".into(),
        )));
    }
    Ok(Some(parsed))
}

/// Internal helper: insert a fresh `api_keys` row + emit `ApiKeyMinted`
/// audit. Extracted from `create_api_key` so
/// `register_agent`'s opt-in scoped-key path can mint a key without
/// duplicating the plaintext-gen / Argon2 / fingerprint / audit dance.
///
/// **Privilege guard contract.** The minted role is trusted as-is — this
/// helper does NOT enforce `minted_role <= caller.role`. Callers are
/// responsible for clamping or rejecting before calling. `create_api_key`
/// validates inside the handler; `register_agent` hard-codes
/// `OperatorRole::Operator` to keep agent-scoped keys at the SDK runtime
/// floor regardless of the caller's role.
///
/// Emits **exactly one** `ApiKeyMinted` audit event per call. Callers
/// must NOT also emit one in their wrapping handler — see the
/// audit-double-emit guard test in `crates/agentum-integration-tests/`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn mint_api_key_row(
    state: &Arc<AppState>,
    actor: &OperatorIdentity,
    tenant_id: &str,
    minted_role: OperatorRole,
    email: &str,
    agent_scope: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    ip_allow_cidrs: Option<Vec<IpNet>>,
    scope_features: Option<Vec<String>>,
    label: Option<String>,
) -> Result<MintedApiKey, ApiError> {
    let role = minted_role.as_str();

    let plaintext = generate_plaintext_key();
    let hash = argon2_hash(&plaintext)?;
    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&plaintext);
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    let ip_allow_cidrs_json: Option<String> = match ip_allow_cidrs.as_ref() {
        Some(cidrs) if !cidrs.is_empty() => {
            // Serialize as JSON array of strings; `IpNet` Display is the
            // canonical CIDR form middleware/auth.rs::parse_cidrs expects.
            let strs: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
            Some(serde_json::to_string(&strs).map_err(|e| {
                ApiError(AgentumError::Config(format!(
                    "failed to serialize ip_allow_cidrs: {e}"
                )))
            })?)
        }
        _ => None,
    };
    let scope_features_json: Option<String> = match scope_features.as_ref() {
        Some(f) if !f.is_empty() => Some(serde_json::to_string(f).map_err(|e| {
            ApiError(AgentumError::Config(format!(
                "failed to serialize scope_features: {e}"
            )))
        })?),
        _ => None,
    };
    let expires_at_rfc: Option<String> = expires_at.map(|dt| dt.to_rfc3339());

    // See create_api_key for the full sqlx::Any rationale on the two-path
    // INSERT split: TIMESTAMPTZ columns can't accept a typeless NULL
    // parameter on PG, so we emit SQL `NULL` inline when expires_at is
    // unset and bind a CAST(... AS TIMESTAMPTZ) when it is set.
    let agent_scope_s = agent_scope.as_deref().unwrap_or("");
    let ip_allow_cidrs_s = ip_allow_cidrs_json.as_deref().unwrap_or("");
    let scope_features_s = scope_features_json.as_deref().unwrap_or("");
    let label_s = label.as_deref().unwrap_or("");
    if let Some(ref exp) = expires_at_rfc {
        sqlx::query(
            "INSERT INTO api_keys \
             (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
              agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
              key_fingerprint) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), \
                     CAST($9 AS TIMESTAMPTZ), \
                     NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), $13)",
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(role)
        .bind(email)
        .bind(&hash)
        .bind(actor.actor())
        .bind(&now)
        .bind(agent_scope_s)
        .bind(exp)
        .bind(ip_allow_cidrs_s)
        .bind(scope_features_s)
        .bind(label_s)
        .bind(&fingerprint)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    } else {
        sqlx::query(
            "INSERT INTO api_keys \
             (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
              agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
              key_fingerprint) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULL, \
                     NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), $12)",
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(role)
        .bind(email)
        .bind(&hash)
        .bind(actor.actor())
        .bind(&now)
        .bind(agent_scope_s)
        .bind(ip_allow_cidrs_s)
        .bind(scope_features_s)
        .bind(label_s)
        .bind(&fingerprint)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    state.db_api_key_cache.invalidate_all();

    // Emit ApiKeyMinted audit row scoped to the *target* tenant. When a
    // SuperAdmin acts cross-tenant, the row carries `platform_actor: true`
    // + `actor_tenant_id` so the affected tenant's audit feed shows the
    // platform action without leaking SuperAdmin identity beyond email.
    let platform_actor = actor.role.is_super_admin() && tenant_id != actor.tenant_id;
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::ApiKeyMinted,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_scope.clone().unwrap_or_default(),
            session_id: String::new(),
            actor: actor.actor(),
            tool: "mint_api_key".to_string(),
            resource: format!("api_key://{id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: if platform_actor { 0.5 } else { 0.2 },
            detail: serde_json::json!({
                "key_id": id,
                "minted_role": role,
                "label": label,
                "agent_scope": agent_scope,
                "expires_at": expires_at_rfc,
                "platform_actor": platform_actor,
                "actor_tenant_id": actor.tenant_id,
            }),
            user_id: Some(actor.email.clone()),
            user_email: Some(actor.email.clone()),
            resource_id: Some(id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(MintedApiKey {
        key_id: id,
        plaintext,
        label,
        agent_scope,
        expires_at: expires_at_rfc,
    })
}

/// Revoke every active scoped api_key whose `agent_scope` matches the given
/// agent UUID within the given tenant. Idempotent: rows already revoked are
/// untouched. Returns the number of rows transitioned to revoked.
///
/// Wired into `kill_agent` and `quarantine_agent` so a
/// decommissioned agent's scoped credentials cannot continue to authenticate
/// against any plane that doesn't share the SDK route's status check.
/// **Suspend deliberately does NOT call this** — Suspend is a reversible
/// pause and api_keys are long-lived bootstrap credentials with no
/// auto-reissue path on Activate.
///
/// Caller-side audit: revocation here is silent at the row level. The
/// originating `kill_agent` / `quarantine_agent` handlers already emit a
/// state-transition audit event; the per-key `ApiKeyRevoked` granularity is
/// intentionally skipped (high-cardinality, low signal).
pub(crate) async fn revoke_scoped_keys_for_agent(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<u64, AgentumError> {
    let now = Utc::now().to_rfc3339();
    let result = sqlx::query(
        "UPDATE api_keys SET revoked_at = $1 \
         WHERE tenant_id = $2 AND agent_scope = $3 AND revoked_at IS NULL",
    )
    .bind(&now)
    .bind(tenant_id)
    .bind(agent_id)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(result.rows_affected())
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `POST /admin/api-keys` — mint a new API key.
///
/// Returns `{ id, plaintext_key, ... }`. The `plaintext_key` field is present
/// ONLY in this response and will never be retrievable again. Client code must
/// capture it immediately.
pub async fn create_api_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<CreateApiKeyRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    // An agent-scoped credential must never mint a key — least of all a
    // tenant-wide one, which would escape its agent binding.
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;

    let email = validate_email(&req.email)?;
    let role = validate_role(&req.role)?;
    let tenant_id = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| op.tenant_id.clone());

    // Tenant scoping: a non-SuperAdmin may only mint keys within their own
    // tenant. SuperAdmin bypasses this check.
    if !op.role.is_super_admin() && tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "cannot mint key for tenant {tenant_id}: caller is scoped to tenant {}",
            op.tenant_id
        ))));
    }

    // Privilege-escalation guard: the minted role must not exceed the
    // caller's own role. Without this, an Admin could mint a SuperAdmin key
    // and escalate indirectly.
    let minted_role = match role {
        "viewer" => OperatorRole::Viewer,
        "operator" => OperatorRole::Operator,
        "admin" => OperatorRole::Admin,
        "owner" => OperatorRole::Owner,
        "superadmin" => OperatorRole::SuperAdmin,
        _ => unreachable!("validate_role above restricts the value"),
    };
    if minted_role > op.role {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "cannot mint a {} key: caller has {} role",
            minted_role.as_str(),
            op.role.as_str()
        ))));
    }

    // Ensure the target tenant exists to avoid orphaned keys.
    let tenant_exists: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(&tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if tenant_exists == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }

    // Validate expires_at if provided. Reuses the shared helper so the
    // mint-at-register path applies identical validation.
    let expires_at = parse_optional_expires_at(req.expires_at.as_deref())?;

    // Validate CIDR entries if provided.
    let ip_allow_cidrs_parsed: Option<Vec<IpNet>> = match &req.ip_allow_cidrs {
        Some(cidrs) if !cidrs.is_empty() => {
            let mut parsed = Vec::with_capacity(cidrs.len());
            for cidr in cidrs {
                parsed.push(cidr.parse::<IpNet>().map_err(|_| {
                    ApiError(AgentumError::Config(format!("invalid CIDR: {cidr}")))
                })?);
            }
            Some(parsed)
        }
        _ => None,
    };

    let scope_features_vec: Option<Vec<String>> = req
        .scope_features
        .as_ref()
        .filter(|v| !v.is_empty())
        .cloned();

    let agent_scope = req
        .agent_scope
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let label = req
        .label
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 200 {
                Err(ApiError(AgentumError::Config(
                    "label must not exceed 200 characters".into(),
                )))
            } else {
                Ok(s.to_string())
            }
        })
        .transpose()?;

    // Enforce the deployment / per-tenant `allow_scoped_admin` setting. Only
    // applies when the caller actually asked for a scoped key — unscoped
    // tenant-wide keys are always permitted.
    if agent_scope.is_some()
        && !crate::routes::tenant_settings::effective_allow_scoped_admin(&state, &tenant_id).await?
    {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "scoped admin keys are disabled for tenant {tenant_id}"
        ))));
    }

    // ── Tier quota gate: max_api_keys per tenant ────────────────────────────
    // Resolved against the target tenant (not the operator's), so a
    // SuperAdmin minting on behalf of a free-tier tenant gets the free-tier
    // ceiling — preventing accidental overprovisioning during concierge
    // onboarding.
    let limits = crate::routes::tenant_settings::effective_limits(&state, &tenant_id).await?;
    let current_keys = crate::routes::quota::count_api_keys(&state, &tenant_id).await?;
    let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &tenant_id)
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let _ = crate::routes::quota::enforce_numeric_quota(
        &state,
        &tenant_id,
        &op.actor(),
        Some(&op.email),
        "max_api_keys",
        current_keys,
        limits.max_api_keys,
        &tier_label,
    )
    .await?;

    // Validate that the agent_scope refers to a real, non-deleted agent in
    // the target tenant. Without this, callers can mint keys scoped to
    // agents that don't exist (or live in a foreign tenant), which then 401
    // on every use — a footgun, and a weak cross-tenant probe vector.
    if let Some(ref scope_id) = agent_scope {
        // Additionally reject NEW key creation when the target
        // agent's workspace is in the 30-day soft-delete grace window
        // (frozen-during-grace model). Existing
        // keys keep working; new keys do NOT. The LEFT JOIN +
        // `workspace_archived` projection lets us distinguish the
        // "agent missing" 404 from the "workspace archived" 422.
        #[derive(sqlx::FromRow)]
        struct ScopeRow {
            agent_id: String,
            workspace_archived: i64,
        }
        let row: Option<ScopeRow> = sqlx::query_as::<_, ScopeRow>(
            "SELECT COALESCE(a.agent_id,'') AS agent_id, \
                    CASE WHEN p.deleted_at IS NOT NULL THEN 1 ELSE 0 END AS workspace_archived \
             FROM agents a \
             LEFT JOIN projects p ON p.project_id = a.project_id \
             WHERE a.agent_id = $1 AND a.tenant_id = $2 AND a.status != 'deleted'",
        )
        .bind(scope_id)
        .bind(&tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        match row {
            None => {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "agent_scope refers to unknown agent: {scope_id}"
                ))));
            }
            Some(r) if r.workspace_archived != 0 => {
                return Err(ApiError(AgentumError::Config(format!(
                    "workspace_archived: cannot mint API key for agent {} — owning workspace is in the soft-delete grace window",
                    r.agent_id
                ))));
            }
            Some(_) => {}
        }
    }

    // Email binding: the key acts with the `role_grants` of `email`, so the
    // caller may not borrow another operator's grants (or any email of an
    // operator ranked above them). Runs after the agent_scope validation so
    // the subset check sees a real agent.
    ensure_key_email_within_caller_authority(
        &state,
        &op,
        &tenant_id,
        &email,
        agent_scope.as_deref(),
    )
    .await?;

    // Mint via the shared helper. The helper performs the
    // INSERT, invalidates the api-key cache, and emits the single
    // `ApiKeyMinted` audit row. Do NOT also emit one here — that would
    // double-count, see the audit-double-emit guard in
    // `crates/agentum-integration-tests/tests/l07_scoped_keys.rs`.
    let created_at_for_response = Utc::now().to_rfc3339();
    let minted = mint_api_key_row(
        &state,
        &op,
        &tenant_id,
        minted_role,
        &email,
        agent_scope.clone(),
        expires_at,
        ip_allow_cidrs_parsed,
        scope_features_vec,
        label.clone(),
    )
    .await?;

    // Reserialize for the response shape so existing consumers see the
    // same JSON form they did before the helper extraction.
    let ip_allow_cidrs_json = req.ip_allow_cidrs.as_ref().and_then(|cidrs| {
        if cidrs.is_empty() {
            None
        } else {
            serde_json::to_string(cidrs).ok()
        }
    });
    let scope_features_json = req.scope_features.as_ref().and_then(|f| {
        if f.is_empty() {
            None
        } else {
            serde_json::to_string(f).ok()
        }
    });

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": minted.key_id,
            "tenant_id": tenant_id,
            "email": email,
            "role": role,
            "created_by": op.actor(),
            "created_at": created_at_for_response,
            "revoked_at": null,
            "last_used_at": null,
            "agent_scope": minted.agent_scope,
            "expires_at": minted.expires_at,
            "ip_allow_cidrs": ip_allow_cidrs_json,
            "scope_features": scope_features_json,
            "label": minted.label,
            "plaintext_key": minted.plaintext,
        })),
    ))
}

/// `GET /admin/api-keys` — list API keys (hashes never returned).
///
/// Tenant-scoped: `Admin` callers see only their own tenant's keys;
/// `SuperAdmin` sees all tenants.
pub async fn list_api_keys(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;

    // We decode manually here because sqlx::Any cannot reliably round-trip
    // nullable TEXT columns into `Option<String>` via `FromRow`: on Postgres
    // a NULL column carries SQL type `NULL` which fails the blanket
    // `Option<String>` decoder. `try_get` on a typed `Row` works because we
    // control the expected Rust type at each column.
    use sqlx::Row as _;
    let rows = if op.role.is_super_admin() {
        sqlx::query(
            "SELECT id, tenant_id, email, role, created_by, created_at, revoked_at, last_used_at, \
                    agent_scope, CAST(expires_at AS TEXT) AS expires_at, \
                    ip_allow_cidrs, scope_features, rotated_to_id, grace_until, label \
             FROM api_keys ORDER BY created_at DESC LIMIT 500",
        )
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?
    } else {
        sqlx::query(
            "SELECT id, tenant_id, email, role, created_by, created_at, revoked_at, last_used_at, \
                    agent_scope, CAST(expires_at AS TEXT) AS expires_at, \
                    ip_allow_cidrs, scope_features, rotated_to_id, grace_until, label \
             FROM api_keys WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 500",
        )
        .bind(&op.tenant_id)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?
    };

    let keys: Vec<ApiKeyRecord> = rows
        .iter()
        .map(|r| -> Result<ApiKeyRecord, sqlx::Error> {
            Ok(ApiKeyRecord {
                id: r.try_get::<String, _>("id")?,
                tenant_id: r.try_get::<String, _>("tenant_id")?,
                email: r.try_get::<String, _>("email")?,
                role: r.try_get::<String, _>("role")?,
                created_by: r.try_get::<Option<String>, _>("created_by").unwrap_or(None),
                created_at: r.try_get::<String, _>("created_at")?,
                revoked_at: r.try_get::<Option<String>, _>("revoked_at").unwrap_or(None),
                last_used_at: r
                    .try_get::<Option<String>, _>("last_used_at")
                    .unwrap_or(None),
                agent_scope: r
                    .try_get::<Option<String>, _>("agent_scope")
                    .unwrap_or(None),
                expires_at: r.try_get::<Option<String>, _>("expires_at").unwrap_or(None),
                ip_allow_cidrs: r
                    .try_get::<Option<String>, _>("ip_allow_cidrs")
                    .unwrap_or(None),
                scope_features: r
                    .try_get::<Option<String>, _>("scope_features")
                    .unwrap_or(None),
                rotated_to_id: r
                    .try_get::<Option<String>, _>("rotated_to_id")
                    .unwrap_or(None),
                grace_until: r
                    .try_get::<Option<String>, _>("grace_until")
                    .unwrap_or(None),
                label: r.try_get::<Option<String>, _>("label").unwrap_or(None),
            })
        })
        .collect::<Result<_, _>>()
        .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({
        "keys": keys,
        "total": keys.len(),
    })))
}

/// `DELETE /admin/api-keys/:id` — revoke an API key.
///
/// Idempotent on an already-revoked key (returns 200 with `revoked_at`
/// unchanged). Invalidates the full DB key cache so any cached
/// plaintext→identity mapping for this key is dropped immediately.
pub async fn revoke_api_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;

    use sqlx::Row as _;
    let row =
        sqlx::query("SELECT id, tenant_id, role, email, revoked_at FROM api_keys WHERE id = $1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?
            .ok_or_else(|| ApiError(AgentumError::NotFound(format!("api_key not found: {id}"))))?;

    let existing_id: String = row.try_get("id").map_err(AgentumError::Database)?;
    let key_tenant: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
    // Tenant scoping: non-SuperAdmin may only revoke keys in their own
    // tenant. Return 404 (not 403) so tenant-admins cannot enumerate the
    // existence of keys in foreign tenants.
    if !op.role.is_super_admin() && key_tenant != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "api_key not found: {id}"
        ))));
    }
    // Rank: nobody revokes a key ranked above themselves (an Admin cannot
    // revoke the owner's or a superadmin's key).
    let key_role: String = row.try_get("role").map_err(AgentumError::Database)?;
    let key_email: String = row.try_get("email").map_err(AgentumError::Database)?;
    let owner_roles = operator_roles_for_email(&state.pool, &key_tenant, &key_email).await?;
    ensure_may_manage_key(&op, &existing_id, &key_role, &owner_roles)?;
    let existing_revoked_at: Option<String> = row
        .try_get::<Option<String>, _>("revoked_at")
        .unwrap_or(None);

    let now = Utc::now().to_rfc3339();
    let was_already_revoked = existing_revoked_at.is_some();
    let revoked_at = if let Some(ts) = existing_revoked_at {
        ts
    } else {
        sqlx::query("UPDATE api_keys SET revoked_at = $1 WHERE id = $2")
            .bind(&now)
            .bind(&existing_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
        now
    };

    // Must happen AFTER the UPDATE commits so we don't race a concurrent
    // request that re-populates the cache with the pre-revoke identity.
    state.db_api_key_cache.invalidate_all();

    // Only emit audit on the actual state transition (active → revoked).
    // Idempotent re-revoke calls are silently no-op'd to keep the audit
    // feed clean; otherwise IaC retries would flood it.
    if !was_already_revoked {
        let platform_actor = op.role.is_super_admin() && key_tenant != op.tenant_id;
        state
            .recorder
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::ApiKeyRevoked,
                ts: chrono::Utc::now(),
                tenant_id: key_tenant.clone(),
                agent_id: String::new(),
                session_id: String::new(),
                actor: op.actor(),
                tool: "revoke_api_key".to_string(),
                resource: format!("api_key://{existing_id}"),
                outcome: "success".to_string(),
                rule_id: None,
                risk_score: if platform_actor { 0.5 } else { 0.2 },
                detail: serde_json::json!({
                    "key_id": existing_id,
                    "platform_actor": platform_actor,
                    "actor_tenant_id": op.tenant_id,
                }),
                user_id: Some(op.email.clone()),
                user_email: Some(op.email.clone()),
                resource_id: Some(existing_id.clone()),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;
    }

    Ok(Json(serde_json::json!({
        "id": existing_id,
        "revoked": true,
        "revoked_at": revoked_at,
    })))
}

/// `POST /admin/api-keys/:id/rotate` — rotate an API key.
///
/// Mints a new key inheriting role, tenant, scope, and features from the old
/// one. The old key is NOT revoked immediately — it stays valid until
/// `grace_until` expires (default 24h). Both keys authenticate during the
/// grace window.
pub async fn rotate_api_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(id): Path<String>,
    Json(req): Json<RotateApiKeyRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;

    // Validate the grace window up front: `chrono::Duration::seconds` panics
    // on out-of-range input, so an unbounded u64 must never reach it.
    let grace_seconds = req.grace_seconds.unwrap_or(86400);
    if grace_seconds > MAX_ROTATE_GRACE_SECONDS {
        return Err(ApiError(AgentumError::Config(format!(
            "grace_seconds must not exceed {MAX_ROTATE_GRACE_SECONDS} (one year)"
        ))));
    }

    use sqlx::Row as _;
    // CAST(expires_at AS TEXT): sqlx::Any cannot decode PG TIMESTAMPTZ natively.
    let row = sqlx::query(
        "SELECT id, tenant_id, role, email, revoked_at, rotated_to_id, \
                agent_scope, CAST(expires_at AS TEXT) AS expires_at, \
                ip_allow_cidrs, scope_features, label \
         FROM api_keys WHERE id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| ApiError(AgentumError::NotFound(format!("api_key not found: {id}"))))?;

    // Tenant scoping before we surface details about the key — 404 to avoid
    // leaking existence across tenants.
    let key_tenant: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
    if !op.role.is_super_admin() && key_tenant != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "api_key not found: {id}"
        ))));
    }

    if row
        .try_get::<Option<String>, _>("revoked_at")
        .unwrap_or(None)
        .is_some()
    {
        return Err(ApiError(AgentumError::Config(
            "cannot rotate a revoked key".into(),
        )));
    }
    if row
        .try_get::<Option<String>, _>("rotated_to_id")
        .unwrap_or(None)
        .is_some()
    {
        return Err(ApiError(AgentumError::Config(
            "key was already rotated".into(),
        )));
    }

    let tenant_id = key_tenant;
    let role: String = row.try_get("role").map_err(AgentumError::Database)?;
    let email: String = row.try_get("email").map_err(AgentumError::Database)?;
    let agent_scope: Option<String> = row
        .try_get::<Option<String>, _>("agent_scope")
        .unwrap_or(None);
    let expires_at: Option<String> = row
        .try_get::<Option<String>, _>("expires_at")
        .unwrap_or(None);
    let ip_allow_cidrs: Option<String> = row
        .try_get::<Option<String>, _>("ip_allow_cidrs")
        .unwrap_or(None);
    let scope_features: Option<String> = row
        .try_get::<Option<String>, _>("scope_features")
        .unwrap_or(None);
    let existing_label: Option<String> = row.try_get::<Option<String>, _>("label").unwrap_or(None);

    // Rotation hands the caller the NEW plaintext of a key that keeps the old
    // role, email and agent scope. So the caller must (a) not be outranked by
    // the key or its owner, and (b) be entitled to hold a key for that email —
    // otherwise rotating the owner's (or a peer's grant-carrying) key is a
    // credential takeover.
    let owner_roles = operator_roles_for_email(&state.pool, &tenant_id, &email).await?;
    ensure_may_manage_key(&op, &id, &role, &owner_roles)?;
    ensure_key_email_within_caller_authority(
        &state,
        &op,
        &tenant_id,
        &email,
        agent_scope.as_deref(),
    )
    .await?;

    // Bounded above by MAX_ROTATE_GRACE_SECONDS, so the cast and the
    // `Duration::seconds` call are in range; `checked_add_signed` guards the
    // date arithmetic itself.
    let grace_until = Utc::now()
        .checked_add_signed(chrono::Duration::seconds(grace_seconds as i64))
        .ok_or_else(|| ApiError(AgentumError::Config("grace_seconds out of range".into())))?
        .to_rfc3339();

    let new_plaintext = generate_plaintext_key();
    let new_hash = argon2_hash(&new_plaintext)?;
    let new_fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&new_plaintext);
    let new_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    // Same binding pattern as the mint handler — see comment there.
    //
    // Label transfer: the partial unique index on (tenant_id, label) is
    // scoped to non-revoked keys. During the grace window the old key is
    // still active, so we must clear its label before setting it on the new
    // key — otherwise the INSERT trips the unique constraint. Callers
    // querying by label will find the rotated_to key going forward.
    let agent_scope_s = agent_scope.as_deref().unwrap_or("");
    let ip_allow_cidrs_s = ip_allow_cidrs.as_deref().unwrap_or("");
    let scope_features_s = scope_features.as_deref().unwrap_or("");
    let label_s = existing_label.as_deref().unwrap_or("");
    if existing_label.is_some() {
        sqlx::query("UPDATE api_keys SET label = NULL WHERE id = $1")
            .bind(&id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    }
    if let Some(ref exp) = expires_at {
        sqlx::query(
            "INSERT INTO api_keys \
             (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
              agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
              key_fingerprint) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), \
                     CAST($9 AS TIMESTAMPTZ), \
                     NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), $13)",
        )
        .bind(&new_id)
        .bind(&tenant_id)
        .bind(&role)
        .bind(&email)
        .bind(&new_hash)
        .bind(op.actor())
        .bind(&now)
        .bind(agent_scope_s)
        .bind(exp)
        .bind(ip_allow_cidrs_s)
        .bind(scope_features_s)
        .bind(label_s)
        .bind(&new_fingerprint)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    } else {
        sqlx::query(
            "INSERT INTO api_keys \
             (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
              agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
              key_fingerprint) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULL, \
                     NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), $12)",
        )
        .bind(&new_id)
        .bind(&tenant_id)
        .bind(&role)
        .bind(&email)
        .bind(&new_hash)
        .bind(op.actor())
        .bind(&now)
        .bind(agent_scope_s)
        .bind(ip_allow_cidrs_s)
        .bind(scope_features_s)
        .bind(label_s)
        .bind(&new_fingerprint)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    sqlx::query("UPDATE api_keys SET rotated_to_id = $1, grace_until = $2 WHERE id = $3")
        .bind(&new_id)
        .bind(&grace_until)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // H4 — carry the key's plane binding (`purpose`, `enrol_scope`, and the
    // workspace/project/fleet stamp from migrations 136/209) onto the rotated
    // key. Without this a rotated launcher key silently loses its project
    // binding: it drops out of the project key list and `/device/enroll` stops
    // auto-binding devices to the project. Fail-soft: the new key row is
    // already committed, so a carry-over error must not turn a completed
    // rotation into a 500 that hides the new plaintext from the caller.
    if let Err(e) = sqlx::query(
        "UPDATE api_keys AS n SET purpose = o.purpose, enrol_scope = o.enrol_scope, \
                workspace_id = o.workspace_id, project_id = o.project_id, \
                fleet_id = o.fleet_id \
         FROM api_keys AS o \
         WHERE n.id = $1 AND o.id = $2",
    )
    .bind(&new_id)
    .bind(&id)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(
            old_key_id = %id,
            new_key_id = %new_id,
            error = %e,
            "api-key rotate: plane-binding carry-over failed (fail-soft)"
        );
    }

    state.db_api_key_cache.invalidate_all();

    // Cross-tenant SuperAdmin action — surface in the affected tenant's
    // audit feed as a platform-actor row. Non-SuperAdmins can never reach
    // this path with a foreign tenant_id (guarded earlier in the handler).
    let platform_actor = op.role.is_super_admin() && tenant_id != op.tenant_id;

    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::ApiKeyRotated,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.clone(),
            agent_id: agent_scope.clone().unwrap_or_default(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "rotate_api_key".to_string(),
            resource: format!("api_key://{id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: if platform_actor { 0.5 } else { 0.3 },
            detail: serde_json::json!({
                "old_key_id": id,
                "new_key_id": new_id,
                "grace_seconds": grace_seconds,
                "grace_until": grace_until,
                "platform_actor": platform_actor,
                "actor_tenant_id": op.tenant_id,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(new_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "new_key_id": new_id,
            "new_key_plaintext": new_plaintext,
            "old_key_id": id,
            "old_key_grace_until": grace_until,
        })),
    ))
}

// ─── Project-scoped api-key routes (R55) ─────────────────────────────────────
//
// An agent-scoped API key is a PROJECT concern (ADR-0022). These routes let a
// ProjectAdmin manage THEIR agent's keys without holding tenant-Admin, and
// guarantee they can never touch another project's keys:
//
//   * create  — forces `agent_scope = the project's agent_id`. A project
//               admin can never mint a tenant-wide or other-agent key here.
//   * list    — filters to `agent_scope = the project's agent_id`.
//   * revoke  — verifies the target key's `agent_scope` equals the project's
//   * rotate    agent_id (else 404), so a project admin can't act on another
//               project's key.
//
// All four are mounted under `/workspaces/:ws/projects/:p/api-keys*` and gated
// by `require_action(Action::ProjectKeyManage)` (route layer in
// `project_router`). The route layer proves the caller holds the action on the
// URL's project; these handlers add the `agent_scope`-binding invariant the
// middleware can't see (the request body / target key is opaque to it).
//
// The tenant `/tenant/api-keys` + `/admin/api-keys` routes are unchanged —
// tenant Admin still manages tenant-wide and cross-agent keys.

/// Resolve the single agent attached to `(workspace_id, project_id)` within
/// `tenant_id`, returning its `agent_id` (TEXT). 404 when the project has no
/// attached agent (pre-onboarding) or the project doesn't exist under the
/// declared workspace/tenant. Cross-project / cross-tenant guesses surface as
/// 404, never leaking existence.
async fn resolve_project_agent_id(
    state: &Arc<AppState>,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Result<String, ApiError> {
    use sqlx::Row as _;
    let row = sqlx::query(
        "SELECT a.agent_id \
         FROM agents a \
         JOIN projects p \
           ON p.project_id = a.project_id \
          AND p.tenant_id  = a.tenant_id \
          AND p.deleted_at IS NULL \
         WHERE a.tenant_id = $1 AND a.project_id = $2::uuid \
               AND p.workspace_id = $3::uuid AND a.status != 'deleted' \
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "no agent attached to project {project_id}"
        )))
    })?;
    row.try_get::<String, _>("agent_id")
        .map_err(|e| ApiError(AgentumError::Database(e)))
}

#[derive(Debug, Deserialize)]
pub struct ProjectCreateApiKeyRequest {
    pub email: String,
    /// Key expiration as RFC 3339 timestamp. After this time, the key returns 401.
    pub expires_at: Option<String>,
    /// JSON array of CIDR strings (e.g. `["10.0.0.0/8"]`).
    pub ip_allow_cidrs: Option<Vec<String>>,
    /// Feature restrictions (e.g. `["read_only"]`).
    pub scope_features: Option<Vec<String>>,
    /// Stable human-readable identifier for idempotent re-runs.
    pub label: Option<String>,
    /// H4 — what the key is for. Optional and backward compatible: absent is
    /// treated as [`ProjectKeyUseCase::Sdk`] (the legacy agent-scoped mint).
    /// `"launcher"` mints a key WITHOUT `agent_scope` (see
    /// [`project_key_agent_scope`]).
    #[serde(default)]
    pub use_case: Option<ProjectKeyUseCase>,
}

/// H4 — the use case a project-scoped key is minted for. Wire values are the
/// lowercase variant names (`"sdk"`, `"service"`, `"launcher"`), matching the
/// project API Keys page's `UseCase` union.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProjectKeyUseCase {
    /// SDK runtime key — scoped to the project's agent (legacy default).
    #[default]
    Sdk,
    /// Backend service / CI key — scoped to the project's agent.
    Service,
    /// Launcher / endpoint-daemon enrol key. The launcher enrols devices that
    /// host several agents (the `/launcher/enroll` agent AND the synthetic
    /// `device:<host>` agent), so it must NOT be pinned to one agent.
    Launcher,
}

impl ProjectKeyUseCase {
    fn as_str(self) -> &'static str {
        match self {
            ProjectKeyUseCase::Sdk => "sdk",
            ProjectKeyUseCase::Service => "service",
            ProjectKeyUseCase::Launcher => "launcher",
        }
    }
}

/// H4 — the `agent_scope` a project-scoped key is minted with. SDK/service keys
/// are pinned to the project's agent; launcher keys are never agent-scoped
/// (they stay project-bound via `api_keys.workspace_id/project_id` instead).
pub(crate) fn project_key_agent_scope(
    use_case: ProjectKeyUseCase,
    project_agent_id: Option<&str>,
) -> Option<String> {
    match use_case {
        ProjectKeyUseCase::Launcher => None,
        ProjectKeyUseCase::Sdk | ProjectKeyUseCase::Service => project_agent_id.map(str::to_string),
    }
}

/// H4 — `api_keys.purpose` for a project launcher key. Device-bearing projects
/// (`endpoint` / `infra`) get `launcher_enrol` so `/device/enroll` attributes
/// the device to the token and auto-binds it to the project (C3-EP-3 G1),
/// exactly like a `/launcher/enrol-token` mint. An `agent`-kind project keeps
/// the default `agent` purpose: `/device/enroll` rejects agent-kind projects,
/// so stamping `launcher_enrol` there would turn a working headless enrol into
/// a 400 `project_kind_mismatch`.
pub(crate) fn launcher_key_purpose(
    kind: agentum_core::models::project::ProjectKind,
) -> &'static str {
    use agentum_core::models::project::ProjectKind;
    match kind {
        ProjectKind::Endpoint | ProjectKind::Infra => "launcher_enrol",
        ProjectKind::Agent => "agent",
    }
}

/// H4 — authorise a launcher-key mint on `(workspace_id, project_id)` and return
/// the project's kind. The project must exist in the caller's tenant (404
/// otherwise) and the caller must hold `Action::WorkspaceProjectEnrol` — the
/// same bar `POST /launcher/enrol-token` applies. An unscoped launcher key can
/// address every agent in the tenant, so `ProjectKeyManage` alone (which
/// ProjectEditor holds) is deliberately NOT sufficient.
async fn authorize_launcher_key_mint(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Result<agentum_core::models::project::ProjectKind, ApiError> {
    let kind = crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
        &state.pool,
        workspace_id,
        project_id,
        tenant_id,
    )
    .await?
    .ok_or_else(|| ApiError(AgentumError::NotFound(format!("project {project_id}"))))?;
    let resource = crate::middleware::scope_access::ResourceRef::Project {
        tenant_id: tenant_id.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
            &state.workspaces_pg_pool,
            workspace_id,
            tenant_id,
        )
        .await,
    };
    let actions = crate::middleware::scope_access::effective_actions_for_op(state, op, &resource)
        .await
        .map_err(ApiError)?;
    if !actions.contains(&crate::middleware::scope_access::Action::WorkspaceProjectEnrol) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "project launcher key: workspace.project.enrol on project {project_id}"
        ))));
    }
    Ok(kind)
}

/// `POST /workspaces/:ws/projects/:p/api-keys` — mint an agent-scoped key for
/// the project's agent. `agent_scope` is forced to the project's agent_id; the
/// minted role is clamped to `Operator` (the SDK-runtime floor), matching
/// `register_agent`'s scoped-key path. Returns `{ id, plaintext_key, ... }`.
pub async fn create_project_api_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ProjectCreateApiKeyRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // An agent-scoped key must not mint keys: a `launcher` use case would hand
    // it an UNSCOPED key carrying its creator's grants.
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;

    let tenant_id = op.tenant_id.clone();
    let use_case = req.use_case.unwrap_or_default();
    // H4 — a launcher key is not bound to one agent, so it needs no attached
    // agent (an endpoint project has none until its first device enrols); it
    // is gated on the enrol action instead. SDK/service keys keep the legacy
    // "resolve the project's agent or 404" contract.
    let (project_agent_id, launcher_kind) = if use_case == ProjectKeyUseCase::Launcher {
        let kind =
            authorize_launcher_key_mint(&state, &op, &tenant_id, workspace_id, project_id).await?;
        (None, Some(kind))
    } else {
        (
            Some(resolve_project_agent_id(&state, &tenant_id, workspace_id, project_id).await?),
            None,
        )
    };
    let agent_scope = project_key_agent_scope(use_case, project_agent_id.as_deref());

    let email = validate_email(&req.email)?;
    // Email binding (see `ensure_key_email_within_caller_authority`): a
    // ProjectEditor must not mint a key carrying a workspace/tenant owner's
    // email and act with their grants.
    ensure_key_email_within_caller_authority(
        &state,
        &op,
        &tenant_id,
        &email,
        agent_scope.as_deref(),
    )
    .await?;
    let expires_at = parse_optional_expires_at(req.expires_at.as_deref())?;

    let ip_allow_cidrs_parsed: Option<Vec<IpNet>> = match &req.ip_allow_cidrs {
        Some(cidrs) if !cidrs.is_empty() => {
            let mut parsed = Vec::with_capacity(cidrs.len());
            for cidr in cidrs {
                parsed.push(cidr.parse::<IpNet>().map_err(|_| {
                    ApiError(AgentumError::Config(format!("invalid CIDR: {cidr}")))
                })?);
            }
            Some(parsed)
        }
        _ => None,
    };
    let scope_features_vec: Option<Vec<String>> = req
        .scope_features
        .as_ref()
        .filter(|v| !v.is_empty())
        .cloned();
    let label = req
        .label
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 200 {
                Err(ApiError(AgentumError::Config(
                    "label must not exceed 200 characters".into(),
                )))
            } else {
                Ok(s.to_string())
            }
        })
        .transpose()?;

    // Tier quota gate — same as the tenant create path.
    let limits = crate::routes::tenant_settings::effective_limits(&state, &tenant_id).await?;
    let current_keys = crate::routes::quota::count_api_keys(&state, &tenant_id).await?;
    let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &tenant_id)
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let _ = crate::routes::quota::enforce_numeric_quota(
        &state,
        &tenant_id,
        &op.actor(),
        Some(&op.email),
        "max_api_keys",
        current_keys,
        limits.max_api_keys,
        &tier_label,
    )
    .await?;

    // Force agent_scope to the project's agent_id (SDK/service) and clamp the
    // role to the SDK runtime floor (Operator), exactly like
    // `register_agent`'s scoped path — never mint a higher-privilege key from
    // here. Launcher keys (H4) carry no agent_scope; they are project-bound
    // via the stamp below instead.
    let created_at_for_response = Utc::now().to_rfc3339();
    let minted = mint_api_key_row(
        &state,
        &op,
        &tenant_id,
        OperatorRole::Operator,
        &email,
        agent_scope,
        expires_at,
        ip_allow_cidrs_parsed,
        scope_features_vec,
        label.clone(),
    )
    .await?;

    // H4 — stamp the launcher key with its project (and, for device-bearing
    // projects, the `launcher_enrol` purpose with a multi-device `fleet`
    // enrol scope so it is never single-shot revoked). The plaintext has not
    // left the server yet, so a failure here returns an error and the
    // half-written row is unusable.
    if let Some(kind) = launcher_kind {
        let purpose = launcher_key_purpose(kind);
        let enrol_scope = if purpose == "launcher_enrol" {
            "fleet"
        } else {
            ""
        };
        sqlx::query(
            "UPDATE api_keys SET purpose = $1, enrol_scope = NULLIF($2, ''), \
                    workspace_id = $3::uuid, project_id = $4::uuid \
             WHERE id = $5 AND tenant_id = $6",
        )
        .bind(purpose)
        .bind(enrol_scope)
        .bind(workspace_id.to_string())
        .bind(project_id.to_string())
        .bind(&minted.key_id)
        .bind(&tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        state.db_api_key_cache.invalidate_all();
    }

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": minted.key_id,
            "tenant_id": tenant_id,
            "email": email,
            "role": OperatorRole::Operator.as_str(),
            "created_by": op.actor(),
            "created_at": created_at_for_response,
            "revoked_at": null,
            "last_used_at": null,
            "agent_scope": minted.agent_scope,
            "expires_at": minted.expires_at,
            "label": minted.label,
            "use_case": use_case.as_str(),
            "plaintext_key": minted.plaintext,
        })),
    ))
}

/// `GET /workspaces/:ws/projects/:p/api-keys` — list keys scoped to the
/// project's agent only. Hashes are never returned.
pub async fn list_project_api_keys(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tenant_id = op.tenant_id.clone();
    // H4 — list the project agent's scoped keys AND the project's unscoped
    // launcher keys. A project with no attached agent yet (fresh endpoint
    // project) still lists its launcher keys instead of 404ing.
    let agent_id =
        resolve_project_agent_id_or_empty(&state, &tenant_id, workspace_id, project_id).await?;

    use sqlx::Row as _;
    let rows = sqlx::query(
        "SELECT id, tenant_id, email, role, created_by, created_at, revoked_at, last_used_at, \
                agent_scope, CAST(expires_at AS TEXT) AS expires_at, \
                ip_allow_cidrs, scope_features, rotated_to_id, grace_until, label \
         FROM api_keys WHERE tenant_id = $1 \
           AND ((agent_scope = $2 AND $2 <> '') \
                OR (agent_scope IS NULL AND project_id = $3::uuid)) \
         ORDER BY created_at DESC LIMIT 500",
    )
    .bind(&tenant_id)
    .bind(&agent_id)
    .bind(project_id.to_string())
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let keys: Vec<ApiKeyRecord> = rows
        .iter()
        .map(|r| -> Result<ApiKeyRecord, sqlx::Error> {
            Ok(ApiKeyRecord {
                id: r.try_get::<String, _>("id")?,
                tenant_id: r.try_get::<String, _>("tenant_id")?,
                email: r.try_get::<String, _>("email")?,
                role: r.try_get::<String, _>("role")?,
                created_by: r.try_get::<Option<String>, _>("created_by").unwrap_or(None),
                created_at: r.try_get::<String, _>("created_at")?,
                revoked_at: r.try_get::<Option<String>, _>("revoked_at").unwrap_or(None),
                last_used_at: r
                    .try_get::<Option<String>, _>("last_used_at")
                    .unwrap_or(None),
                agent_scope: r
                    .try_get::<Option<String>, _>("agent_scope")
                    .unwrap_or(None),
                expires_at: r.try_get::<Option<String>, _>("expires_at").unwrap_or(None),
                ip_allow_cidrs: r
                    .try_get::<Option<String>, _>("ip_allow_cidrs")
                    .unwrap_or(None),
                scope_features: r
                    .try_get::<Option<String>, _>("scope_features")
                    .unwrap_or(None),
                rotated_to_id: r
                    .try_get::<Option<String>, _>("rotated_to_id")
                    .unwrap_or(None),
                grace_until: r
                    .try_get::<Option<String>, _>("grace_until")
                    .unwrap_or(None),
                label: r.try_get::<Option<String>, _>("label").unwrap_or(None),
            })
        })
        .collect::<Result<_, _>>()
        .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({
        "keys": keys,
        "total": keys.len(),
    })))
}

/// Fetch the `agent_scope` of `key_id` within `tenant_id`, returning the
/// 404-on-mismatch error when it doesn't equal the project's agent_id. A
/// project admin must never act on another project's key.
async fn assert_key_belongs_to_project_agent(
    state: &Arc<AppState>,
    tenant_id: &str,
    key_id: &str,
    project_agent_id: &str,
    project_id: Uuid,
) -> Result<(), ApiError> {
    use sqlx::Row as _;
    let row = sqlx::query(
        "SELECT agent_scope, project_id::text AS project_id \
         FROM api_keys WHERE id = $1 AND tenant_id = $2",
    )
    .bind(key_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "api_key not found: {key_id}"
        )))
    })?;
    let scope: Option<String> = row
        .try_get::<Option<String>, _>("agent_scope")
        .unwrap_or(None);
    let key_project: Option<String> = row
        .try_get::<Option<String>, _>("project_id")
        .unwrap_or(None);
    if !key_belongs_to_project(
        scope.as_deref(),
        key_project.as_deref(),
        project_agent_id,
        project_id,
    ) {
        // 404 (not 403) — don't leak that the key exists in another project.
        return Err(ApiError(AgentumError::NotFound(format!(
            "api_key not found: {key_id}"
        ))));
    }
    Ok(())
}

/// H4 — does a key belong to this project? Either it is scoped to the project's
/// agent (SDK/service keys), or it is an unscoped key stamped with this
/// `project_id` (launcher keys). An empty `project_agent_id` (project with no
/// attached agent) never matches an agent-scoped key.
pub(crate) fn key_belongs_to_project(
    key_agent_scope: Option<&str>,
    key_project_id: Option<&str>,
    project_agent_id: &str,
    project_id: Uuid,
) -> bool {
    match key_agent_scope {
        Some(scope) => !project_agent_id.is_empty() && scope == project_agent_id,
        None => key_project_id
            .and_then(|p| Uuid::parse_str(p).ok())
            .is_some_and(|p| p == project_id),
    }
}

/// 404 unless `(workspace_id, project_id)` is a live project in `tenant_id`.
async fn ensure_project_in_workspace(
    state: &Arc<AppState>,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Result<(), ApiError> {
    crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
        &state.pool,
        workspace_id,
        project_id,
        tenant_id,
    )
    .await?
    .map(|_| ())
    .ok_or_else(|| ApiError(AgentumError::NotFound(format!("project {project_id}"))))
}

/// Resolve the project's agent for list/revoke/rotate, tolerating a project
/// with no attached agent (its launcher keys are still manageable). Returns
/// `""` when the project exists but has no agent.
async fn resolve_project_agent_id_or_empty(
    state: &Arc<AppState>,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Result<String, ApiError> {
    match resolve_project_agent_id(state, tenant_id, workspace_id, project_id).await {
        Ok(a) => Ok(a),
        Err(ApiError(AgentumError::NotFound(_))) => {
            ensure_project_in_workspace(state, tenant_id, workspace_id, project_id).await?;
            Ok(String::new())
        }
        Err(e) => Err(e),
    }
}

/// `DELETE /workspaces/:ws/projects/:p/api-keys/:id` — revoke a key, but only
/// if it is scoped to the project's agent (else 404). Delegates to the shared
/// [`revoke_api_key`] after the scope check.
pub async fn revoke_project_api_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    let tenant_id = op.tenant_id.clone();
    let agent_id =
        resolve_project_agent_id_or_empty(&state, &tenant_id, workspace_id, project_id).await?;
    assert_key_belongs_to_project_agent(&state, &tenant_id, &id, &agent_id, project_id).await?;
    revoke_api_key(State(state), Extension(op), Path(id)).await
}

/// `POST /workspaces/:ws/projects/:p/api-keys/:id/rotate` — rotate a key, but
/// only if it is scoped to the project's agent (else 404). Delegates to the
/// shared [`rotate_api_key`]; the rotated key inherits the same `agent_scope`.
pub async fn rotate_project_api_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, id)): Path<(Uuid, Uuid, String)>,
    Json(req): Json<RotateApiKeyRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    let tenant_id = op.tenant_id.clone();
    let agent_id =
        resolve_project_agent_id_or_empty(&state, &tenant_id, workspace_id, project_id).await?;
    assert_key_belongs_to_project_agent(&state, &tenant_id, &id, &agent_id, project_id).await?;
    rotate_api_key(State(state), Extension(op), Path(id), Json(req)).await
}

/// Project-scoped api-key sub-router. Mounted at the same prefix as the other
/// `/workspaces/:ws/projects/:p/*` routers, one `require_action` route layer
/// per route (gated on [`Action::ProjectKeyManage`]).
pub fn project_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::{delete, post};

    let gate = || {
        axum_middleware::from_fn_with_state(state.clone(), require_action(Action::ProjectKeyManage))
    };

    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/api-keys",
            post(create_project_api_key)
                .get(list_project_api_keys)
                .route_layer(gate()),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/api-keys/:id",
            delete(revoke_project_api_key).route_layer(gate()),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/api-keys/:id/rotate",
            post(rotate_project_api_key).route_layer(gate()),
        )
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, post};
    // Two paths, one handler set:
    //   `/tenant/api-keys`        — canonical tenant-plane path. Tenant
    //                                admins use this for self-service.
    //                                Handlers already enforce tenant-scope.
    //   `/admin/api-keys`         — back-compat alias. Older SDK clients
    //                                and the dashboard still call this.
    //                                Same handler set, identical behavior.
    // SuperAdmin's cross-tenant override (`is_super_admin()` bypass inside
    // the handlers) works on either path; the audit trail records the
    // operator + tenant regardless.
    axum::Router::new()
        .route("/tenant/api-keys", post(create_api_key).get(list_api_keys))
        .route("/tenant/api-keys/:id", delete(revoke_api_key))
        .route("/tenant/api-keys/:id/rotate", post(rotate_api_key))
        .route("/admin/api-keys", post(create_api_key).get(list_api_keys))
        .route("/admin/api-keys/:id", delete(revoke_api_key))
        .route("/admin/api-keys/:id/rotate", post(rotate_api_key))
}

// Re-export so the role enum is available to tests without an extra import path.
#[allow(dead_code)]
pub(crate) fn _role_type_marker(r: OperatorRole) -> OperatorRole {
    r
}

#[cfg(test)]
mod h4_launcher_key_tests {
    use super::*;
    use agentum_core::models::project::ProjectKind;

    #[test]
    fn use_case_absent_defaults_to_sdk() {
        let req: ProjectCreateApiKeyRequest =
            serde_json::from_value(serde_json::json!({ "email": "a@b.c" })).expect("parse");
        assert_eq!(req.use_case, None);
        assert_eq!(req.use_case.unwrap_or_default(), ProjectKeyUseCase::Sdk);
    }

    #[test]
    fn use_case_parses_all_wire_values() {
        for (wire, want) in [
            ("sdk", ProjectKeyUseCase::Sdk),
            ("service", ProjectKeyUseCase::Service),
            ("launcher", ProjectKeyUseCase::Launcher),
        ] {
            let req: ProjectCreateApiKeyRequest =
                serde_json::from_value(serde_json::json!({ "email": "a@b.c", "use_case": wire }))
                    .expect("parse");
            assert_eq!(req.use_case, Some(want));
            assert_eq!(want.as_str(), wire);
        }
    }

    #[test]
    fn use_case_unknown_value_is_rejected() {
        let r: Result<ProjectCreateApiKeyRequest, _> = serde_json::from_value(
            serde_json::json!({ "email": "a@b.c", "use_case": "superadmin" }),
        );
        assert!(r.is_err());
    }

    #[test]
    fn launcher_key_never_gets_agent_scope() {
        assert_eq!(
            project_key_agent_scope(ProjectKeyUseCase::Launcher, Some("agent-a")),
            None
        );
        assert_eq!(
            project_key_agent_scope(ProjectKeyUseCase::Launcher, None),
            None
        );
    }

    #[test]
    fn sdk_and_service_keys_stay_agent_scoped() {
        assert_eq!(
            project_key_agent_scope(ProjectKeyUseCase::Sdk, Some("agent-a")).as_deref(),
            Some("agent-a")
        );
        assert_eq!(
            project_key_agent_scope(ProjectKeyUseCase::Service, Some("agent-a")).as_deref(),
            Some("agent-a")
        );
    }

    #[test]
    fn launcher_purpose_is_enrol_only_for_device_bearing_projects() {
        assert_eq!(
            launcher_key_purpose(ProjectKind::Endpoint),
            "launcher_enrol"
        );
        assert_eq!(launcher_key_purpose(ProjectKind::Infra), "launcher_enrol");
        assert_eq!(launcher_key_purpose(ProjectKind::Agent), "agent");
    }

    #[test]
    fn key_belongs_to_project_matrix() {
        let p = Uuid::parse_str("11111111-1111-1111-1111-111111111111").expect("uuid");
        let other = "22222222-2222-2222-2222-222222222222";
        let p_s = p.to_string();
        // Agent-scoped key: only matches the project's own agent.
        assert!(key_belongs_to_project(Some("ag"), None, "ag", p));
        assert!(!key_belongs_to_project(Some("ag"), None, "other", p));
        // A project with no attached agent never matches an agent-scoped key.
        assert!(!key_belongs_to_project(Some(""), None, "", p));
        // Unscoped launcher key: matches on the project stamp only.
        assert!(key_belongs_to_project(None, Some(&p_s), "", p));
        assert!(!key_belongs_to_project(None, Some(other), "ag", p));
        // Unscoped tenant-wide key (no project stamp) is never a project key.
        assert!(!key_belongs_to_project(None, None, "ag", p));
    }
}

#[cfg(test)]
mod key_authority_tests {
    //! Pure rules behind the key-minting / rotate / revoke guards.
    use super::*;
    use crate::middleware::auth::PlatformRole;

    fn op(role: OperatorRole, email: &str) -> OperatorIdentity {
        let platform_role = if role.is_super_admin() {
            PlatformRole::SuperAdmin
        } else {
            PlatformRole::None
        };
        OperatorIdentity {
            email: email.into(),
            role,
            platform_role,
            tenant_id: "00000000-0000-0000-0000-0000000000a1".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    fn is_forbidden(e: &ApiError) -> bool {
        matches!(e.0, AgentumError::PermissionDenied(_))
    }

    #[test]
    fn tenant_wide_key_for_another_operators_email_is_denied() {
        // A ProjectEditor (role operator) or even a tenant Admin must not mint
        // a tenant-wide key that acts with a workspace/tenant owner's grants.
        for role in [
            OperatorRole::Operator,
            OperatorRole::Admin,
            OperatorRole::Owner,
        ] {
            let caller = op(role, "me@t.test");
            let d = key_email_decision(KeyEmailAuthority::HasGrants, false, &caller, "boss@t.test");
            assert!(matches!(d, KeyEmailDecision::Deny(_)), "{d:?}");
        }
    }

    #[test]
    fn own_email_and_service_identities_are_allowed() {
        let caller = op(OperatorRole::Operator, "me@t.test");
        for scoped in [false, true] {
            assert_eq!(
                key_email_decision(KeyEmailAuthority::Caller, scoped, &caller, "me@t.test"),
                KeyEmailDecision::Allow
            );
            assert_eq!(
                key_email_decision(KeyEmailAuthority::NoGrants, scoped, &caller, "ci@t.test"),
                KeyEmailDecision::Allow
            );
        }
    }

    #[test]
    fn agent_scoped_key_for_another_email_needs_admin_or_subset_check() {
        let admin = op(OperatorRole::Admin, "admin@t.test");
        assert_eq!(
            key_email_decision(KeyEmailAuthority::HasGrants, true, &admin, "owner@t.test"),
            KeyEmailDecision::Allow
        );
        let editor = op(OperatorRole::Operator, "editor@t.test");
        assert_eq!(
            key_email_decision(KeyEmailAuthority::HasGrants, true, &editor, "owner@t.test"),
            KeyEmailDecision::NeedsAgentSubsetCheck
        );
    }

    #[test]
    fn email_of_a_higher_ranked_operator_is_refused() {
        let admin = op(OperatorRole::Admin, "admin@t.test");
        let err = ensure_email_not_outranking(&admin, "owner@t.test", &["owner".into()])
            .expect_err("admin must not use the owner's email");
        assert!(is_forbidden(&err));
        let err = ensure_email_not_outranking(&admin, "root@p.test", &["superadmin".into()])
            .expect_err("admin must not use a superadmin's email");
        assert!(is_forbidden(&err));
        // Unknown stored roles fail closed.
        assert!(ensure_email_not_outranking(&admin, "x@t.test", &["wizard".into()]).is_err());
        // Peers and lower ranks are fine (the grants check runs separately).
        assert!(ensure_email_not_outranking(
            &admin,
            "peer@t.test",
            &["admin".into(), "viewer".into()]
        )
        .is_ok());
        let owner = op(OperatorRole::Owner, "owner@t.test");
        assert!(ensure_email_not_outranking(&owner, "o2@t.test", &["owner".into()]).is_ok());
    }

    #[test]
    fn admin_cannot_rotate_or_revoke_owner_or_superadmin_keys() {
        let admin = op(OperatorRole::Admin, "admin@t.test");
        // Key role above the caller.
        for key_role in ["owner", "superadmin"] {
            let err = ensure_may_manage_key(&admin, "k1", key_role, &[])
                .expect_err("key ranked above the caller");
            assert!(is_forbidden(&err), "{key_role}");
        }
        // An `admin`-role key that belongs to the owner is still the owner's.
        let err = ensure_may_manage_key(&admin, "k2", "admin", &["owner".into()])
            .expect_err("owner's key");
        assert!(is_forbidden(&err));
        // Unknown key role fails closed.
        assert!(ensure_may_manage_key(&admin, "k3", "root", &[]).is_err());
        // Own-rank and lower keys stay manageable.
        assert!(ensure_may_manage_key(&admin, "k4", "admin", &["admin".into()]).is_ok());
        assert!(ensure_may_manage_key(&admin, "k5", "operator", &[]).is_ok());
        // Owner and superadmin manage the owner's keys.
        let owner = op(OperatorRole::Owner, "owner@t.test");
        assert!(ensure_may_manage_key(&owner, "k6", "owner", &["owner".into()]).is_ok());
        let sa = op(OperatorRole::SuperAdmin, "root@p.test");
        assert!(ensure_may_manage_key(&sa, "k7", "superadmin", &["superadmin".into()]).is_ok());
    }

    #[test]
    fn rotate_grace_bound_keeps_duration_math_in_range() {
        // `chrono::Duration::seconds` panics past i64::MAX / 1000; the bound
        // must sit well inside that, and the addition must not overflow.
        let max = i64::try_from(MAX_ROTATE_GRACE_SECONDS).expect("fits in i64");
        assert!(Utc::now()
            .checked_add_signed(chrono::Duration::seconds(max))
            .is_some());
    }
}

#[cfg(test)]
mod key_email_db_tests {
    //! DB-backed checks of whose grants a key minted for an email carries.
    //! Need Postgres (`TEST_DATABASE_URL`, else the default localhost DSN);
    //! skip cleanly when it is unreachable.
    use super::*;
    use crate::middleware::auth::PlatformRole;

    const TENANT: &str = "00000000-0000-0000-0000-0000000000e1";

    async fn pool() -> Option<sqlx::AnyPool> {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .ok()?;
        let schema = format!("sec1b_keys_{}", Uuid::new_v4().simple());
        for sql in [
            format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""),
            format!("SET search_path TO \"{schema}\""),
            "CREATE TABLE operators (operator_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             email TEXT NOT NULL, role TEXT NOT NULL, is_active BOOLEAN NOT NULL DEFAULT TRUE)"
                .to_string(),
            "CREATE TABLE role_grants (grant_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             grantee_kind TEXT NOT NULL, grantee_id TEXT NOT NULL, role TEXT NOT NULL, \
             scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL, expires_at TIMESTAMPTZ)"
                .to_string(),
            "CREATE TABLE group_memberships (group_id TEXT NOT NULL, operator_email TEXT NOT NULL)"
                .to_string(),
        ] {
            sqlx::query(&sql).execute(&pool).await.ok()?;
        }
        Some(pool)
    }

    async fn seed_operator(pool: &sqlx::AnyPool, email: &str, role: &str, tenant: &str) {
        sqlx::query(
            "INSERT INTO operators (operator_id, tenant_id, email, role) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(email)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed operator");
    }

    async fn seed_grant(pool: &sqlx::AnyPool, kind: &str, grantee: &str, role: &str, scope: &str) {
        sqlx::query(
            "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
             scope_kind, scope_id) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(TENANT)
        .bind(kind)
        .bind(grantee)
        .bind(role)
        .bind(scope)
        .bind(Uuid::new_v4().to_string())
        .execute(pool)
        .await
        .expect("seed grant");
    }

    fn caller(role: OperatorRole, email: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: email.into(),
            platform_role: if role.is_super_admin() {
                PlatformRole::SuperAdmin
            } else {
                PlatformRole::None
            },
            role,
            tenant_id: TENANT.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    /// The finding: a ProjectEditor (operator role) minted a key carrying a
    /// workspace owner's email and acted with the owner's grants.
    #[tokio::test]
    async fn editor_cannot_mint_tenant_wide_key_for_workspace_owner_email() {
        let Some(pool) = pool().await else {
            eprintln!(
                "skip editor_cannot_mint_tenant_wide_key_for_workspace_owner_email: no Postgres"
            );
            return;
        };
        seed_operator(&pool, "wsowner@t.test", "operator", TENANT).await;
        seed_grant(
            &pool,
            "operator",
            "wsowner@t.test",
            "WorkspaceOwner",
            "workspace",
        )
        .await;
        let editor = caller(OperatorRole::Operator, "editor@t.test");
        let authority = classify_key_email(&pool, &editor, TENANT, "WSOwner@t.test")
            .await
            .expect("classify");
        assert_eq!(
            authority,
            KeyEmailAuthority::HasGrants,
            "case-insensitive grant match"
        );
        assert!(matches!(
            key_email_decision(authority, false, &editor, "wsowner@t.test"),
            KeyEmailDecision::Deny(_)
        ));
    }

    #[tokio::test]
    async fn admin_cannot_mint_with_the_owners_email() {
        let Some(pool) = pool().await else {
            eprintln!("skip admin_cannot_mint_with_the_owners_email: no Postgres");
            return;
        };
        seed_operator(&pool, "owner@t.test", "owner", TENANT).await;
        let admin = caller(OperatorRole::Admin, "admin@t.test");
        let err = classify_key_email(&pool, &admin, TENANT, "owner@t.test")
            .await
            .expect_err("owner email outranks an admin");
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "{err:?}"
        );
        // A platform superadmin's email (stored in another tenant) too.
        seed_operator(
            &pool,
            "root@p.test",
            "superadmin",
            "00000000-0000-0000-0000-000000000001",
        )
        .await;
        assert!(classify_key_email(&pool, &admin, TENANT, "root@p.test")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn group_mediated_grants_count_as_grants() {
        let Some(pool) = pool().await else {
            eprintln!("skip group_mediated_grants_count_as_grants: no Postgres");
            return;
        };
        let group = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO group_memberships (group_id, operator_email) VALUES ($1, $2)")
            .bind(&group)
            .bind("member@t.test")
            .execute(&pool)
            .await
            .expect("seed membership");
        seed_grant(&pool, "group", &group, "TenantOwner", "tenant").await;
        let admin = caller(OperatorRole::Admin, "admin@t.test");
        assert_eq!(
            classify_key_email(&pool, &admin, TENANT, "member@t.test")
                .await
                .expect("classify"),
            KeyEmailAuthority::HasGrants
        );
    }

    #[tokio::test]
    async fn own_email_service_identity_and_superadmin_are_allowed() {
        let Some(pool) = pool().await else {
            eprintln!("skip own_email_service_identity_and_superadmin_are_allowed: no Postgres");
            return;
        };
        seed_operator(&pool, "owner@t.test", "owner", TENANT).await;
        seed_grant(&pool, "operator", "admin@t.test", "TenantOwner", "tenant").await;
        let admin = caller(OperatorRole::Admin, "admin@t.test");
        assert_eq!(
            classify_key_email(&pool, &admin, TENANT, "admin@t.test")
                .await
                .expect("own"),
            KeyEmailAuthority::Caller
        );
        assert_eq!(
            classify_key_email(&pool, &admin, TENANT, "ci-runner@t.test")
                .await
                .expect("svc"),
            KeyEmailAuthority::NoGrants
        );
        let sa = caller(OperatorRole::SuperAdmin, "root@p.test");
        assert_eq!(
            classify_key_email(&pool, &sa, TENANT, "owner@t.test")
                .await
                .expect("sa"),
            KeyEmailAuthority::Caller
        );
    }

    #[tokio::test]
    async fn owner_key_rank_is_looked_up_for_revoke_and_rotate() {
        let Some(pool) = pool().await else {
            eprintln!("skip owner_key_rank_is_looked_up_for_revoke_and_rotate: no Postgres");
            return;
        };
        seed_operator(&pool, "owner@t.test", "owner", TENANT).await;
        let roles = operator_roles_for_email(&pool, TENANT, "Owner@T.test")
            .await
            .expect("lookup");
        assert_eq!(roles, vec!["owner".to_string()]);
        let admin = caller(OperatorRole::Admin, "admin@t.test");
        // The owner's key minted with role `admin` is still the owner's.
        assert!(ensure_may_manage_key(&admin, "k", "admin", &roles).is_err());
    }
}
