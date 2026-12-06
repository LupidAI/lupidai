//! Operator authentication middleware for the management API.
//!
//! # Authentication flow
//! 1. Next.js proxy verifies the dashboard session cookie (HS256 JWT).
//! 2. It then computes HMAC-SHA256 over `"<email>|<role>|<window>"` using the
//!    shared `operator_secret_hex` and injects the result as:
//!    `X-Agentum-Operator: <email>|<role>|<window>.<hmac_hex>`
//! 3. This middleware verifies that header and extracts email + role into
//!    `OperatorIdentity`, which is injected into request extensions.
//!
//! # RBAC
//! Use `require_role(&op, OperatorRole::Admin)` in handlers to enforce
//! minimum role levels. Returns 403 if the caller lacks the required role.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::{
    password_hash::{PasswordHash, PasswordVerifier},
    Argon2,
};
use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use serde_json::json;
use sha2::Digest;
use sha2::Sha256;

use crate::error::ApiError;
use crate::state::AppState;
use agentum_authn::OidcVerifier;
use agentum_core::{config::ApiKeyConfig, AgentumError, SYSTEM_TENANT_ID_STR};
use moka::future::Cache;

type HmacSha256 = Hmac<Sha256>;

/// Operator role — ordered from least to most privileged.
///
/// Hierarchy: `Viewer < Operator < Admin < Owner < SuperAdmin`.
///
/// * `Owner` is the one-per-tenant root account. RBAC-equivalent to `Admin`
///   for nearly all `require_role(Admin)` callsites (Owner > Admin in the
///   derived ordering, so they pass automatically), but conceptually marks
///   the tenant's billing/identity root. Enforced one-per-tenant by a
///   partial unique index (migration 079).
/// * `SuperAdmin` is platform-level. SuperAdmins have cross-tenant
///   visibility and can manage operators in any tenant. They are
///   intentionally invisible to regular `Admin` / `Owner` callers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperatorRole {
    Viewer = 0,
    Operator = 1,
    Admin = 2,
    /// Tenant-level root. One-per-tenant invariant enforced by partial
    /// unique index `idx_operators_one_owner_per_tenant` (migration 079).
    Owner = 3,
    /// Platform-level super administrator.
    ///
    /// - Can see and manage **all** tenants.
    /// - Can create/modify operators in any tenant.
    /// - Is **never** returned in queries issued by `Admin` / `Owner` callers.
    /// - Because `Ord` is derived, all existing `require_role(..., Admin)` calls
    ///   automatically accept `Owner` and `SuperAdmin` without modification.
    SuperAdmin = 4,
}

impl OperatorRole {
    /// Parse a role string into an [`OperatorRole`].
    ///
    /// Accepts the canonical lowercase forms (`"owner"`, `"admin"`, …). The
    /// match is case-insensitive so capitalized stored values such as the
    /// project `approval_threshold_role` column (`'Owner'` / `'Admin'`, per
    /// migration 161 / R30) resolve without a separate parser. Returns
    /// `None` for any unrecognized string.
    ///
    /// Named `from_str` to match the existing in-crate call sites
    /// (`middleware/auth.rs` parse paths) rather than the `FromStr` trait —
    /// this is a fallible `Option` parser, not the panicking trait shape.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "superadmin" => Some(Self::SuperAdmin),
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "operator" => Some(Self::Operator),
            "viewer" => Some(Self::Viewer),
            // RBAC-03a (D1): platform Support/Auditor sit at the BOTTOM of the
            // linear tenant scale — their cross-tenant power comes only from
            // the orthogonal platform plane (`PlatformRole`), never from this
            // linear rank. `tenantauditor` is a tenant-scoped viewer the BFF
            // already emits (auth.ts ROLE_HIERARCHY) but Rust rejected today,
            // causing a live 401. All three map to `Viewer` so they pass
            // `require_role(Viewer)` read gates but are denied tenant writes by
            // rank. Genuinely-unknown strings still return `None` (fail-closed
            // at all 3 call sites).
            "support" | "auditor" | "tenantauditor" => Some(Self::Viewer),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SuperAdmin => "superadmin",
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
        }
    }

    /// Returns `true` if this role is `SuperAdmin`.
    pub fn is_super_admin(&self) -> bool {
        matches!(self, Self::SuperAdmin)
    }

    /// Returns `true` if this role is `Owner` (the tenant-level root).
    /// SuperAdmins are *not* tenant Owners — they're platform-level and
    /// scope to the system tenant.
    pub fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }
}

/// Orthogonal **platform** authority dimension (RBAC-03, ADR design
/// `LUPID_RBAC_03_PLATFORM_ROLE_DESIGN.md`).
///
/// Distinct from the linear tenant [`OperatorRole`] scale: platform authority
/// comes from the verified identity (Zitadel role claim → HMAC `role` string),
/// tenant authority comes from `role_grants`. The two never collapse into one
/// axis. Evaluated as a short-circuit BEFORE the tenant plane.
///
/// * `None` — ordinary tenant operator, no cross-tenant authority.
/// * `Support` — cross-tenant READ + bounded remediation (agent suspend, alert
///   ack); no other writes.
/// * `Auditor` — pure cross-tenant READ.
/// * `SuperAdmin` — full cross-tenant authority on every plane.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PlatformRole {
    #[default]
    None,
    Support,
    Auditor,
    SuperAdmin,
}

impl PlatformRole {
    /// `true` for any platform operator (Support/Auditor/SuperAdmin).
    pub fn is_platform(&self) -> bool {
        !matches!(self, PlatformRole::None)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PlatformRole::None => "none",
            PlatformRole::Support => "support",
            PlatformRole::Auditor => "auditor",
            PlatformRole::SuperAdmin => "superadmin",
        }
    }

    /// Derive the platform dimension from the HMAC/DB/YAML role string (D1).
    /// Single source of truth for the role-string → `PlatformRole` mapping.
    pub fn from_role_str(s: &str) -> PlatformRole {
        match s.to_ascii_lowercase().as_str() {
            "superadmin" => PlatformRole::SuperAdmin,
            "support" => PlatformRole::Support,
            "auditor" => PlatformRole::Auditor,
            _ => PlatformRole::None,
        }
    }

    /// Authority rank for cross-check comparison (RBAC-03d). Higher rank
    /// subsumes lower-or-equal: SuperAdmin covers every platform role;
    /// Support and Auditor are sibling, narrower authorities that each
    /// only cover themselves. `None` covers only `None`.
    fn rank(&self) -> u8 {
        match self {
            PlatformRole::None => 0,
            PlatformRole::Auditor => 1,
            PlatformRole::Support => 1,
            PlatformRole::SuperAdmin => 2,
        }
    }

    /// `true` when `self` (the OIDC-backed authority) is sufficient to back
    /// the `asserted` HMAC platform role (RBAC-03d). SuperAdmin covers all;
    /// otherwise the OIDC authority must exactly match the asserted role.
    /// `None` asserted is always covered (no platform claim to check).
    pub fn covers(&self, asserted: PlatformRole) -> bool {
        if asserted == PlatformRole::None {
            return true;
        }
        if *self == PlatformRole::SuperAdmin {
            return true;
        }
        // Sibling Support/Auditor share rank 1 but are distinct authorities:
        // an auditor OIDC token must not back a support HMAC. Require exact
        // match below SuperAdmin.
        *self == asserted && self.rank() >= asserted.rank()
    }

    /// Compute the highest platform role backed by a set of OIDC role-key
    /// strings (the keys of the Zitadel project-roles claim). Case-insensitive
    /// via [`PlatformRole::from_role_str`]. Returns the highest-rank role
    /// present, else `None`. This is the agentum-api half of the RBAC-03d
    /// cross-check — authn returns the raw keys, the enum mapping stays here.
    pub fn highest_from_role_keys<I, S>(keys: I) -> PlatformRole
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        keys.into_iter()
            .map(|k| PlatformRole::from_role_str(k.as_ref()))
            .max_by_key(|r| r.rank())
            .unwrap_or(PlatformRole::None)
    }
}

/// The resolved operator identity, injected into request extensions by this middleware.
#[derive(Clone, Debug)]
pub struct OperatorIdentity {
    /// Operator email extracted from the verified `X-Agentum-Operator` header.
    pub email: String,
    /// Operator role.
    pub role: OperatorRole,
    /// Orthogonal platform authority (RBAC-03). Derived from the verified role
    /// string, distinct from the linear tenant `role`. Drives the platform
    /// short-circuit on the action plane and the system-tenant fence.
    pub platform_role: PlatformRole,
    /// Tenant scope for this request. Extracted from the `X-Tenant-ID` header;
    /// defaults to the system tenant UUID for backward compatibility.
    pub tenant_id: String,
    /// When set, this key may only operate on the specified agent.
    pub agent_scope: Option<String>,
    /// Key expiration. Middleware rejects requests after this timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Parsed CIDR allowlist. Middleware rejects requests from IPs outside these networks.
    pub ip_allow_cidrs: Option<Vec<IpNet>>,
    /// Feature-level restrictions (e.g. `["read_only", "audit_only"]`).
    pub scope_features: Option<Vec<String>>,
}

impl OperatorIdentity {
    /// Returns a short string suitable for audit log actor fields.
    pub fn actor(&self) -> String {
        format!("{}:{}", self.role.as_str(), self.email)
    }

    /// Platform operators (SuperAdmin/Support/Auditor) may READ across tenants.
    ///
    /// (RBAC-03a defines this; cross-tenant WRITE bypasses keep using
    /// `self.role.is_super_admin()` — SuperAdmin only. The scattered read-guard
    /// sweep that consumes this predicate is RBAC-03b.)
    pub fn can_read_all_tenants(&self) -> bool {
        self.platform_role.is_platform()
    }
}

/// Parse a JSON array of CIDR strings (e.g. `["10.0.0.0/8","192.168.1.0/24"]`) into `Vec<IpNet>`.
/// Returns `None` if the input is `None` or empty. Silently skips unparseable entries.
fn parse_cidrs(json_str: Option<&str>) -> Option<Vec<IpNet>> {
    let s = json_str?.trim();
    if s.is_empty() || s == "null" {
        return None;
    }
    let parsed: Vec<String> = serde_json::from_str(s).ok()?;
    if parsed.is_empty() {
        return None;
    }
    let nets: Vec<IpNet> = parsed.iter().filter_map(|c| c.parse().ok()).collect();
    if nets.is_empty() {
        None
    } else {
        Some(nets)
    }
}

/// Parse a timestamp coming out of the `api_keys` table.
///
/// Postgres stores `expires_at` as `TIMESTAMPTZ`, but `sqlx::Any` cannot
/// decode that type natively — the query uses `CAST(expires_at AS TEXT)`,
/// which on PG renders as `YYYY-MM-DD HH:MM:SS.ffffff+00` (space separator,
/// offset as `+00` instead of `+00:00`). That is **not** valid RFC 3339 and
/// `DateTime::<Utc>::from_str` rejects it — silently turning every
/// time-boxed key into a forever-valid key.
///
/// `grace_until` is stored as plain TEXT (`to_rfc3339()` output), so it
/// hits the RFC 3339 path. SQLite's `expires_at` is also plain TEXT with
/// RFC 3339 values on INSERT. So this helper tries RFC 3339 first (the
/// happy path for SQLite and `grace_until`), then falls back to PG's
/// `CAST AS TEXT` format.
pub(crate) fn parse_db_timestamp(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    // PG `CAST(timestamptz AS TEXT)`: "YYYY-MM-DD HH:MM:SS[.ffffff]±HH[:MM]".
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

/// Parse a JSON array of feature strings. Returns `None` if empty/null.
fn parse_features(json_str: Option<&str>) -> Option<Vec<String>> {
    let s = json_str?.trim();
    if s.is_empty() || s == "null" {
        return None;
    }
    let parsed: Vec<String> = serde_json::from_str(s).ok()?;
    if parsed.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

/// RBAC guard — call at the start of handlers that require a minimum role.
/// Returns a 403 ApiError if the caller's role is below `minimum`.
///
/// Because `OperatorRole` is `Ord`, `SuperAdmin >= Admin >= Operator >= Viewer`,
/// so all existing `require_role(..., Admin)` call sites accept SuperAdmin
/// without modification.
pub fn require_role(op: &OperatorIdentity, minimum: OperatorRole) -> Result<(), ApiError> {
    if op.role >= minimum {
        Ok(())
    } else {
        Err(ApiError(AgentumError::RoleInsufficient {
            required: minimum.as_str(),
            actual: op.role.as_str(),
        }))
    }
}

/// Strict SuperAdmin-only guard. Use this for routes that are exclusively
/// for platform super-admins (cross-tenant management, operator creation in
/// foreign tenants, etc.).
///
/// Unlike `require_role(&op, OperatorRole::Admin)`, this guard **rejects**
/// regular Admin callers — only `SuperAdmin` passes.
pub fn require_super_admin(op: &OperatorIdentity) -> Result<(), ApiError> {
    if op.role.is_super_admin() {
        Ok(())
    } else {
        Err(ApiError(AgentumError::RoleInsufficient {
            required: OperatorRole::SuperAdmin.as_str(),
            actual: op.role.as_str(),
        }))
    }
}

/// Platform-read guard (RBAC-03a, D5). Passes when the caller is any platform
/// operator (SuperAdmin **or** Support **or** Auditor), else 403.
///
/// Use on the GET/read `/superadmin/*` routes so Support/Auditor gain
/// cross-tenant read visibility in the platform console while destructive /
/// config platform ops stay reserved for [`require_super_admin`].
pub fn require_platform_read(op: &OperatorIdentity) -> Result<(), ApiError> {
    if op.platform_role.is_platform() {
        Ok(())
    } else {
        Err(ApiError(AgentumError::RoleInsufficient {
            required: "platform_read",
            actual: op.role.as_str(),
        }))
    }
}

/// Agent-scope guard. If the operator's key is scoped to a specific agent,
/// the request's agent_id must match. Unscoped keys pass unconditionally.
/// Returns 403 on mismatch.
pub fn require_agent_scope_match(
    op: &OperatorIdentity,
    request_agent_id: &str,
) -> Result<(), ApiError> {
    if let Some(ref scope) = op.agent_scope {
        if scope != request_agent_id {
            return Err(ApiError(AgentumError::PermissionDenied(format!(
                "api key is scoped to agent '{}', cannot operate on '{}'",
                scope, request_agent_id,
            ))));
        }
    }
    Ok(())
}

/// Reject scoped keys from tenant-wide operations (e.g. registering a new agent).
/// Returns 403 if the key has an agent_scope set.
pub fn reject_scoped_key(op: &OperatorIdentity) -> Result<(), ApiError> {
    if op.agent_scope.is_some() {
        return Err(ApiError(AgentumError::PermissionDenied(
            "scoped api keys cannot perform tenant-wide operations".into(),
        )));
    }
    Ok(())
}

/// `scope_features` enforcement for `read_only` API keys.
///
/// Returns 403 (`PermissionDenied`) if the operator's `scope_features` list
/// contains `"read_only"`. Call at the entry of every mutation handler
/// (PUT/POST/DELETE/PATCH). GET handlers must NOT call this guard — a
/// read-only key must remain able to read.
///
/// `scope_features` was previously a documented gimmick: the dashboard UI
/// exposed the toggle, `/whoami` echoed the value, and the DB column stored
/// it, but no route ever consulted it. A key minted with
/// `scope_features: ["read_only"]` had identical permissions to one without.
/// This helper is the enforcement point.
///
/// Unlike `require_role` / `reject_scoped_key`, this helper returns the
/// bare `AgentumError` rather than `ApiError` so it composes naturally
/// with both handlers that propagate `ApiError` (via `From`) and helper
/// functions that propagate `AgentumError`.
pub fn reject_read_only_for_mutation(op: &OperatorIdentity) -> Result<(), AgentumError> {
    if let Some(ref features) = op.scope_features {
        if features.iter().any(|f| f == "read_only") {
            return Err(AgentumError::PermissionDenied(
                "read_only api key cannot perform mutations".into(),
            ));
        }
    }
    Ok(())
}

/// Current time-window (5-minute buckets) for HMAC replay protection.
pub(crate) fn current_window() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    secs / 300
}

/// Compute HMAC-SHA256 over `message` using `key`. Returns hex string.
///
/// Returns `None` if `key` is empty (the only failure mode for HMAC-SHA256).
/// Callers in the auth hot-path treat `None` as an authentication failure so
/// a misconfigured/empty secret gracefully returns 401 rather than panicking.
pub(crate) fn hmac_hex(key: &[u8], message: &str) -> Option<String> {
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(message.as_bytes());
    Some(hex::encode(mac.finalize().into_bytes()))
}

/// Extract the client IP from request headers. Checks `X-Forwarded-For` (first hop)
/// then `X-Real-IP`. Returns `None` if neither header is present or parseable.
fn extract_client_ip(req: &Request<Body>) -> Option<IpAddr> {
    if let Some(xff) = req
        .headers()
        .get("X-Forwarded-For")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(first) = xff.split(',').next() {
            if let Ok(ip) = first.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    if let Some(real_ip) = req.headers().get("X-Real-IP").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = real_ip.trim().parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

/// Refuse a DB-backed API-key resolution whose `tenant_id` is empty.
///
/// The legacy YAML/HMAC operator path silently coerces an empty
/// `tenant_id` to `SYSTEM_TENANT_ID_STR` for backward compatibility,
/// but DB-backed keys must always carry an explicit tenant.
/// A single misconfigured DB row would otherwise silently grant cross-tenant
/// blast radius. Fail-closed with HTTP 401.
fn reject_if_empty_db_tenant(identity: &OperatorIdentity) -> Option<Response> {
    if identity.tenant_id.is_empty() {
        Some(ApiError(AgentumError::EmptyTenantOnDbKey).into_response())
    } else {
        None
    }
}

/// R39: refuse a resolved operator identity whose `tenant_id` is not a UUID.
///
/// Tenant IDs throughout the schema are `uuid` FK columns. Pre-R39, the
/// operator HMAC path accepted any string in the `tenant=` segment of the
/// signed header and pushed it to `sqlx`, where the FK violation surfaced as
/// an opaque HTTP 500. Now the middleware fails-closed with HTTP 400 +
/// `code: "invalid_tenant_id"` so callers get an actionable error.
///
/// The `SYSTEM_TENANT_ID_STR` constant is a valid UUID literal, so legacy
/// YAML/HMAC operators that target the system tenant keep working.
fn reject_if_non_uuid_tenant(identity: &OperatorIdentity) -> Option<Response> {
    if uuid::Uuid::parse_str(&identity.tenant_id).is_err() {
        Some(ApiError(AgentumError::BadRequest("invalid_tenant_id".into())).into_response())
    } else {
        None
    }
}

/// Header-only expiration check usable from handlers that resolve API keys
/// outside the tower middleware (e.g. `/audit/ingest`). Returns
/// `Err(ApiError(KeyExpired))` if the key is past its `expires_at`; `Ok(())`
/// otherwise. IP-allowlist enforcement still requires the full `Request<Body>`
/// path via `enforce_key_constraints`.
pub(crate) fn check_key_expiration(identity: &OperatorIdentity) -> Result<(), ApiError> {
    if let Some(exp) = identity.expires_at {
        if Utc::now() >= exp {
            return Err(ApiError(AgentumError::KeyExpired));
        }
    }
    Ok(())
}

/// Enforce key scoping constraints (expiration, IP allowlist) on a resolved identity.
/// Returns a 401 JSON response on failure, or `None` if all checks pass.
fn enforce_key_constraints(identity: &OperatorIdentity, req: &Request<Body>) -> Option<Response> {
    if let Some(exp) = identity.expires_at {
        if Utc::now() >= exp {
            return Some(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "api key expired", "code": "KEY_EXPIRED"})),
                )
                    .into_response(),
            );
        }
    }
    if let Some(ref cidrs) = identity.ip_allow_cidrs {
        match extract_client_ip(req) {
            Some(ip) => {
                if !cidrs.iter().any(|net| net.contains(&ip)) {
                    return Some(
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"error": "api key ip denied", "code": "KEY_IP_DENIED"})),
                        )
                            .into_response(),
                    );
                }
            }
            None => {
                // Fail-closed: can't determine IP but key requires IP allowlist
                return Some((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "api key ip denied", "code": "KEY_IP_DENIED", "hint": "source IP could not be determined"})),
                ).into_response());
            }
        }
    }
    None
}

/// Parse and verify the `X-Agentum-Operator` header.
///
/// Format: `<email>|<role>|<tenant_id>|<window>.<hmac_hex>`
/// Accepts current window or previous window (to handle clock skew).
///
/// The tenant_id is included in the HMAC payload so the signature is
/// cryptographically bound to the tenant scope — substituting X-Tenant-ID
/// without a matching signature will be rejected.
pub(crate) fn verify_operator_header(
    header: &str,
    secret: &[u8],
    allow_system_tenant_operators: bool,
) -> Option<OperatorIdentity> {
    // Split at last '.' to separate payload from HMAC
    let dot = header.rfind('.')?;
    let payload = &header[..dot];
    let provided_hmac = &header[dot + 1..];

    // Payload is `<email>|<role>|<tenant>|<window>` (legacy, 4 fields) OR
    // `<email>|<role>|<tenant>|<window>|<nonce>|<ts>` (VAULT-V5 freshness-bound,
    // 6 fields). The HMAC always covers the WHOLE payload, so when present the
    // nonce+ts are cryptographically bound — the change is purely additive and
    // 4-field headers verify exactly as before. None of the fields can contain
    // '|', so a full split is unambiguous. Only the window (index 3) is
    // form-specific; routes that need the nonce re-read it from the verified
    // header (it is trustworthy precisely because the HMAC matched).
    let parts: Vec<&str> = payload.split('|').collect();
    if parts.len() != 4 && parts.len() != 6 {
        return None;
    }

    // Verify against current window and previous window
    let window = current_window();
    let valid = [window, window.saturating_sub(1)].iter().any(|w| {
        if parts[3] != w.to_string().as_str() {
            return false;
        }
        let Some(expected) = hmac_hex(secret, payload) else {
            // Empty key — deny the request, don't panic
            return false;
        };
        // Constant-time comparison to prevent timing attacks
        constant_time_eq(expected.as_bytes(), provided_hmac.as_bytes())
    });

    if !valid {
        return None;
    }

    let email = parts[0].to_string();
    let role = OperatorRole::from_str(parts[1])?;
    // RBAC-03a (D1/R-CRIT3): derive the orthogonal platform dimension from the
    // SAME role string, BEFORE the GR-14 fence below. Must land atomically with
    // the fence swap — splitting would 401 support/auditor system-tenant
    // logins.
    let platform_role = PlatformRole::from_role_str(parts[1]);
    // tenant_id is now extracted from the verified HMAC payload — cryptographically bound.
    let tenant_id = parts[2].to_string();

    // GR-14 (rust half): the system tenant is the platform scope. The BFF
    // can mint system-tenant headers for mis-provisioned consoles
    // (frontend/proxy.ts:135 fallback — fixed separately in GR-14f), so the
    // verifier fails closed: only platform operators (SuperAdmin/Support/
    // Auditor) may claim SYSTEM_TENANT_ID_STR.
    //
    // The fence is config-gated (`allow_system_tenant_operators`, default
    // FALSE = fence active). Single-tenant/dev deployments operate under the
    // system tenant by design and set the flag true; multi-tenant SaaS must
    // leave it false.
    if !allow_system_tenant_operators
        && tenant_id == SYSTEM_TENANT_ID_STR
        && !platform_role.is_platform()
    {
        tracing::warn!(
            operator = %email,
            role = ?role,
            "rejected X-Agentum-Operator claiming the system tenant with a non-platform role"
        );
        return None;
    }

    Some(OperatorIdentity {
        email,
        role,
        platform_role,
        tenant_id,
        agent_scope: None,
        expires_at: None,
        ip_allow_cidrs: None,
        scope_features: None,
    })
}

/// The resolved **service-principal** identity (PDPC-B2), injected into request
/// extensions by [`service_auth_middleware`].
///
/// A service principal is a machine credential (the PDP bundle/manifest puller,
/// the R22 reverse proxy) — not a human operator. It carries only the tenant
/// scope, cryptographically bound by the service HMAC. Bundle/manifest pull
/// routes resolve the per-tenant policy store from this `tenant_id` rather than
/// from an `OperatorIdentity`, so a human Viewer can no longer read another
/// principal's published bundle.
#[derive(Clone, Debug)]
pub struct ServiceIdentity {
    /// Tenant scope extracted from the verified service header payload (or, for
    /// a device key, from the key's own `api_keys.tenant_id` row).
    pub tenant_id: String,
    /// R06 (issue #5 WS1) — `Some` when the caller authenticated with a
    /// per-device credential (`api_keys.purpose = 'device'`). Handlers MUST pin
    /// device- and agent-addressed resources to this scope (403 on mismatch).
    /// `None` for the shared service secret / per-agent HMAC / legacy paths.
    pub device: Option<DeviceScope>,
}

/// R06 — the device a per-device credential is bound to. Both fields come from
/// the server-side `api_keys` row (label `device:<device_id>`, `agent_scope` =
/// the synthetic device agent), never from the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceScope {
    pub device_id: String,
    pub agent_id: String,
}

impl ServiceIdentity {
    /// R06 — the 403 a device-scoped caller gets when it addresses another
    /// device's / agent's resource. `None` when the request is in scope or the
    /// caller is not device-scoped.
    pub fn device_scope_violation(
        &self,
        device_id: Option<&str>,
        agent_id: Option<&str>,
    ) -> Option<AgentumError> {
        let scope = self.device.as_ref()?;
        let device_ok = device_id.is_none_or(|d| d == scope.device_id);
        let agent_ok = agent_id.is_none_or(|a| a == scope.agent_id);
        if device_ok && agent_ok {
            None
        } else {
            Some(AgentumError::PermissionDenied(
                "device credential is not scoped to this resource".into(),
            ))
        }
    }
}

/// R06 — derive the [`DeviceScope`] of a DB key from its row metadata. Only a
/// `purpose = 'device'` row whose label is `device:<non-empty id>` and whose
/// `agent_scope` is non-empty qualifies; anything else is `None` (not a device
/// credential, so it is never accepted on the service plane).
pub(crate) fn device_scope_from_row(
    purpose: Option<&str>,
    label: Option<&str>,
    agent_scope: Option<&str>,
) -> Option<DeviceScope> {
    if purpose != Some(crate::routes::device::DEVICE_API_KEY_PURPOSE) {
        return None;
    }
    // R07: a key rotated by `/device/key/renew` keeps working through its
    // grace window under the label `device:<id>#rotated:<key_id>`.
    let rest = label?.strip_prefix("device:")?;
    let device_id = rest.split('#').next().unwrap_or("").trim();
    let agent_id = agent_scope?.trim();
    if device_id.is_empty() || agent_id.is_empty() {
        return None;
    }
    Some(DeviceScope {
        device_id: device_id.to_string(),
        agent_id: agent_id.to_string(),
    })
}

/// Parse and verify a service-principal `X-Agentum-Operator` header (PDPC-B2).
///
/// Shares the wire format with [`verify_operator_header`]
/// (`<email>|<role>|<tenant_id>|<window>.<hmac_hex>`, current/previous window),
/// but enforces two extra invariants that make the service plane
/// cryptographically distinct from the operator plane:
///
/// 1. The HMAC MUST validate under `service_secret`
///    (`AGENTUM_SERVICE_SECRET_HEX`), which is a different key than the operator
///    secret. An operator-secret HMAC therefore fails here, and a
///    service-secret HMAC fails in [`verify_operator_header`].
/// 2. The role field MUST equal the reserved
///    [`agentum_core::operator_hmac::SERVICE_ROLE`] value. An operator HMAC with
///    any human role (admin/viewer/…) signed with the *service* secret is still
///    rejected, so the role alone cannot be repurposed.
///
/// The GR-14 system-tenant fence does not apply: service principals are machine
/// credentials whose tenant is fixed by the signing puller, not chosen by a
/// human, so a service credential legitimately operates on the system tenant in
/// single-tenant deployments.
pub(crate) fn verify_service_header(
    header: &str,
    service_secret: &[u8],
) -> Option<ServiceIdentity> {
    let dot = header.rfind('.')?;
    let payload = &header[..dot];
    let provided_hmac = &header[dot + 1..];

    let window = current_window();
    let valid = [window, window.saturating_sub(1)].iter().any(|w| {
        let parts: Vec<&str> = payload.splitn(4, '|').collect();
        if parts.len() != 4 {
            return false;
        }
        if parts[3] != w.to_string().as_str() {
            return false;
        }
        let Some(expected) = hmac_hex(service_secret, payload) else {
            return false;
        };
        constant_time_eq(expected.as_bytes(), provided_hmac.as_bytes())
    });

    if !valid {
        return None;
    }

    let parts: Vec<&str> = payload.splitn(4, '|').collect();
    if parts.len() != 4 {
        return None;
    }
    // Reserved-role check: only the `service` role is accepted on this plane.
    if parts[1] != agentum_core::operator_hmac::SERVICE_ROLE {
        return None;
    }
    let tenant_id = parts[2].to_string();
    if tenant_id.is_empty() {
        return None;
    }

    Some(ServiceIdentity {
        tenant_id,
        device: None,
    })
}

/// Service-principal auth middleware (PDPC-B2) — guards the bundle/manifest pull
/// routes.
///
/// Accepts, in order:
/// 1. **Service credential** — an `X-Agentum-Operator` header signed with the
///    service secret and carrying the reserved `service` role. Injects a
///    [`ServiceIdentity`] and proceeds.
/// 2. **DUAL-ACCEPT (legacy)** — during the PDPC-B rollout window, any valid
///    operator credential (an `X-API-Key` OR an operator-secret
///    `X-Agentum-Operator` HMAC of any role) is also accepted, logged at `WARN`
///    as a deprecation. This keeps existing operator-authed pullers working
///    until they switch to the service credential (PDPC-B3). The accepted
///    operator identity's tenant is projected into a [`ServiceIdentity`] so the
///    downstream handler reads the same shape.
///
/// **PDPC-B6 — closing the window.** When `AGENTUM_SERVICE_AUTH_STRICT` is set
/// (`AppState::service_auth_strict == true`) the legacy fallback (step 2) is
/// DISABLED on this service-pull plane: only a valid service credential passes;
/// a legacy operator / `X-API-Key` credential → 401. The flag is operator-
/// controlled and defaults to false (window OPEN) so a not-yet-migrated fleet is
/// not broken — it is NOT a one-way removal. The flag only affects this
/// middleware; the operator / `live_stream` routes (behind `api_key_middleware`)
/// are untouched.
///
/// Both accepted paths inject a `ServiceIdentity` so the pull handlers are
/// agnostic to which credential authenticated the request.
/// VG-15-S3 — the `/service/policies/{agent_id}/bundle` route SEGMENT. The tower
/// layer runs BEFORE Axum path extraction, so `Path<String>` is unavailable in
/// [`service_auth_middleware`]; the `agent_id` is parsed off the raw
/// `req.uri().path()` against this segment. NOTE: `service_auth_middleware` is
/// layered INSIDE the `.nest("/api/v1", …)` in `lib.rs::build_router`, so the
/// path it sees is PREFIX-STRIPPED (`/service/policies/{id}/bundle`, without
/// `/api/v1`). We therefore match the segment anywhere in the path (tolerating
/// an optional `/api/v1` prefix) rather than a fixed leading prefix — otherwise
/// the per-agent verification is silently skipped and the engine 401s.
const SERVICE_POLICIES_BUNDLE_SEGMENT: &str = "/service/policies/";

/// Extract the `agent_id` segment from a service bundle-fetch URI path, i.e.
/// `[/api/v1]/service/policies/{agent_id}/bundle`. Returns `None` for any other
/// path (including the sibling `/service/devices/{id}/bundle` route, which stays
/// on the shared secret this slice). Only the single `{agent_id}` segment
/// between the segment marker and the `/bundle` suffix is accepted — a nested or
/// malformed path yields `None`.
fn extract_bundle_agent_id(path: &str) -> Option<&str> {
    let idx = path.find(SERVICE_POLICIES_BUNDLE_SEGMENT)?;
    let rest = &path[idx + SERVICE_POLICIES_BUNDLE_SEGMENT.len()..];
    let agent_id = rest.strip_suffix("/bundle")?;
    if agent_id.is_empty() || agent_id.contains('/') {
        return None;
    }
    Some(agent_id)
}

/// VG-15-S3 — look up an Agent-kind engine's PER-AGENT service secret (minted by
/// `mint_engine_agent_secrets`, stored AES-256-GCM-encrypted at rest) and return
/// the raw 32-byte HMAC key. Returns `None` on any miss (no row / decrypt error /
/// malformed hex) so the caller falls back to the shared secret. The stored
/// plaintext is the hex-encoded key, mirroring `AGENTUM_SERVICE_SECRET_HEX`, so
/// it is `hex::decode`d to raw bytes to match `state.service_secret`'s form.
/// R06 — resolve `key` as a per-device credential, using the shared
/// `db_api_key_cache` so the hot service routes (bundle poll, log shipping) do
/// not pay an Argon2 verify per request. Revocation propagates via the cache's
/// 60 s TTL plus the explicit `invalidate_all()` that every device-key revoke
/// already performs.
///
/// Returns the projected service identity plus the operator identity (for
/// expiry / IP-allowlist enforcement) for a live device key; `None` for an
/// unknown key, a non-device DB key, an empty-tenant row, or a DB error — the
/// caller then falls through to the pre-R06 chain.
/// R15 — result of checking an `X-API-Key` against the DB-backed key store on
/// the service plane.
#[derive(Debug)]
pub(crate) enum DeviceKeyLookup {
    /// A live per-device key: the service identity it grants plus its row.
    Device(Box<(ServiceIdentity, OperatorIdentity)>),
    /// Not a usable device key: unknown, revoked, not `purpose='device'`, or a
    /// row without a tenant. The caller falls through to the other credentials.
    NotDevice,
    /// The key store could not be consulted (Postgres error, pool timeout). The
    /// key may well be valid, so the caller must not answer 401 for it.
    Unavailable,
}

async fn resolve_device_service_identity(
    cache: &DbApiKeyCache,
    pool: &sqlx::AnyPool,
    key: &str,
) -> DeviceKeyLookup {
    let entry = match cache.get(key).await {
        Some(e) => e,
        None => match verify_db_api_key_full(key, pool).await {
            Ok(Some(m)) => {
                let entry = DbApiKeyCacheEntry {
                    id: m.id,
                    identity: m.identity,
                    device: m.device,
                    launcher_enrol: m.launcher_enrol,
                };
                cache.insert(key.to_string(), entry.clone()).await;
                entry
            }
            Ok(None) => return DeviceKeyLookup::NotDevice,
            Err(e) => {
                tracing::warn!(error = %e, "service auth: device-key lookup failed");
                return DeviceKeyLookup::Unavailable;
            }
        },
    };
    let Some(device) = entry.device.clone() else {
        return DeviceKeyLookup::NotDevice;
    };
    if entry.identity.tenant_id.is_empty() {
        return DeviceKeyLookup::NotDevice;
    }
    DeviceKeyLookup::Device(Box::new((
        ServiceIdentity {
            tenant_id: entry.identity.tenant_id.clone(),
            device: Some(device),
        },
        entry.identity,
    )))
}

/// The engine's per-agent service secret (VG-15). `Ok(None)` when there is no
/// usable row (absent, undecryptable, not hex); `Err` only when Postgres could
/// not be queried (R15: the caller must not turn that into a 401).
async fn per_agent_service_secret(
    state: &AppState,
    agent_id: &str,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let enc: Option<String> = sqlx::query_scalar(
        "SELECT service_secret_enc FROM engine_agent_secrets WHERE agent_id = $1",
    )
    .bind(agent_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(enc) = enc else {
        return Ok(None);
    };
    let decoded = state
        .encryptor
        .decrypt(&enc)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| hex::decode(s.trim()).ok());
    Ok(decoded)
}

/// R15 — the credential store (Postgres `api_keys` / `engine_agent_secrets`)
/// could not be consulted, so a presented key is neither accepted nor rejected.
/// Answer 503 + `Retry-After` so engines, SDKs and the console retry. A 401 here
/// made the endpoint audit shipper quarantine (drop) segments signed with a
/// valid device key whenever central's database blipped.
pub(crate) fn credential_store_unavailable() -> Response {
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": "Service Unavailable",
            "code": "CREDENTIAL_STORE_UNAVAILABLE",
            "hint": "The credential could not be checked right now; retry shortly."
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("5"),
    );
    resp
}

pub async fn service_auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let operator_header = req
        .headers()
        .get("X-Agentum-Operator")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let api_key = req
        .headers()
        .get("X-API-Key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // R06 (issue #5 WS1) — per-device credential. An endpoint engine presents
    // the durable device key minted at `/device/enroll` as `X-API-Key`; it is
    // the device's ONLY credential, so the deployment-wide
    // `AGENTUM_SERVICE_SECRET_HEX` never has to leave central. Tenant + device
    // scope come from the key's row. A device key counts as a service
    // credential, so it is accepted in strict mode too. A key that is not a
    // device key falls through to the existing chain unchanged.
    //
    // R15 — when the key store cannot be consulted, remember it and keep trying
    // the credentials that need no lookup (shared secret, legacy operator). If
    // none of them authenticates, answer 503 instead of 401: a 401 made the
    // engine's audit shipper drop segments signed with a valid device key.
    let mut credential_store_down = false;
    if let Some(key) = api_key.as_deref().filter(|v| !v.is_empty()) {
        match resolve_device_service_identity(&state.db_api_key_cache, &state.pool, key).await {
            DeviceKeyLookup::Device(found) => {
                let (identity, op) = *found;
                if let Some(denial) = enforce_key_constraints(&op, &req) {
                    return denial;
                }
                req.extensions_mut().insert(identity);
                return next.run(req).await;
            }
            DeviceKeyLookup::NotDevice => {}
            DeviceKeyLookup::Unavailable => credential_store_down = true,
        }
    }

    // VG-15-S3 — on the per-agent bundle-fetch plane
    // (`/service/policies/{agent_id}/bundle`), verify the engine's PER-AGENT
    // service secret FIRST so a secret-less engine (S5) never needs the shared
    // `AGENTUM_SERVICE_SECRET_HEX`. `agent_id` is parsed off the raw URI because
    // typed `Path` extraction has not run yet at the middleware layer.
    if let Some(hdr) = operator_header.as_deref() {
        if let Some(agent_id) = extract_bundle_agent_id(req.uri().path()).map(str::to_owned) {
            match per_agent_service_secret(&state, &agent_id).await {
                Ok(Some(per_agent_key)) => {
                    if let Some(identity) = verify_service_header(hdr, &per_agent_key) {
                        req.extensions_mut().insert(identity);
                        return next.run(req).await;
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "service auth: per-agent secret lookup failed");
                    credential_store_down = true;
                }
            }
        }
    }

    // 1. Service credential — the canonical (shared-secret) path. Kept as the
    //    fallback: an un-migrated engine still signs with the shared secret, and
    //    a per-agent miss above (no row / decrypt err / HMAC mismatch) lands here.
    if let Some(hdr) = operator_header.as_deref() {
        if let Some(identity) = verify_service_header(hdr, &state.service_secret) {
            req.extensions_mut().insert(identity);
            return next.run(req).await;
        }
    }

    // PDPC-B6 — strict mode closes the dual-accept window: the service
    // credential above was the only acceptable form. A legacy operator /
    // `X-API-Key` credential is rejected here BEFORE the fallback resolves, so a
    // human Viewer/operator key can no longer pull the bundle.
    if state.service_auth_strict {
        if credential_store_down {
            return credential_store_unavailable();
        }
        return service_strict_denied();
    }

    // 2. DUAL-ACCEPT legacy window: fall back to any valid operator credential.
    let legacy = resolve_operator_identity(
        api_key.as_deref(),
        operator_header.as_deref(),
        &state.api_keys,
        &state.operator_secret,
        state.allow_system_tenant_operators,
    );
    if let Some(op) = legacy {
        if op.tenant_id.is_empty() {
            return ApiError(AgentumError::EmptyTenantOnDbKey).into_response();
        }
        tracing::warn!(
            operator = %op.email,
            role = ?op.role,
            "PDPC-B2 dual-accept: bundle/manifest pull authenticated with a legacy operator \
             credential — migrate this puller to the service credential (AGENTUM_SERVICE_SECRET_HEX); \
             this window closes in PDPC-B6"
        );
        req.extensions_mut().insert(ServiceIdentity {
            tenant_id: op.tenant_id,
            device: None,
        });
        return next.run(req).await;
    }

    if credential_store_down {
        return credential_store_unavailable();
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "Unauthorized",
            "hint": "Provide a service credential (X-Agentum-Operator signed with the service secret)"
        })),
    )
        .into_response()
}

/// PDPC-B6 — the 401 returned by [`service_auth_middleware`] when strict mode is
/// on and the request did not present a valid service credential. Distinct hint
/// from the non-strict fall-through so an operator who flips the flag can see
/// why a previously-working legacy puller is now rejected.
fn service_strict_denied() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "Unauthorized",
            "code": "SERVICE_AUTH_STRICT",
            "hint": "AGENTUM_SERVICE_AUTH_STRICT is on: the legacy operator/X-API-Key dual-accept \
                     window is closed for bundle/manifest pulls. Provide a service credential \
                     (X-Agentum-Operator signed with AGENTUM_SERVICE_SECRET_HEX, role 'service')."
        })),
    )
        .into_response()
}

/// HTTP header carrying the operator's OIDC access/ID token (OPEN-18).
/// Forwarded by the BFF alongside the HMAC `X-Agentum-Operator` header once
/// N05 wires the Zitadel session token through. Present → the API verifies it
/// cryptographically and cross-checks the email against the HMAC payload.
pub(crate) const OIDC_TOKEN_HEADER: &str = "X-Agentum-Oidc-Token";

/// Like [`verify_operator_header`], but additionally validates the Zitadel
/// access/ID token in `oidc_token` against `oidc_verifier`, then cross-checks
/// that the token's `email` claim matches the HMAC-asserted email
/// (case-insensitive).
///
/// Returns `Err(AgentumError::InvalidToken(...))` if the OIDC check fails —
/// including a token that is present but invalid (bad signature, wrong
/// `iss`/`aud`, expired, unverifiable because the JWKS is unreachable, or no
/// operator audience configured). That holds with or without
/// `require_oidc`: a present token is verified or the request is rejected
/// (401), it is never ignored in favour of the HMAC alone.
/// When `oidc_token` is `None` and `require_oidc` is false, falls back to
/// pure-HMAC behaviour (migration window). When `require_oidc` is true and no
/// token is present, the request is rejected.
///
/// `Ok(None)` is returned when the HMAC itself does not validate — identical
/// to [`verify_operator_header`] returning `None`, so the caller can fall
/// through to the API-key / DB-key paths.
///
/// The GR-14r system-tenant fence inside [`verify_operator_header`] fires
/// first (this wrapper calls it before any OIDC work), so both fences compose.
pub(crate) async fn verify_operator_header_with_oidc(
    header: &str,
    secret: &[u8],
    allow_system_tenant_operators: bool,
    oidc_token: Option<&str>,
    oidc_verifier: &OidcVerifier,
    require_oidc: bool,
) -> Result<Option<OperatorIdentity>, AgentumError> {
    let identity = match verify_operator_header(header, secret, allow_system_tenant_operators) {
        Some(id) => id,
        None => return Ok(None),
    };

    match (oidc_token, require_oidc) {
        (Some(tok), _) => {
            // Token present: verify (signature, iss allowlist, aud, exp/nbf)
            // and cross-check the email claim. An INVALID token is always
            // rejected (401) — never silently downgraded to HMAC-only, in
            // strict mode or not.
            let claims = oidc_verifier
                .verify_operator_token(tok, &identity.email)
                .await?;
            // RBAC-03d (R-HIGH1): if the HMAC asserts a platform role, the
            // verified OIDC token must back it via the Zitadel project-roles
            // claim. A non-platform HMAC (PlatformRole::None) carries no
            // platform authority, so no claim check is required — tenant
            // authority is still governed by role_grants.
            if identity.platform_role.is_platform() {
                let oidc_backed =
                    PlatformRole::highest_from_role_keys(claims.zitadel_project_role_keys());
                if !oidc_backed.covers(identity.platform_role) {
                    tracing::warn!(
                        operator = %identity.email,
                        asserted = identity.platform_role.as_str(),
                        oidc_backed = oidc_backed.as_str(),
                        "rejected X-Agentum-Operator: HMAC-asserted platform role not backed by OIDC project-roles claim"
                    );
                    return Err(AgentumError::InvalidToken(format!(
                        "operator platform role not backed by oidc claim: hmac={} oidc={}",
                        identity.platform_role.as_str(),
                        oidc_backed.as_str()
                    )));
                }
            }
            Ok(Some(identity))
        }
        (None, true) => {
            // Strict mode: OIDC token required but missing.
            Err(AgentumError::InvalidToken(
                "operator request requires OIDC token (AGENTUM_REQUIRE_OIDC_FOR_OPERATOR=1)".into(),
            ))
        }
        (None, false) => {
            // Migration window: HMAC-only accepted.
            Ok(Some(identity))
        }
    }
}

/// F-34 — defense-in-depth: clamp the HMAC-asserted operator role to the
/// operator's real DB grant when the claimed email is a registered operator.
///
/// `verify_operator_header` proves the HMAC is authentic but trusts the
/// **self-asserted** `role` field. The shared `AGENTUM__OPERATOR_SECRET_HEX`
/// is therefore the only gate between a real low-privilege operator and a
/// `superadmin` claim — a DB `operator` could mint a `superadmin` token and
/// escalate cross-tenant (proven live).
///
/// This check is **asymmetric** to preserve the legacy trusted-service path:
///
/// * If the claimed email IS a registered (active) operator for the claimed
///   tenant and the claimed role **exceeds** the DB role, the request is
///   rejected (`PermissionDenied` → 403, `operator_role_exceeds_grant`). A
///   real operator can no longer escalate beyond its grant.
/// * (F-58) If the claimed email is NOT in the legacy `operators` table but
///   HOLDS one or more `role_grants` in the tenant (the normal grant-only
///   model), the claim is clamped to the highest verified grant — a grant-only
///   ProjectEditor can no longer self-assert `admin`/`superadmin`. Before this
///   extension such operators fell through to the service carve-out and kept
///   their self-asserted role (exploited live in Campaign C3).
/// * If the claimed email is NEITHER a DB operator NOR a grantee anywhere in
///   the tenant (a genuine trusted service / system caller — e.g. R22's
///   `admin@lupid.local`, CLI/system service accounts), the claimed role is
///   honored unchanged. The shared secret remains the trust boundary for the
///   legacy service plane; service emails are not required to hold grants
///   (F-36, by-design).
///
/// Returns `Ok(())` when the identity is allowed to stand (service path, or a
/// DB operator / grantee whose claim does not exceed its verified authority),
/// and `Err(..)` only when a real operator/grantee over-claims.
async fn enforce_operator_role_grant(
    identity: &OperatorIdentity,
    pool: &agentum_core::DbPool,
) -> Result<(), AgentumError> {
    // Single tenant-scoped lookup of the active operator's DB role. Matches the
    // `(LOWER(email), tenant_id)` keying used elsewhere (sdk.rs:899, groups.rs)
    // and ignores soft-deleted rows. `is_active` is BOOLEAN at runtime
    // (migration 031 converted the original SQLite-style INTEGER column).
    let db_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM operators \
         WHERE LOWER(email) = $1 AND tenant_id = $2 AND is_active = true \
         LIMIT 1",
    )
    .bind(identity.email.to_ascii_lowercase())
    .bind(&identity.tenant_id)
    .fetch_optional(pool)
    .await?;

    // Not in the legacy `operators` table. Before deciding this is a trusted
    // service caller, consult `role_grants` (the normal grant-only model). A
    // grant-only operator must be clamped to its highest verified grant too —
    // otherwise a ProjectEditor self-asserting `admin` rides through (F-58).
    let Some(db_role) = db_role else {
        return clamp_against_role_grants(identity, pool).await;
    };

    // A real operator. The claimed role must not exceed the DB grant.
    let Some(db_role) = OperatorRole::from_str(&db_role) else {
        // Unparseable stored role → fail closed for a registered operator.
        tracing::warn!(
            operator = %identity.email,
            stored_role = %db_role,
            "operator row has an unrecognized role string — rejecting escalation-eligible header"
        );
        return Err(AgentumError::PermissionDenied(
            "operator_role_exceeds_grant: stored operator role is unrecognized".into(),
        ));
    };

    if identity.role > db_role {
        tracing::warn!(
            operator = %identity.email,
            claimed = identity.role.as_str(),
            granted = db_role.as_str(),
            tenant = %identity.tenant_id,
            "F-34: rejected X-Agentum-Operator claiming a role above the operator's DB grant"
        );
        return Err(AgentumError::PermissionDenied(format!(
            "operator_role_exceeds_grant: claimed '{}' exceeds DB grant '{}'",
            identity.role.as_str(),
            db_role.as_str()
        )));
    }

    Ok(())
}

/// (F-58) Map a `role_grants.role` PascalCase string onto the linear
/// [`OperatorRole`] ladder for the HMAC-clamp comparison. Mirrors the cascade
/// mapping the resolver uses (`orchestrator_glue::cascade_role_from_grant_role`)
/// but targets the API-layer role ladder so the asserted HMAC role can be
/// bounded by the highest verified grant.
///
/// Owner-equivalent grants (tenant root / workspace owner) clamp at `Owner`;
/// `TenantSuperAdmin` is the only grant that authorizes a platform `SuperAdmin`
/// assertion. Unknown / unmapped role strings fail closed to `None` (the caller
/// treats that grant as conferring no clamp authority).
fn operator_role_from_grant_role(role_str: &str) -> Option<OperatorRole> {
    match role_str {
        "TenantSuperAdmin" => Some(OperatorRole::SuperAdmin),
        "TenantOwner" | "WorkspaceOwner" => Some(OperatorRole::Owner),
        "WorkspaceAdmin" | "ProjectAdmin" | "TenantAdmin" => Some(OperatorRole::Admin),
        "WorkspaceEditor" | "ProjectEditor" | "TenantOperator" => Some(OperatorRole::Operator),
        "WorkspaceViewer" | "ProjectViewer" | "TenantViewer" | "TenantAuditor" => {
            Some(OperatorRole::Viewer)
        }
        _ => None,
    }
}

/// (F-58) Clamp the HMAC-asserted role of an operator that holds NO legacy
/// `operators` row against its highest verified `role_grants` authority in the
/// tenant (any scope — tenant / workspace / project). This closes the gap where
/// a grant-only operator (the normal model) was treated as a trusted service
/// caller and kept its self-asserted role.
///
/// * Holds one or more grants and the claim **exceeds** the highest grant →
///   403 `operator_role_exceeds_grant`.
/// * Holds grants and the claim is at-or-below the highest → `Ok(())`.
/// * Holds NO grants anywhere in the tenant → genuine trusted-service / system
///   caller (R22's `admin@lupid.local`, CLI/system accounts). Preserve the
///   legacy carve-out (F-36): honor the claim, the shared secret is the trust
///   boundary for this plane.
///
/// A query error fails CLOSED for a header that asserts above `Viewer` (an
/// escalation-eligible claim is rejected rather than honored on a resolver
/// hiccup); a `Viewer`-or-below claim is harmless and passes.
async fn clamp_against_role_grants(
    identity: &OperatorIdentity,
    pool: &agentum_core::DbPool,
) -> Result<(), AgentumError> {
    let grant_roles: Vec<String> = match sqlx::query_scalar(
        "SELECT rg.role \
         FROM role_grants rg \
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
    .bind(&identity.tenant_id)
    .bind(identity.email.to_ascii_lowercase())
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            // Fail closed for escalation-eligible claims; let read-only claims
            // through so a resolver hiccup cannot lock out viewers.
            if identity.role > OperatorRole::Viewer {
                tracing::warn!(
                    operator = %identity.email,
                    tenant = %identity.tenant_id,
                    error = %e,
                    "F-58: role_grants clamp lookup failed; failing closed for above-viewer claim"
                );
                return Err(AgentumError::PermissionDenied(
                    "operator_role_exceeds_grant: could not verify role grants".into(),
                ));
            }
            return Ok(());
        }
    };

    // No grants anywhere in the tenant → genuine trusted-service caller. Keep
    // the legacy F-36 carve-out: honor the claim.
    if grant_roles.is_empty() {
        return Ok(());
    }

    // Highest verified grant on the OperatorRole ladder.
    let highest = grant_roles
        .iter()
        .filter_map(|r| operator_role_from_grant_role(r))
        .max();

    let Some(highest) = highest else {
        // Has grants but none map to a recognized role tier → confers no clamp
        // authority. Fail closed for escalation-eligible claims.
        if identity.role > OperatorRole::Viewer {
            tracing::warn!(
                operator = %identity.email,
                tenant = %identity.tenant_id,
                "F-58: grant-only operator holds no recognized role tier; rejecting above-viewer claim"
            );
            return Err(AgentumError::PermissionDenied(
                "operator_role_exceeds_grant: no recognized role grant backs the asserted role"
                    .into(),
            ));
        }
        return Ok(());
    };

    if identity.role > highest {
        tracing::warn!(
            operator = %identity.email,
            claimed = identity.role.as_str(),
            granted = highest.as_str(),
            tenant = %identity.tenant_id,
            "F-58: rejected X-Agentum-Operator claiming a role above the operator's highest verified grant"
        );
        return Err(AgentumError::PermissionDenied(format!(
            "operator_role_exceeds_grant: claimed '{}' exceeds highest verified grant '{}'",
            identity.role.as_str(),
            highest.as_str()
        )));
    }

    Ok(())
}

/// Constant-time byte slice equality (prevents timing side-channels).
/// R07 — constant-time string equality for fingerprint comparisons.
pub(crate) fn constant_time_str_eq(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

// ─── DB-backed API key cache ─────────────────────────────────────────────────

/// Cached successful DB API-key verification.
///
/// Stores the resolved identity plus the row id so the cache hit path can
/// fire-and-forget update `last_used_at` without re-hashing or re-selecting.
#[derive(Clone, Debug)]
pub struct DbApiKeyCacheEntry {
    pub id: String,
    pub identity: OperatorIdentity,
    /// R06 — `Some` iff the row is a per-device credential (see
    /// [`device_scope_from_row`]). Lets `service_auth_middleware` accept a
    /// cached device key without re-reading the row.
    pub device: Option<DeviceScope>,
    /// `true` iff the row is a launcher enrolment token
    /// (`api_keys.purpose = 'launcher_enrol'`). Such a key is confined to the
    /// enrolment routes ([`enrol_token_route_allowed`]) on every path,
    /// cache hit or miss.
    pub launcher_enrol: bool,
}

/// Process-local LRU keyed by the raw `X-API-Key` header value.
///
/// We use `moka::future::Cache` so the auth middleware (async) doesn't need to
/// block. TTL is short (60s) so revocation propagates quickly even without an
/// explicit invalidation; every mutation on `/admin/api-keys` additionally
/// calls `invalidate_all()` to close the window to one request max.
///
/// The key IS plaintext material and lives only in RAM of this process —
/// never persisted, never logged. This matches the security posture of the
/// YAML `api_keys:` list, where hashes sit on disk but plaintexts live in
/// client-side config files and memory only.
pub struct DbApiKeyCache {
    inner: Cache<String, DbApiKeyCacheEntry>,
}

impl DbApiKeyCache {
    pub fn new() -> Self {
        // 1024 entries is a comfortable ceiling — a single deployment is
        // expected to have ≤100 live API keys. Sized so an attacker cannot
        // fill the cache and evict legitimate callers.
        let inner = Cache::builder()
            .max_capacity(1024)
            .time_to_live(Duration::from_secs(60))
            .build();
        Self { inner }
    }

    pub async fn get(&self, key: &str) -> Option<DbApiKeyCacheEntry> {
        self.inner.get(key).await
    }

    pub async fn insert(&self, key: String, entry: DbApiKeyCacheEntry) {
        self.inner.insert(key, entry).await
    }

    /// Drop every entry. Call this after any revoke or create so stale
    /// identity mappings cannot be served.
    pub fn invalidate_all(&self) {
        self.inner.invalidate_all()
    }
}

impl Default for DbApiKeyCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Row shape loaded from the `api_keys` table for the auth hot path.
/// Only active (non-revoked) rows are selected.
#[derive(Clone, Debug)]
struct DbApiKeyRow {
    id: String,
    tenant_id: String,
    role: String,
    email: String,
    argon2_hash: String,
    agent_scope: Option<String>,
    expires_at: Option<String>,
    ip_allow_cidrs: Option<String>,
    scope_features: Option<String>,
    grace_until: Option<String>,
    /// R06 — `api_keys.purpose` / `label`, used to recognise device keys.
    purpose: Option<String>,
    label: Option<String>,
}

/// Deterministic, timing-safe index key derived from a plaintext API key.
///
/// Used by `verify_db_api_key` to narrow the candidate set on the DB side
/// (single indexed lookup) before spending Argon2 on the match. The
/// fingerprint is SHA-256 over a domain-separated input, truncated to 16
/// hex chars (64 bits) — collision space is 2^64, vanishingly rare for a
/// single-tenant api_keys table.
///
/// Timing safety: the fingerprint is a function of the plaintext the caller
/// sent, not of the stored hash. An attacker probing with a specific
/// plaintext already knows the plaintext, so narrowing by fingerprint
/// cannot leak information they don't already have.
pub fn compute_api_key_fingerprint(plaintext: &str) -> String {
    let mut hasher = sha2::Sha256::new();
    // Domain separator keeps this fingerprint space distinct from any other
    // sha256 hash used elsewhere in the codebase (audit hash chain, etc.).
    hasher.update(b"agentum:api_key:fp:v1|");
    hasher.update(plaintext.as_bytes());
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest[..8]);
    format!("{:016x}", u64::from_be_bytes(buf))
}

/// Verify a plaintext API key against DB-backed rows.
///
/// Fast path (migration 048+): compute a SHA-256 fingerprint over the
/// plaintext, SELECT the (typically single) row matching that fingerprint
/// via the partial index on `api_keys(key_fingerprint) WHERE revoked_at IS NULL`,
/// and run Argon2 over every candidate row without short-circuiting so the
/// response time doesn't leak which row (if any) matched.
///
/// Legacy fallback: rows minted before migration 048 carry `key_fingerprint
/// IS NULL`. If the fast-path result set is empty we scan the NULL-fingerprint
/// subset exactly as before — still O(N_legacy), but N_legacy shrinks to zero
/// as operators rotate keys. A production deployment with no pre-048 keys
/// pays a single Argon2 verify per cache miss.
///
/// Launcher enrolment tokens never match here: this is the general-purpose
/// verifier (audit ingest), and an enrol token is valid only on the enrolment
/// routes, which go through `api_key_middleware` and
/// [`enrol_token_route_allowed`].
pub(crate) async fn verify_db_api_key(
    api_key: &str,
    pool: &sqlx::AnyPool,
) -> Result<Option<(String, OperatorIdentity)>, sqlx::Error> {
    Ok(verify_db_api_key_full(api_key, pool)
        .await?
        .filter(|m| !m.launcher_enrol)
        .map(|m| (m.id, m.identity)))
}

/// R06 — a verified DB key plus the row metadata the service plane needs.
#[derive(Clone, Debug)]
pub(crate) struct DbKeyMatch {
    pub id: String,
    pub identity: OperatorIdentity,
    /// `Some` iff the row is a per-device credential.
    pub device: Option<DeviceScope>,
    /// `true` iff the row is a launcher enrolment token
    /// (`purpose = 'launcher_enrol'`).
    pub launcher_enrol: bool,
}

/// [`verify_db_api_key`] that also reports whether the key is a device key.
pub(crate) async fn verify_db_api_key_full(
    api_key: &str,
    pool: &sqlx::AnyPool,
) -> Result<Option<DbKeyMatch>, sqlx::Error> {
    let fingerprint = compute_api_key_fingerprint(api_key);

    // Fast path — indexed lookup by fingerprint.
    let rows = load_rows_by_fingerprint(pool, Some(&fingerprint)).await?;
    if let Some(hit) = argon2_verify_rows(api_key, &rows) {
        return Ok(Some(hit));
    }

    // Legacy fallback — rows inserted before migration 048 carry NULL.
    // `load_rows_by_fingerprint(None)` scans only the NULL subset, so a
    // clean (post-migration) database does zero extra work here.
    let legacy_rows = load_rows_by_fingerprint(pool, None).await?;
    Ok(argon2_verify_rows(api_key, &legacy_rows))
}

/// Fetch candidate rows from `api_keys`. If `fingerprint` is `Some`, uses the
/// partial index on `(key_fingerprint) WHERE revoked_at IS NULL`; if `None`,
/// fetches only rows with a NULL fingerprint (the legacy-migration subset).
async fn load_rows_by_fingerprint(
    pool: &sqlx::AnyPool,
    fingerprint: Option<&str>,
) -> Result<Vec<DbApiKeyRow>, sqlx::Error> {
    use sqlx::Row as _;
    // `expires_at` is TIMESTAMPTZ on PG but sqlx::Any cannot decode it; cast
    // to TEXT so both sqlite and PG surface it as a plain string. The other
    // TIMESTAMP-like columns are already TEXT on both backends.
    let sql_with_fp = "SELECT id, tenant_id, role, email, argon2_hash, \
                              agent_scope, CAST(expires_at AS TEXT) AS expires_at, \
                              ip_allow_cidrs, scope_features, grace_until, purpose, label \
                       FROM api_keys \
                       WHERE revoked_at IS NULL AND key_fingerprint = $1";
    let sql_without_fp = "SELECT id, tenant_id, role, email, argon2_hash, \
                                 agent_scope, CAST(expires_at AS TEXT) AS expires_at, \
                                 ip_allow_cidrs, scope_features, grace_until, purpose, label \
                          FROM api_keys \
                          WHERE revoked_at IS NULL AND key_fingerprint IS NULL";
    let raw_rows = match fingerprint {
        Some(fp) => sqlx::query(sql_with_fp).bind(fp).fetch_all(pool).await?,
        None => sqlx::query(sql_without_fp).fetch_all(pool).await?,
    };

    Ok(raw_rows
        .iter()
        .filter_map(|r| {
            Some(DbApiKeyRow {
                id: r.try_get::<String, _>("id").ok()?,
                tenant_id: r.try_get::<String, _>("tenant_id").ok()?,
                role: r.try_get::<String, _>("role").ok()?,
                email: r.try_get::<String, _>("email").ok()?,
                argon2_hash: r.try_get::<String, _>("argon2_hash").ok()?,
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
                grace_until: r
                    .try_get::<Option<String>, _>("grace_until")
                    .unwrap_or(None),
                purpose: r.try_get::<Option<String>, _>("purpose").unwrap_or(None),
                label: r.try_get::<Option<String>, _>("label").unwrap_or(None),
            })
        })
        .collect())
}

/// Iterate every row without short-circuiting so the caller's wall-clock
/// latency does not reveal which row (if any) matched. Returns the first
/// match, but the inner loop keeps verifying every remaining row.
fn argon2_verify_rows(api_key: &str, rows: &[DbApiKeyRow]) -> Option<DbKeyMatch> {
    let argon2 = Argon2::default();
    let mut found: Option<DbKeyMatch> = None;
    for row in rows.iter() {
        let Ok(parsed) = PasswordHash::new(&row.argon2_hash) else {
            continue;
        };
        if argon2.verify_password(api_key.as_bytes(), &parsed).is_ok() && found.is_none() {
            if let Some(role) = OperatorRole::from_str(&row.role) {
                let mut effective_expires = row.expires_at.as_deref().and_then(parse_db_timestamp);
                // Rotated keys have a grace_until that acts as an effective expiration.
                if let Some(grace_dt) = row.grace_until.as_deref().and_then(parse_db_timestamp) {
                    effective_expires = Some(match effective_expires {
                        Some(exp) if exp < grace_dt => exp,
                        _ => grace_dt,
                    });
                }
                found = Some(DbKeyMatch {
                    id: row.id.clone(),
                    identity: OperatorIdentity {
                        email: row.email.clone(),
                        role,
                        platform_role: PlatformRole::from_role_str(&row.role),
                        tenant_id: row.tenant_id.clone(),
                        agent_scope: row.agent_scope.clone(),
                        expires_at: effective_expires,
                        ip_allow_cidrs: parse_cidrs(row.ip_allow_cidrs.as_deref()),
                        scope_features: parse_features(row.scope_features.as_deref()),
                    },
                    device: device_scope_from_row(
                        row.purpose.as_deref(),
                        row.label.as_deref(),
                        row.agent_scope.as_deref(),
                    ),
                    launcher_enrol: row.purpose.as_deref() == Some(LAUNCHER_ENROL_KEY_PURPOSE),
                });
            }
        }
    }
    found
}

fn verify_api_key_header(api_key: &str, configs: &[ApiKeyConfig]) -> Option<OperatorIdentity> {
    let argon2 = Argon2::default();
    let mut found: Option<OperatorIdentity> = None;

    for cfg in configs {
        let Ok(parsed) = PasswordHash::new(&cfg.key_hash) else {
            continue;
        };
        // Always iterate every entry without short-circuiting on a match so that
        // the response time does not reveal *which* position in the list matched
        // (early-exit would leak match position via timing).  Note: total work
        // still scales linearly with list length — this only prevents position
        // leakage within a list of a given size.
        if argon2.verify_password(api_key.as_bytes(), &parsed).is_ok() && found.is_none() {
            if let Some(role) = OperatorRole::from_str(&cfg.role) {
                found = Some(OperatorIdentity {
                    email: cfg.email.clone(),
                    role,
                    platform_role: PlatformRole::from_role_str(&cfg.role),
                    tenant_id: cfg
                        .tenant_id
                        .clone()
                        .unwrap_or_else(|| agentum_core::SYSTEM_TENANT_ID_STR.to_string()),
                    agent_scope: None,
                    expires_at: None,
                    ip_allow_cidrs: None,
                    scope_features: None,
                });
            }
        }
    }

    found
}

pub(crate) fn resolve_operator_identity(
    api_key: Option<&str>,
    operator_header: Option<&str>,
    api_keys: &[ApiKeyConfig],
    operator_secret: &[u8],
    allow_system_tenant_operators: bool,
) -> Option<OperatorIdentity> {
    if let Some(api_key) = api_key.filter(|v| !v.is_empty()) {
        if let Some(identity) = verify_api_key_header(api_key, api_keys) {
            return Some(identity);
        }
    }

    operator_header
        .and_then(|hdr| verify_operator_header(hdr, operator_secret, allow_system_tenant_operators))
}

#[cfg(test)]
pub(crate) fn hash_api_key_for_tests(api_key: &str) -> String {
    let salt = SaltString::from_b64("MTIzNDU2Nzg5MGFiY2RlZg").expect("valid fixed test salt");
    Argon2::default()
        .hash_password(api_key.as_bytes(), &salt)
        .expect("argon2 hash generation should succeed")
        .to_string()
}

/// R07 (issue #7 / WS2) — the operator-plane routes a per-device credential
/// (`api_keys.purpose = 'device'`) may call. A device key authenticates as an
/// agent-scoped `Operator` identity, but it is the endpoint engine's ONLY
/// credential and lives on every enrolled host, so it must not double as a
/// general operator key. Everything the engine needs off the service plane is
/// listed here; any other route → 403. Paths are matched with or without the
/// `/api/v1` prefix (the middleware may run inside a `.nest`).
pub(crate) fn device_key_route_allowed(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let p = path.strip_prefix("/api/v1").unwrap_or(path);
    let segs: Vec<&str> = p.trim_matches('/').split('/').collect();
    match (method, segs.as_slice()) {
        // Session heartbeat (daemon heartbeat loop).
        (&Method::POST, ["sessions", _, "heartbeat"]) => true,
        // Policy invalidation SSE (daemon sse_client).
        (&Method::GET, ["policy", "stream"]) => true,
        // Legacy operator bundle pull (pre-R06 PDP path / shield-proxy legacy).
        (&Method::GET, ["policies", _]) => true,
        // R07 — device-key session + self-renewal.
        (&Method::POST, ["device", "session"]) => true,
        (&Method::POST, ["device", "key", "renew"]) => true,
        // R09 — the signed engine upgrade target.
        (&Method::GET, ["device", "engine", "target"]) => true,
        _ => false,
    }
}

/// R07 — for a device-key identity: 403 off the allowlist, else attach the
/// [`DeviceScope`] so device-key handlers can read it. No-op for other keys.
fn enforce_device_key_routes(
    device: Option<&DeviceScope>,
    req: &mut Request<Body>,
) -> Option<Response> {
    let scope = device?;
    if !device_key_route_allowed(req.method(), req.uri().path()) {
        tracing::warn!(
            device_id = %scope.device_id,
            method = %req.method(),
            path = %req.uri().path(),
            "device API key used on a non-device route — refused"
        );
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "device credential is not valid for this route",
                    "code": "device_key_route_forbidden"
                })),
            )
                .into_response(),
        );
    }
    req.extensions_mut().insert(scope.clone());
    None
}

/// `api_keys.purpose` of a launcher enrolment token (minted by
/// `POST /launcher/enrol-token` and Endpoint-project create).
pub(crate) const LAUNCHER_ENROL_KEY_PURPOSE: &str = "launcher_enrol";

/// Request extension `api_key_middleware` attaches when the caller
/// authenticated with a launcher enrolment token, so the enrolment handlers
/// can pin the request to the token's own project scope instead of resolving
/// the minting operator's grants on whatever project the body names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrolTokenAuth {
    /// `api_keys.id` of the authenticating enrol token.
    pub key_id: String,
}

/// The operator-plane routes a launcher enrolment token
/// (`api_keys.purpose = 'launcher_enrol'`) may call. An enrol token is stored
/// with role `operator` and the minting operator's email, and it is pasted
/// into install commands (`curl … | sudo sh`), so it must not double as a
/// general operator key carrying the minter's grants. It exists for exactly
/// two calls: the launcher/engine enrol and the device-row enrol. Everything
/// after enrolment runs on the per-device key (or the engine's own
/// credentials). Any other route → 403. Paths are matched with or without the
/// `/api/v1` prefix, like [`device_key_route_allowed`].
pub(crate) fn enrol_token_route_allowed(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let p = path.strip_prefix("/api/v1").unwrap_or(path);
    let segs: Vec<&str> = p.trim_matches('/').split('/').collect();
    matches!(
        (method, segs.as_slice()),
        (&Method::POST, ["launcher", "enroll"]) | (&Method::POST, ["device", "enroll"])
    )
}

/// For a launcher enrolment token: 403 off the enrolment routes, else attach
/// [`EnrolTokenAuth`] so the enrol handlers can pin the token's project scope.
/// No-op for every other key.
fn enforce_enrol_token_routes(
    key_id: &str,
    launcher_enrol: bool,
    req: &mut Request<Body>,
) -> Option<Response> {
    if !launcher_enrol {
        return None;
    }
    if !enrol_token_route_allowed(req.method(), req.uri().path()) {
        tracing::warn!(
            key_id = %key_id,
            method = %req.method(),
            path = %req.uri().path(),
            "launcher enrolment token used on a non-enrolment route — refused"
        );
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "enrolment token is not valid for this route",
                    "code": "enrol_token_route_forbidden"
                })),
            )
                .into_response(),
        );
    }
    req.extensions_mut().insert(EnrolTokenAuth {
        key_id: key_id.to_string(),
    });
    None
}

pub async fn api_key_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let api_key = req
        .headers()
        .get("X-API-Key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let header_value = req
        .headers()
        .get("X-Agentum-Operator")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    // OPEN-18 — optional OIDC token forwarded by the BFF alongside the
    // operator HMAC header. Used to cryptographically verify the operator
    // identity rather than trusting the HMAC-asserted email alone.
    let oidc_token = req
        .headers()
        .get(OIDC_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // API-key path first (YAML pre-configured keys). This credential is NOT
    // subject to OIDC cross-check — it carries its own identity binding.
    let mut resolved_identity: Option<OperatorIdentity> = api_key
        .as_deref()
        .filter(|v| !v.is_empty())
        .and_then(|key| verify_api_key_header(key, &state.api_keys));

    // Tracks whether `resolved_identity` came from the operator-HMAC plane (vs
    // a YAML or DB-backed API key, which carry their own identity binding). The
    // F-34 DB role-grant check applies ONLY to the HMAC plane: the self-asserted
    // `role` in the HMAC payload is the escalation surface this guards.
    let mut from_operator_hmac = false;

    // Operator-HMAC path. OPEN-18: when an OIDC token is present OR strict
    // mode is on, the email claim is cross-checked against the HMAC payload;
    // an OIDC failure (mismatch / invalid token / missing-in-strict-mode)
    // rejects the request with 401 rather than silently trusting the HMAC.
    if resolved_identity.is_none() {
        if let Some(hdr) = header_value.as_deref() {
            match verify_operator_header_with_oidc(
                hdr,
                &state.operator_secret,
                state.allow_system_tenant_operators,
                oidc_token.as_deref(),
                &state.oidc_verifier,
                state.require_oidc_for_operator,
            )
            .await
            {
                Ok(id) => {
                    from_operator_hmac = id.is_some();
                    resolved_identity = id;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "OPEN-18: operator OIDC verification failed");
                    return ApiError(e).into_response();
                }
            }
        }
    }

    if let Some(mut identity) = resolved_identity {
        // Close the silent SYSTEM_TENANT elevation on the
        // YAML/HMAC path. A YAML `api_keys:` entry whose `tenant_id:` is
        // omitted (= `None` -> empty string) used to be coerced to
        // `SYSTEM_TENANT_ID_STR`, silently granting that key cross-tenant
        // SuperAdmin blast radius. Now it fails closed with 401 unless the
        // operator explicitly opts back into the legacy behavior via
        // `AGENTUM_LEGACY_EMPTY_TENANT_YAML_KEYS=1` during migration.
        if identity.tenant_id.is_empty() {
            let legacy = std::env::var("AGENTUM_LEGACY_EMPTY_TENANT_YAML_KEYS")
                .ok()
                .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
            if legacy {
                tracing::warn!(
                    operator = %identity.email,
                    role = ?identity.role,
                    "AGENTUM_LEGACY_EMPTY_TENANT_YAML_KEYS=1 — coercing empty tenant_id to SYSTEM_TENANT. \
                     Set an explicit tenant_id in your api_keys config and remove this env var."
                );
                identity.tenant_id = SYSTEM_TENANT_ID_STR.to_string();
            } else {
                tracing::warn!(
                    operator = %identity.email,
                    role = ?identity.role,
                    "rejected YAML/HMAC key with empty tenant_id (set tenant_id in api_keys config, \
                     or AGENTUM_LEGACY_EMPTY_TENANT_YAML_KEYS=1 for one-release migration)"
                );
                return ApiError(AgentumError::EmptyTenantOnDbKey).into_response();
            }
        }
        // R39: reject non-UUID tenant_id at the auth boundary so FK
        // violations don't surface as opaque 500s.
        if let Some(denial) = reject_if_non_uuid_tenant(&identity) {
            return denial;
        }
        // F-34 (defense-in-depth): the operator-HMAC `role` is self-asserted.
        // For a registered DB operator, clamp the claim to the actual grant so
        // a real low-privilege operator cannot mint a higher-privilege token.
        // Service/system callers (not in `operators`) keep the legacy path.
        if from_operator_hmac {
            if let Err(e) = enforce_operator_role_grant(&identity, &state.pool).await {
                return ApiError(e).into_response();
            }
        }
        req.extensions_mut().insert(identity);
        return next.run(req).await;
    }

    // YAML keys / HMAC both failed. If the caller presented an API key, give
    // DB-backed keys a chance — this is the runtime-provisioning path.
    if let Some(key) = api_key.as_deref().filter(|v| !v.is_empty()) {
        // Cache hit — no DB round-trip, no Argon2.
        if let Some(entry) = state.db_api_key_cache.get(key).await {
            let identity = entry.identity.clone();
            // Refuse DB-backed keys with an empty tenant_id. Unlike the
            // YAML/HMAC path above, there is no documented backward-compat
            // reason for a DB row to omit tenant.
            if let Some(denial) = reject_if_empty_db_tenant(&identity) {
                return denial;
            }
            // R39 defensive guard. DB-backed identities resolve from a
            // `uuid` column so this should never trip in practice; the
            // call keeps the policy uniform across resolution paths.
            if let Some(denial) = reject_if_non_uuid_tenant(&identity) {
                return denial;
            }
            // Enforce expiration and IP allowlist before accepting.
            if let Some(denial) = enforce_key_constraints(&identity, &req) {
                return denial;
            }
            // R07 (issue #7) — a per-device key is not a general operator key.
            if let Some(denial) = enforce_device_key_routes(entry.device.as_ref(), &mut req) {
                return denial;
            }
            // Nor is a launcher enrolment token.
            if let Some(denial) =
                enforce_enrol_token_routes(&entry.id, entry.launcher_enrol, &mut req)
            {
                return denial;
            }
            let pool = state.pool.clone();
            let key_id = entry.id.clone();
            tokio::spawn(async move {
                let now = chrono::Utc::now().to_rfc3339();
                let _ = sqlx::query("UPDATE api_keys SET last_used_at = $1 WHERE id = $2")
                    .bind(&now)
                    .bind(&key_id)
                    .execute(&pool)
                    .await;
            });
            req.extensions_mut().insert(identity);
            return next.run(req).await;
        }

        // Cache miss — consult DB. On hit, populate cache and accept.
        match verify_db_api_key_full(key, &state.pool).await {
            Ok(Some(DbKeyMatch {
                id,
                identity,
                device,
                launcher_enrol,
            })) => {
                // Refuse DB-backed keys with an empty tenant_id. See the
                // cache-hit branch above for rationale — the YAML/HMAC
                // compat fallback does NOT apply here.
                if let Some(denial) = reject_if_empty_db_tenant(&identity) {
                    return denial;
                }
                // R39 defensive guard — DB column is `uuid`, but keep the
                // uniform check so future refactors of the lookup can't
                // silently regress.
                if let Some(denial) = reject_if_non_uuid_tenant(&identity) {
                    return denial;
                }
                // Enforce expiration and IP allowlist before accepting.
                if let Some(denial) = enforce_key_constraints(&identity, &req) {
                    return denial;
                }
                // R07 (issue #7) — a per-device key is not a general operator key.
                if let Some(denial) = enforce_device_key_routes(device.as_ref(), &mut req) {
                    return denial;
                }
                // Nor is a launcher enrolment token.
                if let Some(denial) = enforce_enrol_token_routes(&id, launcher_enrol, &mut req) {
                    return denial;
                }
                state
                    .db_api_key_cache
                    .insert(
                        key.to_string(),
                        DbApiKeyCacheEntry {
                            id: id.clone(),
                            identity: identity.clone(),
                            device,
                            launcher_enrol,
                        },
                    )
                    .await;
                let now = chrono::Utc::now().to_rfc3339();
                let _ = sqlx::query("UPDATE api_keys SET last_used_at = $1 WHERE id = $2")
                    .bind(&now)
                    .bind(&id)
                    .execute(&state.pool)
                    .await;
                req.extensions_mut().insert(identity);
                return next.run(req).await;
            }
            Ok(None) => { /* fall through to 401 */ }
            Err(e) => {
                // R15 — the key could not be checked, which is not the same as
                // a wrong key: answer 503 so clients retry instead of treating
                // a database blip as a revoked credential.
                tracing::warn!(error = %e, "db api key lookup failed");
                return credential_store_unavailable();
            }
        }
    }

    match (api_key.as_deref().filter(|k| !k.is_empty()), header_value) {
        // API key was presented but failed — give a specific message
        (Some(_), None) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Unauthorized", "hint": "Invalid API key"})),
        )
            .into_response(),
        // HMAC header was presented (possibly alongside a bad API key) but failed
        (_, Some(_)) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Unauthorized", "hint": "Invalid or expired operator token"})),
        )
            .into_response(),
        // Neither credential was presented
        (None, None) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Unauthorized", "hint": "Provide X-API-Key or X-Agentum-Operator header"})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── VG-15-S3: per-agent service-bundle route prefix parse ────────────
    // Guards the one brittle piece — the raw-URI agent_id parse in
    // `service_auth_middleware` (typed `Path` is unavailable in the tower
    // layer). If the route prefix ever changes, this test fails loudly rather
    // than silently disabling per-agent verification.
    #[test]
    fn extract_bundle_agent_id_parses_only_the_service_policies_route() {
        // The ACTUAL middleware input: PREFIX-STRIPPED by `.nest("/api/v1", …)`,
        // so NO `/api/v1` — the case that silently 401'd before the fix.
        assert_eq!(
            extract_bundle_agent_id("/service/policies/agent-123/bundle"),
            Some("agent-123")
        );
        // Also tolerate an un-stripped full path (defensive).
        assert_eq!(
            extract_bundle_agent_id("/api/v1/service/policies/agent-123/bundle"),
            Some("agent-123")
        );
        // Sibling device route stays on the shared secret → None.
        assert_eq!(
            extract_bundle_agent_id("/service/devices/dev-1/bundle"),
            None
        );
        // Wrong route, missing /bundle suffix, empty id, and nested paths → None.
        assert_eq!(
            extract_bundle_agent_id("/policies/agent-123?bundle=true"),
            None
        );
        assert_eq!(extract_bundle_agent_id("/service/policies/agent-123"), None);
        assert_eq!(extract_bundle_agent_id("/service/policies//bundle"), None);
        assert_eq!(
            extract_bundle_agent_id("/service/policies/a/b/bundle"),
            None
        );
        // The segment marker the middleware matches against — pin it.
        assert_eq!(SERVICE_POLICIES_BUNDLE_SEGMENT, "/service/policies/");
    }

    // ── RBAC-03a: platform-role dimension ────────────────────────────────

    #[test]
    fn platform_role_from_role_str_table() {
        // All 8 role strings → expected platform role (D1 table).
        assert_eq!(
            PlatformRole::from_role_str("superadmin"),
            PlatformRole::SuperAdmin
        );
        assert_eq!(
            PlatformRole::from_role_str("support"),
            PlatformRole::Support
        );
        assert_eq!(
            PlatformRole::from_role_str("auditor"),
            PlatformRole::Auditor
        );
        assert_eq!(PlatformRole::from_role_str("owner"), PlatformRole::None);
        assert_eq!(PlatformRole::from_role_str("admin"), PlatformRole::None);
        assert_eq!(PlatformRole::from_role_str("operator"), PlatformRole::None);
        assert_eq!(PlatformRole::from_role_str("viewer"), PlatformRole::None);
        assert_eq!(
            PlatformRole::from_role_str("tenantauditor"),
            PlatformRole::None
        );
        // Case-insensitive + unknown → None.
        assert_eq!(
            PlatformRole::from_role_str("SuperAdmin"),
            PlatformRole::SuperAdmin
        );
        assert_eq!(PlatformRole::from_role_str("nonsense"), PlatformRole::None);
        // is_platform predicate.
        assert!(PlatformRole::SuperAdmin.is_platform());
        assert!(PlatformRole::Support.is_platform());
        assert!(PlatformRole::Auditor.is_platform());
        assert!(!PlatformRole::None.is_platform());
        // Default is None.
        assert_eq!(PlatformRole::default(), PlatformRole::None);
    }

    // ── RBAC-03d: OIDC platform-role cross-check helpers ─────────────────

    #[test]
    fn highest_from_role_keys_picks_strongest() {
        // SuperAdmin outranks the sibling Support/Auditor.
        assert_eq!(
            PlatformRole::highest_from_role_keys(["auditor", "superadmin", "support"]),
            PlatformRole::SuperAdmin
        );
        // Single role.
        assert_eq!(
            PlatformRole::highest_from_role_keys(["support"]),
            PlatformRole::Support
        );
        assert_eq!(
            PlatformRole::highest_from_role_keys(["auditor"]),
            PlatformRole::Auditor
        );
        // Case-insensitive (Zitadel keys are role names verbatim).
        assert_eq!(
            PlatformRole::highest_from_role_keys(["SuperAdmin"]),
            PlatformRole::SuperAdmin
        );
        // Support and Auditor share rank; either is an acceptable "highest".
        let sibling = PlatformRole::highest_from_role_keys(["AUDITOR", "Support"]);
        assert!(sibling == PlatformRole::Auditor || sibling == PlatformRole::Support);
        // No platform-relevant keys → None.
        assert_eq!(
            PlatformRole::highest_from_role_keys(["tenant_admin", "viewer"]),
            PlatformRole::None
        );
        // Empty set → None.
        assert_eq!(
            PlatformRole::highest_from_role_keys(Vec::<String>::new()),
            PlatformRole::None
        );
    }

    #[test]
    fn covers_superadmin_backs_every_platform_role() {
        assert!(PlatformRole::SuperAdmin.covers(PlatformRole::SuperAdmin));
        assert!(PlatformRole::SuperAdmin.covers(PlatformRole::Support));
        assert!(PlatformRole::SuperAdmin.covers(PlatformRole::Auditor));
        assert!(PlatformRole::SuperAdmin.covers(PlatformRole::None));
    }

    #[test]
    fn covers_siblings_do_not_cross_back() {
        // An auditor OIDC token must NOT back a support HMAC (and vice versa).
        assert!(!PlatformRole::Auditor.covers(PlatformRole::Support));
        assert!(!PlatformRole::Support.covers(PlatformRole::Auditor));
        // Exact match is covered.
        assert!(PlatformRole::Support.covers(PlatformRole::Support));
        assert!(PlatformRole::Auditor.covers(PlatformRole::Auditor));
        // Narrow OIDC authority cannot back SuperAdmin.
        assert!(!PlatformRole::Support.covers(PlatformRole::SuperAdmin));
        assert!(!PlatformRole::Auditor.covers(PlatformRole::SuperAdmin));
    }

    #[test]
    fn covers_none_asserted_always_ok() {
        // A non-platform HMAC carries no platform claim to verify, regardless
        // of what the OIDC token grants.
        assert!(PlatformRole::None.covers(PlatformRole::None));
        assert!(PlatformRole::Support.covers(PlatformRole::None));
        assert!(PlatformRole::SuperAdmin.covers(PlatformRole::None));
    }

    #[test]
    fn covers_no_oidc_authority_rejects_platform_assertion() {
        // OIDC token with no platform role keys (→ None) cannot back any
        // platform HMAC — this is the 401 path in verify_operator_header_with_oidc.
        assert!(!PlatformRole::None.covers(PlatformRole::Support));
        assert!(!PlatformRole::None.covers(PlatformRole::Auditor));
        assert!(!PlatformRole::None.covers(PlatformRole::SuperAdmin));
    }

    #[test]
    fn operator_role_from_str_maps_platform_strings_to_viewer() {
        // RBAC-03a regression for the live 401: the BFF emits support/auditor/
        // tenantauditor; Rust must accept them (mapped to the bottom of the
        // linear tenant scale).
        assert_eq!(
            OperatorRole::from_str("support"),
            Some(OperatorRole::Viewer)
        );
        assert_eq!(
            OperatorRole::from_str("auditor"),
            Some(OperatorRole::Viewer)
        );
        assert_eq!(
            OperatorRole::from_str("tenantauditor"),
            Some(OperatorRole::Viewer)
        );
        // Genuinely-unknown strings still fail closed.
        assert_eq!(OperatorRole::from_str("nonsense"), None);
    }

    #[test]
    fn require_platform_read_accepts_platform_roles_rejects_none() {
        // RBAC-03a (test #8): SuperAdmin/Support/Auditor pass; platform_role
        // None is rejected.
        for pr in [
            PlatformRole::SuperAdmin,
            PlatformRole::Support,
            PlatformRole::Auditor,
        ] {
            let op = OperatorIdentity {
                platform_role: pr,
                ..test_identity("p@platform.local", OperatorRole::Viewer)
            };
            assert!(
                require_platform_read(&op).is_ok(),
                "{pr:?} must pass require_platform_read"
            );
            assert!(op.can_read_all_tenants(), "{pr:?} can_read_all_tenants");
        }
        let none = test_identity("t@tenant.local", OperatorRole::Owner);
        assert!(
            require_platform_read(&none).is_err(),
            "platform_role None must be rejected"
        );
        assert!(!none.can_read_all_tenants());
    }

    #[test]
    fn system_tenant_fence_admits_platform_rejects_tenant() {
        // RBAC-03a (test #7 / D6): a Support identity claiming SYSTEM_TENANT is
        // admitted (platform); a Viewer (platform_role None) is rejected when
        // allow_system_tenant_operators=false.
        let secret = b"fence-test-secret";
        let window = current_window();
        let make_header = |role: &str| {
            let payload = format!("ops@example.com|{role}|{SYSTEM_TENANT_ID_STR}|{window}");
            let mac = hmac_hex(secret, &payload).expect("non-empty secret");
            format!("{payload}.{mac}")
        };

        // Support → admitted as a platform operator.
        let support = verify_operator_header(&make_header("support"), secret, false);
        let support = support.expect("support must pass the system-tenant fence");
        assert_eq!(support.platform_role, PlatformRole::Support);
        assert_eq!(support.role, OperatorRole::Viewer);

        // Auditor → admitted.
        let auditor = verify_operator_header(&make_header("auditor"), secret, false);
        assert_eq!(
            auditor.expect("auditor must pass the fence").platform_role,
            PlatformRole::Auditor
        );

        // Plain viewer (platform_role None) → rejected when the fence is active.
        assert!(
            verify_operator_header(&make_header("viewer"), secret, false).is_none(),
            "a non-platform viewer must be rejected at the system-tenant fence"
        );

        // SuperAdmin still admitted.
        let sa = verify_operator_header(&make_header("superadmin"), secret, false);
        assert_eq!(
            sa.expect("superadmin must pass").platform_role,
            PlatformRole::SuperAdmin
        );
    }

    fn test_identity(email: &str, role: OperatorRole) -> OperatorIdentity {
        OperatorIdentity {
            email: email.into(),
            role,
            platform_role: PlatformRole::None,
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    // ── F-34: DB role-grant clamp for the operator-HMAC plane ────────────
    //
    // These exercise `enforce_operator_role_grant` directly (the DB validation
    // the async middleware runs after a successful HMAC verify). They need a
    // live Postgres; when `TEST_DATABASE_URL` (or the default localhost DSN) is
    // unreachable the test skips cleanly per the project test conventions —
    // surface a CI infra gap rather than silently passing.

    /// Per-test isolated Postgres schema with the runtime `operators` shape
    /// (post-migration-031: `is_active` is BOOLEAN). Returns `None` when no
    /// Postgres is reachable so the caller can skip cleanly.
    async fn f34_operators_pool() -> Option<sqlx::AnyPool> {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .ok()?;
        let schema = format!("f34_op_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::query(
            "CREATE TABLE operators (\
                operator_id      TEXT NOT NULL PRIMARY KEY,\
                tenant_id        TEXT NOT NULL,\
                email            TEXT NOT NULL,\
                password_hash    TEXT NOT NULL DEFAULT '',\
                full_name        TEXT NOT NULL DEFAULT '',\
                role             TEXT NOT NULL DEFAULT 'viewer',\
                is_active        BOOLEAN NOT NULL DEFAULT true,\
                pending_approval BOOLEAN NOT NULL DEFAULT false,\
                created_by       TEXT,\
                created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),\
                updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),\
                UNIQUE(email)\
            )",
        )
        .execute(&pool)
        .await
        .ok()?;
        // F-58: the clamp now consults role_grants (+ group_memberships) for
        // grant-only operators. Mirror the runtime shape (migration 110/109)
        // so the grant-only / service paths exercise the real query.
        sqlx::query(
            "CREATE TABLE role_grants (\
                grant_id         TEXT NOT NULL PRIMARY KEY,\
                tenant_id        TEXT NOT NULL,\
                grantee_kind     TEXT NOT NULL,\
                grantee_id       TEXT NOT NULL,\
                role             TEXT NOT NULL,\
                scope_kind       TEXT NOT NULL,\
                scope_id         TEXT NOT NULL,\
                granted_by_email TEXT NOT NULL DEFAULT '',\
                granted_at       TIMESTAMPTZ NOT NULL DEFAULT now(),\
                expires_at       TIMESTAMPTZ\
            )",
        )
        .execute(&pool)
        .await
        .ok()?;
        sqlx::query(
            "CREATE TABLE group_memberships (\
                group_id        TEXT NOT NULL,\
                operator_email  TEXT NOT NULL\
            )",
        )
        .execute(&pool)
        .await
        .ok()?;
        Some(pool)
    }

    /// F-58: seed a grant-only authority (no `operators` row) for an operator at
    /// the given scope. `scope_kind` is `tenant` / `workspace` / `project`.
    async fn seed_grant(
        pool: &sqlx::AnyPool,
        email: &str,
        tenant: &str,
        role: &str,
        scope_kind: &str,
        scope_id: &str,
    ) {
        sqlx::query(
            "INSERT INTO role_grants \
             (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) \
             VALUES ($1, $2, 'operator', $3, $4, $5, $6)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(email.to_ascii_lowercase())
        .bind(role)
        .bind(scope_kind)
        .bind(scope_id)
        .execute(pool)
        .await
        .expect("seed role_grant row");
    }

    async fn seed_operator(pool: &sqlx::AnyPool, email: &str, tenant: &str, role: &str) {
        sqlx::query(
            "INSERT INTO operators (operator_id, tenant_id, email, role, is_active) \
             VALUES ($1, $2, $3, $4, true)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(email)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed operator row");
    }

    fn f34_identity(email: &str, role: OperatorRole, tenant: &str) -> OperatorIdentity {
        OperatorIdentity {
            tenant_id: tenant.into(),
            ..test_identity(email, role)
        }
    }

    /// (a) A real DB operator (role=operator) claiming `superadmin` is REJECTED
    /// — the self-asserted HMAC role can no longer exceed the DB grant.
    #[tokio::test]
    async fn f34_db_operator_overclaiming_superadmin_is_rejected() {
        let Some(pool) = f34_operators_pool().await else {
            eprintln!("SKIP f34_db_operator_overclaiming_superadmin_is_rejected: no Postgres");
            return;
        };
        let tenant = "22222222-2222-2222-2222-222222222222";
        seed_operator(&pool, "operator@agentum.local", tenant, "operator").await;

        let claim = f34_identity("operator@agentum.local", OperatorRole::SuperAdmin, tenant);
        let res = enforce_operator_role_grant(&claim, &pool).await;
        let err = res.expect_err("a DB operator claiming superadmin must be rejected");
        match err {
            AgentumError::PermissionDenied(msg) => {
                assert!(
                    msg.contains("operator_role_exceeds_grant"),
                    "expected the escalation signal, got: {msg}"
                );
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }

    /// (b) A real DB operator claiming its OWN (DB-granted) role is allowed.
    /// Also covers claiming *below* the grant (viewer claim by an operator).
    #[tokio::test]
    async fn f34_db_operator_claiming_own_role_is_allowed() {
        let Some(pool) = f34_operators_pool().await else {
            eprintln!("SKIP f34_db_operator_claiming_own_role_is_allowed: no Postgres");
            return;
        };
        let tenant = "33333333-3333-3333-3333-333333333333";
        seed_operator(&pool, "operator@agentum.local", tenant, "operator").await;

        let exact = f34_identity("operator@agentum.local", OperatorRole::Operator, tenant);
        enforce_operator_role_grant(&exact, &pool)
            .await
            .expect("a DB operator claiming its own role must be allowed");

        // Case-insensitive email match + claim below grant → allowed.
        let lower = f34_identity("Operator@Agentum.Local", OperatorRole::Viewer, tenant);
        enforce_operator_role_grant(&lower, &pool)
            .await
            .expect("claiming below the grant (and case-insensitive email) must be allowed");
    }

    /// (c) THE SERVICE PATH: a non-DB email (e.g. R22's `admin@lupid.local`)
    /// claiming `superadmin` is HONORED — the shared secret is the trust
    /// boundary for the legacy trusted-service plane. This is the invariant
    /// that keeps R22/CLI operator-authed calls working post-F-34.
    #[tokio::test]
    async fn f34_service_email_claiming_superadmin_is_preserved() {
        let Some(pool) = f34_operators_pool().await else {
            eprintln!("SKIP f34_service_email_claiming_superadmin_is_preserved: no Postgres");
            return;
        };
        let tenant = "44444444-4444-4444-4444-444444444444";
        // Seed an UNRELATED operator so the table isn't empty — the service
        // email must still be treated as a non-operator (no row for it).
        seed_operator(&pool, "operator@agentum.local", tenant, "operator").await;

        // R22's service email is NOT a DB operator → claimed role honored.
        let svc = f34_identity("admin@lupid.local", OperatorRole::SuperAdmin, tenant);
        enforce_operator_role_grant(&svc, &pool)
            .await
            .expect("a non-DB service email claiming superadmin must be preserved (R22/CLI path)");

        // A different service principal, same outcome.
        let svc2 = f34_identity("svc@lupid.local", OperatorRole::SuperAdmin, tenant);
        enforce_operator_role_grant(&svc2, &pool)
            .await
            .expect("a non-DB service email must keep the legacy trusted-service behavior");
    }

    /// (F-58) A GRANT-ONLY operator (no `operators` row, holds a ProjectEditor
    /// grant) self-asserting `admin` in its HMAC is REJECTED — the clamp now
    /// bounds the asserted role by the highest verified grant. This is the live
    /// Campaign-C3 escalation that previously fell through to the service path.
    #[tokio::test]
    async fn f58_grant_only_editor_overclaiming_admin_is_rejected() {
        let Some(pool) = f34_operators_pool().await else {
            eprintln!("SKIP f58_grant_only_editor_overclaiming_admin_is_rejected: no Postgres");
            return;
        };
        let tenant = "55555555-5555-5555-5555-555555555555";
        let project = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        // No operators row — grant-only model. ProjectEditor grant.
        seed_grant(
            &pool,
            "editor-c3@agentum.local",
            tenant,
            "ProjectEditor",
            "project",
            project,
        )
        .await;

        let claim = f34_identity("editor-c3@agentum.local", OperatorRole::Admin, tenant);
        let err = enforce_operator_role_grant(&claim, &pool)
            .await
            .expect_err("a grant-only ProjectEditor claiming admin must be rejected");
        match err {
            AgentumError::PermissionDenied(msg) => assert!(
                msg.contains("operator_role_exceeds_grant"),
                "expected the escalation signal, got: {msg}"
            ),
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }

    /// (F-58) A grant-only operator claiming a role AT OR BELOW its highest
    /// verified grant is allowed — a verified ProjectAdmin asserting `admin`
    /// passes (the legitimate quorum-approver path).
    #[tokio::test]
    async fn f58_grant_only_admin_claiming_own_role_is_allowed() {
        let Some(pool) = f34_operators_pool().await else {
            eprintln!("SKIP f58_grant_only_admin_claiming_own_role_is_allowed: no Postgres");
            return;
        };
        let tenant = "66666666-6666-6666-6666-666666666666";
        let project = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        seed_grant(
            &pool,
            "admin-c3@agentum.local",
            tenant,
            "ProjectAdmin",
            "project",
            project,
        )
        .await;

        let exact = f34_identity("admin-c3@agentum.local", OperatorRole::Admin, tenant);
        enforce_operator_role_grant(&exact, &pool)
            .await
            .expect("a grant-only ProjectAdmin claiming admin must be allowed");

        // Claiming below the grant is also fine.
        let below = f34_identity("admin-c3@agentum.local", OperatorRole::Viewer, tenant);
        enforce_operator_role_grant(&below, &pool)
            .await
            .expect("claiming below the highest grant must be allowed");

        // But the same grant-only admin cannot jump to superadmin.
        let over = f34_identity("admin-c3@agentum.local", OperatorRole::SuperAdmin, tenant);
        enforce_operator_role_grant(&over, &pool)
            .await
            .expect_err("a grant-only ProjectAdmin claiming superadmin must be rejected");
    }

    /// (F-58) A caller with NO operators row AND NO role_grants anywhere in the
    /// tenant is still a trusted-service caller — the F-36 carve-out survives.
    #[tokio::test]
    async fn f58_no_grants_no_operator_preserves_service_carveout() {
        let Some(pool) = f34_operators_pool().await else {
            eprintln!("SKIP f58_no_grants_no_operator_preserves_service_carveout: no Postgres");
            return;
        };
        let tenant = "77777777-7777-7777-7777-777777777777";
        // Seed an UNRELATED grantee so role_grants isn't empty globally; the
        // service email itself holds nothing.
        seed_grant(
            &pool,
            "someone-else@agentum.local",
            tenant,
            "ProjectViewer",
            "project",
            "cccccccc-cccc-cccc-cccc-cccccccccccc",
        )
        .await;

        let svc = f34_identity("admin@lupid.local", OperatorRole::SuperAdmin, tenant);
        enforce_operator_role_grant(&svc, &pool)
            .await
            .expect("a no-grant, no-operator service email must keep the F-36 carve-out");
    }

    // ── DB-key empty-tenant guard ─────────────────

    #[test]
    fn db_cache_hit_with_empty_tenant_returns_401() {
        // The cache-hit branch of api_key_middleware feeds the cached
        // identity through reject_if_empty_db_tenant before
        // enforce_key_constraints. An empty tenant_id (e.g. from a
        // hand-edited DB row or partial migration restore) must be rejected
        // with HTTP 401 — never silently coerced to SYSTEM_TENANT_ID_STR.
        let mut identity = test_identity("hit@example.com", OperatorRole::Admin);
        identity.tenant_id = String::new();
        let resp = reject_if_empty_db_tenant(&identity).expect("must reject");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn db_cache_miss_with_empty_tenant_returns_401() {
        // The cache-miss branch reaches verify_db_api_key, then runs the
        // same guard before populating the cache. An empty tenant_id from
        // the DB lookup must produce HTTP 401, not a SYSTEM_TENANT_ID_STR
        // fallback.
        let mut identity = test_identity("miss@example.com", OperatorRole::Operator);
        identity.tenant_id = String::new();
        let resp = reject_if_empty_db_tenant(&identity).expect("must reject");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn db_guard_passes_when_tenant_present() {
        // Sanity check — the guard must NOT trip on a populated tenant_id.
        let identity = test_identity("ok@example.com", OperatorRole::Admin);
        assert!(reject_if_empty_db_tenant(&identity).is_none());
    }

    // ── R39: non-UUID tenant_id rejected as 400, not 500 ─────────────────

    #[test]
    fn non_uuid_tenant_returns_400() {
        // R39: operator HMAC headers carry whatever tenant string the caller
        // typed. Pre-fix, a non-UUID like `tenant-demo` flowed through to
        // sqlx and the FK violation surfaced as an opaque 500. Now the
        // middleware-level guard returns 400 + `invalid_tenant_id` before
        // any DB call.
        let mut identity = test_identity("op@example.com", OperatorRole::Admin);
        identity.tenant_id = "tenant-demo".into();
        let resp = reject_if_non_uuid_tenant(&identity).expect("must reject");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn uuid_tenant_passes_r39_guard() {
        // The system tenant constant is a real UUID literal and must always
        // pass the R39 guard so existing operator workflows keep working.
        let identity = test_identity("op@example.com", OperatorRole::Admin);
        assert!(reject_if_non_uuid_tenant(&identity).is_none());
    }

    #[test]
    fn arbitrary_uuid_tenant_passes_r39_guard() {
        let mut identity = test_identity("op@example.com", OperatorRole::Admin);
        identity.tenant_id = "eeaaa9c7-365d-53a3-ad75-c95713912745".into();
        assert!(reject_if_non_uuid_tenant(&identity).is_none());
    }

    #[test]
    fn yaml_verify_preserves_empty_tenant_string() {
        // Regression guard for the empty-tenant elevation fix.
        //
        // The lower-level `verify_api_key_header` still returns whatever
        // tenant_id the YAML config carries — including empty string — so
        // that `api_key_middleware` can detect and reject the empty case
        // explicitly. Previously the middleware silently coerced empty →
        // `SYSTEM_TENANT_ID_STR`, granting that key cross-tenant SuperAdmin
        // blast radius. After the fix, an empty `tenant_id` on the YAML
        // path returns HTTP 401 from the middleware unless the operator
        // sets `AGENTUM_LEGACY_EMPTY_TENANT_YAML_KEYS=1`.
        //
        // Asserting the verifier itself returns "" keeps the failure
        // contract intact: if some future refactor makes the verifier
        // auto-coerce to SYSTEM, the middleware loses its chance to
        // distinguish "explicitly system" from "operator forgot to set
        // tenant_id" — which is exactly the bug we just closed.
        let cfg = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("legacy-empty-tid"),
            email: "legacy@example.com".into(),
            role: "admin".into(),
            tenant_id: Some(String::new()),
        };
        let identity =
            verify_api_key_header("legacy-empty-tid", &[cfg]).expect("yaml verify must match");
        assert_eq!(
            identity.tenant_id, "",
            "verifier MUST preserve empty tenant_id so middleware can fail-closed"
        );
    }

    #[test]
    fn parse_db_timestamp_handles_rfc3339_and_pg_cast_formats() {
        // Check the full UTC timestamp round-trips — a buggy timezone parse
        // would still pass a format-only assertion, so compare timestamps.
        let want = chrono::NaiveDate::from_ymd_opt(2026, 4, 19)
            .unwrap()
            .and_hms_micro_opt(10, 25, 12, 601_255)
            .unwrap()
            .and_utc();

        // Happy path — SQLite stores `to_rfc3339()` output and `grace_until`
        // on both backends is plain RFC 3339.
        let rfc = parse_db_timestamp("2026-04-19T10:25:12.601255+00:00").expect("rfc3339");
        assert_eq!(rfc, want, "rfc3339 utc");
        assert!(parse_db_timestamp("2026-04-19T10:25:12Z").is_some());

        // Postgres `CAST(timestamptz AS TEXT)` — space separator, `+00` offset.
        // Before this helper shipped, `DateTime::from_str` rejected this and
        // silently promoted every time-boxed key to forever-valid.
        let pg = parse_db_timestamp("2026-04-19 10:25:12.601255+00").expect("pg fractional");
        assert_eq!(pg, want, "pg utc roundtrip");
        assert!(
            parse_db_timestamp("2026-04-19 10:25:12+00").is_some(),
            "no fraction"
        );
        let non_utc = parse_db_timestamp("2026-04-19 10:25:12.601255-05").expect("non-utc tz");
        // -05:00 offset → UTC = 15:25:12
        assert_eq!(non_utc.format("%H:%M:%S").to_string(), "15:25:12");

        // Empty / garbage → None (not a panic, caller checks).
        assert!(parse_db_timestamp("").is_none());
        assert!(parse_db_timestamp("   ").is_none());
        assert!(parse_db_timestamp("not a timestamp").is_none());
    }

    #[test]
    fn hmac_allows_non_system_tenant_for_admin() {
        let secret = b"test-secret-key-for-unit-tests";
        let window = current_window();
        // GR-14: a signed admin header bound to a NORMAL tenant UUID is
        // accepted. The system-tenant fence only rejects the system tenant.
        let tid = "7e6d3a10-0000-4000-8000-000000000042";
        let payload = format!("test@example.com|admin|{tid}|{window}");
        let mac = hmac_hex(secret, &payload).unwrap();
        let header = format!("{payload}.{mac}");
        // A non-system tenant is accepted regardless of the fence flag; pin the
        // strict (default-deny) value to prove the fence does not over-reject.
        let identity = verify_operator_header(&header, secret, false);
        assert!(identity.is_some());
        let id = identity.unwrap();
        assert_eq!(id.email, "test@example.com");
        assert_eq!(id.role, OperatorRole::Admin);
        assert_eq!(id.tenant_id, tid);
    }

    #[test]
    fn hmac_rejects_system_tenant_for_non_superadmin() {
        // GR-14 (rust half): with the fence at its DEFAULT (false = active), a
        // correctly-signed header that claims the system tenant with anything
        // below SuperAdmin must fail closed.
        let secret = b"test-secret-key-for-unit-tests";
        let window = current_window();
        let tid = agentum_core::SYSTEM_TENANT_ID_STR;
        for role in ["viewer", "operator", "admin", "owner"] {
            let payload = format!("misprovisioned@example.com|{role}|{tid}|{window}");
            let mac = hmac_hex(secret, &payload).unwrap();
            let header = format!("{payload}.{mac}");
            assert!(
                verify_operator_header(&header, secret, false).is_none(),
                "role {role} must not claim the system tenant when the fence is active"
            );
        }
    }

    #[test]
    fn hmac_allows_system_tenant_for_non_superadmin_when_flag_set() {
        // Single-tenant/dev deployments set the flag true: ordinary operator
        // roles may then operate under the system tenant by design.
        let secret = b"test-secret-key-for-unit-tests";
        let window = current_window();
        let tid = agentum_core::SYSTEM_TENANT_ID_STR;
        for role in ["viewer", "operator", "admin", "owner"] {
            let payload = format!("dev@example.com|{role}|{tid}|{window}");
            let mac = hmac_hex(secret, &payload).unwrap();
            let header = format!("{payload}.{mac}");
            assert!(
                verify_operator_header(&header, secret, true).is_some(),
                "role {role} must be accepted in the system tenant when the flag is set"
            );
        }
    }

    /// AUTH-A: prove the consolidated neutral signer
    /// (`agentum_core::operator_hmac::build_operator_header`, shared by the PDP
    /// puller and the cloud gateway HITL client) is accepted by the REAL central
    /// verifier for the same secret/email/role/tenant. Before this test the only
    /// signer↔verifier coverage was a gateway wiremock assertion on
    /// `header_exists` that never called `verify_operator_header`, so a wire-format
    /// drift between signer and verifier would have shipped silently.
    #[test]
    fn neutral_signer_is_accepted_by_real_verifier() {
        let secret = b"test-secret-key-for-unit-tests";
        // Normal (non-system) tenant UUID so the GR-14 system-tenant fence is not
        // in play — this isolates the signer↔verifier contract.
        let tid = "7e6d3a10-0000-4000-8000-000000000099";
        let email = "operator@example.com";
        let role = "operator";

        let header = agentum_core::operator_hmac::build_operator_header(email, role, tid, secret);

        let identity = verify_operator_header(&header, secret, false)
            .expect("neutral signer header must verify against the real central verifier");
        assert_eq!(identity.email, email);
        assert_eq!(identity.role, OperatorRole::Operator);
        assert_eq!(identity.tenant_id, tid);

        // Wrong secret must still be rejected — the contract is HMAC-bound, not
        // just structurally parseable.
        assert!(
            verify_operator_header(&header, b"a-different-secret", false).is_none(),
            "neutral signer header must not verify under a different secret"
        );
    }

    /// AUTH-A: the neutral signer must be byte-identical, for a fixed window, to
    /// the verifier's own HMAC construction (`hmac_hex` over the same payload).
    /// This pins the wire format so a future signer edit that drifts the payload
    /// layout or HMAC scheme is caught even if `verify_operator_header`'s
    /// window-tolerance happened to mask it.
    #[test]
    fn neutral_signer_matches_verifier_hmac_for_current_window() {
        let secret = b"test-secret-key-for-unit-tests";
        let tid = "7e6d3a10-0000-4000-8000-000000000099";
        let email = "operator@example.com";
        let role = "operator";

        let actual = agentum_core::operator_hmac::build_operator_header(email, role, tid, secret);

        // The signer reads the wall clock internally, so the window may roll over
        // between the call above and `current_window()` here. Accept the current
        // window OR the previous one (the verifier's own skew tolerance), and for
        // whichever window the signer used, assert its HMAC is byte-identical to
        // the verifier's `hmac_hex` over the same payload.
        let window = current_window();
        let candidates = [
            format!("{email}|{role}|{tid}|{window}"),
            format!("{email}|{role}|{tid}|{}", window.saturating_sub(1)),
        ];
        let matched = candidates.iter().any(|payload| {
            let Some(mac) = hmac_hex(secret, payload) else {
                return false;
            };
            actual == format!("{payload}.{mac}")
        });
        assert!(
            matched,
            "neutral signer drifted from the verifier's wire format: {actual}"
        );
    }

    #[test]
    fn hmac_rejects_wrong_secret() {
        let secret = b"correct-secret";
        let wrong = b"wrong-secret";
        let window = current_window();
        let tid = agentum_core::SYSTEM_TENANT_ID_STR;
        let payload = format!("user@example.com|operator|{tid}|{window}");
        let mac = hmac_hex(secret, &payload).unwrap();
        let header = format!("{payload}.{mac}");
        assert!(verify_operator_header(&header, wrong, false).is_none());
    }

    #[test]
    fn hmac_rejects_tampered_payload() {
        let secret = b"some-secret";
        let window = current_window();
        let tid = agentum_core::SYSTEM_TENANT_ID_STR;
        let payload = format!("attacker@evil.com|admin|{tid}|{window}");
        let mac = hmac_hex(secret, &format!("victim@company.com|viewer|{tid}|{window}")).unwrap();
        let header = format!("{payload}.{mac}");
        assert!(verify_operator_header(&header, secret, false).is_none());
    }

    #[test]
    fn hmac_rejects_tampered_tenant() {
        // Substituting tenant_id without re-signing must be rejected.
        let secret = b"tenant-test-secret";
        let window = current_window();
        let real_tid = agentum_core::SYSTEM_TENANT_ID_STR;
        let other_tid = "00000000-0000-0000-0000-000000000002";
        let payload = format!("user@example.com|admin|{real_tid}|{window}");
        let mac = hmac_hex(secret, &payload).unwrap();
        // Attacker swaps the tenant_id in the header but keeps the original HMAC.
        let tampered = format!("user@example.com|admin|{other_tid}|{window}.{mac}");
        assert!(verify_operator_header(&tampered, secret, false).is_none());
    }

    #[test]
    fn require_role_enforces_hierarchy() {
        let super_admin = test_identity("sa@b.com", OperatorRole::SuperAdmin);
        let admin = test_identity("a@b.com", OperatorRole::Admin);
        let viewer = test_identity("v@b.com", OperatorRole::Viewer);
        // SuperAdmin passes every level (including Admin) — zero call-site breakage.
        assert!(require_role(&super_admin, OperatorRole::SuperAdmin).is_ok());
        assert!(require_role(&super_admin, OperatorRole::Admin).is_ok());
        assert!(require_role(&super_admin, OperatorRole::Operator).is_ok());
        assert!(require_role(&super_admin, OperatorRole::Viewer).is_ok());
        // Admin passes up to Admin but not SuperAdmin.
        assert!(require_role(&admin, OperatorRole::Admin).is_ok());
        assert!(require_role(&admin, OperatorRole::Operator).is_ok());
        assert!(require_role(&admin, OperatorRole::Viewer).is_ok());
        assert!(require_role(&admin, OperatorRole::SuperAdmin).is_err());
        // Viewer passes only Viewer.
        assert!(require_role(&viewer, OperatorRole::Operator).is_err());
        assert!(require_role(&viewer, OperatorRole::Admin).is_err());
        assert!(require_role(&viewer, OperatorRole::SuperAdmin).is_err());
    }

    #[test]
    fn require_role_emits_typed_role_insufficient() {
        // Admin asked for SuperAdmin → typed error with the exact role strings
        // so the SDKs (TS/Python/Go) can surface them without string-parsing.
        let admin = test_identity("a@b.com", OperatorRole::Admin);
        let err = require_role(&admin, OperatorRole::SuperAdmin).unwrap_err();
        match err.0 {
            AgentumError::RoleInsufficient { required, actual } => {
                assert_eq!(required, "superadmin");
                assert_eq!(actual, "admin");
            }
            other => panic!("expected RoleInsufficient, got {other:?}"),
        }
    }

    #[test]
    fn require_super_admin_strict() {
        let super_admin = test_identity("sa@b.com", OperatorRole::SuperAdmin);
        let admin = test_identity("a@b.com", OperatorRole::Admin);
        // Strict guard: only SuperAdmin passes, Admin is rejected.
        assert!(require_super_admin(&super_admin).is_ok());
        assert!(require_super_admin(&admin).is_err());
    }

    #[test]
    fn require_super_admin_emits_typed_role_insufficient() {
        let admin = test_identity("a@b.com", OperatorRole::Admin);
        let err = require_super_admin(&admin).unwrap_err();
        match err.0 {
            AgentumError::RoleInsufficient { required, actual } => {
                assert_eq!(required, "superadmin");
                assert_eq!(actual, "admin");
            }
            other => panic!("expected RoleInsufficient, got {other:?}"),
        }
    }

    #[test]
    fn superadmin_hmac_roundtrip() {
        let secret = b"superadmin-test-secret";
        let window = current_window();
        let tid = agentum_core::SYSTEM_TENANT_ID_STR;
        let payload = format!("sa@platform.local|superadmin|{tid}|{window}");
        let mac = hmac_hex(secret, &payload).unwrap();
        let header = format!("{payload}.{mac}");
        // Fence active (default false): SuperAdmin is the one role allowed to
        // claim the system tenant.
        let identity = verify_operator_header(&header, secret, false);
        assert!(identity.is_some());
        let id = identity.unwrap();
        assert_eq!(id.role, OperatorRole::SuperAdmin);
        assert_eq!(id.email, "sa@platform.local");
        assert_eq!(id.tenant_id, tid);
    }

    #[test]
    fn operator_identity_actor_format() {
        let op = test_identity("ops@company.com", OperatorRole::Operator);
        assert_eq!(op.actor(), "operator:ops@company.com");
        let sa = test_identity("sa@platform.local", OperatorRole::SuperAdmin);
        assert_eq!(sa.actor(), "superadmin:sa@platform.local");
    }

    #[test]
    fn api_key_verify_roundtrip() {
        let cfg = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("test-api-key"),
            email: "sdk@example.com".into(),
            role: "operator".into(),
            tenant_id: None,
        };

        let identity = verify_api_key_header("test-api-key", &[cfg]);
        assert!(identity.is_some());
        let id = identity.unwrap();
        assert_eq!(id.email, "sdk@example.com");
        assert_eq!(id.role, OperatorRole::Operator);
    }

    #[test]
    fn api_key_verify_matches_last_entry_in_list() {
        // Validates that verify_api_key_header does not short-circuit: the
        // matching key is the *second* entry, so a loop that returned on the
        // first successful hash would never reach it.
        let cfg_first = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("first-key"),
            email: "first@example.com".into(),
            role: "viewer".into(),
            tenant_id: None,
        };
        let cfg_second = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("second-key"),
            email: "second@example.com".into(),
            role: "admin".into(),
            tenant_id: None,
        };

        // "second-key" must match even though it is not first in the list.
        let identity = verify_api_key_header("second-key", &[cfg_first, cfg_second]);
        assert!(identity.is_some());
        let id = identity.unwrap();
        assert_eq!(id.email, "second@example.com");
        assert_eq!(id.role, OperatorRole::Admin);
    }

    #[test]
    fn api_key_rejects_invalid_key() {
        let cfg = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("correct-key"),
            email: "sdk@example.com".into(),
            role: "viewer".into(),
            tenant_id: None,
        };

        assert!(verify_api_key_header("wrong-key", &[cfg]).is_none());
    }

    #[test]
    fn api_key_invalid_falls_through_to_valid_hmac() {
        let api_cfg = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("correct-key"),
            email: "sdk@example.com".into(),
            role: "viewer".into(),
            tenant_id: None,
        };
        let secret = b"test-secret-key-for-unit-tests";
        let window = current_window();
        let payload =
            format!("ops@example.com|admin|00000000-0000-0000-0000-000000000001|{window}");
        let mac = hmac_hex(secret, &payload).expect("test secret is non-empty");
        let header = format!("{payload}.{mac}");

        // flag=true so the system-tenant admin header used here exercises the
        // API-key→HMAC fall-through rather than tripping the GR-14 fence (the
        // fence has its own dedicated tests).
        let identity =
            resolve_operator_identity(Some("wrong-key"), Some(&header), &[api_cfg], secret, true);
        assert!(identity.is_some());
        let id = identity.unwrap();
        assert_eq!(id.email, "ops@example.com");
        assert_eq!(id.role, OperatorRole::Admin);
    }

    #[test]
    fn no_api_key_and_no_hmac_rejected() {
        let secret = b"test-secret-key-for-unit-tests";
        assert!(resolve_operator_identity(None, None, &[], secret, false).is_none());
    }

    #[test]
    fn unknown_role_rejected() {
        let secret = b"secret";
        let window = current_window();
        let tid = agentum_core::SYSTEM_TENANT_ID_STR;
        // "superuser" is NOT a valid role string (it's "superadmin")
        let payload = format!("user@ex.com|superuser|{tid}|{window}");
        let mac = hmac_hex(secret, &payload).unwrap();
        let header = format!("{payload}.{mac}");
        assert!(verify_operator_header(&header, secret, false).is_none());
    }

    #[test]
    fn superadmin_role_ordering() {
        // SuperAdmin must be strictly greater than Admin.
        assert!(OperatorRole::SuperAdmin > OperatorRole::Admin);
        assert!(OperatorRole::Admin > OperatorRole::Operator);
        assert!(OperatorRole::Operator > OperatorRole::Viewer);
    }

    // ── tenant_id in ApiKeyConfig ────────────────────────────

    #[test]
    fn api_key_with_explicit_tenant_id_uses_it() {
        let tenant = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string();
        let cfg = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("scoped-key"),
            email: "scoped@example.com".into(),
            role: "operator".into(),
            tenant_id: Some(tenant.clone()),
        };
        let identity = verify_api_key_header("scoped-key", &[cfg]);
        assert!(identity.is_some());
        assert_eq!(identity.unwrap().tenant_id, tenant);
    }

    // ── DbApiKeyCache behaviour ───────────────────────────────────────────

    // ── R06 — per-device service credential ────────────────────────────

    #[test]
    fn r06_device_scope_from_row_requires_device_purpose_label_and_agent() {
        let ok = device_scope_from_row(Some("device"), Some("device:dev-1"), Some("agent-1"));
        assert_eq!(
            ok,
            Some(DeviceScope {
                device_id: "dev-1".into(),
                agent_id: "agent-1".into(),
            })
        );
        // Not a device key.
        assert_eq!(
            device_scope_from_row(Some("agent"), Some("device:dev-1"), Some("a")),
            None
        );
        assert_eq!(
            device_scope_from_row(Some("launcher_enrol"), Some("device:d"), Some("a")),
            None
        );
        assert_eq!(
            device_scope_from_row(None, Some("device:d"), Some("a")),
            None
        );
        // Malformed label / missing agent scope.
        assert_eq!(
            device_scope_from_row(Some("device"), Some("dev-1"), Some("a")),
            None
        );
        assert_eq!(
            device_scope_from_row(Some("device"), Some("device:"), Some("a")),
            None
        );
        assert_eq!(device_scope_from_row(Some("device"), None, Some("a")), None);
        assert_eq!(
            device_scope_from_row(Some("device"), Some("device:d"), None),
            None
        );
        assert_eq!(
            device_scope_from_row(Some("device"), Some("device:d"), Some(" ")),
            None
        );
    }

    #[test]
    fn r07_rotated_device_key_label_keeps_its_device_scope() {
        assert_eq!(
            device_scope_from_row(
                Some("device"),
                Some("device:dev-1#rotated:key-9"),
                Some("agent-1")
            ),
            Some(DeviceScope {
                device_id: "dev-1".into(),
                agent_id: "agent-1".into(),
            })
        );
        assert_eq!(
            device_scope_from_row(Some("device"), Some("device:#rotated:k"), Some("a")),
            None
        );
    }

    #[test]
    fn r07_device_key_route_allowlist() {
        use axum::http::Method;
        for (m, p) in [
            (Method::POST, "/api/v1/sessions/abc/heartbeat"),
            (Method::POST, "/sessions/abc/heartbeat"),
            (Method::GET, "/api/v1/policy/stream"),
            (Method::GET, "/api/v1/policies/agent-1"),
            (Method::POST, "/api/v1/device/session"),
            (Method::POST, "/device/key/renew"),
            (Method::GET, "/api/v1/device/engine/target"),
        ] {
            assert!(device_key_route_allowed(&m, p), "{m} {p} must be allowed");
        }
        for (m, p) in [
            (Method::GET, "/api/v1/agents"),
            (Method::PUT, "/api/v1/policies/agent-1"),
            (Method::POST, "/api/v1/admin/api-keys"),
            (Method::GET, "/api/v1/devices"),
            (Method::POST, "/api/v1/device/enroll"),
            (Method::DELETE, "/api/v1/policies/agent-1"),
            (Method::GET, "/api/v1/policies/agent-1/history"),
            (Method::POST, "/api/v1/sessions/abc/heartbeat/extra"),
        ] {
            assert!(!device_key_route_allowed(&m, p), "{m} {p} must be refused");
        }
    }

    #[test]
    fn r06_device_scope_violation_pins_device_and_agent() {
        let dev = ServiceIdentity {
            tenant_id: "t".into(),
            device: Some(DeviceScope {
                device_id: "dev-1".into(),
                agent_id: "agent-1".into(),
            }),
        };
        assert!(dev.device_scope_violation(Some("dev-1"), None).is_none());
        assert!(dev.device_scope_violation(None, Some("agent-1")).is_none());
        assert!(dev
            .device_scope_violation(Some("dev-1"), Some("agent-1"))
            .is_none());
        assert!(dev.device_scope_violation(Some("dev-2"), None).is_some());
        assert!(dev.device_scope_violation(None, Some("agent-2")).is_some());
        assert!(matches!(
            dev.device_scope_violation(Some("dev-2"), None),
            Some(AgentumError::PermissionDenied(_))
        ));
        // Shared-secret / per-agent HMAC callers are not device-pinned.
        let svc = ServiceIdentity {
            tenant_id: "t".into(),
            device: None,
        };
        assert!(svc
            .device_scope_violation(Some("any"), Some("any"))
            .is_none());
    }

    #[tokio::test]
    async fn db_api_key_cache_hit_returns_same_entry() {
        let cache = DbApiKeyCache::new();
        let entry = DbApiKeyCacheEntry {
            id: "id-1".into(),
            identity: test_identity("sdk@example.com", OperatorRole::Admin),
            device: None,
            launcher_enrol: false,
        };
        cache.insert("plaintext-abc".into(), entry.clone()).await;
        let got = cache.get("plaintext-abc").await.expect("cache hit");
        assert_eq!(got.id, entry.id);
        assert_eq!(got.identity.email, entry.identity.email);
        assert_eq!(got.identity.role, entry.identity.role);
    }

    #[tokio::test]
    async fn db_api_key_cache_invalidate_all_drops_entries() {
        let cache = DbApiKeyCache::new();
        let entry = DbApiKeyCacheEntry {
            id: "id-9".into(),
            identity: test_identity("drop@example.com", OperatorRole::Operator),
            device: None,
            launcher_enrol: false,
        };
        cache.insert("soon-gone".into(), entry).await;
        assert!(cache.get("soon-gone").await.is_some());
        cache.invalidate_all();
        // moka invalidation is eventually consistent — run_pending_tasks
        // would force-flush, but for our revocation semantics we only need
        // the underlying map to drop the entry after the revoke commits.
        cache.inner.run_pending_tasks().await;
        assert!(cache.get("soon-gone").await.is_none());
    }

    #[tokio::test]
    async fn db_api_key_cache_miss_on_unknown_key() {
        let cache = DbApiKeyCache::new();
        assert!(cache.get("never-inserted").await.is_none());
    }

    // ── scope enforcement matrix ─────────────────────────

    fn scoped_identity(agent_id: &str) -> OperatorIdentity {
        OperatorIdentity {
            agent_scope: Some(agent_id.into()),
            ..test_identity("scoped@example.com", OperatorRole::Admin)
        }
    }

    #[test]
    fn scope_match_unscoped_passes() {
        let op = test_identity("admin@example.com", OperatorRole::Admin);
        assert!(require_agent_scope_match(&op, "any-agent-id").is_ok());
    }

    #[test]
    fn scope_match_matching_passes() {
        let op = scoped_identity("agent-abc");
        assert!(require_agent_scope_match(&op, "agent-abc").is_ok());
    }

    #[test]
    fn scope_match_mismatching_denied() {
        let op = scoped_identity("agent-abc");
        assert!(require_agent_scope_match(&op, "agent-xyz").is_err());
    }

    #[test]
    fn reject_scoped_unscoped_passes() {
        let op = test_identity("admin@example.com", OperatorRole::Admin);
        assert!(reject_scoped_key(&op).is_ok());
    }

    #[test]
    fn reject_scoped_scoped_denied() {
        let op = scoped_identity("agent-abc");
        assert!(reject_scoped_key(&op).is_err());
    }

    // ── lifecycle-handler scope-match gate coverage ─────────────────
    //
    // The five lifecycle handlers below (`update_agent_status`,
    // `rotate_credentials`, `suspend_agent`, `activate_agent`, `update_agent`)
    // gate on `require_role(...)?` then `require_agent_scope_match(...)?`,
    // mirroring `kill_agent` (`routes/agents.rs:849-850`) and
    // `quarantine_agent` (`routes/agents.rs:1102-1103`). These tests exercise
    // the same gate sequence each handler performs at entry, asserting:
    //   - negative: a scoped key bound to agent-A is denied (Err) when the
    //     request targets agent-B even though the role check passes;
    //   - positive: the same identity passes both gates when the request
    //     targets its own bound agent.
    //
    // The handlers themselves require a full `AppState` (DB pool, registry,
    // recorder, blocklist, …) which has no in-process harness in this crate;
    // these tests stay at the helper-function layer to match the existing
    // `scope_match_*` / `reject_scoped_*` style and the `scoped_identity`
    // fixture above.

    /// Mimics the gate sequence of `update_agent_status` / `suspend_agent` /
    /// `activate_agent` / `update_agent` (Operator + scope-match).
    fn operator_lifecycle_gate(
        op: &OperatorIdentity,
        target_agent_id: &str,
    ) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Operator)?;
        require_agent_scope_match(op, target_agent_id)?;
        Ok(())
    }

    /// Mimics the gate sequence of `rotate_credentials` (Admin + scope-match).
    fn admin_lifecycle_gate(op: &OperatorIdentity, target_agent_id: &str) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Admin)?;
        require_agent_scope_match(op, target_agent_id)?;
        Ok(())
    }

    fn scoped_operator_identity(agent_id: &str) -> OperatorIdentity {
        OperatorIdentity {
            agent_scope: Some(agent_id.into()),
            ..test_identity("scoped-op@example.com", OperatorRole::Operator)
        }
    }

    // update_agent_status

    #[test]
    fn update_agent_status_scoped_cross_agent_denied() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-B").is_err());
    }

    #[test]
    fn update_agent_status_scoped_own_agent_passes() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-A").is_ok());
    }

    // rotate_credentials (Admin)

    #[test]
    fn rotate_credentials_scoped_cross_agent_denied() {
        let op = scoped_identity("agent-A"); // Admin role
        assert!(admin_lifecycle_gate(&op, "agent-B").is_err());
    }

    #[test]
    fn rotate_credentials_scoped_own_agent_passes() {
        let op = scoped_identity("agent-A"); // Admin role
        assert!(admin_lifecycle_gate(&op, "agent-A").is_ok());
    }

    // suspend_agent

    #[test]
    fn suspend_agent_scoped_cross_agent_denied() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-B").is_err());
    }

    #[test]
    fn suspend_agent_scoped_own_agent_passes() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-A").is_ok());
    }

    // activate_agent

    #[test]
    fn activate_agent_scoped_cross_agent_denied() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-B").is_err());
    }

    #[test]
    fn activate_agent_scoped_own_agent_passes() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-A").is_ok());
    }

    // update_agent

    #[test]
    fn update_agent_scoped_cross_agent_denied() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-B").is_err());
    }

    #[test]
    fn update_agent_scoped_own_agent_passes() {
        let op = scoped_operator_identity("agent-A");
        assert!(operator_lifecycle_gate(&op, "agent-A").is_ok());
    }

    // ── Migration 048: fingerprint-indexed api key verification ───────────

    #[test]
    fn fingerprint_is_deterministic() {
        let a = compute_api_key_fingerprint("ak_abc123");
        let b = compute_api_key_fingerprint("ak_abc123");
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn fingerprint_differs_for_different_plaintexts() {
        let a = compute_api_key_fingerprint("ak_alpha");
        let b = compute_api_key_fingerprint("ak_beta");
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_is_distinct_from_argon2_hash() {
        // The fingerprint is a deterministic SHA-256 prefix — it must never
        // collide with an Argon2 PHC string used elsewhere in the codebase.
        let fp = compute_api_key_fingerprint("ak_sample");
        assert!(!fp.starts_with("$argon2"));
    }

    /// Exercises `argon2_verify_rows` in isolation: passing an empty slice
    /// must return `None` (legacy-scan short-circuits on clean databases).
    #[test]
    fn argon2_verify_on_empty_rows_returns_none() {
        assert!(argon2_verify_rows("ak_anything", &[]).is_none());
    }

    /// Timing-safety invariant: even when one row matches, every remaining
    /// row is still argon2-verified. Hard to assert in wall-clock terms
    /// without a flaky test; we assert the functional behaviour (the match
    /// is returned) and rely on the `if found.is_none()` / `&& found.is_none()`
    /// structure in `argon2_verify_rows` to preserve iteration-to-completion.
    #[tokio::test]
    async fn argon2_verify_finds_match_among_decoys() {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let argon2 = Argon2::default();
        let hash = |plain: &str| {
            let salt = SaltString::generate(&mut rand::rngs::OsRng);
            argon2
                .hash_password(plain.as_bytes(), &salt)
                .unwrap()
                .to_string()
        };
        let rows = vec![
            DbApiKeyRow {
                id: "r1".into(),
                tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
                role: "viewer".into(),
                email: "a@x.com".into(),
                argon2_hash: hash("decoy-1"),
                agent_scope: None,
                expires_at: None,
                ip_allow_cidrs: None,
                scope_features: None,
                grace_until: None,
                purpose: None,
                label: None,
            },
            DbApiKeyRow {
                id: "r2".into(),
                tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
                role: "admin".into(),
                email: "b@x.com".into(),
                argon2_hash: hash("the-real-key"),
                agent_scope: None,
                expires_at: None,
                ip_allow_cidrs: None,
                scope_features: None,
                grace_until: None,
                purpose: None,
                label: None,
            },
        ];
        let hit = argon2_verify_rows("the-real-key", &rows);
        assert!(hit.is_some(), "match should be found among decoys");
        let DbKeyMatch {
            id,
            identity,
            device,
            launcher_enrol,
        } = hit.unwrap();
        assert_eq!(id, "r2");
        assert_eq!(device, None, "a non-device row carries no device scope");
        assert!(!launcher_enrol, "a purpose-less row is not an enrol token");
        assert_eq!(identity.email, "b@x.com");
        assert_eq!(identity.role, OperatorRole::Admin);
    }

    #[test]
    fn api_key_without_tenant_id_falls_back_to_system_tenant() {
        let cfg = ApiKeyConfig {
            key_hash: hash_api_key_for_tests("system-key"),
            email: "system@example.com".into(),
            role: "admin".into(),
            tenant_id: None,
        };
        let identity = verify_api_key_header("system-key", &[cfg]);
        assert!(identity.is_some());
        assert_eq!(
            identity.unwrap().tenant_id,
            agentum_core::SYSTEM_TENANT_ID_STR
        );
    }

    // ── read-only handler scope-match / reject-scoped coverage ─────
    //
    // The three read-only handlers below (`get_agent`, `get_interception_health`,
    // `agent_stats`) gate on `require_role(&op, OperatorRole::Viewer)?` then
    // either `require_agent_scope_match(...)?` (per-agent path) or
    // `reject_scoped_key(...)?` (tenant-wide aggregate). Mirrors the
    // helper-layer style — the handlers themselves require a full `AppState`
    // (DB pool, registry, recorder, …) which has no in-process harness in
    // this crate.
    //
    // Negative cases:
    //   - get_agent / get_interception_health: scoped key bound to agent-A
    //     hitting agent-B is denied (Err) even though Viewer role check passes.
    //   - agent_stats: any scoped key is denied regardless of binding.
    // Positive non-regression cases:
    //   - tenant-wide unscoped key passes all three gates.

    /// Mimics the gate sequence of `get_agent` / `get_interception_health`
    /// (Viewer + scope-match).
    fn viewer_per_agent_read_gate(
        op: &OperatorIdentity,
        target_agent_id: &str,
    ) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Viewer)?;
        require_agent_scope_match(op, target_agent_id)?;
        Ok(())
    }

    /// Mimics the gate sequence of `agent_stats` (Viewer + reject-scoped).
    fn viewer_tenant_wide_read_gate(op: &OperatorIdentity) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Viewer)?;
        reject_scoped_key(op)?;
        Ok(())
    }

    fn scoped_viewer_identity(agent_id: &str) -> OperatorIdentity {
        OperatorIdentity {
            agent_scope: Some(agent_id.into()),
            ..test_identity("scoped-viewer@example.com", OperatorRole::Viewer)
        }
    }

    // get_agent

    #[test]
    fn get_agent_scoped_cross_agent_denied() {
        let op = scoped_viewer_identity("agent-A");
        assert!(viewer_per_agent_read_gate(&op, "agent-B").is_err());
    }

    #[test]
    fn get_agent_unscoped_passes() {
        let op = test_identity("viewer@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent_read_gate(&op, "agent-A").is_ok());
    }

    // get_interception_health

    #[test]
    fn get_interception_health_scoped_cross_agent_denied() {
        let op = scoped_viewer_identity("agent-A");
        assert!(viewer_per_agent_read_gate(&op, "agent-B").is_err());
    }

    #[test]
    fn get_interception_health_unscoped_passes() {
        let op = test_identity("viewer@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent_read_gate(&op, "agent-A").is_ok());
    }

    // agent_stats (tenant-wide aggregate)

    #[test]
    fn agent_stats_scoped_any_binding_denied() {
        let op = scoped_viewer_identity("agent-A");
        assert!(viewer_tenant_wide_read_gate(&op).is_err());
    }

    #[test]
    fn agent_stats_unscoped_passes() {
        let op = test_identity("viewer@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide_read_gate(&op).is_ok());
    }

    // ── scope_features['read_only'] mutation guard ───────────────────

    fn read_only_identity() -> OperatorIdentity {
        OperatorIdentity {
            scope_features: Some(vec!["read_only".into()]),
            ..test_identity("ro@example.com", OperatorRole::Admin)
        }
    }

    #[test]
    fn reject_read_only_for_mutation_denies_read_only_key() {
        // (a) read_only scope + mutation context → PermissionDenied.
        let op = read_only_identity();
        let err = reject_read_only_for_mutation(&op).expect_err("must deny read_only key");
        match err {
            AgentumError::PermissionDenied(msg) => {
                assert!(
                    msg.contains("read_only"),
                    "error message should mention read_only, got: {msg}"
                );
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }

    #[test]
    fn reject_read_only_for_mutation_allows_unrestricted_key() {
        // (b) no scope_features at all + mutation → Ok.
        let op = test_identity("admin@example.com", OperatorRole::Admin);
        assert!(reject_read_only_for_mutation(&op).is_ok());
    }

    #[test]
    fn reject_read_only_for_mutation_allows_empty_features_list() {
        // (b cont.) `Some(vec![])` (operator minted a key with no features
        // selected) is functionally identical to `None` — pass.
        let op = OperatorIdentity {
            scope_features: Some(vec![]),
            ..test_identity("admin@example.com", OperatorRole::Admin)
        };
        assert!(reject_read_only_for_mutation(&op).is_ok());
    }

    #[test]
    fn reject_read_only_for_mutation_allows_unrelated_feature() {
        // (d) different scope_feature value → Ok. The guard's match is
        // strict-equality on the literal string "read_only"; unrelated
        // feature flags (e.g. a hypothetical "audit_only", "billing_only",
        // typos like "readonly") must NOT trip it.
        let op = OperatorIdentity {
            scope_features: Some(vec![
                "audit_only".into(),
                "billing_only".into(),
                "readonly".into(),
            ]),
            ..test_identity("admin@example.com", OperatorRole::Admin)
        };
        assert!(reject_read_only_for_mutation(&op).is_ok());
    }

    #[test]
    fn reject_read_only_for_mutation_denies_when_read_only_mixed_with_others() {
        // If `read_only` appears anywhere in the list, the guard must trip
        // regardless of what other flags are present.
        let op = OperatorIdentity {
            scope_features: Some(vec!["audit_only".into(), "read_only".into()]),
            ..test_identity("ro@example.com", OperatorRole::Admin)
        };
        assert!(reject_read_only_for_mutation(&op).is_err());
    }
}

// ── read-side scope-match sweep across 15 route files (39 handlers) ─
//
// The write surface in `agents.rs` (5 lifecycle mutations) and the read
// surface in `agents.rs` (3 handlers) are covered elsewhere. This sweeps
// the same gap across the rest of `crates/agentum-api/src/routes/`:
//
//   Group A (6) — `Path<agent_id>` handlers gated `require_role` then
//                 `require_agent_scope_match`.
//   Group B (28) — tenant-wide aggregates gated `require_role` then
//                 `reject_scoped_key`.
//   Group E (5)  — `Path<session_id>` / `Path<request_id>` handlers where
//                 `agent_id` is resolved from the DB row before
//                 `require_agent_scope_match` runs.
//
// Tests stay at the helper-function layer because the handlers themselves
// require a full `AppState` (DB pool, registry, recorder, blocklist,
// ScyllaDB, ClickHouse, …) which has no in-process harness in this crate.
//
// For each handler: one negative (scoped key denied) + one positive
// non-regression (unscoped key passes) = 78 tests.
#[cfg(test)]
mod l07f_scope_sweep {
    use super::*;

    // ── Fixtures ─────────────────────────────────────────────────────────

    fn identity(email: &str, role: OperatorRole) -> OperatorIdentity {
        OperatorIdentity {
            email: email.into(),
            role,
            platform_role: PlatformRole::None,
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    fn scoped(role: OperatorRole, agent_id: &str) -> OperatorIdentity {
        OperatorIdentity {
            agent_scope: Some(agent_id.into()),
            ..identity("scoped-l07f@example.com", role)
        }
    }

    // ── Gate shims (mirror each handler's entry sequence) ────────────────

    fn viewer_per_agent(op: &OperatorIdentity, agent_id: &str) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Viewer)?;
        require_agent_scope_match(op, agent_id)?;
        Ok(())
    }

    fn operator_per_agent(op: &OperatorIdentity, agent_id: &str) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Operator)?;
        require_agent_scope_match(op, agent_id)?;
        Ok(())
    }

    fn admin_per_agent(op: &OperatorIdentity, agent_id: &str) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Admin)?;
        require_agent_scope_match(op, agent_id)?;
        Ok(())
    }

    fn viewer_tenant_wide(op: &OperatorIdentity) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Viewer)?;
        reject_scoped_key(op)?;
        Ok(())
    }

    fn operator_tenant_wide(op: &OperatorIdentity) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Operator)?;
        reject_scoped_key(op)?;
        Ok(())
    }

    fn admin_tenant_wide(op: &OperatorIdentity) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Admin)?;
        reject_scoped_key(op)?;
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────
    // Group A — Path<agent_id> handlers (6) — require_agent_scope_match
    // ─────────────────────────────────────────────────────────────────────

    // audit.rs::query_audit_for_agent (Viewer)
    #[test]
    fn query_audit_for_agent_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn query_audit_for_agent_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // delegation.rs::issue_delegation (Operator)
    #[test]
    fn issue_delegation_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn issue_delegation_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // delegation.rs::verify_delegation (Viewer)
    #[test]
    fn verify_delegation_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn verify_delegation_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // mcp_servers.rs::list_agent_servers (Viewer)
    #[test]
    fn list_agent_servers_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn list_agent_servers_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // policies.rs::get_agent_policy (Viewer)
    #[test]
    fn get_agent_policy_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn get_agent_policy_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // vault.rs::revoke_agent_leases (Admin)
    #[test]
    fn revoke_agent_leases_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn revoke_agent_leases_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_per_agent(&op, "agent-A").is_ok());
    }

    // ─────────────────────────────────────────────────────────────────────
    // Group B — tenant-wide aggregates (28) — reject_scoped_key
    // ─────────────────────────────────────────────────────────────────────

    // admin_keys.rs::list_api_keys (Admin)
    #[test]
    fn list_api_keys_scoped_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_api_keys_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_tenant_wide(&op).is_ok());
    }

    // agents.rs::list_agents (Viewer)
    #[test]
    fn list_agents_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_agents_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // alerts.rs::list_alerts (Viewer)
    #[test]
    fn list_alerts_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_alerts_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // alerts.rs::alerts_events (Viewer)
    #[test]
    fn alerts_events_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn alerts_events_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // audit.rs::query_audit (Viewer)
    #[test]
    fn query_audit_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn query_audit_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // audit.rs::timeline_audit (Viewer)
    #[test]
    fn timeline_audit_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn timeline_audit_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // audit.rs::audit_events (Viewer, SSE)
    #[test]
    fn audit_events_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn audit_events_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // audit.rs::audit_stream (Viewer, SSE)
    #[test]
    fn audit_stream_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn audit_stream_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // audit.rs::list_legal_holds (Viewer)
    #[test]
    fn list_legal_holds_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_legal_holds_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // audit.rs::query_audit_by_trace (Viewer)
    #[test]
    fn query_audit_by_trace_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn query_audit_by_trace_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // data_subject_erasure.rs::list_erasures (Admin)
    #[test]
    fn list_erasures_scoped_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_erasures_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_tenant_wide(&op).is_ok());
    }

    // hitl.rs::list_pending (Viewer)
    #[test]
    fn list_pending_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_pending_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // hitl.rs::hitl_events (Viewer, SSE)
    #[test]
    fn hitl_events_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn hitl_events_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // incident_snapshots.rs::list_snapshots (Viewer)
    #[test]
    fn list_snapshots_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_snapshots_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // mcp.rs::list_mcp_sessions (Viewer)
    #[test]
    fn list_mcp_sessions_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_mcp_sessions_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // mcp.rs::list_mcp_tool_calls (Viewer)
    #[test]
    fn list_mcp_tool_calls_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_mcp_tool_calls_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // mcp_servers.rs::list_servers (Viewer)
    #[test]
    fn list_servers_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_servers_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // mcp_servers.rs::list_access (Viewer)
    #[test]
    fn list_access_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_access_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // operators.rs::list_operators (Admin)
    #[test]
    fn list_operators_scoped_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_operators_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_tenant_wide(&op).is_ok());
    }

    // orphans.rs::list_orphans (Viewer)
    #[test]
    fn list_orphans_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_orphans_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // policies.rs::list_policies (Viewer)
    #[test]
    fn list_policies_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_policies_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // policy_proposals.rs::list_proposals (Operator)
    #[test]
    fn list_proposals_scoped_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_proposals_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_tenant_wide(&op).is_ok());
    }

    // prompt_blocklist.rs::list_blocklist (Admin)
    #[test]
    fn list_blocklist_scoped_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_blocklist_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_tenant_wide(&op).is_ok());
    }

    // sessions.rs::list_sessions (Viewer)
    #[test]
    fn list_sessions_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_sessions_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // shadow.rs::list_shadow (Viewer)
    #[test]
    fn list_shadow_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_shadow_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // tenant_webhooks.rs::list_webhooks (Admin)
    #[test]
    fn list_webhooks_scoped_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_webhooks_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_tenant_wide(&op).is_ok());
    }

    // tenant_webhooks.rs::list_webhook_dlq (Admin)
    #[test]
    fn list_webhook_dlq_scoped_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_webhook_dlq_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_tenant_wide(&op).is_ok());
    }

    // vault.rs::list_leases (Viewer)
    #[test]
    fn list_leases_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn list_leases_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // ─────────────────────────────────────────────────────────────────────
    // Group E — Path<session_id> / Path<request_id> handlers (5)
    // The scope check runs AFTER the DB lookup in the handler; from the
    // helper's perspective the gate is identical to Group A.
    // ─────────────────────────────────────────────────────────────────────

    // sessions.rs::end_session (Operator)
    #[test]
    fn end_session_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn end_session_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // sessions.rs::get_session (Viewer)
    #[test]
    fn get_session_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn get_session_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // sessions.rs::replay_session (Viewer)
    #[test]
    fn replay_session_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn replay_session_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // hitl.rs::get_request (Viewer)
    #[test]
    fn get_request_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn get_request_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // hitl.rs::decide_request (Operator)
    #[test]
    fn decide_request_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn decide_request_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Third-shape sweep: JSON-body `agent_id` + token-claim `claims.sub` +
// additional tenant-wide aggregates not covered by the other sweeps.
//
// Group A' (6) — JSON-body `agent_id` after `require_role`:
//   capabilities.rs::issue_capability   (Operator)
//   mcp.rs::record_tool_call            (Operator)
//   policies.rs::simulate_policy        (Admin/Operator — gate after if/else)
//   tokens.rs::issue_token              (Operator)
//   vault.rs::issue_credential          (Operator)
//   vault.rs::store_credential          (Admin)
//
// Group B' (10) — tenant-wide aggregates after `require_role`:
//   analytics.rs::event_volume          (Viewer)
//   analytics.rs::top_agents            (Viewer)
//   analytics.rs::risk_distribution     (Viewer)
//   analytics.rs::behavioral_metrics    (Viewer)
//   compliance.rs::generate_report      (Viewer)
//   compliance.rs::soc2_report          (Viewer)
//   compliance.rs::pci_dss_report       (Viewer)
//   compliance.rs::hipaa_report         (Viewer)
//   compliance.rs::export_evidence_pack (Admin)
//   compliance.rs::evidence_since       (Viewer)
//
// Group E' (2) — token-claim `claims.sub` AFTER `state.capability_issuer.verify`:
//   capabilities.rs::verify_capability  (Viewer)
//   tokens.rs::elevate_token            (Operator)
//
// Tests stay at the helper-function layer (mirroring `mod l07f_scope_sweep`)
// because the handlers themselves require a full `AppState` (DB pool, registry,
// recorder, blocklist, ScyllaDB, ClickHouse, …) which has no in-process
// harness in this crate. The Group E' helper sequence (`require_role` →
// `verify` → `require_agent_scope_match`) collapses to the same shim as
// Group A' from the gate's perspective: the verify step cannot mint synthetic
// claims (it propagates an error via `?`), so only legitimately-issued tokens
// reach the scope check, and the check is structurally identical to passing
// `&body.agent_id` on Group A'.
//
// For each handler: one negative (scoped key denied) + one positive
// non-regression (unscoped key passes) = 36 tests.
#[cfg(test)]
mod l07g_scope_sweep {
    use super::*;

    // ── Fixtures ─────────────────────────────────────────────────────────

    fn identity(email: &str, role: OperatorRole) -> OperatorIdentity {
        OperatorIdentity {
            email: email.into(),
            role,
            platform_role: PlatformRole::None,
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    fn scoped(role: OperatorRole, agent_id: &str) -> OperatorIdentity {
        OperatorIdentity {
            agent_scope: Some(agent_id.into()),
            ..identity("scoped-l07g@example.com", role)
        }
    }

    // ── Gate shims (mirror each handler's entry sequence) ────────────────

    fn viewer_per_agent(op: &OperatorIdentity, agent_id: &str) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Viewer)?;
        require_agent_scope_match(op, agent_id)?;
        Ok(())
    }

    fn operator_per_agent(op: &OperatorIdentity, agent_id: &str) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Operator)?;
        require_agent_scope_match(op, agent_id)?;
        Ok(())
    }

    fn admin_per_agent(op: &OperatorIdentity, agent_id: &str) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Admin)?;
        require_agent_scope_match(op, agent_id)?;
        Ok(())
    }

    fn viewer_tenant_wide(op: &OperatorIdentity) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Viewer)?;
        reject_scoped_key(op)?;
        Ok(())
    }

    fn admin_tenant_wide(op: &OperatorIdentity) -> Result<(), ApiError> {
        require_role(op, OperatorRole::Admin)?;
        reject_scoped_key(op)?;
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────
    // Group A' — JSON-body `agent_id` handlers (6) — require_agent_scope_match
    // ─────────────────────────────────────────────────────────────────────

    // capabilities.rs::issue_capability (Operator)
    #[test]
    fn issue_capability_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn issue_capability_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // mcp.rs::record_tool_call (Operator)
    #[test]
    fn record_tool_call_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn record_tool_call_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // policies.rs::simulate_policy (Admin or Operator depending on body)
    // The handler runs `require_agent_scope_match` after the if/else role
    // block, so it covers both branches. We verify the gate fires for an
    // Operator-scoped key; the Admin path is structurally identical.
    #[test]
    fn simulate_policy_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn simulate_policy_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // tokens.rs::issue_token (Operator)
    #[test]
    fn issue_token_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn issue_token_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // vault.rs::issue_credential (Operator)
    #[test]
    fn issue_credential_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn issue_credential_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // vault.rs::store_credential (Admin)
    #[test]
    fn store_credential_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn store_credential_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_per_agent(&op, "agent-A").is_ok());
    }

    // ─────────────────────────────────────────────────────────────────────
    // Group B' — tenant-wide aggregates (10) — reject_scoped_key
    // ─────────────────────────────────────────────────────────────────────

    // analytics.rs::event_volume (Viewer)
    #[test]
    fn event_volume_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn event_volume_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // analytics.rs::top_agents (Viewer)
    #[test]
    fn top_agents_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn top_agents_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // analytics.rs::risk_distribution (Viewer)
    #[test]
    fn risk_distribution_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn risk_distribution_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // analytics.rs::behavioral_metrics (Viewer)
    #[test]
    fn behavioral_metrics_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn behavioral_metrics_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // compliance.rs::generate_report (Viewer)
    #[test]
    fn generate_report_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn generate_report_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // compliance.rs::soc2_report (Viewer)
    #[test]
    fn soc2_report_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn soc2_report_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // compliance.rs::pci_dss_report (Viewer)
    #[test]
    fn pci_dss_report_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn pci_dss_report_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // compliance.rs::hipaa_report (Viewer)
    #[test]
    fn hipaa_report_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn hipaa_report_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // compliance.rs::export_evidence_pack (Admin)
    #[test]
    fn export_evidence_pack_scoped_denied() {
        let op = scoped(OperatorRole::Admin, "agent-A");
        assert!(admin_tenant_wide(&op).is_err());
    }
    #[test]
    fn export_evidence_pack_unscoped_passes() {
        let op = identity("a@example.com", OperatorRole::Admin);
        assert!(admin_tenant_wide(&op).is_ok());
    }

    // compliance.rs::evidence_since (Viewer)
    #[test]
    fn evidence_since_scoped_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_tenant_wide(&op).is_err());
    }
    #[test]
    fn evidence_since_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_tenant_wide(&op).is_ok());
    }

    // ─────────────────────────────────────────────────────────────────────
    // Group E' — token-claim `claims.sub` post-verify (2)
    // The scope check runs AFTER `state.capability_issuer.verify` in the
    // handler; from the helper's perspective the gate is identical to
    // Group A' (a string `agent_id` is passed to `require_agent_scope_match`).
    // ─────────────────────────────────────────────────────────────────────

    // capabilities.rs::verify_capability (Viewer)
    #[test]
    fn verify_capability_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Viewer, "agent-A");
        assert!(viewer_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn verify_capability_unscoped_passes() {
        let op = identity("v@example.com", OperatorRole::Viewer);
        assert!(viewer_per_agent(&op, "agent-A").is_ok());
    }

    // tokens.rs::elevate_token (Operator)
    #[test]
    fn elevate_token_scoped_cross_agent_denied() {
        let op = scoped(OperatorRole::Operator, "agent-A");
        assert!(operator_per_agent(&op, "agent-B").is_err());
    }
    #[test]
    fn elevate_token_unscoped_passes() {
        let op = identity("o@example.com", OperatorRole::Operator);
        assert!(operator_per_agent(&op, "agent-A").is_ok());
    }

    // ── OPEN-18: operator OIDC verification ───────────────────────────────

    /// Build a valid HMAC operator header for a normal (non-system) tenant.
    fn oidc_test_operator_header(email: &str, secret: &[u8]) -> String {
        let window = current_window();
        let tid = "7e6d3a10-0000-4000-8000-000000000042";
        let payload = format!("{email}|admin|{tid}|{window}");
        let mac = hmac_hex(secret, &payload).expect("hmac");
        format!("{payload}.{mac}")
    }

    #[tokio::test]
    async fn oidc_token_absent_require_false_passes() {
        // Migration window: no OIDC token, strict mode off → HMAC-only OK.
        let secret = b"open18-secret-key-for-unit-tests";
        let header = oidc_test_operator_header("op@example.com", secret);
        let verifier = OidcVerifier::new(vec!["https://zitadel.example".into()]).expect("build");
        let out = verify_operator_header_with_oidc(&header, secret, false, None, &verifier, false)
            .await
            .expect("must not error");
        let id = out.expect("HMAC-only accepted in migration window");
        assert_eq!(id.email, "op@example.com");
    }

    #[tokio::test]
    async fn oidc_token_absent_require_true_rejected() {
        // Strict mode: no OIDC token present → InvalidToken.
        let secret = b"open18-secret-key-for-unit-tests";
        let header = oidc_test_operator_header("op@example.com", secret);
        let verifier = OidcVerifier::new(vec!["https://zitadel.example".into()]).expect("build");
        let err = verify_operator_header_with_oidc(&header, secret, false, None, &verifier, true)
            .await
            .expect_err("strict mode must reject missing OIDC token");
        match err {
            AgentumError::InvalidToken(msg) => {
                assert!(msg.contains("requires OIDC token"), "{msg}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn oidc_token_present_but_invalid_rejected() {
        // Token present → `verify()` runs first and fails (malformed JWT),
        // so the request is rejected before any email cross-check. Exercises
        // the `(Some(tok), _)` arm without needing a live JWKS endpoint.
        let secret = b"open18-secret-key-for-unit-tests";
        let header = oidc_test_operator_header("op@example.com", secret);
        let verifier = OidcVerifier::new(vec!["https://zitadel.example".into()]).expect("build");
        let err = verify_operator_header_with_oidc(
            &header,
            secret,
            false,
            Some("not-a-valid-jwt"),
            &verifier,
            false,
        )
        .await
        .expect_err("invalid OIDC token must reject");
        assert!(matches!(err, AgentumError::InvalidToken(_)));
    }

    #[tokio::test]
    async fn oidc_invalid_hmac_returns_none_for_fallthrough() {
        // A header whose HMAC does not validate yields `Ok(None)` so the
        // middleware can fall through to the API-key / DB-key paths —
        // identical to `verify_operator_header` returning `None`.
        let secret = b"open18-secret-key-for-unit-tests";
        let header = oidc_test_operator_header("op@example.com", b"a-completely-different-secret");
        let verifier = OidcVerifier::new(vec!["https://zitadel.example".into()]).expect("build");
        let out = verify_operator_header_with_oidc(&header, secret, false, None, &verifier, true)
            .await
            .expect("bad HMAC is Ok(None), not an error");
        assert!(out.is_none());
    }

    // ── Task K: end-to-end operator OIDC against a local JWKS ─────────────

    const K_SECRET: &[u8] = b"task-k-operator-secret-for-tests";
    const K_AUD: &str = "zitadel-project-1";

    fn k_header(email: &str, role: &str) -> String {
        let window = current_window();
        let tid = "7e6d3a10-0000-4000-8000-000000000042";
        let payload = format!("{email}|{role}|{tid}|{window}");
        let mac = hmac_hex(K_SECRET, &payload).expect("hmac");
        format!("{payload}.{mac}")
    }

    fn k_b64(b: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    /// A loopback issuer serving discovery + a P-256 JWKS, a verifier that
    /// trusts it over HTTP via the explicit opt-in, and a token signer.
    struct KIssuer {
        _server: wiremock::MockServer,
        iss: String,
        verifier: OidcVerifier,
        key: jsonwebtoken::EncodingKey,
    }

    impl KIssuer {
        async fn start() -> Self {
            use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, MockServer, ResponseTemplate};
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("keygen");
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .expect("parse");
            let public = pair.public_key().as_ref().to_vec();
            let server = MockServer::start().await;
            let iss = server.uri();
            Mock::given(method("GET"))
                .and(path("/.well-known/openid-configuration"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "issuer": iss,
                    "jwks_uri": format!("{iss}/oauth/v2/keys"),
                })))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/oauth/v2/keys"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "keys": [{
                        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
                        "kid": "k1",
                        "x": k_b64(&public[1..33]), "y": k_b64(&public[33..65]),
                    }]
                })))
                .mount(&server)
                .await;
            let verifier = OidcVerifier::with_config(agentum_authn::OidcVerifierConfig {
                allowed_issuers: vec![iss.clone()],
                insecure_issuers: vec![iss.clone()],
                operator_audiences: vec![K_AUD.into()],
                ..agentum_authn::OidcVerifierConfig::default()
            })
            .expect("verifier");
            Self {
                _server: server,
                iss,
                verifier,
                key: jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref()),
            }
        }

        fn token(&self, email: &str, aud: &str, roles: &[&str]) -> String {
            let now = chrono::Utc::now().timestamp();
            let roles: serde_json::Map<String, serde_json::Value> = roles
                .iter()
                .map(|r| {
                    (
                        (*r).to_string(),
                        serde_json::json!({ "org1": "org.example" }),
                    )
                })
                .collect();
            let claims = serde_json::json!({
                "iss": self.iss, "sub": "u1", "aud": [aud],
                "exp": now + 600, "iat": now, "email": email, "email_verified": true,
                "urn:zitadel:iam:org:project:roles": roles,
            });
            let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
            h.kid = Some("k1".into());
            jsonwebtoken::encode(&h, &claims, &self.key).expect("sign")
        }
    }

    #[tokio::test]
    async fn k_valid_token_backs_platform_role_strict_mode() {
        let k = KIssuer::start().await;
        let tok = k.token("op@example.com", K_AUD, &["superadmin"]);
        let id = verify_operator_header_with_oidc(
            &k_header("op@example.com", "superadmin"),
            K_SECRET,
            false,
            Some(&tok),
            &k.verifier,
            true,
        )
        .await
        .expect("valid token must pass")
        .expect("HMAC valid → Some");
        assert_eq!(id.platform_role, PlatformRole::SuperAdmin);
    }

    #[tokio::test]
    async fn k_role_claim_not_backing_platform_role_rejected() {
        let k = KIssuer::start().await;
        let tok = k.token("op@example.com", K_AUD, &["auditor"]);
        let err = verify_operator_header_with_oidc(
            &k_header("op@example.com", "superadmin"),
            K_SECRET,
            false,
            Some(&tok),
            &k.verifier,
            false,
        )
        .await
        .expect_err("auditor claim cannot back a superadmin HMAC");
        match err {
            AgentumError::InvalidToken(m) => assert!(m.contains("not backed"), "{m}"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn k_invalid_token_never_downgrades_to_hmac_only() {
        // Non-strict mode, valid HMAC, token with the wrong audience → 401
        // path (Err), NOT Ok(identity) as if no token had been sent.
        let k = KIssuer::start().await;
        let tok = k.token("op@example.com", "some-other-app", &[]);
        let err = verify_operator_header_with_oidc(
            &k_header("op@example.com", "admin"),
            K_SECRET,
            false,
            Some(&tok),
            &k.verifier,
            false,
        )
        .await
        .expect_err("invalid token must reject");
        assert!(matches!(err, AgentumError::InvalidToken(_)));
    }

    #[tokio::test]
    async fn k_non_platform_operator_with_valid_token_passes() {
        let k = KIssuer::start().await;
        let tok = k.token("OP@example.com", K_AUD, &[]);
        let id = verify_operator_header_with_oidc(
            &k_header("op@example.com", "admin"),
            K_SECRET,
            false,
            Some(&tok),
            &k.verifier,
            false,
        )
        .await
        .expect("valid")
        .expect("Some");
        assert_eq!(id.platform_role, PlatformRole::None);
    }
}

/// PDPC-B2 — service-principal header verification (Q-B2 secret + role
/// separation). These are pure-function tests: no DB, no env, deterministic.
#[cfg(test)]
mod service_header_tests {
    use super::*;
    use agentum_core::operator_hmac::{
        build_operator_header, build_operator_header_with_freshness, build_service_header,
    };

    const SERVICE_SECRET: &[u8] = b"pdpc-b2-service-secret-32-bytes!!";
    const OPERATOR_SECRET: &[u8] = b"pdpc-b2-operator-secret-distinct";

    #[test]
    fn service_secret_signed_header_verifies() {
        // A header built with the service secret + reserved role verifies, and
        // the tenant is extracted from the signed payload.
        let header = build_service_header(SERVICE_SECRET, "tenant-alpha");
        let id = verify_service_header(&header, SERVICE_SECRET)
            .expect("service-secret header must verify");
        assert_eq!(id.tenant_id, "tenant-alpha");
    }

    #[test]
    fn operator_secret_signed_header_rejected_on_service_plane() {
        // Q-B2: an HMAC keyed with the OPERATOR secret — even carrying the
        // reserved `service` role — MUST NOT verify against the service secret.
        // This is the "operator-secret HMAC with role service → 401" case.
        let header = build_service_header(OPERATOR_SECRET, "tenant-alpha");
        assert!(
            verify_service_header(&header, SERVICE_SECRET).is_none(),
            "an operator-secret-signed header must not verify on the service plane"
        );
    }

    #[test]
    fn service_secret_signed_header_rejected_on_operator_plane() {
        // Q-B2 (the symmetric half): a service credential must not be
        // replayable as an operator credential. `verify_operator_header` keyed
        // with the operator secret rejects a service-secret-signed header.
        let header = build_service_header(SERVICE_SECRET, "tenant-alpha");
        assert!(
            verify_operator_header(&header, OPERATOR_SECRET, true).is_none(),
            "a service-secret-signed header must not verify on the operator plane"
        );
    }

    #[test]
    fn freshness_bound_operator_header_verifies_and_binds_nonce() {
        // VAULT-V5: the 6-field freshness-bound header verifies on the operator
        // plane (additive — legacy 4-field still works), AND the nonce/ts are
        // cryptographically bound: tampering with the nonce after signing breaks
        // verification, so a captured header can't be reused with a forged nonce.
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let header = build_operator_header_with_freshness(
            "r22@svc",
            "operator",
            "tenant-alpha",
            OPERATOR_SECRET,
            "11111111-1111-1111-1111-111111111111",
            ts,
        );
        let id = verify_operator_header(&header, OPERATOR_SECRET, true)
            .expect("6-field freshness header must verify on the operator plane");
        assert_eq!(id.role.as_str(), "operator");
        assert_eq!(id.tenant_id, "tenant-alpha");

        // Tamper: swap the bound nonce without re-signing → must fail.
        let tampered = header.replacen(
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
            1,
        );
        assert!(
            verify_operator_header(&tampered, OPERATOR_SECRET, true).is_none(),
            "tampering with the bound nonce must break HMAC verification"
        );
    }

    #[test]
    fn non_service_role_rejected_even_with_service_secret() {
        // An operator-shaped header (human role) signed with the *service*
        // secret is still rejected — the reserved-role check forces the
        // `service` role, so the role string alone cannot be repurposed.
        let header = build_operator_header("admin@x.com", "admin", "tenant-alpha", SERVICE_SECRET);
        assert!(
            verify_service_header(&header, SERVICE_SECRET).is_none(),
            "a non-service role must be rejected on the service plane"
        );
    }

    #[test]
    fn empty_tenant_rejected() {
        // A service header with an empty tenant fails closed.
        let header = build_service_header(SERVICE_SECRET, "");
        assert!(verify_service_header(&header, SERVICE_SECRET).is_none());
    }

    #[test]
    fn empty_service_secret_rejects_all() {
        // An unset/empty service secret (the rollout default) rejects every
        // service credential, leaving only the dual-accept legacy path.
        let header = build_service_header(SERVICE_SECRET, "tenant-alpha");
        assert!(verify_service_header(&header, b"").is_none());
    }

    #[test]
    fn malformed_header_rejected() {
        assert!(verify_service_header("no-dot-here", SERVICE_SECRET).is_none());
        assert!(verify_service_header("a|b|c.deadbeef", SERVICE_SECRET).is_none());
    }

    #[tokio::test]
    async fn strict_denied_is_401_with_strict_code() {
        // PDPC-B6 — the strict-mode rejection carries the dedicated
        // SERVICE_AUTH_STRICT code so operators can distinguish a closed-window
        // 401 from the ordinary "no credential" fall-through.
        let resp = service_strict_denied();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("collect body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v["code"], "SERVICE_AUTH_STRICT");
    }
}

/// R15 — a key store that cannot be consulted must not look like a bad key.
/// These run without Postgres: the "unreachable" pool is a lazy pool aimed at a
/// closed local port, so every query fails fast with a connection error.
#[cfg(test)]
mod r15_credential_store_unavailable {
    use super::*;

    fn unreachable_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(300))
            .connect_lazy("postgres://agentum:agentum@127.0.0.1:1/agentum")
            .expect("lazy pool")
    }

    fn device_identity(tenant: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: "device:dev-1".into(),
            role: OperatorRole::Operator,
            platform_role: PlatformRole::None,
            tenant_id: tenant.into(),
            agent_scope: Some("agent-1".into()),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[tokio::test]
    async fn lookup_is_unavailable_when_the_key_store_is_unreachable() {
        let cache = DbApiKeyCache::new();
        let got = resolve_device_service_identity(&cache, &unreachable_pool(), "lak_any").await;
        assert!(
            matches!(got, DeviceKeyLookup::Unavailable),
            "a DB error must be Unavailable, not NotDevice: {got:?}"
        );
    }

    #[tokio::test]
    async fn cached_device_key_needs_no_database() {
        let cache = DbApiKeyCache::new();
        cache
            .insert(
                "lak_dev".into(),
                DbApiKeyCacheEntry {
                    id: "k1".into(),
                    identity: device_identity("t-1"),
                    device: Some(DeviceScope {
                        device_id: "dev-1".into(),
                        agent_id: "agent-1".into(),
                    }),
                    launcher_enrol: false,
                },
            )
            .await;
        match resolve_device_service_identity(&cache, &unreachable_pool(), "lak_dev").await {
            DeviceKeyLookup::Device(found) => {
                let (svc, _op) = *found;
                assert_eq!(svc.tenant_id, "t-1");
                assert_eq!(svc.device.map(|d| d.device_id), Some("dev-1".to_string()));
            }
            other => panic!("expected Device, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cached_non_device_or_tenantless_key_is_not_a_device() {
        let cache = DbApiKeyCache::new();
        cache
            .insert(
                "lak_operator".into(),
                DbApiKeyCacheEntry {
                    id: "k2".into(),
                    identity: device_identity("t-1"),
                    device: None,
                    launcher_enrol: false,
                },
            )
            .await;
        cache
            .insert(
                "lak_no_tenant".into(),
                DbApiKeyCacheEntry {
                    id: "k3".into(),
                    identity: device_identity(""),
                    device: Some(DeviceScope {
                        device_id: "dev-2".into(),
                        agent_id: "agent-2".into(),
                    }),
                    launcher_enrol: false,
                },
            )
            .await;
        let pool = unreachable_pool();
        for key in ["lak_operator", "lak_no_tenant"] {
            let got = resolve_device_service_identity(&cache, &pool, key).await;
            assert!(matches!(got, DeviceKeyLookup::NotDevice), "{key}: {got:?}");
        }
    }

    #[tokio::test]
    async fn unavailable_response_is_a_retryable_503() {
        let resp = credential_store_unavailable();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 4096)
            .await
            .expect("collect body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v["code"], "CREDENTIAL_STORE_UNAVAILABLE");
    }
}

// ── Release blocker: launcher enrolment tokens are not operator API keys ────
//
// A `launcher_enrol` key is stored with role `operator` and the minting
// operator's email, and permissions resolve by email — so before this fix a
// leaked fleet token (they are pasted into `curl | sudo sh`) carried the
// minter's grants on every operator route. It is now confined to the two
// enrolment routes, like a device key is confined by
// `device_key_route_allowed`, and the general-purpose verifier used by audit
// ingest refuses it.
#[cfg(test)]
mod enrol_token_route_tests {
    use super::*;
    use axum::http::Method;

    fn request(method: Method, path: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .expect("request")
    }

    #[test]
    fn enrol_token_route_allowlist_is_the_two_enrol_routes() {
        for (m, p) in [
            (Method::POST, "/api/v1/launcher/enroll"),
            (Method::POST, "/launcher/enroll"),
            (Method::POST, "/api/v1/device/enroll"),
            (Method::POST, "/device/enroll"),
        ] {
            assert!(enrol_token_route_allowed(&m, p), "{m} {p} must be allowed");
        }
        for (m, p) in [
            // Ordinary operator routes the minter's grants would unlock.
            (Method::GET, "/api/v1/agents"),
            (Method::GET, "/api/v1/devices"),
            (Method::DELETE, "/api/v1/devices/dev-1"),
            (Method::POST, "/api/v1/admin/api-keys"),
            (Method::GET, "/api/v1/logs/recent"),
            (Method::POST, "/api/v1/launcher/enrol-token"),
            (Method::DELETE, "/api/v1/launcher/enrol-token/tok-1"),
            // Post-enrolment engine routes run on the device key, not the token.
            (Method::POST, "/api/v1/sessions/abc/heartbeat"),
            (Method::GET, "/api/v1/policy/stream"),
            (Method::GET, "/api/v1/policies/agent-1"),
            (Method::POST, "/api/v1/device/session"),
            (Method::POST, "/api/v1/device/key/renew"),
            // Wrong verb / trailing segment on an allowed path.
            (Method::GET, "/api/v1/launcher/enroll"),
            (Method::POST, "/api/v1/launcher/enroll/extra"),
            (Method::PUT, "/api/v1/device/enroll"),
        ] {
            assert!(!enrol_token_route_allowed(&m, p), "{m} {p} must be refused");
        }
    }

    #[tokio::test]
    async fn enrol_token_off_the_enrol_routes_is_403_with_a_stable_code() {
        let mut req = request(Method::GET, "/api/v1/agents");
        let denial = enforce_enrol_token_routes("tok-1", true, &mut req)
            .expect("enrol token must be refused");
        assert_eq!(denial.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(denial.into_body(), 4096)
            .await
            .expect("body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(v["code"], "enrol_token_route_forbidden");
        assert!(req.extensions().get::<EnrolTokenAuth>().is_none());
    }

    #[test]
    fn enrol_token_on_an_enrol_route_passes_and_is_marked() {
        let mut req = request(Method::POST, "/api/v1/launcher/enroll");
        assert!(enforce_enrol_token_routes("tok-1", true, &mut req).is_none());
        assert_eq!(
            req.extensions().get::<EnrolTokenAuth>(),
            Some(&EnrolTokenAuth {
                key_id: "tok-1".into()
            })
        );
    }

    #[test]
    fn other_keys_are_untouched() {
        let mut req = request(Method::GET, "/api/v1/agents");
        assert!(enforce_enrol_token_routes("key-1", false, &mut req).is_none());
        assert!(req.extensions().get::<EnrolTokenAuth>().is_none());
    }

    fn row(purpose: Option<&str>, plaintext: &str) -> DbApiKeyRow {
        DbApiKeyRow {
            id: "row-1".into(),
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            role: "operator".into(),
            email: "minter@example.com".into(),
            argon2_hash: hash_api_key_for_tests(plaintext),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
            grace_until: None,
            purpose: purpose.map(str::to_string),
            label: Some("alice-laptop".into()),
        }
    }

    #[test]
    fn verified_row_reports_whether_it_is_an_enrol_token() {
        let m = argon2_verify_rows("lak_enrol", &[row(Some("launcher_enrol"), "lak_enrol")])
            .expect("match");
        assert!(m.launcher_enrol, "purpose=launcher_enrol must be flagged");
        assert!(m.device.is_none());

        for purpose in [None, Some("agent"), Some("device")] {
            let m = argon2_verify_rows("lak_other", &[row(purpose, "lak_other")]).expect("match");
            assert!(
                !m.launcher_enrol,
                "purpose={purpose:?} is not an enrol token"
            );
        }
    }

    /// The general-purpose verifier (audit ingest's API-key path) must not
    /// accept an enrol token, while the middleware's full verifier still
    /// recognises it (so it can confine it to the enrol routes). DB-gated:
    /// skips cleanly without `TEST_DATABASE_URL`.
    #[tokio::test]
    async fn general_verifier_refuses_enrol_tokens() {
        let Ok(db_url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("SKIP general_verifier_refuses_enrol_tokens: TEST_DATABASE_URL not set");
            return;
        };
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect");
        let schema = format!("enrol_tok_{}", uuid::Uuid::new_v4().simple());
        for sql in [
            format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""),
            format!("SET search_path TO \"{schema}\""),
            "CREATE TABLE api_keys (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             role TEXT NOT NULL, email TEXT NOT NULL, argon2_hash TEXT NOT NULL, \
             agent_scope TEXT, expires_at TIMESTAMPTZ, ip_allow_cidrs TEXT, \
             scope_features TEXT, grace_until TEXT, purpose TEXT, label TEXT, \
             key_fingerprint TEXT, revoked_at TEXT)"
                .to_string(),
        ] {
            sqlx::query(&sql).execute(&pool).await.expect("ddl");
        }
        for (id, plaintext, purpose) in [
            ("k-enrol", "lak_enrol_token_value", "launcher_enrol"),
            ("k-agent", "lak_agent_key_value", "agent"),
        ] {
            sqlx::query(
                "INSERT INTO api_keys (id, tenant_id, role, email, argon2_hash, purpose, \
                 label, key_fingerprint) VALUES ($1, $2, 'operator', 'minter@example.com', \
                 $3, $4, 'l', $5)",
            )
            .bind(id)
            .bind(agentum_core::SYSTEM_TENANT_ID_STR)
            .bind(hash_api_key_for_tests(plaintext))
            .bind(purpose)
            .bind(compute_api_key_fingerprint(plaintext))
            .execute(&pool)
            .await
            .expect("seed key");
        }

        let full = verify_db_api_key_full("lak_enrol_token_value", &pool)
            .await
            .expect("lookup")
            .expect("enrol token is a live row");
        assert!(full.launcher_enrol);
        assert!(
            verify_db_api_key("lak_enrol_token_value", &pool)
                .await
                .expect("lookup")
                .is_none(),
            "audit-ingest verifier must refuse an enrol token"
        );
        let general = verify_db_api_key("lak_agent_key_value", &pool)
            .await
            .expect("lookup")
            .expect("ordinary key still verifies");
        assert_eq!(general.0, "k-agent");
    }
}
