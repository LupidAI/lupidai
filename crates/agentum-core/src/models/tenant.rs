use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The well-known UUID used for all rows created before multi-tenancy was introduced.
/// Every existing agent, session, audit event, etc. is stamped with this during migration.
///
/// Using a non-nil, non-max UUID makes it easy to spot "ungrouped" rows in queries and
/// avoids NULL handling throughout the codebase.
pub const SYSTEM_TENANT_ID_STR: &str = "00000000-0000-0000-0000-000000000001";

/// Returns the system tenant UUID, parsed once.
#[inline]
pub fn system_tenant_id() -> Uuid {
    // SAFETY: the constant is a valid UUID literal.
    Uuid::parse_str(SYSTEM_TENANT_ID_STR).expect("SYSTEM_TENANT_ID_STR is a valid UUID")
}

/// Pricing / capability tier for a tenant.
///
/// Stored as TEXT in PostgreSQL for readability; serialized to lowercase strings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum TenantTier {
    /// Default tier — all existing tenants start here.
    #[default]
    Free,
    Pro,
    Enterprise,
}

impl std::fmt::Display for TenantTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TenantTier::Free => write!(f, "free"),
            TenantTier::Pro => write!(f, "pro"),
            TenantTier::Enterprise => write!(f, "enterprise"),
        }
    }
}

/// Immutable tenant identity carried by every authenticated request.
///
/// Extracted from:
///   - Operator API calls: the `X-Tenant-ID` HTTP header (required, validated against DB)
///   - Agent JWT calls:    the `tenant_id` claim inside the JWT
///
/// Passed through Axum's `Extension` layer so every handler has access without
/// threading it through every function signature manually.
///
/// **Do NOT use thread-local or task-local storage** — those break across `.await`
/// suspension points and spawned tasks respectively.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantContext {
    pub tenant_id: Uuid,
}

impl TenantContext {
    pub fn new(tenant_id: Uuid) -> Self {
        Self { tenant_id }
    }

    /// Returns the system tenant context used as a safe fallback during the
    /// migration period before all callers pass an explicit tenant.
    pub fn system() -> Self {
        Self {
            tenant_id: system_tenant_id(),
        }
    }

    /// Convenience accessor — returns the tenant ID as a hyphenated UUID string
    /// suitable for use in CQL / SQL bind parameters.
    pub fn id_str(&self) -> String {
        self.tenant_id.to_string()
    }
}

/// A row in the `tenants` table.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Tenant {
    pub tenant_id: String,
    pub name: String,
    pub tier: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}
