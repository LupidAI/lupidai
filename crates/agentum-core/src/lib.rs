pub mod addons;
pub mod agent_resolver;
pub mod config;
pub mod device_credential;
pub mod device_resolver;
pub mod engine_target;
pub mod engine_version;
pub mod enrol_token;
pub mod env;
pub mod error;
pub mod models;
pub mod operator_hmac;
pub mod resource_resolvers;
pub mod templates;
pub mod tenant_tier_resolver;
pub mod tier_limits;
pub mod usage;

pub use env::env_non_empty;
pub use error::AgentumError;
pub use models::process_rule_wire::ProcessRuleWire;
pub use models::tenant::{system_tenant_id, TenantContext, TenantTier, SYSTEM_TENANT_ID_STR};
pub use tier_limits::{
    effective_capture_mode, limits_for_tier, PromptCaptureMode, QuotaEnforcementMode, TierLimits,
};
pub use usage::UsageEmitter;

/// PostgreSQL connection pool backed by `sqlx::AnyPool`.
/// Constructed via `sqlx::any::AnyPoolOptions`.
/// Call `install_db_drivers()` once at binary startup before creating the first pool.
pub type DbPool = sqlx::AnyPool;

/// Install the PostgreSQL driver once at process startup.
/// Safe to call multiple times — subsequent calls are no-ops.
pub fn install_db_drivers() {
    sqlx::any::install_default_drivers();
}
