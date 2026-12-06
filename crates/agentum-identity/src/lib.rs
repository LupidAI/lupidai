pub mod crypto;
pub mod kms;
pub mod passport;
pub mod proxy_token;
pub mod registry;
pub mod scope_index;
pub mod shadow;
pub mod tenant_schema;
pub mod user_auth;

pub use crypto::{CredentialEncryptor, CIPHERTEXT_V2_PREFIX};
pub use kms::{
    build_kms_provider_from_spec, AwsKmsProvider, AzureKmsProvider, GcpKmsProvider, KmsProvider,
    KmsProviderSpec, LocalKmsProvider,
};
pub use passport::{AgentClaims, AgentPassport, SessionUser, UserTrust};
pub use proxy_token::ProxyTokenClaims;
pub use registry::{aad_for_agent_private_key, AgentRegistry};
pub use scope_index::{
    IdentityModelQuery, PgScopeIndexStore, ScopeAuditQuery, ScopeAuditQueryError,
    ScopeIndexPopulator, ScopeIndexStoreError, ScopeRow, UpsertScope,
};
pub use shadow::ShadowDetector;
#[allow(deprecated)]
pub use tenant_schema::{
    AgentSchemaStoreError,
    NewAgentSchema,
    // Deprecated aliases held for one cycle.
    NewTenantSchema,
    PgAgentSchemaStore,
    PgTenantSchemaStore,
    StoredAgentSchema,
    StoredTenantSchema,
    TenantSchemaStoreError,
};
pub use user_auth::{JwksCache, TenantIdpConfig, UserTokenError, UserTokenVerifier};
