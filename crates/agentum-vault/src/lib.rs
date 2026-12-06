pub mod aws;
pub mod azure;
pub mod gcp;
pub mod hashicorp;
pub mod lease_tracker;
pub mod provider;
pub mod static_provider;
pub mod vault_service;

pub use aws::AwsSecretsManagerProvider;
pub use azure::AzureKeyVaultProvider;
pub use gcp::GcpSecretsManagerProvider;
pub use hashicorp::HashiCorpVaultProvider;
pub use lease_tracker::{CredentialMetadata, LeaseRecord, LeaseTracker};
pub use provider::{non_expiring_sentinel, CredentialProvider, EphemeralCredential, LeaseDuration};
pub use static_provider::StaticFallbackProvider;
pub use vault_service::VaultService;
