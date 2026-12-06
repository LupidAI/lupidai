pub mod anchor;
pub mod anchor_keyring;
pub mod anomaly;
pub mod custom_classifier;
pub mod emit;
pub mod erasure;
pub mod event_validation;
pub mod flight_recorder;
pub mod ghost_tenant;
pub mod integrity;
pub mod keys;

// ENG-5 — the lean endpoint audit shipper (`endpoint::*`) and the KEK
// `key_sealing` helper now live in `agentum-audit-endpoint`. They are re-exported
// here at their original module paths (`agentum_audit::endpoint`,
// `agentum_audit::key_sealing`) so every existing platform dependent compiles
// unchanged. The engine binaries (shield / shield-proxy / mitm-core) depend on
// `agentum-audit-endpoint` directly to avoid pulling `clickhouse` / `sqlx`
// through this crate.
pub use agentum_audit_endpoint::{endpoint, key_sealing};
pub mod outcome;
pub mod pipeline;
pub mod pricing;
pub mod retention;
pub mod signing_key_cipher;
pub mod store;
pub mod unified;

pub use anchor::{
    fetch_anchored_root, AnchorBackend, AnchorEntry, AnchorError, AnchorReceipt, AnchorRow,
    ExternalAnchor, RekorAnchor, S3ObjectLockAnchor,
};
pub use anchor_keyring::{
    derive_anchor_key_id, parse_anchor_public_key_pem, parse_anchor_signing_key, AnchorKeyError,
    AnchorKeyring, TrustedAnchor,
};
pub use anomaly::{
    parse_business_days, rules_for_profile, AnomalyEngine, AnomalyRule, AnomalyStateSizes,
    AnomalyTenantContext, AnomalyTenantResolver, GeoResolver, NoGeoResolver, StaticAnomalyResolver,
};
pub use custom_classifier::{
    CustomClassificationRule, CustomClassifications, NoCustomClassifications,
    StaticCustomClassifications,
};
pub use emit::{compute_target_tenant_id, AuditEmitter};
pub use erasure::{
    columns_for as erasure_columns_for, columns_for_cold as erasure_columns_for_cold,
    grace_until as erasure_grace_until, ColdSweepConfig, ColdSweepOutcome, ErasureEngine,
    ErasureSubjectType, ErasureSweepResult, ErasureTickReport, DEFAULT_GRACE_PERIOD,
    DEFAULT_SWEEP_INTERVAL, ERASED_PLACEHOLDER,
};
pub use flight_recorder::FlightRecorder;
pub use ghost_tenant::{is_missing_tenant_fk, warn_ghost_tenant_once};
pub use integrity::{
    canonical_anchor_cert_bytes, canonical_erasure_row_bytes, canonical_event_bytes,
    canonical_row_bytes, event_hash_hex, group_batch_by_tenant, merkle_root,
    normalize_cert_timestamp, verified_erasure_substitutions, AppendIntegrity, DbIntegritySigner,
    DbIntegrityStore, EraseLedgerRow, InMemoryIntegritySigner, IntegrityRecord, IntegritySigner,
    IntegrityStore, PerTenantBatch, VerifyOutcome,
};
pub use keys::{
    aad_for_tenant_dek, DbTenantKeyProvider, StaticKeyProvider, TenantKeyProvider, TenantKeys,
};
pub use outcome::canonical_outcome;
pub use pipeline::{
    hmac_mask, AuditPipeline, DefaultPolicyProvider, MaskingMode, MaskingPolicy, PolicyProvider,
    StaticPolicyProvider,
};
pub use pricing::{ModelPricing, PricingBook};
pub use retention::{
    next_run_time as retention_next_run_time, RetentionConfig, RetentionEngine, RetentionOutcome,
    RetentionPolicyResolver, RetentionStatus, TenantRetentionPolicy,
};
pub use signing_key_cipher::{SigningKekCipher, SigningKeyCipherError};
pub use store::{
    AuditStore, ClickHouseAuditStore, DbAuditStore, DistinctDimValue, DroppedDim,
    EndpointActivityFilter, EndpointActivityRow, EndpointAuditRow, EndpointDurableStore,
    EndpointEventFilter, GovernanceCountFilter, GroupedObservedToolCallRow, ObservedCommandRow,
    ObservedCommands, ObservedCommandsFilter, ObservedMcpServerRow, ObservedToolCallRow,
    PiiHealthFinding, PostureSeriesBucket, RiskAggregateFilter, RiskAggregateResult, RiskBand,
    RiskChildAgg, RiskScope, RiskSignalCounts, SchemaApplyError, SchemaApplyReport,
    SessionGovernedTier, UnanalyzableCommandRow, UserActivityCount, OBSERVED_COMMANDS_MAX_LIMIT,
    TOOL_CALL_EVENT_TYPES,
};
