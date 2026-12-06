pub mod access_reviewer;
pub mod alert_sink;
pub mod behavioral;
pub mod credential_rotator;
pub mod kill_switch;
pub mod notifier;
pub mod orphan;
pub mod risk_aggregator;
pub mod risk_score;
pub mod rule_compiler;
pub mod rule_engine;
pub mod rule_registry;
pub mod scheduled_rules;
pub mod siem;
pub mod state_machine;
pub mod suppression;
pub mod system_rules;

pub use access_reviewer::{AccessReviewReport, AccessReviewer, InactiveAgent};
pub use alert_sink::AlertSink;
pub use credential_rotator::CredentialRotator;
pub use kill_switch::KillSwitch;
pub use notifier::{Alert, AlertNotifier};
pub use orphan::{OrphanDetector, MAX_ORPHAN_RESULTS};
pub use rule_compiler::{
    build_tenant_shared, compile, AggKind, CompileError, CompiledRule, PredOp, StreamingPlan,
    TenantShared,
};
pub use rule_compiler::{resolve_plane, ClickHousePlan};
pub use rule_engine::RuleEngine;
pub use rule_registry::{decode_rule_row, RuleRegistry, RuleRow, TenantRuleSet, RULE_ROW_COLUMNS};
pub use scheduled_rules::ScheduledRuleRunner;
pub use siem::{
    LifecycleAlertEvent, NotificationTrigger, PolicyDenyEvent, RiskThresholdEvent, SIEMFormatter,
    SIEMPayload,
};
pub use state_machine::{validate_transition, AgentLifecycle};
pub use suppression::{
    SuppressionCriteria, SuppressionEnvelope, SuppressionEvaluator, SuppressionRule,
    SuppressionScopeKind,
};
