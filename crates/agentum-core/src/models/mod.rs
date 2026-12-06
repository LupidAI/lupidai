pub mod agent;
pub mod agent_user;
pub mod alert;
pub mod alert_rule;
pub mod audit;
pub mod audit_schemas;
pub mod credential;
pub mod device_policy;
pub mod mcp_catalog;
pub mod process_rule_wire;
pub mod session;
pub mod shadow;
pub mod shield_health;
pub mod tenant;

// Workspace / Project / Group / RoleGrant / Add-on state primitives.
// Flat re-exports in this file; downstream code uses the short path
// `agentum_core::models::{Workspace, ProjectScope, Role, ...}`.
pub mod access;
pub mod addon_state;
pub mod group;
pub mod project;
pub mod risk;
pub mod role_grant;
pub mod workspace;

pub use addon_state::{
    AddOnSource, EffectiveAddOnState, ProjectAddOnState, TenantAddOnState, WorkspaceAddOnState,
};
pub use group::{CreateGroupRequest, Group, GroupMembership, UpdateGroupRequest};
pub use project::{
    lock_kind_after_enrol, Archetype, CreateProjectRequest, Project, ProjectKind, ProjectScope,
    UpdateProjectRequest,
};
pub use risk::{RiskCounts, RiskLabel, RiskScope, RiskSnapshot, SparklineBucket, TopRule};
pub use role_grant::{GranteeKind, ParseRoleError, Role, RoleGrant, ScopeKind};
pub use workspace::{CreateWorkspaceRequest, UpdateWorkspaceRequest, Workspace};
