//! `spec.runtime` block — binding mode, framework hints, enforcement override.
//!
//! S2-D01 fleshes out the runtime sub-types. The skeleton fields from S2-B01
//! (`RuntimeBlock`, `EnforcementBlock`) stay; we only split for clarity.

use serde::{Deserialize, Serialize};

/// `spec.runtime` block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeBlock {
    /// Binding mode: one of `orchestrator`, `per_subagent`, `acl_edge`,
    /// `actor_per_instance`, `framework_hook`.
    pub binding_mode: String,
    /// Framework hint (e.g. `langgraph`, `vercel-ai`).
    #[serde(default)]
    pub framework: Option<String>,
    /// Language hint (e.g. `typescript`, `python`).
    #[serde(default)]
    pub language: Option<String>,
    /// Entry point (e.g. `src/agent.ts`).
    #[serde(default)]
    pub entry: Option<String>,
    /// Sub-agent slugs when `binding_mode = per_subagent`.
    #[serde(default)]
    pub sub_agents: Vec<String>,
    /// Per-runtime enforcement override (mode: observe/warn/block).
    #[serde(default)]
    pub enforcement: Option<EnforcementBlock>,
    /// Printer version pin. Optional; defaults to 1 when absent. Rule 4
    /// rejects `< 1`.
    #[serde(default)]
    pub printer_version: Option<u32>,
}

/// `spec.runtime.enforcement` block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnforcementBlock {
    /// Enforcement mode override: `observe`, `warn`, or `block`.
    #[serde(default)]
    pub mode: Option<String>,
}

/// Allowed `runtime.binding_mode` values (rule 3).
pub const ALLOWED_BINDING_MODES: &[&str] = &[
    "orchestrator",
    "per_subagent",
    "acl_edge",
    "actor_per_instance",
    "framework_hook",
];
