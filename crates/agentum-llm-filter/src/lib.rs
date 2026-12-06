pub mod bedrock_stream;
pub mod describe;
pub mod evaluator;
pub mod mcp;
pub mod pricing;
pub mod provider;
pub mod response;
pub mod rewriter;
pub mod severity;
pub mod shell_catalog;
pub mod shell_model;
pub mod shell_parse;
pub mod shell_v2;
pub mod sse;

pub use bedrock_stream::{BedrockEvent, BedrockEventStreamDecoder};
pub use describe::{Described, DescribedRequest};
pub use evaluator::{
    evaluate_tool_calls, is_mcp_marker, EvalContext, GovernancePosture, ToolCallDecision,
    ToolCallVerdict, MCP_LLM_PLANE_SEP, MCP_LLM_PLANE_SUFFIX, MCP_SDK_INFIX,
};
pub use mcp::{parse_mcp_tools_call, McpToolCall};
pub use pricing::estimate_cost_usd;
pub use provider::{
    confirm_llm_request, detect_provider, extract_prompt_text, extract_request_meta,
    is_streaming_request, LlmProvider, LlmRequestMeta,
};
pub use response::{
    extract_response_text, parse_response, parse_usage, DetectedToolCall, ParsedLlmResponse,
};
pub use rewriter::{
    admin_block_notice, rewrite_response, rewrite_response_with, BlockedToolResponse,
    RewrittenResponse,
};
pub use severity::RuleSeverity;
pub use shell_catalog::{
    catalog_entries, entry_for_action, entry_for_shell_action, flag_rules_for,
    is_chain_risk_shell_action, is_hard_floor, is_hard_floor_family, is_hard_floor_shell,
    observe_softenable_shell, tier_of, tier_of_shell, CatalogEntry, FlagRule, Positional,
    RequireAt, Tier, CATALOG_VERSION,
};
pub use shell_model::{exec_facts, ExecFacts, FLOOR_CODES, LEGACY_FLOOR_CODES};
pub use shell_parse::{
    authorize_shell_call, evaluate_shell_call, evaluate_shell_call_v2, parse_shell_command,
    shell_requests, tool_call_context, ShellEvaluation, ShellParseError, ShellRequest,
    ShellRequestKind, ShellSubAction, ShellToolConfig, ShellVerdict, SimpleCommand, SubActionCheck,
    SubActionDecision, SubActionFacts,
};
pub use shell_v2::{analyze, Analysis, Execution, Unanalyzable, UNANALYZABLE_CODES};
pub use sse::{
    BedrockStreamAction, SseEvent, SseParser, StreamingCedarCheck, StreamingToolCallTracker,
};

/// R23 WP-C acceptance tests (`describe::*`, `flags::*`, `mask::*`,
/// `remote::*`, `secrets::*`).
#[cfg(test)]
mod r23_tests;
