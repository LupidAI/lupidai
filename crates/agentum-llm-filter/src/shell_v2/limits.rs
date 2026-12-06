//! Resource limits of the Gate-2 v2 analyzer (R01 §1.1).
//!
//! Every limit fails CLOSED: exceeding it adds an [`super::Unanalyzable`]
//! with the matching code and the analysis stops producing executions.

/// Maximum command size in bytes (`too_large`).
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;

/// Maximum number of syntax-tree nodes (`too_large`).
pub const MAX_NODES: usize = 50_000;

/// Maximum nesting depth of shell strings (`sh -c`, `eval`, heredoc to a
/// shell, ssm / ssh remote scripts) (`nesting_too_deep`).
pub const MAX_SHELL_DEPTH: u8 = 6;

/// Maximum syntactic recursion depth of the semantic walk (nested
/// compound commands / substitutions) — protects the stack against
/// adversarially deep input (`nesting_too_deep`).
pub const MAX_SYNTAX_DEPTH: usize = 200;

/// Maximum number of executions per analysis (`too_many_commands`).
pub const MAX_EXECUTIONS: usize = 512;

/// Parse timeout in milliseconds (`parse_timeout`).
pub const PARSE_TIMEOUT_MS: u64 = 50;

/// Maximum length of [`super::Unanalyzable::detail`].
pub const MAX_DETAIL_CHARS: usize = 200;

/// Maximum length of [`super::Execution::segment`] in bytes.
pub const MAX_SEGMENT_BYTES: usize = 1024;

/// Maximum number of literal alternatives a word expands to
/// (brace expansion / dash-vs-bash quoting).
pub const MAX_ALTERNATIVES: usize = 64;
