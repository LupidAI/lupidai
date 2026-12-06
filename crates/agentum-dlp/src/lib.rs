//! AI-specific data-loss prevention.
//!
//! Scope:
//! - A small set of high-precision regex classifiers for common
//!   sensitive-value families (email, phone, SSN, credit card with
//!   Luhn, cloud credentials, JWTs, private keys, IPs).
//! - An inline `redact` primitive that replaces matched spans with
//!   `[REDACTED:<KIND>]` while preserving the rest of the buffer so
//!   the agent's prompt / tool-call semantics survive.
//! - A `scan` API that returns `Finding`s with a blake3 hash of the
//!   matched bytes — central never sees the original PII on the wire.
//!
//! Consumers (today: the gateway + the shield-proxy when opted into
//! MITM per-SNI) call:
//!
//! ```ignore
//! let policy = DlpPolicy::from_env();           // Off / Warn / Redact / Block
//! let detector = Detector::default_builtins();  // regex set
//! let report = detector.scan(body);
//! let redacted = detector.redact(body, &report);  // only if policy says
//! for f in &report.findings {
//!     audit.emit_dlp(f, session_id);
//! }
//! ```
//!
//! This crate is *pure* — no I/O, no async. Easy to test, easy to
//! reason about. Side effects live in the caller.

pub mod classifier;
pub mod detector;
pub mod policy;
pub mod redact;
pub mod shell_redact;
pub mod tool_call;

pub use classifier::{Classifier, Finding, FindingKind, Severity, Span};
pub use detector::{kind_from_tag, CustomPatternSpec, Detector, HealthFinding, ScanReport};
pub use policy::{DlpAction, DlpPolicy};
pub use redact::{redact_in_place, redact_in_place_snake};
pub use shell_redact::{mask_prompt_credentials, mask_shell_credentials};
pub use tool_call::{
    canonical_json, extract_request_tool_calls_anthropic,
    extract_request_tool_calls_bedrock_converse, extract_request_tool_calls_openai,
    extract_tool_calls_anthropic, extract_tool_calls_openai, extract_tool_results_anthropic,
    extract_tool_results_bedrock_converse, extract_tool_results_openai, hash_bytes, ToolCall,
    ToolResult,
};
