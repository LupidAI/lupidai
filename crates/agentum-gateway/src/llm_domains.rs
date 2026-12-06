//! Thin re-export shim — the implementation lives in `agentum-llm-domains`.
//!
//! Sprint P.1a extracted the LLM API domain matcher to its own crate so
//! the endpoint `agentum-shield-proxy` and `agentum-shield`'s discovery
//! tooling can share the same canonical seed + operator-extras matcher
//! without depending on the whole `agentum-gateway` crate.
//!
//! Re-exports keep every existing caller in the gateway compiling
//! unchanged. See `crates/agentum-llm-domains/src/lib.rs` for the
//! implementation and `docs/sprints/P.1a.md` for the refactor
//! rationale.

pub use agentum_llm_domains::{
    generate_pac, is_llm_domain, is_llm_domain_with_extras, LlmDomainExtras,
};
