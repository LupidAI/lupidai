//! V.2 exec-layer — universal execve(2) observability + enforcement.
//!
//! | submodule | role |
//! |---|---|
//! | [`consumer`]    | drains the `sched:sched_process_exec` BPF tracepoint ringbuf + evaluates every captured exec against the active [`rule`] set; SIGKILLs offenders in Enforce mode (V.2b / V.2c) |
//! | [`rule`]        | compiled [`ProcessRule`] (exe glob + argv regex + severity) + evaluation primitive |
//! | [`rule_loader`] | YAML-on-disk rule loader — the dev / air-gapped fallback behind the manifest-driven [`crate::policy_puller`] pull |
//!
//! All modules are `pub` for integration-test reach-in.

pub mod consumer;
pub mod rule;
pub mod rule_loader;
