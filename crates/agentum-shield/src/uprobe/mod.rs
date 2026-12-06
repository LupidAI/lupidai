//! Endpoint uprobe pipeline — TLS plaintext capture via eBPF uprobes.
//!
//! The pipeline has five cooperating pieces, one submodule each:
//!
//! | submodule | role |
//! |---|---|
//! | [`attach`]      | pid-scoped BPF-program attach orchestration (libssl + rustls) |
//! | [`runtime`]     | aya-backed BPF ELF loader + ringbuf consumer |
//! | [`reassembler`] | stitches multi-fragment plaintext bytes into complete HTTP/1.1 + HTTP/2 messages |
//! | [`dlp_wire`]    | feeds reassembled messages into `agentum_mitm_core::body_filter` for DLP + Gate 3 scanning |
//! | [`bootstrap`]   | daemon-time wiring that stands up all four above + drives the periodic attach scanner |
//!
//! Each module is `pub`; integration tests + benches reach in through
//! `agentum_shield::uprobe::*`. Module contents are unchanged from their
//! pre-refactor `uprobe_*.rs` single-file layout.

pub mod attach;
pub mod bootstrap;
pub mod dlp_wire;
pub mod reassembler;
pub mod runtime;
