//! Manifest-revision storage layer.
//!
//! Home for the typed DAO over the `agent_revisions` Postgres table
//! (migration 137), plus the full scaffolding (state machine,
//! lifecycle workers, push-token middleware, apply step).

pub mod apply;
pub mod approval;
pub mod dao;
pub mod encryption;
pub mod error;
pub mod hash_chain;
pub mod pseudonym;
pub mod signing;
pub mod simulation;
pub mod state;
pub mod state_machine;
// CAPSTONE-WEBAUTHN — pure (pool-free) ceremony engine for client-attested
// approval. The DAO lives under `dao::webauthn_credentials`; the API handler
// in `agentum-api` wires HTTP + the approve gate.
pub mod webauthn;
// The propose_and_maybe_apply orchestrator that every mutation handler calls
// to route direct UI edits through Revisions.
pub mod orchestrator;

pub use error::{RevisionError, RevisionResult};
pub use simulation::{
    classify_manifest_diff, classify_manifest_diff_detailed, simulate, DiffClass,
    ManifestDiffReport, SimulationError, SimulationReport, SurfaceDiff,
};
pub use state::RevisionState;
pub use state_machine::{transition, StateMachineError};

// Cascade-RBAC SOD primitives consumed by the orchestrator and the mutation
// handlers (Edit Agent / Policies / MCP / Addons / Schema / Alert rules / Vault)
// that route through Revisions.
pub use approval::{check_sod_with_cascade, CascadeRole};

// Orchestrator surface re-exported at crate root so handlers in agentum-api
// just `use agentum_revisions::*` instead of poking submodules.
pub use orchestrator::{
    parse_lupid_internal_envelope, propose_and_maybe_apply, ApplyStep, LupidInternalEnvelope,
    ProposalInput, ProposalOutcome, ProposedDiffClass,
};
