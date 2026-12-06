//! Capability registry, closure-table, effective-set, toggle, and cache primitives.
//!
//! This crate implements the Spec-3 capability primitive:
//!
//! - **Registry** ([`registry`]) — CRUD over the `capabilities` table per revision.
//! - **Closure table** ([`closure`]) — builds + queries `capability_closure` for O(1)
//!   ancestor / descendant lookups.
//! - **Effective set** ([`effective`]) — the resolution algorithm (defaults +
//!   explicit overrides + parent gating + `requires` gating) that produces the
//!   set of capabilities effective-ON for a given scope.
//! - **Toggle write path** ([`toggle`]) — validates + writes
//!   `customer_capability_state`, recomputes the effective set, writes
//!   `customer_effective_capabilities`, emits audit, returns side-effects.
//! - **Cache** ([`cache`]) — L1 in-memory (DashMap), L2 Scylla, L3 Postgres.
//!
//! See `.claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md` for the full spec.
//!
//! This is a skeleton landed in S3-06; each module ships as a documented stub.
//! The implementations land in S3-07 (registry), S3-08 (closure), S3-09
//! (effective), S3-10 (cache), and S3-11 (toggle).

#![forbid(unsafe_code)]

pub mod cache;
pub mod closure;
pub mod effective;
pub mod error;
pub mod registry;
pub mod toggle;

pub use cache::{
    compute_set_hash, CachedEffectiveSet, EffectiveSetCache, L2Cache, ScopeKey, DEFAULT_L2_TTL,
};
pub use closure::{ClosureRow, MAX_DEPTH};
pub use effective::{compute_effective_set, compute_side_effects, SideEffects};
pub use error::{CapabilityError, Result};
pub use registry::Capability;
pub use toggle::{
    reset_override, toggle_capability, toggle_capability_in_tx, Actor, AuditEmit,
    CapabilityToggledEvent, PreparedToggle, ToggleOutcome, ToggleVia,
};
