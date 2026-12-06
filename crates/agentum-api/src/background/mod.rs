//! Background tokio tasks owned by `agentum-api`.
//!
//! Hand-rolled `tokio::interval` loops live here. Each submodule exposes
//! one `run_*` entry point that `spawn_background_tasks` (in `lib.rs`)
//! spawns at boot. These follow the
//! `prompt_dedup` / `scope_index_populator` precedent — a flat function
//! per task, no shared scheduling glue.

pub mod audit_nonce_sweep;
pub mod device_state_sweep;
pub mod risk_band_snapshot;
