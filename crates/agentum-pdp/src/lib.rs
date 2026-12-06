//! Agentum PDP sidecar — library interface for integration testing.
pub mod audit_shipper;
/// ENG-2 + ENG-3: shared central-free manifest → `EnforcementBundle` compile
/// path, used by both the `lupid-bundle` and `mock-central` binaries.
pub mod bundle_authoring;
pub mod config;
pub mod engine;
/// P1a: engine-side enroll/refresh client + durable `EngineCredentials` store
/// (`config.enc`) that consumes the P0 central additions (audit key + rotating
/// refresh token + last-event-id). Additive; env vars remain the fallback.
pub mod engine_creds;
/// ENG-7 S1: the R22/PDP heartbeat emitter — POSTs a compact liveness beacon
/// to central's already-shipped `POST /api/v1/engine/heartbeat` receiver.
pub mod heartbeat;
pub mod hitl;
pub mod hitl_client;
pub mod mitm_ctx;
pub mod proxy;
/// ENG-1: public, versioned JSON Schema generator for `EnforcementBundle`
/// (the OSS engine contract). Feature-gated so the default build stays lean.
#[cfg(feature = "schema")]
pub mod schema;
pub mod server;
pub mod sse_subscriber;
pub mod staleness;
pub mod state;
pub mod sync;
pub mod upstream_shape;
pub mod vault_client;
