//! Data-access layer over the Spec-2 Postgres tables.
//!
//! S2-A01 lands the `agent_revisions` submodule. S2-A02 adds the
//! INSERT-only `revision_events` DAO (per-tenant hash chain). S2-A03
//! adds `actor_pseudonyms` (KMS-encrypted PII side-mapping). S2-A05
//! adds `approval_keys` (per-tenant Ed25519 keypairs for signed
//! approval decisions). Future S2 DAOs arrive here as sibling
//! submodules.

pub mod actor_pseudonyms;
pub mod agent_revisions;
pub mod approval_keys;
pub mod revision_events;
// CAPSTONE-WEBAUTHN — enrolled passkey credentials + short-lived ceremony
// state backing client-attested revision approval (migrations 188 / 189).
pub mod webauthn_credentials;
