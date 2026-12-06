//! R09 (issue #9 / WS4) — the signed engine upgrade target.
//!
//! Central (`agentum-api` `routes/engine_policy.rs`) builds an
//! [`EngineTarget`], signs `serde_json::to_vec(&target)` with its Ed25519
//! policy-publisher key, and returns it to the device. The engine
//! (`agentum-shield upgrade`) re-serialises the SAME struct and verifies the
//! detached signature against the publisher key it already pins. Both sides
//! therefore MUST share this one definition — serde serialises fields in
//! declaration order, so a second copy that drifted would break every
//! signature. Neutral crate; pure data.

use serde::{Deserialize, Serialize};

/// Current [`EngineTarget::format_version`]. v2 (R09b): domain-separated
/// signed bytes + the device's request nonce.
pub const ENGINE_TARGET_FORMAT_VERSION: u32 = 2;

/// R09b — domain separation: the signature covers
/// `SIGNING_DOMAIN || serde_json::to_vec(&target)`, so a signature over an
/// engine target can never be confused with any other message the same
/// policy-publisher key signs (policy manifests, `EngineConfig`).
pub const SIGNING_DOMAIN: &[u8] = b"agentum/engine-target/v2\n";

/// Effective version policy for a device (fleet overrides project).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnginePolicy {
    pub target_version: Option<String>,
    pub min_version: Option<String>,
    pub auto_upgrade: bool,
}

/// The bundle a device should install.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedRelease {
    pub version: String,
    pub file: String,
    pub sha256: String,
    /// Absolute URL when bundles are hosted externally; otherwise the engine
    /// fetches `<central>/engine/releases/<version>/<file>`.
    pub url: Option<String>,
}

/// What central tells one device to run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineTarget {
    pub format_version: u32,
    pub tenant_id: String,
    pub device_id: String,
    pub platform: String,
    pub policy: EnginePolicy,
    /// `None` when no bundle for the platform (or the requested version) is
    /// published on central.
    pub release: Option<SignedRelease>,
    /// Unix seconds; the engine rejects stale records.
    pub issued_at: i64,
    /// R09b — the random nonce the device sent with THIS request, echoed
    /// inside the signed bytes so a captured response cannot be replayed to
    /// the device later (it checks the nonce it just generated).
    pub nonce: Option<String>,
}

/// Wire shape of `GET /api/v1/device/engine/target`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineTargetResponse {
    pub target: EngineTarget,
    /// Hex Ed25519 signature over `serde_json::to_vec(&target)`.
    pub signature: String,
}

impl EngineTarget {
    /// The exact bytes the signature covers: [`SIGNING_DOMAIN`] followed by
    /// the canonical JSON of the target.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut out = SIGNING_DOMAIN.to_vec();
        out.extend(serde_json::to_vec(self)?);
        Ok(out)
    }
}
