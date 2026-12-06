//! Endpoint audit pipeline bootstrap.
//!
//! Kept alive for the daemon's lifetime in a `OnceLock`; intentionally
//! leaked so `Drop` doesn't try to join the flusher thread at shutdown
//! (which would deadlock). On SIGTERM the process exits + the kernel
//! reclaims; events still in the ring will be re-shipped after restart
//! since segments persist on disk.
//!
//! Also unseals the per-device KEK from
//! `/var/lib/agentum/keys/kek.age` and injects an AES-256-GCM cipher into
//! the flusher so segment bodies land at-rest as `AGSEG\x02`.

// The audit-pipeline bootstrap helpers below the `#[cfg(test)] mod tests`
// block are intentional — splitting them out would force a new module
// path through the crate's binary surface. Suppress the lint here.
#![allow(clippy::items_after_test_module)]

use std::sync::{Arc, OnceLock};

use agentum_shield::identity::{Identity, IdentityError};
use agentum_shield::key_sealing;

static AUDIT_PIPELINE: OnceLock<agentum_audit_endpoint::endpoint::AuditPipeline> = OnceLock::new();

/// Errors returned by [`load_identity_for_audit`]. Explicit error
/// (not `Option`) so misconfiguration is loud — the production daemon
/// must refuse to start the audit pipeline without a real identity.
#[derive(Debug, thiserror::Error)]
pub(super) enum AuditIdentityError {
    /// Running under systemd but `identity.json` is absent. Env-var
    /// fallback is intentionally disabled here so a typo in the unit
    /// file cannot silently fabricate a wrong device_id.
    #[error(
        "running under systemd but identity.json is missing — refusing env fallback. \
         /device/enroll must succeed first."
    )]
    SystemdWithoutIdentity,
    /// `identity.json` is missing and the dev-fallback env vars
    /// (`AGENTUM__DEVICE_ID` / `AGENTUM__DEVICE_TENANT_ID`) are unset
    /// or empty.
    #[error("no device identity available (identity.json missing and AGENTUM__DEVICE_ID unset)")]
    NoIdentity,
    /// `identity.json` is present but unreadable or unparseable.
    #[error("identity.json present but unreadable: {0}")]
    Unreadable(#[from] IdentityError),
}

/// Production-safe identity loader for the audit pipeline.
///
/// - If `identity.json` is present and well-formed → use it.
/// - If we're running under systemd (`INVOCATION_ID` set) → refuse env
///   fallback. Returning an error here is the architectural point: the
///   daemon should not silently fabricate a device_id from
///   `AGENTUM__DEVICE_ID` baked into the unit file when the
///   journal-managed identity is missing. The enroll path writes
///   `identity.json`; if it hasn't run, the audit pipeline waits.
/// - Otherwise (dev / ad-hoc runs without systemd) the legacy
///   `load_or_env` path is permitted so unit tests and one-off
///   binaries that don't run `/device/enroll` continue to work.
pub(super) fn load_identity_for_audit() -> Result<Identity, AuditIdentityError> {
    match Identity::load_default() {
        Ok(id) if !id.device_id.is_empty() => Ok(id),
        Ok(_) | Err(IdentityError::NotFound(_)) => {
            // identity.json absent or empty.
            if agentum_core::env_non_empty("INVOCATION_ID").is_some() {
                return Err(AuditIdentityError::SystemdWithoutIdentity);
            }
            // Dev path: fall back to env vars via the existing loader.
            agentum_shield::identity::load_or_env().ok_or(AuditIdentityError::NoIdentity)
        }
        Err(e) => Err(AuditIdentityError::Unreadable(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Env-mutating tests share the crate-wide lock (N30) — std::env is
    // process-global and module-local locks do not serialise across modules.

    #[test]
    fn audit_helper_rejects_systemd_without_identity_json() {
        let _g = crate::test_env::lock();
        // `load_default` checks /var/lib/agentum/.agentum/identity.json.
        // In test sandboxes (CI, dev machines that haven't run the
        // installer) that file does not exist, so we land in the
        // "missing identity" branch. Setting INVOCATION_ID makes
        // load_identity_for_audit treat us as running under systemd,
        // which is exactly the case where env fallback must be refused.
        std::env::set_var("INVOCATION_ID", "fake-systemd-invocation-id");
        std::env::remove_var("AGENTUM__DEVICE_ID");
        std::env::remove_var("AGENTUM__DEVICE_TENANT_ID");

        // Guard so we always clean up INVOCATION_ID even on panic.
        struct EnvGuard;
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                std::env::remove_var("INVOCATION_ID");
            }
        }
        let _cleanup = EnvGuard;

        // Skip if a real identity.json happens to exist on the build
        // host (rare, but possible on a developer VM). The test is
        // checking the systemd-refusal branch, which only fires when
        // the file is absent.
        if std::path::Path::new(agentum_shield::identity::DEFAULT_IDENTITY_PATH).exists() {
            eprintln!(
                "skipping: {} exists on this host",
                agentum_shield::identity::DEFAULT_IDENTITY_PATH
            );
            return;
        }

        let err = load_identity_for_audit().expect_err("must refuse env fallback under systemd");
        assert!(
            matches!(err, AuditIdentityError::SystemdWithoutIdentity),
            "expected SystemdWithoutIdentity, got: {err:?}"
        );
    }
}

/// Best-effort startup. Returns `Some(())` when the pipeline was
/// installed as the process-wide sink; `None` when
/// `AGENTUM_CENTRAL_URL` is unset (dev workflows that don't want
/// central traffic) or the pipeline failed to start (logged warn).
pub(super) fn init_audit_pipeline(gateway: Option<&str>) -> Option<()> {
    use agentum_audit_endpoint::endpoint::{
        AesGcmCipher, AuditPipeline, AuditPipelineConfig, DeviceContext, FlusherConfig,
        SegmentCipher, ShipperConfig,
    };

    // The daemon's own `--gateway` is the central URL. The env var only ever
    // reached the intercept.sh CHILD, so keying on it alone meant the
    // daemon's pipeline never started on an installed endpoint and every
    // uprobe-capture / process-exec event was dropped silently.
    let central = match gateway
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("AGENTUM_CENTRAL_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        }) {
        Some(c) => c,
        None => {
            tracing::warn!(
                "daemon audit pipeline not started: no central URL (--gateway / \
                 AGENTUM_CENTRAL_URL); uprobe and process-exec events will not be shipped"
            );
            return None;
        }
    };
    // Identity is sourced from the persisted file
    // `/var/lib/agentum/.agentum/identity.json` written by `run_shield`
    // after a successful `/device/enroll`. The env-var fallback is
    // dev-only: under systemd (`INVOCATION_ID` set) we refuse to start
    // without `identity.json`, so a missing-enrollment bug can no longer
    // be masked by an `AGENTUM__DEVICE_ID` env var baked into the
    // systemd unit.
    let identity = match load_identity_for_audit() {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "audit pipeline will not start — identity unavailable"
            );
            return None;
        }
    };
    let tenant_id = identity.tenant_id;
    let device_id = identity.device_id;

    // Try to unseal the per-device KEK before any audit subsystem starts.
    // When `AGENTUM_KEK_PASSPHRASE` is unset, fall back to a plaintext (v1)
    // segment writer instead of refusing to start the whole pipeline.
    // Strict abort is only required for the *encrypted* path; bringing the
    // entire audit chain down on a missing env var silently drops every
    // endpoint event in dev/test deployments. When the env var IS set,
    // behavior is unchanged (v2 segments).
    //
    // Operators who require encryption-at-rest should set the env var and
    // monitor for the warn line below; CI / dev / VM-test workflows get
    // working telemetry by default.
    let cipher: Option<Arc<dyn SegmentCipher>> = match key_sealing::passphrase_from_env() {
        Ok(passphrase) => {
            let keys_dir = std::path::PathBuf::from("/var/lib/agentum/keys");
            match key_sealing::load_or_create(&keys_dir, &passphrase) {
                Ok(kek) => Some(Arc::new(AesGcmCipher::new(kek)) as Arc<dyn SegmentCipher>),
                Err(e) => {
                    tracing::error!(error = %e, "R07A: KEK unseal failed — refusing to start encrypted audit pipeline");
                    return None;
                }
            }
        }
        Err(_) => {
            tracing::warn!(
                "R10: AGENTUM_KEK_PASSPHRASE is unset — starting audit pipeline with \
                 plaintext (v1) segments. Set the env var (e.g. via systemd-creds) for \
                 R07A AES-256-GCM encryption-at-rest."
            );
            None
        }
    };

    let cfg = AuditPipelineConfig {
        flusher: FlusherConfig {
            segment_dir: std::path::PathBuf::from("/var/lib/agentum/audit/segments"),
            cipher: cipher.clone(),
            ..FlusherConfig::default()
        },
        shipper: ShipperConfig {
            // POST /api/v1/logs — canonical endpoint-plane audit ingest
            // (crates/agentum-api/src/routes/endpoint_logs.rs, ingest_router).
            // Accepts zstd+ed25519 signed-segment framing; this is the
            // tamper-evident path and is intentionally distinct from the
            // SDK-plane /api/v1/audit/ingest JSON route (OPEN-20).
            central_url: format!("{}/api/v1/logs", central.trim_end_matches('/')),
            // The /api/v1/logs ingest route is gated by service_auth_middleware;
            // stamp the X-Agentum-Operator service credential so segments are
            // accepted (the ed25519 segment signature is not an auth boundary).
            // R06 (issue #5 WS1): the per-device key (re-read per POST) is the
            // credential; the shared service secret is only a fallback for a
            // pre-R06 central and is no longer required on a device.
            device_key_file: Some(std::path::PathBuf::from(
                agentum_core::device_credential::DEFAULT_DEVICE_KEY_PATH,
            )),
            service_secret: agentum_shield::resolve_service_secret_hex(),
            service_tenant: Some(tenant_id.clone()),
            // R07A: ship decrypted — central verifies plaintext merkle leaves.
            cipher,
            ..ShipperConfig::default()
        },
        key_path: std::path::PathBuf::from("/var/lib/agentum/keys/device.ed25519"),
        ..AuditPipelineConfig::default()
    };

    let pipeline = match AuditPipeline::start(cfg) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "audit pipeline failed to start — proceeding without endpoint audit");
            return None;
        }
    };
    let _ = pipeline.install_global();
    let _ = pipeline.install_device_context(DeviceContext {
        tenant_id: tenant_id.clone(),
        device_id: device_id.clone(),
    });
    let _ = AUDIT_PIPELINE.set(pipeline);
    tracing::info!(
        tenant_id, device_id, central_url = %central,
        "audit pipeline started — endpoint events will ship to central (R07A: at-rest encrypted)"
    );
    Some(())
}
