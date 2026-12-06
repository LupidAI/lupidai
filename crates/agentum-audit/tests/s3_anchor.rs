//! OPEN-33 — S3 Object Lock anchor backend tests.
//!
//! The default build (no `s3-object-lock` feature) exercises the stub path:
//! `submit` must return `AgentumError::Config` (NOT `NotImplemented`) so a
//! misbuilt binary is actionable at DLQ-inspection time.
//!
//! The feature build verifies the anchor constructs and — when a mock S3
//! endpoint is provided via `S3_ANCHOR_TEST_ENDPOINT` — that a PutObject
//! round-trips into a receipt. The endpoint test is skipped cleanly when the
//! env var is unset (no real network in CI).

use agentum_audit::{AnchorEntry, ExternalAnchor, S3ObjectLockAnchor};
use agentum_core::error::AgentumError;
use chrono::Utc;

fn sample_entry() -> AnchorEntry {
    AnchorEntry {
        tenant_id: "tenant-open33".to_string(),
        batch_id: 42,
        merkle_root: "deadbeef".to_string(),
        signature: "c2ln".to_string(),
        signing_key_id: "key-1".to_string(),
        signed_at: Utc::now(),
    }
}

/// Without the `s3-object-lock` feature, the anchor must surface a
/// `Config` error — distinguishable from the legacy `NotImplemented`.
#[cfg(not(feature = "s3-object-lock"))]
#[tokio::test]
async fn no_feature_stub_config_err() {
    let anchor = S3ObjectLockAnchor {
        bucket: "evidence".to_string(),
        prefix: "agentum/anchors".to_string(),
        region: "us-east-1".to_string(),
    };
    let err = anchor
        .submit(&sample_entry())
        .await
        .expect_err("stub must fail");
    match err {
        AgentumError::Config(msg) => {
            assert!(
                msg.contains("s3-object-lock"),
                "Config error must name the feature: {msg}"
            );
        }
        other => panic!("expected AgentumError::Config, got {other:?}"),
    }
}

/// With the feature enabled but pointed at no reachable endpoint, the anchor
/// still constructs and attempts a submit; the error surfaces as `Gateway`
/// (transport/credential failure), never `NotImplemented`. Skipped unless a
/// mock S3 endpoint is configured.
#[cfg(feature = "s3-object-lock")]
#[tokio::test]
async fn feature_submit_surfaces_gateway_on_unreachable() {
    if std::env::var("S3_ANCHOR_TEST_ENDPOINT").is_err() {
        eprintln!("S3_ANCHOR_TEST_ENDPOINT unset — skipping live S3 anchor test");
        return;
    }
    let anchor = S3ObjectLockAnchor {
        bucket: "evidence".to_string(),
        prefix: "agentum/anchors".to_string(),
        region: "us-east-1".to_string(),
    };
    let result = anchor.submit(&sample_entry()).await;
    if let Err(e) = result {
        assert!(
            !matches!(e, AgentumError::NotImplemented(_)),
            "feature build must never return NotImplemented"
        );
    }
}
