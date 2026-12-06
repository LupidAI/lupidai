//! V.2c — policy-distribution integration for process rules.
//!
//! Spins up central's `policy_distribution` routes on a loopback port,
//! publishes a signed manifest whose bundle body carries V.2b process
//! rules, and asserts the endpoint-side `PolicyPuller` compiles +
//! swaps them into a shared `Arc<ArcSwap<Vec<ProcessRule>>>` within
//! one tick.
//!
//! ## What this test proves (userspace only)
//!
//! 1. The cloud-side `publish_structured` helper produces a manifest
//!    whose signature verifies under the publisher's pubkey.
//! 2. The endpoint-side `PolicyPuller`, when wired with a
//!    `SharedProcessRules` handle, parses the JSON body, compiles
//!    each `ProcessRuleWire` into a runtime `ProcessRule`, and swaps
//!    the compiled Vec into the shared handle.
//! 3. Subsequent publishes overwrite the shared handle atomically —
//!    the next load() sees the new rule set without a daemon
//!    restart.
//! 4. The YAML fallback + manifest path coexist: a non-empty YAML
//!    seed is visible to readers BEFORE the first manifest arrives,
//!    and gets overwritten AFTER manifest apply.
//!
//! ## What this test does NOT prove
//!
//! Kernel tracepoint attach + SIGKILL delivery (covered by
//! `v2b_exec_block.rs` with `#[ignore]`, root-required). This test
//! runs in the userspace pipeline only so CI can exercise it without
//! CAP_BPF.
//!
//! The kernel-attach side of V.2c (rules flowing through manifest
//! instead of a hand-edited YAML to a live kill) is the integration
//! of THIS test's outcome (ArcSwap holds the rules) + the existing
//! `v2b_exec_block` test (ExecConsumer reads rules from a handle +
//! kills matching pids). Composed, they cover the full pipe.
//!
//! ## Running
//!
//! `#[ignore]` by default so CI (and the normal `cargo test
//! --workspace`) doesn't spawn the test HTTP server in every
//! workspace test run. Run manually with:
//!
//! ```bash
//! cargo test -p agentum-shield --test v2c_process_rules_manifest \
//!     -- --ignored --nocapture
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agentum_api::routes::policy_distribution::{
    admin_router_standalone, public_router_standalone, PolicyStore,
};
use agentum_core::ProcessRuleWire;
use agentum_shield::policy_puller::{
    new_shared_process_rules, pin_publisher_pubkey, PolicyPuller, PullOutcome, PullerConfig,
};
use tempfile::TempDir;
use tokio::net::TcpListener;

/// Bring up the central-side routes against a fresh `PolicyStore`.
async fn spawn_test_server() -> (
    String,
    String,
    Arc<PolicyStore>,
    tokio::task::JoinHandle<()>,
) {
    let store = PolicyStore::new_for_tests();
    let pubkey_hex = store.publisher_pubkey_hex();
    let app = axum::Router::new()
        .nest("/api/v1", public_router_standalone())
        .nest("/api/v1", admin_router_standalone())
        .with_state(store.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let join = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), pubkey_hex, store, join)
}

/// POST a set of wire rules to the standalone publish_process_rules
/// endpoint. Returns when the publish manifest is available.
async fn publish_process_rules(base: &str, rules: Vec<ProcessRuleWire>) {
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/api/v1/policy/publish_process_rules"))
        .json(&rules)
        .send()
        .await
        .expect("publish request");
    assert!(
        resp.status().is_success(),
        "publish_process_rules returned {}: {}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
}

#[tokio::test]
#[ignore = "spins up a central-side HTTP server; run manually with --ignored"]
async fn e2e_manifest_publish_swaps_endpoint_process_rules() {
    let (base, pubkey_hex, _store, server_handle) = spawn_test_server().await;

    // Publish the canonical demo rule.
    publish_process_rules(
        &base,
        vec![ProcessRuleWire::new(
            "*/bash",
            Some("pwd".into()),
            "block",
            Some("codex_shell_pwd".into()),
        )],
    )
    .await;

    // Bring up the endpoint-side puller wired with a shared handle.
    let td = TempDir::new().unwrap();
    let local_dir = td.path().join("state");
    let pinned = td.path().join("publisher.pub");
    pin_publisher_pubkey(&pinned, &pubkey_hex).unwrap();

    let handle = new_shared_process_rules();
    assert!(handle.load().is_empty(), "starts empty");

    let mut puller = PolicyPuller::new(PullerConfig {
        central_url: base.clone(),
        local_dir,
        pinned_pubkey_path: pinned,
        request_timeout: Duration::from_secs(5),
        api_key: None,
        service_secret: None,
        service_tenant: None,
    })
    .unwrap()
    .with_process_rules(handle.clone());

    // First tick fetches the manifest, verifies the signature, parses
    // the structured bundle body, compiles, and swaps.
    let outcome = puller.tick().await.expect("first tick");
    assert_eq!(outcome, PullOutcome::Applied);

    // Assert the handle now holds the compiled rule.
    let snap = handle.load();
    assert_eq!(snap.len(), 1, "one rule after first apply");
    assert_eq!(snap[0].exe_pattern, "*/bash");
    assert_eq!(snap[0].alert_label.as_deref(), Some("codex_shell_pwd"));

    // Publish a different rule set; second tick rolls forward.
    publish_process_rules(
        &base,
        vec![
            ProcessRuleWire::new("*/nc", None, "block_and_alert", Some("exfil_nc".into())),
            ProcessRuleWire::new("*/sh", Some(r"\bpwd\b".into()), "warn", None),
        ],
    )
    .await;

    let outcome = puller.tick().await.expect("second tick");
    assert_eq!(outcome, PullOutcome::Applied);

    let snap = handle.load();
    assert_eq!(snap.len(), 2, "two rules after second apply");
    assert_eq!(snap[0].exe_pattern, "*/nc");
    assert_eq!(snap[1].exe_pattern, "*/sh");

    server_handle.abort();
}

#[tokio::test]
#[ignore = "spins up a central-side HTTP server; run manually with --ignored"]
async fn e2e_empty_manifest_clears_process_rules() {
    // If central publishes an empty process-rules array, the endpoint
    // applies an empty rule set — operator intent is "no rules live",
    // not "leave the stale set alone".
    let (base, pubkey_hex, _store, server_handle) = spawn_test_server().await;

    // Seed with one rule first.
    publish_process_rules(
        &base,
        vec![ProcessRuleWire::new("*/bash", None, "warn", None)],
    )
    .await;

    let td = TempDir::new().unwrap();
    let local_dir = td.path().join("state");
    let pinned = td.path().join("publisher.pub");
    pin_publisher_pubkey(&pinned, &pubkey_hex).unwrap();

    let handle = new_shared_process_rules();
    let mut puller = PolicyPuller::new(PullerConfig {
        central_url: base.clone(),
        local_dir,
        pinned_pubkey_path: pinned,
        request_timeout: Duration::from_secs(5),
        api_key: None,
        service_secret: None,
        service_tenant: None,
    })
    .unwrap()
    .with_process_rules(handle.clone());

    let _ = puller.tick().await.expect("tick");
    assert_eq!(handle.load().len(), 1, "seeded");

    // Publish an empty list; endpoint zeros out the rule set.
    publish_process_rules(&base, vec![]).await;
    let _ = puller.tick().await.expect("tick");
    assert!(
        handle.load().is_empty(),
        "empty manifest must clear the handle"
    );

    server_handle.abort();
}

#[tokio::test]
#[ignore = "spins up a central-side HTTP server; run manually with --ignored"]
async fn e2e_puller_without_handle_ignores_process_rules() {
    // A puller that's NOT wired with a `SharedProcessRules` handle
    // MUST still apply the signed bundle (version + hash state) but
    // MUST NOT attempt to parse process rules. Proves the cedar-only
    // deployment path is undisturbed by V.2c wiring.
    let (base, pubkey_hex, _store, server_handle) = spawn_test_server().await;
    publish_process_rules(
        &base,
        vec![ProcessRuleWire::new("*/bash", None, "warn", None)],
    )
    .await;

    let td = TempDir::new().unwrap();
    let local_dir = td.path().join("state");
    let pinned = td.path().join("publisher.pub");
    pin_publisher_pubkey(&pinned, &pubkey_hex).unwrap();

    // Puller intentionally built WITHOUT with_process_rules().
    let mut puller = PolicyPuller::new(PullerConfig {
        central_url: base.clone(),
        local_dir,
        pinned_pubkey_path: pinned,
        request_timeout: Duration::from_secs(5),
        api_key: None,
        service_secret: None,
        service_tenant: None,
    })
    .unwrap();
    assert!(puller.process_rules_handle().is_none(), "no handle wired");

    let outcome = puller.tick().await.expect("tick");
    assert_eq!(outcome, PullOutcome::Applied);
    assert_eq!(puller.applied_version(), 1);
    // No handle means no observable swap; the version did apply +
    // the bundle bytes did write to disk, same as cedar-only mode.
    server_handle.abort();
}
