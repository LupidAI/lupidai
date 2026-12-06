//! ENG-2 integration test for the `lupid-bundle init` CLI.
//!
//! Compiles a small manifest end-to-end through the real binary, then reads the
//! produced bundle back via the same public helpers the PDP server uses on cold
//! start (`derive_cache_key` + `load_bundle_from_disk`) — proving the
//! offline-authored bundle is byte-readable by the PDP with the matching
//! operator secret.

use std::process::Command;

use agentum_pdp::sync::{derive_cache_key, load_bundle_from_disk};

const SAMPLE_MANIFEST: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: offline-demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      risk: low
      default_enabled: true
      tools:
        - tavily_search
        - serp_lookup
    - id: file_read
      risk: medium
      default_enabled: true
      tools:
        - read_file
"#;

/// 64 hex chars = 32 bytes — the operator-secret shape both the CLI and the PDP
/// server require.
const SECRET_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn init_writes_a_bundle_the_pdp_can_read_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest_path = dir.path().join("offline-demo.lupid.yaml");
    std::fs::write(&manifest_path, SAMPLE_MANIFEST).expect("write manifest");

    let out_dir = dir.path().join("cache");

    let status = Command::new(env!("CARGO_BIN_EXE_lupid-bundle"))
        .arg("init")
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--out-dir")
        .arg(&out_dir)
        .arg("--operator-secret-hex")
        .arg(SECRET_HEX)
        .status()
        .expect("run lupid-bundle init");
    assert!(status.success(), "init exited non-zero: {status:?}");

    // The PDP cold-load convention: `<out-dir>/<agent_id>.cedar`. agent_id
    // falls back to metadata.name here.
    let bundle_path = out_dir.join("offline-demo.cedar");
    assert!(bundle_path.exists(), "bundle file was not written");

    // Read it back exactly as the PDP server would: derive the key from the
    // SAME secret, then decrypt + deserialise.
    let secret_bytes = hex::decode(SECRET_HEX).expect("decode secret");
    let cache_key = derive_cache_key(&secret_bytes);
    let bundle = load_bundle_from_disk(&bundle_path, &cache_key)
        .expect("PDP must be able to read the offline-authored bundle back");

    assert_eq!(bundle.agent_id, "offline-demo");
    assert_eq!(bundle.agent_status, "active");

    // declared_tools = union of every capability's tools.
    assert!(bundle.declared_tools.contains("tavily_search"));
    assert!(bundle.declared_tools.contains("serp_lookup"));
    assert!(bundle.declared_tools.contains("read_file"));
    assert_eq!(bundle.declared_tools.len(), 3);

    // capabilities projected as the capability-id → true map.
    assert!(bundle.capabilities.contains_key("web_search"));
    assert!(bundle.capabilities.contains_key("file_read"));

    // The compiled Cedar policy is present and hash-stamped.
    assert!(
        bundle.policy.contains("permit"),
        "expected at least one permit in the compiled policy, got:\n{}",
        bundle.policy
    );
    assert!(!bundle.policy_hash.is_empty());
}

#[test]
fn init_fails_with_a_mismatched_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest_path = dir.path().join("offline-demo.lupid.yaml");
    std::fs::write(&manifest_path, SAMPLE_MANIFEST).expect("write manifest");
    let out_dir = dir.path().join("cache");

    let status = Command::new(env!("CARGO_BIN_EXE_lupid-bundle"))
        .arg("init")
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--out-dir")
        .arg(&out_dir)
        .arg("--operator-secret-hex")
        .arg(SECRET_HEX)
        .status()
        .expect("run lupid-bundle init");
    assert!(status.success());

    // A different secret derives a different key → decryption must fail (None),
    // matching the PDP's safe-degradation behavior.
    let wrong_secret =
        hex::decode("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff").unwrap();
    let wrong_key = derive_cache_key(&wrong_secret);
    let bundle_path = out_dir.join("offline-demo.cedar");
    assert!(load_bundle_from_disk(&bundle_path, &wrong_key).is_none());
}
