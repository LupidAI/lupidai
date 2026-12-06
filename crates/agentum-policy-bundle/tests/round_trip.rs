//! Integration round-trip: build a tarball, parse it, assert shape.

use agentum_policy_bundle::{parse_bundle_for_tests as parse_bundle, BundleManifest};
use sha2::{Digest, Sha256};
use std::io::Write;

fn build_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_bytes);
        for (path, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_path(path).unwrap();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.finish().unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_bytes).unwrap();
    gz.finish().unwrap()
}

#[test]
fn manifest_default_format_version_is_current() {
    assert_eq!(BundleManifest::CURRENT_FORMAT_VERSION, 1);
}

#[test]
fn bundle_with_multiple_policies_parses() {
    let a = "11111111-0000-4000-8000-000000000001";
    let b = "22222222-0000-4000-8000-000000000002";
    let tgz = build_gz(&[
        ("bundle.yaml", b"commit_sha: integration-1\n"),
        (
            &format!("policies/{}.cedar", a),
            b"permit(principal, action, resource);",
        ),
        (
            &format!("policies/{}.cedar", b),
            b"forbid(principal, action, resource);",
        ),
        (
            "mcp/github.yaml",
            b"name: github\nurl: https://mcp.example.com/github\n",
        ),
        (
            "mcp/jira.yaml",
            b"name: jira\nurl: https://mcp.example.com/jira\ncredential:\n  source: aws_sm\n  reference: arn:aws:secretsmanager:us-east-1:123:secret:jira\n",
        ),
    ]);
    let digest = {
        let mut h = Sha256::new();
        h.update(&tgz);
        hex::encode(h.finalize())
    };
    let out = parse_bundle(&tgz, false, digest.clone()).expect("parse");
    assert_eq!(out.manifest.commit_sha, "integration-1");
    assert_eq!(out.policies.len(), 2);
    assert_eq!(out.mcp_servers.len(), 2);
    assert_eq!(out.tarball_sha256_hex, digest);
    assert!(out
        .mcp_servers
        .get("jira")
        .and_then(|m| m.credential.as_ref())
        .map(|c| c.source == "aws_sm")
        .unwrap_or(false));
}
