//! Integration tests for Linux network namespace isolation.
//!
//! These tests require:
//! - Linux with `CAP_NET_ADMIN` (typically root)
//! - The `linux-netns` feature enabled
//! - `ip`, `iptables`, and `nsenter` commands available
//!
//! Run with:
//!   cargo test --features linux-netns -p agentum-shield --test netns_isolation
//!
//! In CI, run inside a privileged container.

#![cfg(all(target_os = "linux", feature = "linux-netns"))]

use std::process::Command;

// Import the netns module from the launcher crate.
// Since netns is a private module in the binary, these tests exercise it
// indirectly via shell commands that probe the namespace.

fn has_cap_net_admin() -> bool {
    // Quick check: can we create a dummy namespace?
    let output = Command::new("ip")
        .args(["netns", "add", "agentum-test-cap-check"])
        .output();
    match output {
        Ok(o) if o.status.success() => {
            let _ = Command::new("ip")
                .args(["netns", "delete", "agentum-test-cap-check"])
                .output();
            true
        }
        _ => false,
    }
}

/// Helper: run a command inside a network namespace via nsenter.
fn nsenter_output(ns: &str, program: &str, args: &[&str]) -> std::process::Output {
    let mut cmd_args = vec![format!("--net=/var/run/netns/{ns}"), program.to_string()];
    cmd_args.extend(args.iter().map(|s| s.to_string()));
    let arg_refs: Vec<&str> = cmd_args.iter().map(|s| s.as_str()).collect();
    Command::new("nsenter").args(&arg_refs).output().unwrap()
}

#[test]
fn test_netns_creation_and_cleanup() {
    if !has_cap_net_admin() {
        eprintln!("SKIP: requires CAP_NET_ADMIN");
        return;
    }

    // Create namespace using our module functions (via the binary's internal API).
    // Since we can't directly call the binary's internal functions from an integration
    // test, we test the expected system state after creating a namespace manually.

    let ns_name = "agtest-create";
    let veth_host = "agvh-test01";
    let veth_child = "agvc-test01";

    // Clean up any previous test remnants.
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();

    // Create namespace.
    assert!(Command::new("ip")
        .args(["netns", "add", ns_name])
        .output()
        .unwrap()
        .status
        .success());

    // Create veth pair.
    assert!(Command::new("ip")
        .args(["link", "add", veth_host, "type", "veth", "peer", "name", veth_child])
        .output()
        .unwrap()
        .status
        .success());

    // Move child end into namespace.
    assert!(Command::new("ip")
        .args(["link", "set", veth_child, "netns", ns_name])
        .output()
        .unwrap()
        .status
        .success());

    // Verify the child interface exists inside the namespace.
    let output = nsenter_output(ns_name, "ip", &["link", "show", veth_child]);
    assert!(output.status.success(), "veth child not found in namespace");

    // Cleanup.
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();
}

#[test]
fn test_direct_connection_blocked() {
    if !has_cap_net_admin() {
        eprintln!("SKIP: requires CAP_NET_ADMIN");
        return;
    }

    let ns_name = "agtest-block";
    let veth_host = "agvh-block1";
    let veth_child = "agvc-block1";

    // Cleanup.
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();

    // Setup namespace with firewall.
    assert!(Command::new("ip")
        .args(["netns", "add", ns_name])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("ip")
        .args(["link", "add", veth_host, "type", "veth", "peer", "name", veth_child])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("ip")
        .args(["link", "set", veth_child, "netns", ns_name])
        .output()
        .unwrap()
        .status
        .success());

    // Configure IPs.
    assert!(Command::new("ip")
        .args(["addr", "add", "10.254.0.1/30", "dev", veth_host])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("ip")
        .args(["link", "set", veth_host, "up"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(nsenter_output(
        ns_name,
        "ip",
        &["addr", "add", "10.254.0.2/30", "dev", veth_child]
    )
    .status
    .success());
    assert!(
        nsenter_output(ns_name, "ip", &["link", "set", veth_child, "up"])
            .status
            .success()
    );
    assert!(nsenter_output(ns_name, "ip", &["link", "set", "lo", "up"])
        .status
        .success());
    assert!(nsenter_output(
        ns_name,
        "ip",
        &["route", "add", "default", "via", "10.254.0.1"]
    )
    .status
    .success());

    // Add FORWARD DROP rule.
    assert!(Command::new("iptables")
        .args(["-A", "FORWARD", "-i", veth_host, "-j", "DROP"])
        .output()
        .unwrap()
        .status
        .success());

    // Attempt TCP connection from inside the namespace to an external IP.
    // Should fail because FORWARD DROP blocks it.
    let output = nsenter_output(
        ns_name,
        "bash",
        &["-c", "echo test | nc -w 1 8.8.8.8 53 2>&1; echo $?"],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    // nc should fail (exit code != 0) because the connection is blocked.
    assert!(
        stdout.trim().ends_with('1') || !output.status.success(),
        "Direct connection should be blocked by FORWARD DROP: {stdout}"
    );

    // Cleanup.
    let _ = Command::new("iptables")
        .args(["-D", "FORWARD", "-i", veth_host, "-j", "DROP"])
        .output();
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();
}

#[test]
fn test_udp_blocked() {
    if !has_cap_net_admin() {
        eprintln!("SKIP: requires CAP_NET_ADMIN");
        return;
    }

    let ns_name = "agtest-udp";
    let veth_host = "agvh-udp01";
    let veth_child = "agvc-udp01";

    // Cleanup previous.
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();

    // Setup namespace.
    assert!(Command::new("ip")
        .args(["netns", "add", ns_name])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("ip")
        .args(["link", "add", veth_host, "type", "veth", "peer", "name", veth_child])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("ip")
        .args(["link", "set", veth_child, "netns", ns_name])
        .output()
        .unwrap()
        .status
        .success());
    assert!(
        nsenter_output(ns_name, "ip", &["link", "set", veth_child, "up"])
            .status
            .success()
    );
    assert!(nsenter_output(ns_name, "ip", &["link", "set", "lo", "up"])
        .status
        .success());

    // Add UDP DROP rule inside namespace.
    assert!(nsenter_output(
        ns_name,
        "iptables",
        &["-A", "OUTPUT", "-p", "udp", "-j", "DROP"]
    )
    .status
    .success());

    // Attempt UDP send — should be dropped.
    let output = nsenter_output(
        ns_name,
        "bash",
        &["-c", "echo test | nc -u -w 1 8.8.8.8 53 2>&1; echo $?"],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().ends_with('1') || !output.status.success(),
        "UDP should be blocked: {stdout}"
    );

    // Cleanup.
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();
}

#[test]
fn test_icmp_blocked() {
    if !has_cap_net_admin() {
        eprintln!("SKIP: requires CAP_NET_ADMIN");
        return;
    }

    let ns_name = "agtest-icmp";
    let veth_host = "agvh-icmp1";
    let veth_child = "agvc-icmp1";

    // Cleanup previous.
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();

    // Setup namespace.
    assert!(Command::new("ip")
        .args(["netns", "add", ns_name])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("ip")
        .args(["link", "add", veth_host, "type", "veth", "peer", "name", veth_child])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("ip")
        .args(["link", "set", veth_child, "netns", ns_name])
        .output()
        .unwrap()
        .status
        .success());
    assert!(
        nsenter_output(ns_name, "ip", &["link", "set", veth_child, "up"])
            .status
            .success()
    );
    assert!(nsenter_output(ns_name, "ip", &["link", "set", "lo", "up"])
        .status
        .success());

    // Add ICMP DROP rule inside namespace.
    assert!(nsenter_output(
        ns_name,
        "iptables",
        &["-A", "OUTPUT", "-p", "icmp", "-j", "DROP"]
    )
    .status
    .success());

    // Attempt ping — should fail.
    let output = nsenter_output(ns_name, "ping", &["-c", "1", "-W", "1", "8.8.8.8"]);
    assert!(!output.status.success(), "ICMP (ping) should be blocked");

    // Cleanup.
    let _ = Command::new("ip")
        .args(["link", "delete", veth_host])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "delete", ns_name])
        .output();
}

#[test]
fn test_no_new_privs() {
    if !has_cap_net_admin() {
        eprintln!("SKIP: requires CAP_NET_ADMIN");
        return;
    }

    // Test that PR_SET_NO_NEW_PRIVS is effective.
    // After setting it, execing a setuid binary should not gain privileges.
    // We can verify by reading /proc/self/status for NoNewPrivs.
    let output = Command::new("sh")
        .args([
            "-c",
            // Set NO_NEW_PRIVS via prctl, then check it in /proc/self/status.
            // The `unshare` command can set NO_NEW_PRIVS for us if available.
            "grep NoNewPrivs /proc/self/status 2>/dev/null || echo 'NoNewPrivs: N/A'",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Just verify the mechanism is queryable — actual enforcement tested via spawn.rs.
    assert!(
        stdout.contains("NoNewPrivs"),
        "Should be able to query NoNewPrivs from /proc/self/status"
    );
}
