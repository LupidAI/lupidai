//! Coexistence preflight — detects other security products on the host.
//!
//! Shield is NOT the only thing on an enterprise Linux endpoint. Real
//! production hosts run some combination of:
//!   * EDR sensors — CrowdStrike Falcon, SentinelOne, Microsoft Defender
//!     for Endpoint (mdatp), Carbon Black, Elastic Defend, Tanium
//!   * DLP / CASB / SWG — Zscaler Client Connector, Netskope Steering,
//!     Forcepoint, corporate proxies setting HTTPS_PROXY
//!   * Container managers — docker/containerd, podman, k8s kubelet, lxc
//!   * Rule engines — SELinux (RHEL-family), AppArmor (Ubuntu/SUSE)
//!   * Other BPF programs — Tracee, Falco, Cilium, kubelet-bpf
//!
//! If Shield attaches as if it owns the machine it will either silently
//! displace one of those products (bad — reduces the customer's overall
//! security posture) or get silently displaced by one of them (worse —
//! operator believes Shield is enforcing when it isn't). Neither is
//! acceptable.
//!
//! This module runs BEFORE any attach and reports every peer product we
//! can detect. Findings are classified by how they interact with Shield:
//!
//! * `Compatible`     — peer present, additive attach expected to work.
//! * `DegradesTier`   — peer present, we can still enforce but only at a
//!   weaker tier (e.g. corporate proxy overriding HTTPS_PROXY means Shield
//!   must chain through it).
//! * `BlocksInstall`  — peer will fight us; Shield refuses to attach
//!   unless `--coexistence=override` is set.
//!
//! The caller (`shield::run_shield`) then chooses based on the operator's
//! `CoexistenceMode`:
//!
//! * `Strict`      — any finding that isn't `Compatible` is fatal.
//! * `Negotiated`  — default; proceed unless `BlocksInstall`; log warnings.
//! * `Override`    — proceed regardless; only for break-glass scenarios.

use std::process::Command;

/// How the operator wants Shield to handle detected peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoexistenceMode {
    /// Refuse to attach if ANY non-Compatible finding is present. Highest
    /// assurance that we never disrupt another product; may force Tier 2
    /// on hosts where Tier 1 would in fact have worked fine.
    Strict,
    /// Default. Proceed unless a `BlocksInstall` finding is present, in
    /// which case refuse. `DegradesTier` findings are honored (cap the
    /// achievable tier). Warnings logged for every peer.
    #[default]
    Negotiated,
    /// Proceed regardless of findings. Only for break-glass/demo — logs a
    /// prominent warning. Does NOT disable the findings themselves; they
    /// still appear in the report so the operator can see what they told
    /// Shield to ignore.
    Override,
}

impl CoexistenceMode {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "negotiated" | "default" | "" => Some(Self::Negotiated),
            "override" | "force" => Some(Self::Override),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingImpact {
    /// Peer detected; additive attach is expected to succeed. Informational.
    Compatible,
    /// Peer detected; Shield will work but at a weaker tier, or with
    /// reduced features (e.g. upstream chain instead of direct egress).
    DegradesTier,
    /// Peer detected; Shield and peer will fight. Refuse by default.
    BlocksInstall,
}

#[derive(Debug, Clone)]
pub struct CoexistenceFinding {
    pub name: String,
    pub impact: FindingImpact,
    pub detail: String,
    /// Actionable remedy shown to the operator. For `Compatible` findings
    /// this can be empty; for others it names the flag or config change
    /// that makes Shield attach anyway.
    pub remedy: String,
}

#[derive(Debug, Default, Clone)]
pub struct CoexistenceReport {
    pub findings: Vec<CoexistenceFinding>,
}

impl CoexistenceReport {
    pub fn has_blocks(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.impact == FindingImpact::BlocksInstall)
    }

    pub fn has_non_compatible(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.impact != FindingImpact::Compatible)
    }

    /// Decide whether Shield should proceed given the operator's mode.
    pub fn proceed(&self, mode: CoexistenceMode) -> Result<(), String> {
        match mode {
            CoexistenceMode::Strict if self.has_non_compatible() => {
                Err(format!(
                    "coexistence=strict — {} peer product finding(s) not marked Compatible; \
                     rerun with --coexistence=negotiated to proceed with automatic conflict handling",
                    self.findings.iter().filter(|f| f.impact != FindingImpact::Compatible).count()
                ))
            }
            CoexistenceMode::Negotiated if self.has_blocks() => {
                let names: Vec<&str> = self
                    .findings
                    .iter()
                    .filter(|f| f.impact == FindingImpact::BlocksInstall)
                    .map(|f| f.name.as_str())
                    .collect();
                Err(format!(
                    "coexistence=negotiated — blocking peer(s) present: {}. \
                     Rerun with --coexistence=override after confirming with your security team",
                    names.join(", ")
                ))
            }
            _ => Ok(()),
        }
    }

    pub fn log_summary(&self) {
        for f in &self.findings {
            match f.impact {
                FindingImpact::Compatible => {
                    tracing::info!(peer = %f.name, detail = %f.detail, "coexistence ✓ compatible")
                }
                FindingImpact::DegradesTier => {
                    tracing::warn!(peer = %f.name, detail = %f.detail, remedy = %f.remedy, "coexistence ⚠ degrades-tier")
                }
                FindingImpact::BlocksInstall => {
                    tracing::error!(peer = %f.name, detail = %f.detail, remedy = %f.remedy, "coexistence ✗ blocks-install")
                }
            }
        }
    }
}

/// Run every coexistence detector and aggregate findings.
pub fn run_coexistence_preflight() -> CoexistenceReport {
    let mut r = CoexistenceReport::default();

    if let Some(f) = detect_existing_https_proxy() {
        r.findings.push(f);
    }
    if let Some(f) = detect_kernel_lockdown() {
        r.findings.push(f);
    }
    if let Some(f) = detect_edr_sensors() {
        r.findings.push(f);
    }
    if let Some(f) = detect_dlp_vpn() {
        r.findings.push(f);
    }
    if let Some(f) = detect_nftables_backend() {
        r.findings.push(f);
    }
    if let Some(f) = detect_peer_bpf_attach() {
        r.findings.push(f);
    }
    if let Some(f) = detect_conflicting_iptables_rules() {
        r.findings.push(f);
    }

    r
}

// ── detectors ───────────────────────────────────────────────────────────────

fn detect_existing_https_proxy() -> Option<CoexistenceFinding> {
    // A pre-set HTTPS_PROXY usually means a corporate SIG (Zscaler,
    // Netskope, Forcepoint) is already steering the host's outbound
    // traffic. Overwriting it with 127.0.0.1:7073 would break the
    // corporate proxy. Our gateway supports chaining via
    // AGENTUM__UPSTREAM_PROXY — so we degrade rather than block.
    for var in &["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() && !v.contains("127.0.0.1") && !v.contains("localhost") {
                return Some(CoexistenceFinding {
                    name: format!("{var}={v}"),
                    impact: FindingImpact::DegradesTier,
                    detail: format!("pre-existing {var} set; likely corporate SIG (Zscaler/Netskope/Forcepoint)"),
                    remedy: "Shield will chain through this proxy as AGENTUM__UPSTREAM_PROXY rather than overwrite it (Phase B.5 wires automatic passthrough)".into(),
                });
            }
        }
    }
    None
}

fn detect_kernel_lockdown() -> Option<CoexistenceFinding> {
    // `kernel_lockdown=integrity` or `=confidentiality` boot param
    // disables bpf() for everyone (including root). On such hosts Tier 1
    // is impossible; Tier 2 iptables still works.
    match std::fs::read_to_string("/sys/kernel/security/lockdown") {
        Ok(s) => {
            // Format: "none [integrity] confidentiality" — active mode is
            // in square brackets.
            let active = s
                .split_whitespace()
                .find_map(|tok| tok.strip_prefix('[').and_then(|t| t.strip_suffix(']')))
                .unwrap_or("unknown");
            match active {
                "none" => None, // no finding to emit
                "integrity" | "confidentiality" => Some(CoexistenceFinding {
                    name: format!("kernel lockdown = {active}"),
                    impact: FindingImpact::DegradesTier,
                    detail: "lockdown mode disables bpf() syscall for all callers including root".into(),
                    remedy: "Shield will skip Tier 1 (eBPF) and use Tier 2 (iptables) — reboot without lockdown to enable Tier 1".into(),
                }),
                _ => None,
            }
        }
        Err(_) => None,
    }
}

fn detect_edr_sensors() -> Option<CoexistenceFinding> {
    // We look for the sensor daemon names rather than binary paths —
    // install location varies wildly across vendors and versions. The
    // systemd unit name (or an active process) is the most reliable
    // signal.
    let known: &[(&str, &str)] = &[
        ("falcon-sensor", "CrowdStrike Falcon"),
        ("falconctl", "CrowdStrike Falcon (control daemon)"),
        ("sentinelagent", "SentinelOne"),
        ("s1-agent-helper", "SentinelOne (helper)"),
        ("csagent", "Carbon Black"),
        ("cbsensor", "Carbon Black (sensor)"),
        ("mdatp", "Microsoft Defender for Endpoint"),
        ("wdavdaemon", "Microsoft Defender (scan daemon)"),
        ("elastic-agent", "Elastic Defend"),
        ("taniumclient", "Tanium"),
        ("falco", "Falco (open-source runtime security)"),
        ("tracee", "Aqua Tracee"),
    ];

    // Fast path: single `systemctl list-units` call; parse lines.
    let out = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
            "--no-legend",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut hits: Vec<&str> = Vec::new();
    for (svc, label) in known {
        if stdout.contains(svc) {
            hits.push(label);
        }
    }
    if hits.is_empty() {
        return None;
    }
    Some(CoexistenceFinding {
        name: format!("EDR sensors: {}", hits.join(", ")),
        impact: FindingImpact::DegradesTier, // default; upgraded to Compatible in Phase B.4 when MULTI attach lands
        detail: "one or more EDR sensors are running; they typically hold cgroup/connect4 hooks and/or iptables rules".into(),
        remedy: "Shield will use BPF_F_ALLOW_MULTI and a named iptables chain (Phase B.4) so it chains with these peers rather than replacing them".into(),
    })
}

fn detect_dlp_vpn() -> Option<CoexistenceFinding> {
    let known: &[(&str, &str)] = &[
        ("zscaler", "Zscaler Client Connector"),
        ("ZSATunnel", "Zscaler Tunnel"),
        ("ZSAService", "Zscaler Service"),
        ("stAgentSvc", "Netskope Steering"),
        ("netskope", "Netskope"),
        ("fortinet", "Fortinet VPN"),
        ("openvpn", "OpenVPN"),
        ("wireguard", "WireGuard"),
        ("strongswan", "strongSwan IPsec"),
    ];
    let out = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
            "--no-legend",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let hits: Vec<&str> = known
        .iter()
        .filter(|(svc, _)| stdout.contains(svc))
        .map(|(_, label)| *label)
        .collect();
    if hits.is_empty() {
        return None;
    }
    Some(CoexistenceFinding {
        name: format!("DLP/VPN: {}", hits.join(", ")),
        impact: FindingImpact::DegradesTier,
        detail: "a DLP/SIG/VPN agent is active; it may already own HTTPS_PROXY or iptables MANGLE rules".into(),
        remedy: "Shield will detect and chain the upstream proxy (Phase B.5); for VPN-level routing, confirm split-tunnel rules allow loopback".into(),
    })
}

fn detect_nftables_backend() -> Option<CoexistenceFinding> {
    // RHEL 9, Ubuntu 22.04+, Debian 11+ ship `iptables-nft` by default
    // (the `iptables` binary is a shim that writes to the nft backend).
    // On those hosts our iptables commands work but land in the nft
    // ruleset — which has its own CLI (`nft`). Dual-writing from two
    // tools is a known source of silent duplicate rules and inconsistent
    // behavior. B.6 will detect the backend and write natively; for
    // now this is informational.
    let out = Command::new("iptables").arg("-V").output().ok()?;
    let version = String::from_utf8_lossy(&out.stdout);
    if version.contains("nf_tables") || version.contains("(nf_tables)") {
        Some(CoexistenceFinding {
            name: "iptables backend: nf_tables".into(),
            impact: FindingImpact::Compatible,
            detail: format!("{} — iptables shim writes to nftables ruleset", version.trim()),
            remedy: "Shield's current iptables path works but may duplicate with direct nft users; native nft backend lands in Phase B.6".into(),
        })
    } else {
        None
    }
}

fn detect_peer_bpf_attach() -> Option<CoexistenceFinding> {
    // Enumerate programs attached to the cgroup-v2 root and look for any
    // that aren't ours. We do this cheaply via bpftool; if bpftool is
    // missing (already a warn in the base preflight), we return None
    // rather than error — the base preflight already called that out.
    let out = Command::new("bpftool")
        .args(["cgroup", "tree", "/sys/fs/cgroup"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut peers: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let l = line.trim();
        // bpftool cgroup tree lines look like:
        //   3745  connect4   ...name... falcon_connect4 ...
        if l.is_empty() || l.starts_with("CgroupPath") {
            continue;
        }
        // Crude: if the line mentions a non-agentum name containing a
        // keyword we care about, count it.
        for tag in [
            "falcon", "s1_", "sentinel", "mdatp", "cb_", "elastic", "tracee", "falco",
        ] {
            if l.contains(tag) {
                peers.push(format!("{tag} (line: {l})"));
            }
        }
    }
    if peers.is_empty() {
        return None;
    }
    Some(CoexistenceFinding {
        name: format!("peer BPF attaches: {}", peers.len()),
        impact: FindingImpact::DegradesTier,
        detail: format!("{} existing BPF cgroup program(s) detected: {}",
                        peers.len(),
                        peers.join("; ")),
        remedy: "Shield must attach with BPF_F_ALLOW_MULTI (Phase B.4) rather than OVERRIDE to chain with these".into(),
    })
}

fn detect_conflicting_iptables_rules() -> Option<CoexistenceFinding> {
    // We look for REDIRECT or DNAT rules on OUTPUT — those belong to
    // other SIG/DLP agents. They're not strictly a conflict today (we
    // can INSERT above them), but they signal a product we should name
    // in the report so the operator knows who they're sharing the chain
    // with.
    let out = Command::new("iptables")
        .args(["-t", "nat", "-L", "OUTPUT", "-n"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Skip the header + default-policy lines.
    let body_rules: Vec<&str> = stdout
        .lines()
        .skip(2)
        .filter(|l| !l.trim().is_empty())
        .filter(|l| l.contains("REDIRECT") || l.contains("DNAT"))
        .filter(|l| !l.contains("7073")) // our own rule, if any
        .collect();
    if body_rules.is_empty() {
        return None;
    }
    Some(CoexistenceFinding {
        name: format!("{} pre-existing REDIRECT/DNAT rule(s) in nat/OUTPUT", body_rules.len()),
        impact: FindingImpact::DegradesTier,
        detail: body_rules.join(" | "),
        remedy: "Shield will install its own AGENTUM_SHIELD chain (Phase B.4) called from OUTPUT, rather than adding peer rules — no conflict expected".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coexistence_mode_parses() {
        assert_eq!(
            CoexistenceMode::from_str("strict"),
            Some(CoexistenceMode::Strict)
        );
        assert_eq!(
            CoexistenceMode::from_str("Negotiated"),
            Some(CoexistenceMode::Negotiated)
        );
        assert_eq!(
            CoexistenceMode::from_str(""),
            Some(CoexistenceMode::Negotiated)
        );
        assert_eq!(
            CoexistenceMode::from_str("override"),
            Some(CoexistenceMode::Override)
        );
        assert_eq!(CoexistenceMode::from_str("nonsense"), None);
    }

    #[test]
    fn proceed_respects_mode() {
        let mut r = CoexistenceReport::default();
        assert!(r.proceed(CoexistenceMode::Strict).is_ok());

        r.findings.push(CoexistenceFinding {
            name: "test".into(),
            impact: FindingImpact::DegradesTier,
            detail: "".into(),
            remedy: "".into(),
        });
        // Degrades-tier → strict refuses, negotiated ok, override ok.
        assert!(r.proceed(CoexistenceMode::Strict).is_err());
        assert!(r.proceed(CoexistenceMode::Negotiated).is_ok());
        assert!(r.proceed(CoexistenceMode::Override).is_ok());

        r.findings.push(CoexistenceFinding {
            name: "blocker".into(),
            impact: FindingImpact::BlocksInstall,
            detail: "".into(),
            remedy: "".into(),
        });
        // Blocks-install → strict and negotiated refuse, override ok.
        assert!(r.proceed(CoexistenceMode::Strict).is_err());
        assert!(r.proceed(CoexistenceMode::Negotiated).is_err());
        assert!(r.proceed(CoexistenceMode::Override).is_ok());
    }

    #[test]
    fn report_does_not_panic_on_any_host() {
        // Smoke — the detectors must never panic regardless of what is
        // running. We don't assert specific counts because the test host
        // varies; we just assert the call completes.
        let _ = run_coexistence_preflight();
    }
}
