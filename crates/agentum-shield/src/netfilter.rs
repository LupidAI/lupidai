//! Tier 2 netfilter writers. Abstracts over native nft vs iptables-legacy
//! so callers (shield.rs, intercept.sh-native replacement) don't have
//! to care which flavor is active on the host.
//!
//! Detection lives in `platform/linux_netfilter.rs`. This module owns
//! the **writing**: given a detected backend and an `InstallConfig`,
//! each impl installs the Tier 2 rules Shield needs and records every
//! reversible action through `ShieldState` so SIGTERM / crash recovery
//! can LIFO-undo without touching peer products' state.
//!
//! Phase B.6b ships `NftBackend` only. `IptablesLegacyBackend` lands in
//! B.6c; the trait is shaped so callers don't change when it arrives.

// reason: the netfilter module is Linux-only; on macOS / Windows builds the
// workspace still compiles it (downstream consumers `cfg`-gate use sites) and
// dead-code analysis fires for every type. Linux build exercises these paths.
#![allow(dead_code)]

use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::shield_state::{Action, ShieldState};

/// What every backend needs to know to install Tier 2 rules. The fields
/// map to the two enforcement scopes Shield supports:
///
///   * `cgroup_path` present → cgroup-v2 scope (preferred when the host
///     has `xt_cgroup` or nft `socket cgroupv2`). Matches every process
///     under the agentum cgroup regardless of UID.
///   * `agent_uid` present   → UID scope (include). Matches connect()s
///     owned by that UID only. Used when Shield targets a known agent
///     user (legacy/dev mode).
///   * `exclude_uid` present → UID scope (exclude). Matches every
///     connect() EXCEPT those owned by that UID. Used in production
///     mode so every userland process gets intercepted while
///     shield-proxy's own traffic (owned by its own UID, typically
///     root under systemd) bypasses to avoid a self-routing loop.
///     F4 from docs/sprints/2026-04-21-vm-e2e-report.md.
///   * Both absent + no cgroup → chain-wide scope (worst case).
#[derive(Debug, Clone)]
pub struct InstallConfig {
    /// Local port the Shield gateway listens on. TCP:443 gets REDIRECTed
    /// here; UDP:443 gets DROPped unconditionally.
    pub proxy_port: u16,
    /// Agent UID when Shield is running with a dedicated user. None on
    /// hosts that don't provision one — backend then skips UID matches
    /// and falls back to cgroup or chain-wide scope.
    pub agent_uid: Option<u32>,
    /// UID to EXCLUDE from redirect (typically shield-proxy's own UID).
    /// Mutually exclusive with `agent_uid` — if both are set,
    /// `exclude_uid` wins because it's the production semantic
    /// ("cover everyone except us"). F4.
    pub exclude_uid: Option<u32>,
    /// Cgroup-v2 directory path (e.g. `/sys/fs/cgroup/agentum`). Present
    /// only when the cgroup has been created — Shield's Tier 1 path sets
    /// this, Tier 2-only deployments may not.
    pub cgroup_path: Option<PathBuf>,
    /// Extra `ip:port` TCP destinations to REDIRECT to the proxy (R02):
    /// the corporate egress proxy endpoint(s), so apps that CONNECT through
    /// it are governed too. Same scope match as the 443 rule, so the
    /// proxy's own CONNECTs (excluded UID) never loop back.
    pub redirect_dests: Vec<std::net::SocketAddr>,
}

/// Unified interface for every Tier 2 writer. Every impl must be:
///   * idempotent on install (re-running after a prior install either
///     succeeds or returns a recognisable-as-already-installed error)
///   * non-destructive on uninstall (only removes what this backend
///     wrote — never touches peer state)
///   * atomic where the backend supports it (nft atomic commits;
///     iptables-legacy approximates via named-chain install+link)
pub trait Backend: Send + Sync {
    /// Install the backend's rules. Every reversible step must be
    /// recorded against `state` so rollback works after an unclean
    /// shutdown.
    fn install(&self, cfg: &InstallConfig, state: &mut ShieldState) -> Result<()>;

    /// Tear down whatever `install` wrote, even without `state` —
    /// operators running `agentum-shield shield --stop` on a host
    /// whose state file was lost still need a working uninstall.
    ///
    /// R90: this is an EXPLICIT operator action (`netfilter uninstall`,
    /// `install-shield.sh --uninstall`). The daemon never calls it on a
    /// routine stop/restart — removing the rules there opens a fail-OPEN
    /// window for every non-root process.
    fn uninstall(&self) -> Result<()>;

    /// R90: is our ruleset currently present in the kernel? Used by the
    /// daemon's early-startup verify so a restart never replaces a live,
    /// fully-configured ruleset (e.g. one carrying R02 corporate-proxy
    /// redirects) with the narrower early-boot one.
    fn is_installed(&self) -> bool;

    /// Short label for logs and reports.
    fn name(&self) -> &'static str;
}

// ── NftBackend ──────────────────────────────────────────────────────────────

/// Namespace Shield owns in every nftables host. Picked to be unique
/// enough that no reasonable peer would collide (`agentum_` prefix).
/// Every rule Shield writes lives under this table; uninstall is
/// `nft delete table inet agentum_shield` which cannot affect any other
/// table including the ones kube-proxy, Docker, and Zscaler write to.
pub const NFT_TABLE_FAMILY: &str = "inet";
pub const NFT_TABLE_NAME: &str = "agentum_shield";

/// Native nftables writer — preferred whenever the host has `nft`.
/// Writes the whole ruleset in one `nft -f -` invocation so commit is
/// atomic: either every rule lands or none of them do. No partial-state
/// window for peers to observe.
pub struct NftBackend;

impl Backend for NftBackend {
    fn install(&self, cfg: &InstallConfig, state: &mut ShieldState) -> Result<()> {
        let ruleset = self.render_ruleset(cfg);
        tracing::debug!(%ruleset, "nft ruleset to install");

        // Record the reversal token BEFORE the nft call. If the apply
        // succeeds we have a valid state file. If it fails, the record
        // is harmless — uninstall will try to delete a table that never
        // existed (the rollback path for NftTable tolerates ENOENT).
        // R90: `record_once` — the table now survives restarts, so every
        // start re-asserts it; don't grow the journal per restart.
        state.record_once(Action::NftTable {
            family: NFT_TABLE_FAMILY.to_string(),
            name: NFT_TABLE_NAME.to_string(),
        })?;

        apply_ruleset(&ruleset)?;
        tracing::info!(
            table = format!("{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}"),
            "nft Tier 2 ruleset installed"
        );
        Ok(())
    }

    fn uninstall(&self) -> Result<()> {
        // Delete our table; ignores ENOENT so calling this twice or
        // calling it after a manual cleanup is safe.
        let out = std::process::Command::new("nft")
            .args(["delete", "table", NFT_TABLE_FAMILY, NFT_TABLE_NAME])
            .output()
            .with_context(|| "run nft delete table")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.contains("No such file") && !stderr.contains("does not exist") {
                anyhow::bail!(
                    "nft delete table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME} failed: {}",
                    stderr.trim()
                );
            }
        }
        Ok(())
    }

    fn is_installed(&self) -> bool {
        std::process::Command::new("nft")
            .args(["list", "table", NFT_TABLE_FAMILY, NFT_TABLE_NAME])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn name(&self) -> &'static str {
        "nft"
    }
}

impl NftBackend {
    /// Render the full ruleset as a single nft-format string ready for
    /// `nft -f -`. Kept as a method (not free fn) so we can unit-test
    /// the output without spawning nft.
    ///
    /// Structure:
    ///
    ///   table inet agentum_shield {
    ///     chain output_nat {
    ///       type nat hook output priority -100;           # before kube-proxy
    ///       <scope-match> tcp dport 443 redirect to :<proxy_port>;
    ///     }
    ///     chain output_filter {
    ///       type filter hook output priority mangle;
    ///       <scope-match> udp dport 443 drop;
    ///     }
    ///   }
    ///
    /// <scope-match> is one of:
    ///   socket cgroupv2 level 2 "<cgroup-leaf>"   (Tier 1 cgroup scope)
    ///   meta skuid <agent_uid>                    (Tier 2 UID scope)
    ///   <empty>                                   (chain-wide)
    fn render_ruleset(&self, cfg: &InstallConfig) -> String {
        format!(
            "{}{}",
            Self::atomic_replace_prelude(),
            self.render_table(cfg)
        )
    }

    /// R90: prelude that makes the whole `nft -f -` transaction an atomic
    /// REPLACE of our table. `table` (add — a no-op when it already
    /// exists) guarantees the following `delete table` cannot fail on a
    /// fresh host; the delete + re-create then commit in the SAME
    /// transaction as the new rules, so a previous run's (possibly stale)
    /// table is swapped out with no instant where the REDIRECT is absent.
    /// The previous code ran `nft delete table` as a separate command
    /// before `nft -f -`, leaving a (small) fail-open gap.
    fn atomic_replace_prelude() -> String {
        format!(
            "table {f} {n}\ndelete table {f} {n}\n",
            f = NFT_TABLE_FAMILY,
            n = NFT_TABLE_NAME
        )
    }

    /// The table definition itself (no replace prelude).
    fn render_table(&self, cfg: &InstallConfig) -> String {
        // Priority: cgroup > exclude_uid > agent_uid > chain-wide.
        // `exclude_uid` beats `agent_uid` because it's the production
        // "cover everyone except the proxy" semantic (F4). If a caller
        // passes both, we pick exclude_uid and ignore agent_uid.
        let scope = match (cfg.cgroup_path.as_ref(), cfg.exclude_uid, cfg.agent_uid) {
            (Some(path), _, _) => {
                // Extract the cgroup leaf name from the full path.
                // `socket cgroupv2 level N "name"` matches sockets whose
                // owning process is in /sys/fs/cgroup/<...level components.../>name.
                let leaf = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "agentum".into());
                format!(r#"socket cgroupv2 level 2 "{leaf}" "#)
            }
            (None, Some(uid), _) => format!("meta skuid != {uid} "),
            (None, None, Some(uid)) => format!("meta skuid {uid} "),
            (None, None, None) => String::new(),
        };

        // R02: corporate proxy endpoint(s) → proxy.
        let extra: String = cfg
            .redirect_dests
            .iter()
            .map(|d| {
                let fam = if d.is_ipv4() { "ip" } else { "ip6" };
                format!(
                    "\n        {scope}{fam} daddr {ip} tcp dport {port} redirect to :{proxy_port}",
                    ip = d.ip(),
                    port = d.port(),
                    proxy_port = cfg.proxy_port,
                )
            })
            .collect();

        // NOTE on priorities:
        //   nat hook output priority -100 runs BEFORE kube-proxy's
        //     KUBE-SERVICES chain (default -100 on nft kube-proxy).
        //     This matters so our REDIRECT fires first.
        //   filter hook output priority mangle (= -150 on x86_64) runs
        //     early enough to DROP QUIC before any other filter chain.
        format!(
            r#"
table {family} {name} {{
    chain output_nat {{
        type nat hook output priority -100; policy accept;
        {scope}tcp dport 443 redirect to :{proxy_port}{extra}
    }}
    chain output_filter {{
        type filter hook output priority mangle; policy accept;
        {scope}udp dport 443 drop
    }}
}}
"#,
            family = NFT_TABLE_FAMILY,
            name = NFT_TABLE_NAME,
            proxy_port = cfg.proxy_port,
            scope = scope,
            extra = extra,
        )
    }
}

// ── IptablesLegacyBackend ───────────────────────────────────────────────────

/// Our exclusive chain name in every table we touch. Peer products
/// cannot write rules here by convention (the name is distinctive
/// enough) and removing the chain cannot affect any standard chain.
pub const IPT_CHAIN: &str = "AGENTUM_SHIELD";

/// iptables-legacy xtables writer. Used on pre-nft hosts (RHEL 7,
/// CentOS 7, Ubuntu 18.04, Amazon Linux 2) or when the operator
/// explicitly pins the legacy backend for coexistence reasons.
///
/// Coexistence contract — same spirit as NftBackend but implemented
/// differently because iptables-legacy has no notion of "table we own":
///
///   * Create a named chain AGENTUM_SHIELD in nat and filter.
///   * Install Shield's rules INSIDE that chain.
///   * Link OUTPUT → AGENTUM_SHIELD (one `-A OUTPUT -j AGENTUM_SHIELD`).
///
/// Uninstall reverses in the opposite order: remove the OUTPUT link,
/// flush the chain, delete the chain. Every step is recorded through
/// ShieldState::Action::IptablesRule so SIGTERM / crash recovery can
/// LIFO-roll-back. Unlike the original intercept.sh approach (raw
/// rules in OUTPUT), we NEVER mutate a chain we don't own, so `-X`
/// cleanup cannot touch a peer product's rules.
pub struct IptablesLegacyBackend;

impl Backend for IptablesLegacyBackend {
    fn install(&self, cfg: &InstallConfig, state: &mut ShieldState) -> Result<()> {
        // Build the rule argument vector based on scope — same decision
        // tree as NftBackend but in iptables syntax.
        // Priority mirrors the nft backend: exclude_uid beats agent_uid.
        // iptables `-m owner ! --uid-owner <uid>` = "not owned by this uid".
        let scope_match = match (cfg.exclude_uid, cfg.agent_uid) {
            (Some(uid), _) => vec![
                "-m".to_string(),
                "owner".to_string(),
                "!".to_string(),
                "--uid-owner".to_string(),
                uid.to_string(),
            ],
            (None, Some(uid)) => vec![
                "-m".to_string(),
                "owner".to_string(),
                "--uid-owner".to_string(),
                uid.to_string(),
            ],
            (None, None) => Vec::new(),
        };
        // iptables-legacy does NOT support cgroup-v2 path matching via
        // xt_cgroup — that module only matches cgroup-v1 IDs. Our
        // cgroup scope falls through to UID on this backend. If the
        // operator wanted per-cgroup matching on iptables they need
        // Tier 1 (eBPF) instead; this backend deliberately trades
        // precision for universal compatibility.

        // NB: run_rule = invoke iptables AND record for rollback.
        // record the add form exactly as passed so rollback_iptables
        // can derive the -D form mechanically.
        let run = |args: Vec<String>, state: &mut ShieldState| -> Result<()> {
            record_and_run(&args, state)
        };

        // Create our chains (errors if they already exist → tolerated).
        let _ = std::process::Command::new("iptables")
            .args(["-t", "nat", "-N", IPT_CHAIN])
            .output();
        let _ = std::process::Command::new("iptables")
            .args(["-N", IPT_CHAIN])
            .output();
        // Note: we don't record chain CREATION because deleting a chain
        // that has rules in it fails; the install sequence below
        // records every rule, and uninstall flushes chains before
        // deleting them. That's a single-command cleanup — chain
        // creation itself is idempotent + harmless on next install.

        // R90: idempotent re-install. Rules now survive daemon restarts,
        // so the chains may already be populated by a previous run.
        // Flush-and-refill (instead of appending duplicates) and drop the
        // stale in-chain journal records the flush just invalidated. The
        // OUTPUT → AGENTUM_SHIELD links stay in place throughout, so the
        // only gap is the few ms between the flush and the refill below —
        // never the multi-second teardown the old stop/start cycle had.
        // (nft hosts get a fully atomic swap; see NftBackend.)
        let _ = std::process::Command::new("iptables")
            .args(["-t", "nat", "-F", IPT_CHAIN])
            .output();
        let _ = std::process::Command::new("iptables")
            .args(["-F", IPT_CHAIN])
            .output();
        state.forget(|a| match a {
            Action::IptablesRule { args, .. } => is_in_chain_rule(args),
            _ => false,
        })?;

        // Populate nat/AGENTUM_SHIELD with the REDIRECT rule.
        let mut nat_rule = vec!["-t".into(), "nat".into(), "-A".into(), IPT_CHAIN.into()];
        nat_rule.extend(scope_match.clone());
        nat_rule.extend([
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "443".into(),
            "-j".into(),
            "REDIRECT".into(),
            "--to-ports".into(),
            cfg.proxy_port.to_string(),
        ]);
        run(nat_rule, state)?;

        // R02: corporate proxy endpoint(s). iptables-legacy here is IPv4
        // only; IPv6 proxy endpoints need the nft backend.
        for dest in &cfg.redirect_dests {
            let std::net::SocketAddr::V4(v4) = dest else {
                tracing::warn!(dest = %dest, "iptables-legacy backend cannot redirect an IPv6 proxy endpoint; use nft");
                continue;
            };
            let mut rule = vec!["-t".into(), "nat".into(), "-A".into(), IPT_CHAIN.into()];
            rule.extend(scope_match.clone());
            rule.extend([
                "-d".into(),
                v4.ip().to_string(),
                "-p".into(),
                "tcp".into(),
                "--dport".into(),
                v4.port().to_string(),
                "-j".into(),
                "REDIRECT".into(),
                "--to-ports".into(),
                cfg.proxy_port.to_string(),
            ]);
            run(rule, state)?;
        }

        // Populate filter/AGENTUM_SHIELD with the UDP DROP rule.
        let mut filter_rule = vec!["-A".into(), IPT_CHAIN.into()];
        filter_rule.extend(scope_match.clone());
        filter_rule.extend([
            "-p".into(),
            "udp".into(),
            "--dport".into(),
            "443".into(),
            "-j".into(),
            "DROP".into(),
        ]);
        run(filter_rule, state)?;

        // Link OUTPUT → AGENTUM_SHIELD. Done LAST so the chain is
        // fully populated before any traffic hits it (avoids a
        // partial-install window where OUTPUT has the link but the
        // chain is empty). R90: only when not already linked by a
        // previous run (`-C` check) — never stack duplicate jumps.
        ensure_output_link(&["-t", "nat"], state)?;
        ensure_output_link(&[], state)?;

        tracing::info!(
            chain = IPT_CHAIN,
            "iptables-legacy Tier 2 ruleset installed"
        );
        Ok(())
    }

    fn uninstall(&self) -> Result<()> {
        // Operator may have lost the state file. Best-effort reverse in
        // OUTPUT → populate → create order, ignoring errors so partial
        // uninstalls still converge.
        let cmds: &[&[&str]] = &[
            // Unlink from OUTPUT
            &["-D", "OUTPUT", "-j", IPT_CHAIN],
            &["-t", "nat", "-D", "OUTPUT", "-j", IPT_CHAIN],
            // Flush rules
            &["-F", IPT_CHAIN],
            &["-t", "nat", "-F", IPT_CHAIN],
            // Delete chains
            &["-X", IPT_CHAIN],
            &["-t", "nat", "-X", IPT_CHAIN],
        ];
        for args in cmds {
            let _ = std::process::Command::new("iptables").args(*args).output();
        }
        Ok(())
    }

    fn is_installed(&self) -> bool {
        std::process::Command::new("iptables")
            .args(["-t", "nat", "-C", "OUTPUT", "-j", IPT_CHAIN])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn name(&self) -> &'static str {
        "iptables-legacy"
    }
}

/// R90: is this recorded iptables argv a rule INSIDE our own chain (as
/// opposed to the OUTPUT → AGENTUM_SHIELD link)? Those are the records a
/// re-install's chain flush invalidates.
fn is_in_chain_rule(args: &[String]) -> bool {
    args.windows(2)
        .any(|w| (w[0] == "-A" || w[0] == "-I") && w[1] == IPT_CHAIN)
}

/// R90: link `OUTPUT -j AGENTUM_SHIELD` in the given table (`table_args`
/// is `["-t","nat"]` or empty for filter) unless the jump already exists.
/// The link is journaled either way (deduplicated) so uninstall can find it.
fn ensure_output_link(table_args: &[&str], state: &mut ShieldState) -> Result<()> {
    let mut add: Vec<String> = table_args.iter().map(|s| s.to_string()).collect();
    add.extend(["-A".into(), "OUTPUT".into(), "-j".into(), IPT_CHAIN.into()]);
    let check: Vec<String> = add
        .iter()
        .map(|a| {
            if a == "-A" {
                "-C".to_string()
            } else {
                a.clone()
            }
        })
        .collect();
    let linked = std::process::Command::new("iptables")
        .args(&check)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if linked {
        state.record_once(Action::IptablesRule {
            binary: "iptables".to_string(),
            args: add,
        })?;
        return Ok(());
    }
    record_and_run(&add, state)
}

/// Invoke iptables with the given argv and, on success, record an
/// `IptablesRule` action so rollback can derive the `-D` form.
fn record_and_run(args: &[String], state: &mut ShieldState) -> Result<()> {
    let out = std::process::Command::new("iptables")
        .args(args)
        .output()
        .with_context(|| format!("run iptables {args:?}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "iptables {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    state.record_once(Action::IptablesRule {
        binary: "iptables".to_string(),
        args: args.to_vec(),
    })?;
    Ok(())
}

/// Apply an nft ruleset via stdin. `nft -f -` is atomic: the entire
/// ruleset commits or the entire transaction aborts with an error.
fn apply_ruleset(ruleset: &str) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // R90: NO separate `nft delete table` here any more. The ruleset
    // carries its own atomic-replace prelude (see
    // `NftBackend::atomic_replace_prelude`), so a prior install — same or
    // different InstallConfig — is swapped out inside this one
    // transaction. A pre-delete would open a fail-open gap and, if the
    // apply then failed, leave the host with NO rules at all.

    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| "spawn nft -f -")?;

    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("could not open nft stdin"))?;
        stdin.write_all(ruleset.as_bytes())?;
    }

    let out = child.wait_with_output().with_context(|| "wait for nft")?;
    if !out.status.success() {
        anyhow::bail!(
            "nft -f - failed: {}\n--- ruleset ---\n{}",
            String::from_utf8_lossy(&out.stderr).trim(),
            ruleset
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_render_cgroup_scope() {
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: None,
            exclude_uid: None,
            cgroup_path: Some(PathBuf::from("/sys/fs/cgroup/agentum")),
            redirect_dests: Vec::new(),
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(r.contains("table inet agentum_shield"));
        assert!(r.contains(r#"socket cgroupv2 level 2 "agentum""#));
        assert!(r.contains("tcp dport 443 redirect to :7073"));
        assert!(r.contains("udp dport 443 drop"));
        // No UID match when cgroup is set (cgroup takes precedence).
        assert!(!r.contains("meta skuid"));
    }

    #[test]
    fn nft_render_uid_scope_when_cgroup_absent() {
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: Some(1000),
            exclude_uid: None,
            cgroup_path: None,
            redirect_dests: Vec::new(),
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(r.contains("meta skuid 1000"));
        assert!(!r.contains("socket cgroupv2"));
    }

    #[test]
    fn nft_render_exclude_uid_scope() {
        // F4: when exclude_uid is set, generate `meta skuid != <uid>`
        // so every non-proxy process gets redirected.
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: None,
            exclude_uid: Some(0),
            cgroup_path: None,
            redirect_dests: Vec::new(),
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(r.contains("meta skuid != 0"));
        assert!(!r.contains("socket cgroupv2"));
    }

    #[test]
    fn nft_exclude_uid_beats_agent_uid() {
        // Both set → exclude_uid wins because it's the production
        // "cover everyone except us" semantic.
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: Some(1000),
            exclude_uid: Some(0),
            cgroup_path: None,
            redirect_dests: Vec::new(),
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(r.contains("meta skuid != 0"));
        assert!(!r.contains("meta skuid 1000"));
    }

    #[test]
    fn nft_render_chain_wide_when_both_absent() {
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: None,
            exclude_uid: None,
            cgroup_path: None,
            redirect_dests: Vec::new(),
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(!r.contains("meta skuid"));
        assert!(!r.contains("socket cgroupv2"));
        // Rules still land — just without a scope prefix.
        assert!(r.contains("tcp dport 443 redirect to :7073"));
        assert!(r.contains("udp dport 443 drop"));
    }

    #[test]
    fn nft_render_uses_our_namespace() {
        // Regression guard: the table name must never change silently.
        // Rollback depends on exact `table inet agentum_shield` match.
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: None,
            exclude_uid: None,
            cgroup_path: None,
            redirect_dests: Vec::new(),
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(r.contains("table inet agentum_shield"));
        assert_eq!(NFT_TABLE_FAMILY, "inet");
        assert_eq!(NFT_TABLE_NAME, "agentum_shield");
    }

    #[test]
    fn iptables_chain_name_is_stable() {
        // Rollback + uninstall both depend on the exact chain name.
        // Guard against silent rename.
        assert_eq!(IPT_CHAIN, "AGENTUM_SHIELD");
    }

    #[test]
    fn iptables_backend_name_for_logs() {
        assert_eq!(IptablesLegacyBackend.name(), "iptables-legacy");
    }

    #[test]
    fn nft_priority_ordering_is_right_for_kube_proxy_coexistence() {
        // kube-proxy nft mode uses `nat hook output priority -100` for
        // KUBE-SERVICES. We must also use -100 so our REDIRECT sees the
        // original destination before kube-proxy rewrites it to a
        // service-VIP. Any future change to higher priority (e.g. 0)
        // would silently break k8s coexistence.
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: None,
            exclude_uid: None,
            cgroup_path: None,
            redirect_dests: Vec::new(),
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(r.contains("type nat hook output priority -100"));
    }

    #[test]
    fn nft_render_redirects_corporate_proxy_endpoints() {
        let cfg = InstallConfig {
            proxy_port: 7073,
            agent_uid: None,
            exclude_uid: Some(0),
            cgroup_path: None,
            redirect_dests: vec![
                "10.1.2.3:3128".parse().unwrap(),
                "[fd00::7]:8080".parse().unwrap(),
            ],
        };
        let r = NftBackend.render_ruleset(&cfg);
        assert!(
            r.contains("meta skuid != 0 tcp dport 443 redirect to :7073"),
            "{r}"
        );
        assert!(
            r.contains("meta skuid != 0 ip daddr 10.1.2.3 tcp dport 3128 redirect to :7073"),
            "{r}"
        );
        assert!(
            r.contains("meta skuid != 0 ip6 daddr fd00::7 tcp dport 8080 redirect to :7073"),
            "{r}"
        );
    }

    // ── R90: atomic, idempotent replace ────────────────────────────────

    fn cfg_exclude0() -> InstallConfig {
        InstallConfig {
            proxy_port: 7073,
            agent_uid: None,
            exclude_uid: Some(0),
            cgroup_path: None,
            redirect_dests: Vec::new(),
        }
    }

    #[test]
    fn nft_ruleset_is_a_single_transaction_atomic_replace() {
        let r = NftBackend.render_ruleset(&cfg_exclude0());
        let lines: Vec<&str> = r.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        // add-if-absent, delete, re-create — in that order, in ONE nft -f
        // input, so the swap commits atomically and never fails on a
        // fresh host (the add guarantees the delete has a target).
        assert_eq!(lines[0], "table inet agentum_shield");
        assert_eq!(lines[1], "delete table inet agentum_shield");
        assert_eq!(lines[2], "table inet agentum_shield {");
        let del = r.find("delete table").unwrap();
        let redirect = r.find("redirect to :7073").unwrap();
        assert!(del < redirect, "delete must precede the new rules: {r}");
        // Exactly one delete — the new rules are never deleted.
        assert_eq!(r.matches("delete table").count(), 1);
    }

    #[test]
    fn iptables_in_chain_rule_detection() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(is_in_chain_rule(&s(&[
            "-t",
            "nat",
            "-A",
            "AGENTUM_SHIELD",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT"
        ])));
        assert!(is_in_chain_rule(&s(&[
            "-A",
            "AGENTUM_SHIELD",
            "-p",
            "udp",
            "-j",
            "DROP"
        ])));
        // The OUTPUT link is NOT an in-chain rule (it survives the flush).
        assert!(!is_in_chain_rule(&s(&[
            "-t",
            "nat",
            "-A",
            "OUTPUT",
            "-j",
            "AGENTUM_SHIELD"
        ])));
        assert!(!is_in_chain_rule(&s(&[
            "-A",
            "OUTPUT",
            "-j",
            "AGENTUM_SHIELD"
        ])));
    }
}
